"""Comprehensive unit, adversarial, L1/L5/L6, CLI, and real `verify_patch` integration tests
for `tendcf.repair_propose` (Phase 3 Stage 11-12).
"""

from __future__ import annotations

import copy
import errno
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import repair_propose as rp
from tendcf import verify_patch as vp
from tendcf.release_job_a import compile_fleet_job_a
from tendcf.repair_propose import (
    EXIT_HALT_OPERATOR_REQUIRED,
    EXIT_OK,
    EXIT_OUTPUT_SYNC_UNCONFIRMED,
    EXIT_RECONVERGE_FIRST,
    EXIT_REFUSED,
    MAX_RETRIES,
    ProposalProvenance,
    RepairAction,
    RepairClass,
    RepairDefect,
    VerifyContext,
    VerifyPatchBinding,
    classify_doctor_report,
    evaluate_candidate_repair,
    is_privileged_link_writer_key,
    is_privileged_path,
    load_structured_file_nofollow,
    load_verify_config_file,
    main,
    make_verify_patch_callback,
    propose_repair,
    validate_candidate_non_weakening,
)
from tendcf.verify_patch import (
    ApprovedCoordinate,
    FindingKey,
    GateResult,
    OracleRunResult,
    TargetDefectSpec,
    TypedDiagnostic,
    Verdict,
    VerifyPatchResult,
)

REPO = Path(__file__).resolve().parent.parent.parent
EXAMPLE_GOAL_PATH = REPO / "examples" / "goal-file.json"
EXAMPLE_DOCTOR_YML = REPO / "examples" / "doctor-report.yml"
EXAMPLE_SITE = REPO / "compiler" / "examples" / "site"

SENTINEL_SECRET = "SECRET_TOKEN_987654_DO_NOT_LEAK"
PRIVATE_PATH_SECRET = "/Users/secretuser/private/super_secret_key.pem"
ALICE_HOME = "/Users/alice"


def _alice_resolver(user: str) -> str | None:
    return {"alice": ALICE_HOME, "djbclark": "/Users/djbclark"}.get(user)


def _ok_doctor(
    *,
    host_id: str = "mac-dev",
    schema_version: int = 11,
    safeguard_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "status": "ok",
        "halt_status": None,
        "finding_count": 0,
        "findings": [],
        "schema_version": schema_version,
        "host_id": host_id,
    }
    if safeguard_policy is not None:
        doc["safeguard_policy"] = safeguard_policy
    return doc


def _findings_doctor(halt_status: str, findings: list[dict[str, Any]], *, status: str = "findings") -> dict[str, Any]:
    return {
        "status": status,
        "halt_status": halt_status,
        "finding_count": len(findings),
        "findings": findings,
        "schema_version": 11,
        "host_id": "mac-dev",
    }


def _baseline_goal(*, with_user_domain: bool = True) -> dict[str, Any]:
    doc = json.loads(EXAMPLE_GOAL_PATH.read_text(encoding="utf-8"))
    if with_user_domain:
        doc["domains"]["user-files"] = {
            "coverage": "comprehensive",
            "entries": {
                "file": {
                    f"{ALICE_HOME}/.local/libexec/ade/mcp-lazy": {
                        "state": "present",
                        "bundle": "ade-capsule",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0755",
                        "content": {
                            "blob": {
                                "sha256": "sha256:" + "11" * 32,
                                "size_bytes": 42,
                            }
                        },
                        "conflict_policy": "refuse",
                    },
                    f"{ALICE_HOME}/.local/libexec/ade/retired-helper": {
                        "state": "absent",
                    },
                    f"{ALICE_HOME}/.config/gh/hosts.yml": {
                        "state": "absent",
                    },
                },
                "symlink": {
                    f"{ALICE_HOME}/.local/libexec/ade/retired-link": {
                        "state": "absent",
                    },
                },
                "link-writer": {
                    f"{ALICE_HOME}/.config/existing-app/links*": {
                        "state": "present",
                        "writer": "paseo",
                    },
                },
            },
        }
    return doc


def _verified_result(ctx: VerifyContext | None = None, *, attempt: int = 0) -> VerifyPatchResult:
    if ctx is None:
        return VerifyPatchResult(
            verdict=Verdict.VERIFIED,
            gates=tuple(GateResult(g, Verdict.VERIFIED, ()) for g in ("V1", "V2", "V3", "V4")),
            digests={"candidate_binding_sha256": "sha256:" + "ab" * 32},
            attempt=attempt,
        )
    host_key = str(ctx.candidate_goal["host"])
    return VerifyPatchResult(
        verdict=Verdict.VERIFIED,
        gates=tuple(GateResult(g, Verdict.VERIFIED, ()) for g in ("V1", "V2", "V3", "V4")),
        digests={
            "candidate_binding_sha256": "sha256:" + "ab" * 32,
            "baseline_goal_sha256": {"host-a": ctx.baseline_goal_sha256},
            "candidate_goal_sha256": {"host-a": ctx.candidate_goal_sha256},
            "baseline_goal_sha256_by_slug": {"host-a": ctx.baseline_goal_sha256},
            "candidate_goal_sha256_by_slug": {"host-a": ctx.candidate_goal_sha256},
        },
        attempt=ctx.attempt,
        candidate_host_keys={"host-a": host_key},
    )


def _failed_result(attempt: int = 0) -> VerifyPatchResult:
    return VerifyPatchResult(
        verdict=Verdict.FAILED,
        gates=(
            GateResult("V1", Verdict.VERIFIED, ()),
            GateResult("V2", Verdict.FAILED, (TypedDiagnostic(gate="V2", code="E_V2_DEFECT_UNRESOLVED"),)),
            GateResult("V3", Verdict.VERIFIED, ()),
            GateResult("V4", Verdict.VERIFIED, ()),
        ),
        attempt=attempt,
    )


def _inconclusive_result(attempt: int = 0) -> VerifyPatchResult:
    return VerifyPatchResult(
        verdict=Verdict.INCONCLUSIVE,
        gates=(
            GateResult("V1", Verdict.VERIFIED, ()),
            GateResult("V2", Verdict.INCONCLUSIVE, (TypedDiagnostic(gate="V2", code="E_V2_ORACLE_TIMEOUT"),)),
            GateResult("V3", Verdict.INCONCLUSIVE, (TypedDiagnostic(gate="V3", code="E_V2_ORACLE_EMPTY"),)),
            GateResult("V4", Verdict.VERIFIED, ()),
        ),
        attempt=attempt,
    )


def _always_verified(ctx: VerifyContext) -> VerifyPatchResult:
    return _verified_result(ctx)


def _diag_codes(res: rp.RepairProposeResult) -> set[str]:
    return {d.code for d in res.diagnostics}


# --------------------------------------------------------------------------- L1: re-converge-first


@pytest.mark.parametrize(
    "code",
    [
        "missing_entry",
        "content_mismatch",
        "mode_mismatch",
        "ownership_mismatch",
        "type_mismatch",
        "hardlinked_entry",
        "target_mismatch",
        "tombstone_present",
        "extra_managed_link",
        "orphaned_managed_link",
        "missing_parent",
        "interrupted_claim_slot",
        "interrupted_parent_stage",
    ],
)
def test_l1_needs_reconverge_emits_reconverge_first_with_zero_edits(code: str) -> None:
    base = _baseline_goal()
    base_snapshot = rfc8785.dumps(base)
    called = False

    def spy_verify(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    report = _findings_doctor("needs-reconverge", [{"code": code, "domain": "user-files"}])
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="com.homebrew.extra",
        writer="homebrew",
    )
    res = propose_repair(doctor_report=report, baseline_goal=base, defect=defect, verify_fn=spy_verify)
    assert res.action is RepairAction.RECONVERGE_FIRST
    assert res.verdict is None
    assert res.doctor_halt_status == "needs-reconverge"
    assert res.proposal is None
    assert _diag_codes(res) == {"E_RECONVERGE_REQUIRED"}
    assert called is False
    assert rfc8785.dumps(base) == base_snapshot


def test_l1_self_clearing_busy_emits_reconverge_first_with_zero_edits() -> None:
    base = _baseline_goal()
    called = False

    def spy_verify(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    report = _findings_doctor("self-clearing", [{"code": "state_busy"}], status="busy")
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="com.homebrew.extra",
        writer="homebrew",
    )
    res = propose_repair(doctor_report=report, baseline_goal=base, defect=defect, verify_fn=spy_verify)
    assert res.action is RepairAction.RECONVERGE_FIRST
    assert res.verdict is None
    assert res.doctor_halt_status == "self-clearing"
    assert res.proposal is None
    assert _diag_codes(res) == {"E_RECONVERGE_SELF_CLEARING"}
    assert called is False


def test_clean_ok_doctor_without_defect_is_noop() -> None:
    res = propose_repair(doctor_report=_ok_doctor())
    assert res.action is RepairAction.NOOP
    assert res.verdict is None
    assert res.doctor_halt_status is None
    assert res.proposal is None
    assert res.diagnostics == ()


# --------------------------------------------------------------------------- L1: operator halts & malformed reports


@pytest.mark.parametrize(
    ("halt_status", "finding_code", "expected_error"),
    [
        ("integrity", "generation_tampered", "E_HALT_INTEGRITY"),
        ("integrity", "rollback_anchor_unavailable", "E_HALT_INTEGRITY"),
        ("integrity", "pilot_allowlist_violation", "E_HALT_INTEGRITY"),
        ("needs-owner", "consent_required", "E_HALT_NEEDS_OWNER"),
        ("needs-owner", "pending_release_needs_owner", "E_HALT_NEEDS_OWNER"),
        ("needs-owner", "display_incomplete", "E_HALT_NEEDS_OWNER"),
        ("needs-release", "tuf_expired", "E_HALT_NEEDS_RELEASE"),
        ("needs-release", "metadata_expired", "E_HALT_NEEDS_RELEASE"),
    ],
)
def test_halt_operator_required_on_integrity_needs_owner_and_needs_release(
    halt_status: str, finding_code: str, expected_error: str
) -> None:
    called = False

    def spy_verify(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    report = _findings_doctor(halt_status, [{"code": finding_code, "domain": "user-files"}])
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="com.homebrew.extra",
        writer="homebrew",
    )
    res = propose_repair(
        doctor_report=report, baseline_goal=_baseline_goal(), defect=defect, verify_fn=spy_verify
    )
    assert res.action is RepairAction.HALT_OPERATOR_REQUIRED
    assert res.verdict is Verdict.FAILED
    assert res.doctor_halt_status == halt_status
    assert res.proposal is None
    assert _diag_codes(res) == {expected_error}
    assert called is False


def test_downgraded_halt_status_label_is_never_trusted() -> None:
    """Display `halt_status` claiming `needs-reconverge` CANNOT mask an integrity, owner, release, or unknown finding."""
    for finding, expected_halt, expected_err in [
        ({"code": "generation_tampered"}, "integrity", "E_HALT_INTEGRITY"),
        ({"code": "consent_required"}, "needs-owner", "E_HALT_NEEDS_OWNER"),
        ({"code": "tuf_expired"}, "needs-release", "E_HALT_NEEDS_RELEASE"),
        ({"code": "unmapped_future_code"}, "integrity", "E_HALT_INTEGRITY"),
        ({"code": "INCONCLUSIVE"}, "integrity", "E_HALT_INTEGRITY"),
        ({"detail": "missing code field"}, "integrity", "E_HALT_INTEGRITY"),
    ]:
        report = _findings_doctor("needs-reconverge", [{"code": "content_mismatch"}, finding])
        res = propose_repair(doctor_report=report, baseline_goal=_baseline_goal(), verify_fn=_always_verified)
        assert res.action is RepairAction.HALT_OPERATOR_REQUIRED
        assert res.doctor_halt_status == expected_halt
        assert _diag_codes(res) == {expected_err}
        assert res.proposal is None


def test_cli_refusal_doctor_document_halts_fail_closed() -> None:
    refusal = {
        "status": "refused",
        "code": "rollback_anchor_unavailable",
        "error": f"anchor missing at {PRIVATE_PATH_SECRET}",
        "halt_status": "integrity",
    }
    res = propose_repair(doctor_report=refusal, baseline_goal=_baseline_goal(), verify_fn=_always_verified)
    assert res.action is RepairAction.HALT_OPERATOR_REQUIRED
    assert res.verdict is Verdict.FAILED
    assert res.doctor_halt_status == "integrity"
    assert _diag_codes(res) == {"E_DOCTOR_CLI_REFUSAL"}
    assert res.proposal is None
    assert PRIVATE_PATH_SECRET not in res.to_json_bytes().decode("utf-8")


@pytest.mark.parametrize(
    "bad_report",
    [
        None,
        "not-a-dict",
        [],
        {},
        {"status": "unknown", "halt_status": None, "finding_count": 0, "findings": []},
        {"status": "ok", "halt_status": "needs-reconverge", "finding_count": 0, "findings": []},
        {"status": "ok", "halt_status": None, "finding_count": 1, "findings": [{"code": "content_mismatch"}]},
        {"status": "findings", "halt_status": None, "finding_count": 1, "findings": [{"code": "content_mismatch"}]},
        {"status": "findings", "halt_status": "needs-reconverge", "finding_count": 0, "findings": []},
        {"status": "findings", "halt_status": "needs-reconverge", "finding_count": 2, "findings": [{"code": "content_mismatch"}]},
        {"status": "findings", "halt_status": "needs-reconverge", "finding_count": True, "findings": [{"code": "content_mismatch"}]},
        {"status": "findings", "halt_status": "made-up", "finding_count": 1, "findings": [{"code": "content_mismatch"}]},
        {"status": "ok", "halt_status": None, "finding_count": 0, "findings": [], "unexpected_extra": 1},
        {"status": "findings", "halt_status": "needs-reconverge", "finding_count": 1, "findings": ["not-a-dict"]},
        {"status": "refused", "code": "", "error": "x", "halt_status": "integrity"},
    ],
)
def test_malformed_doctor_reports_halt_fail_closed(bad_report: Any) -> None:
    res = propose_repair(doctor_report=bad_report, baseline_goal=_baseline_goal(), verify_fn=_always_verified)
    assert res.action is RepairAction.HALT_OPERATOR_REQUIRED
    assert res.verdict is Verdict.INCONCLUSIVE
    assert res.doctor_halt_status == "integrity"
    assert _diag_codes(res) == {"E_DOCTOR_REPORT_MALFORMED"}
    assert res.proposal is None


def test_real_example_doctor_report_yml_halts_needs_release() -> None:
    doc = rp.load_structured_file_nofollow(EXAMPLE_DOCTOR_YML)
    action, halt, diag = classify_doctor_report(doc)
    assert action is RepairAction.HALT_OPERATOR_REQUIRED
    assert halt == "needs-release"
    assert diag is not None and diag.code == "E_HALT_NEEDS_RELEASE"


# --------------------------------------------------------------------------- valid deterministic repairs & provenance


def test_valid_extra_entry_unit_writer_passes_verified_with_unsigned_provenance() -> None:
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="homebrew.mxcl.redis",
        writer="homebrew",
    )
    res = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res.action is RepairAction.PROPOSE_PATCH
    assert res.verdict is Verdict.VERIFIED
    assert res.diagnostics == ()
    assert res.proposal is not None

    prov = res.proposal.provenance
    assert prov.origin == "repair-propose"
    assert prov.unsigned is True
    assert prov.covered_signer_used is False
    assert prov.self_approved is False
    assert prov.owner_consent_required is True
    assert prov.standing_grants_allowed is False

    # Verify serialized provenance and zero signing / standing-grant fields.
    serialized = json.loads(res.to_json_bytes().decode("utf-8"))
    p_doc = serialized["proposal"]
    assert p_doc["provenance"] == {
        "origin": "repair-propose",
        "unsigned": True,
        "covered_signer_used": False,
        "self_approved": False,
        "owner_consent_required": True,
        "standing_grants_allowed": False,
        "verifier_custody": "proposer-self-check",
        "l5_release_evidence": False,
        "release_verifier_receipt_required": True,
    }
    for forbidden_key in ("signature", "signer", "sig_alg", "approval_record", "standing_grant"):
        assert forbidden_key not in p_doc
        assert forbidden_key not in serialized

    assert p_doc["candidate_goal"]["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.redis"] == {
        "state": "present",
        "writer": "homebrew",
    }
    assert len(res.proposal.operations) == 1
    op = res.proposal.operations[0]
    assert op.op == "add"
    assert (op.domain, op.kind, op.entry_id) == ("supervision", "unit-writer", "homebrew.mxcl.redis")
    assert op.before_sha256 is None and op.after_sha256 is not None

    # Determinism check
    res2 = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res.to_json_bytes() == res2.to_json_bytes()


def test_valid_extra_entry_link_writer_passes_verified() -> None:
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        domain="user-files",
        entry_id=f"{ALICE_HOME}/.config/myapp/links-bin",
        writer="mise",
        owner="alice",
    )
    res = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res.action is RepairAction.PROPOSE_PATCH
    assert res.verdict is Verdict.VERIFIED
    assert res.proposal is not None
    assert res.proposal.provenance.unsigned is True
    assert res.proposal.provenance.covered_signer_used is False
    assert res.proposal.provenance.owner_consent_required is True
    assert res.proposal.provenance.standing_grants_allowed is False
    assert res.proposal.provenance.verifier_custody == "proposer-self-check"
    assert res.proposal.provenance.l5_release_evidence is False
    assert res.proposal.provenance.release_verifier_receipt_required is True
    lw = res.proposal.candidate_goal["domains"]["user-files"]["entries"]["link-writer"]
    assert lw[f"{ALICE_HOME}/.config/myapp/links-bin"] == {"state": "present", "writer": "mise"}


def test_stale_tombstone_cleanup_deferred_fail_closed() -> None:
    """`STALE_TOMBSTONE_CLEANUP` is deferred fail-closed until `verify_patch.py` V2 defines a cleanup contract."""
    base = _baseline_goal()
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    for domain, kind, eid, owner in (
        ("user-files", "file", f"{ALICE_HOME}/.local/libexec/ade/retired-helper", "alice"),
        ("user-files", "symlink", f"{ALICE_HOME}/.local/libexec/ade/retired-link", "alice"),
        ("supervision", "service", "com.tendcf.caddy.retired", None),
    ):
        res = propose_repair(
            doctor_report=_ok_doctor(),
            baseline_goal=base,
            defect=RepairDefect(
                repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
                domain=domain,
                kind=kind,
                entry_id=eid,
                owner=owner,
            ),
            expected_host_id="mac-dev",
            verify_fn=spy,
            pw_dir_resolver=_alice_resolver,
        )
        assert res.action is RepairAction.REFUSED
        assert res.verdict is Verdict.FAILED
        assert res.proposal is None
        assert _diag_codes(res) == {"E_REPAIR_CLASS_UNSUPPORTED"}

    # Prebuilt candidate removing a tombstone is also refused in both evaluate_candidate_repair and pre-gate.
    cand = copy.deepcopy(base)
    del cand["domains"]["user-files"]["entries"]["file"][f"{ALICE_HOME}/.local/libexec/ade/retired-helper"]
    res_eval = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
        expected_host_id="mac-dev",
        owner="alice",
        verify_fn=spy,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_eval.action is RepairAction.REFUSED
    assert res_eval.proposal is None
    assert _diag_codes(res_eval) == {"E_REPAIR_CLASS_UNSUPPORTED"}

    res_del = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        expected_host_id="mac-dev",
        owner="alice",
        verify_fn=spy,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_del.action is RepairAction.REFUSED
    assert res_del.proposal is None
    assert "E_ENTRY_DELETION_FORBIDDEN" in _diag_codes(res_del)
    assert called is False


def test_proposal_provenance_refuses_unsafe_overrides() -> None:
    with pytest.raises(ValueError, match="origin"):
        ProposalProvenance(origin="manual")
    with pytest.raises(ValueError, match="unsigned"):
        ProposalProvenance(unsigned=False)
    with pytest.raises(ValueError, match="covered signer"):
        ProposalProvenance(covered_signer_used=True)
    with pytest.raises(ValueError, match="self-approve"):
        ProposalProvenance(self_approved=True)
    with pytest.raises(ValueError, match="owner consent"):
        ProposalProvenance(owner_consent_required=False)
    with pytest.raises(ValueError, match="standing grants"):
        ProposalProvenance(standing_grants_allowed=True)


# --------------------------------------------------------------------------- V1-V4 verifier gate fail-closed


def test_verifier_failed_and_inconclusive_suppress_candidate_emission() -> None:
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="homebrew.mxcl.redis",
        writer="homebrew",
    )

    res_fail = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=lambda ctx: _failed_result(ctx.attempt),
    )
    assert res_fail.action is RepairAction.REFUSED
    assert res_fail.verdict is Verdict.FAILED
    assert res_fail.proposal is None
    assert _diag_codes(res_fail) == {"E_VERIFIER_FAILED"}
    assert res_fail.verifier_result is not None and res_fail.verifier_result.verdict is Verdict.FAILED

    res_inc = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=lambda ctx: _inconclusive_result(ctx.attempt),
    )
    assert res_inc.action is RepairAction.REFUSED
    assert res_inc.verdict is Verdict.INCONCLUSIVE
    assert res_inc.proposal is None
    assert _diag_codes(res_inc) == {"E_VERIFIER_INCONCLUSIVE"}
    assert res_inc.verifier_result is not None and res_inc.verifier_result.verdict is Verdict.INCONCLUSIVE


def test_verifier_missing_incomplete_timeout_or_error_all_fail_closed() -> None:
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="homebrew.mxcl.redis",
        writer="homebrew",
    )

    # Missing verifier
    res_none = propose_repair(
        doctor_report=_ok_doctor(), baseline_goal=base, defect=defect, expected_host_id="mac-dev", verify_fn=None
    )
    assert res_none.action is RepairAction.REFUSED
    assert res_none.verdict is Verdict.INCONCLUSIVE
    assert res_none.proposal is None
    assert _diag_codes(res_none) == {"E_VERIFIER_UNAVAILABLE"}

    # Missing V4 gate despite VERIFIED top-level verdict
    partial = VerifyPatchResult(
        verdict=Verdict.VERIFIED,
        gates=tuple(GateResult(g, Verdict.VERIFIED, ()) for g in ("V1", "V2", "V3")),
    )
    res_partial = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=lambda _ctx: partial,
    )
    assert res_partial.action is RepairAction.REFUSED
    assert res_partial.verdict is Verdict.INCONCLUSIVE
    assert res_partial.proposal is None
    assert _diag_codes(res_partial) == {"E_VERIFIER_INCOMPLETE_GATES"}

    # TimeoutError must not leak secret exception message (L6)
    def raises_timeout(_ctx: VerifyContext) -> VerifyPatchResult:
        raise TimeoutError(f"timed out reading {SENTINEL_SECRET}")

    res_to = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=raises_timeout,
    )
    assert res_to.action is RepairAction.REFUSED
    assert res_to.verdict is Verdict.INCONCLUSIVE
    assert res_to.proposal is None
    assert _diag_codes(res_to) == {"E_VERIFIER_TIMEOUT"}
    assert SENTINEL_SECRET not in res_to.to_json_bytes().decode("utf-8")

    # Arbitrary exception or wrong return type
    def raises_boom(_ctx: VerifyContext) -> VerifyPatchResult:
        raise RuntimeError(f"boom {PRIVATE_PATH_SECRET}")

    res_err = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=raises_boom,
    )
    assert res_err.action is RepairAction.REFUSED
    assert res_err.verdict is Verdict.INCONCLUSIVE
    assert res_err.proposal is None
    assert _diag_codes(res_err) == {"E_VERIFIER_ERROR"}
    assert PRIVATE_PATH_SECRET not in res_err.to_json_bytes().decode("utf-8")

    res_bad_ret = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=lambda _ctx: "VERIFIED",  # type: ignore[arg-type, return-value]
    )
    assert res_bad_ret.action is RepairAction.REFUSED
    assert res_bad_ret.verdict is Verdict.INCONCLUSIVE
    assert res_bad_ret.proposal is None
    assert _diag_codes(res_bad_ret) == {"E_VERIFIER_ERROR"}


# --------------------------------------------------------------------------- hard-refusal pre-gates


@pytest.mark.parametrize("new_cov", ["not-yet-migrated", "deliberately-unmanaged"])
def test_coverage_retreat_is_hard_refused(new_cov: str) -> None:
    base = _baseline_goal()
    cand = copy.deepcopy(base)
    cand["domains"]["supervision"]["coverage"] = new_cov
    if new_cov == "deliberately-unmanaged":
        cand["domains"]["supervision"].pop("entries", None)
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    res = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res.action is RepairAction.REFUSED
    assert res.verdict is Verdict.FAILED
    assert res.proposal is None
    assert "E_COVERAGE_RETREAT" in _diag_codes(res)
    assert called is False


def test_domain_removal_and_emptying_domain_refused_as_coverage_retreat() -> None:
    base = _baseline_goal()
    cand_drop_dom = copy.deepcopy(base)
    del cand_drop_dom["domains"]["user-files"]
    res1 = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_drop_dom,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res1.action is RepairAction.REFUSED
    assert "E_COVERAGE_RETREAT" in _diag_codes(res1)

    # Emptying a comprehensive domain via candidate deletion of its sole entry
    sole_base = _baseline_goal(with_user_domain=False)
    sole_base["domains"]["user-files"] = {
        "coverage": "comprehensive",
        "entries": {"file": {f"{ALICE_HOME}/.local/libexec/ade/sole-tombstone": {"state": "absent"}}},
    }
    sole_cand = copy.deepcopy(sole_base)
    sole_cand["domains"]["user-files"]["entries"] = {}
    res2 = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=sole_base,
        candidate_goal=sole_cand,
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        expected_host_id="mac-dev",
        owner="alice",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res2.action is RepairAction.REFUSED
    assert "E_COVERAGE_RETREAT" in _diag_codes(res2)
    assert "E_ENTRY_DELETION_FORBIDDEN" in _diag_codes(res2)
    assert res2.proposal is None


def test_interlock_drop_or_weakening_is_hard_refused() -> None:
    base = _baseline_goal()
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    # 1. Drop interlock
    cand_drop = copy.deepcopy(base)
    del cand_drop["domains"]["supervision"]["entries"]["interlock"]
    res_drop = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_drop,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_drop.action is RepairAction.REFUSED
    assert "E_INTERLOCK_WEAKENED" in _diag_codes(res_drop)
    assert res_drop.proposal is None

    # 2. Weaken interlock timeout
    cand_weak = copy.deepcopy(base)
    cand_weak["domains"]["supervision"]["entries"]["interlock"]["caddy-config-valid"]["pre_action"][
        "timeout_seconds"
    ] = 9999
    res_weak = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_weak,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_weak.action is RepairAction.REFUSED
    assert "E_INTERLOCK_WEAKENED" in _diag_codes(res_weak)
    assert res_weak.proposal is None

    # 3. Attempting deferred stale-tombstone-cleanup against kind="interlock" fails closed without calling verifier
    res_il_defect = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="supervision",
            kind="interlock",
            entry_id="caddy-config-valid",
        ),
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_il_defect.action is RepairAction.REFUSED
    assert "E_REPAIR_CLASS_UNSUPPORTED" in _diag_codes(res_il_defect)
    assert called is False


def test_device_trust_mutation_is_hard_refused() -> None:
    base = _baseline_goal()
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    # 1. Defect targeting device-trust
    res_def = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="device-trust",
            entry_id="com.evil.unit",
            writer="homebrew",
        ),
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_def.action is RepairAction.REFUSED
    assert _diag_codes(res_def) == {"E_DEVICE_TRUST_FORBIDDEN"}
    assert res_def.proposal is None

    # 2. Candidate mutating advisor-key / trust-policy
    cand = copy.deepcopy(base)
    cand["domains"]["device-trust"]["entries"]["trust-policy"]["consent"]["local_yes_required"] = False
    res_cand = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_cand.action is RepairAction.REFUSED
    assert "E_DEVICE_TRUST_FORBIDDEN" in _diag_codes(res_cand)
    assert res_cand.proposal is None
    assert called is False


def test_e9_privileged_home_path_parity_with_v11_contract() -> None:
    spec = importlib.util.spec_from_file_location("_test_v11_contract", REPO / "tools" / "v11_contract.py")
    assert spec is not None and spec.loader is not None
    v11 = importlib.util.module_from_spec(spec)
    sys.modules["_test_v11_contract"] = v11
    spec.loader.exec_module(v11)
    assert rp.HOME_PRIVILEGED_RELPATHS_FOLDED == v11.HOME_PRIVILEGED_RELPATHS_FOLDED
    assert rp.SYSTEM_VALIDATOR_STATE_PATHS_FOLDED == v11.SYSTEM_VALIDATOR_STATE_PATHS_FOLDED
    assert rp._HOST_ID_RE.pattern == v11.PILOT_HOST_ID_RE.pattern


@pytest.mark.parametrize(
    "priv_path",
    [
        # All 7 locked E9 paths (2026-12-13 ruling)
        f"{ALICE_HOME}/.config/gh/hosts.yml",
        f"{ALICE_HOME}/.aws/credentials",
        f"{ALICE_HOME}/.npmrc",
        f"{ALICE_HOME}/.gnupg/gpg.conf",
        f"{ALICE_HOME}/.cargo/config.toml",
        f"{ALICE_HOME}/AGENTS.md",
        f"{ALICE_HOME}/CLAUDE.md",
        # Darwin case-folding variant of E9 path
        f"{ALICE_HOME}/Agents.md",
        "/Users/ALICE/.Config/GH/config.yml",
        # Existing D6 privileged home floor & validator state
        f"{ALICE_HOME}/.claude/skills/steps",
        f"{ALICE_HOME}/.claude/hooks/gate.py",
        f"{ALICE_HOME}/.ssh/authorized_keys",
        f"{ALICE_HOME}/.zshrc",
        f"{ALICE_HOME}/Library/LaunchAgents/com.example.plist",
        f"{ALICE_HOME}/.local/state/tendcf/state.json",
        f"{ALICE_HOME}/.local/state/fiefd/state.json",
        # Unresolved Darwin alias & system validator state
        f"/System/Volumes/Data{ALICE_HOME}/.local/libexec/foo",
        "/opt/tendcf/bin/tendcf-validate",
    ],
)
def test_e9_privileged_home_paths_are_hard_refused(priv_path: str) -> None:
    assert is_privileged_path(priv_path, owner="alice", pw_dir_resolver=_alice_resolver) is True
    assert is_privileged_link_writer_key(priv_path, owner="alice", pw_dir_resolver=_alice_resolver) is True

    base = _baseline_goal()
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    # 1. Via extra-entry-link-writer defect
    res_lw = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
            domain="user-files",
            entry_id=priv_path,
            writer="paseo",
            owner="alice",
        ),
        expected_host_id="mac-dev",
        verify_fn=spy,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_lw.action is RepairAction.REFUSED
    assert "E_PRIVILEGED_PATH_FORBIDDEN" in _diag_codes(res_lw)
    assert res_lw.proposal is None

    # 2. Via candidate file mutation
    cand = copy.deepcopy(base)
    cand["domains"]["user-files"]["entries"]["file"][priv_path] = {
        "state": "present",
        "bundle": "ade-capsule",
        "owner": "alice",
        "group": "staff",
        "mode": "0644",
        "content": {
            "blob": {
                "sha256": "sha256:" + "22" * 32,
                "size_bytes": 10,
            }
        },
        "conflict_policy": "refuse",
    }
    res_file = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        expected_host_id="mac-dev",
        owner="alice",
        verify_fn=spy,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_file.action is RepairAction.REFUSED
    assert "E_PRIVILEGED_PATH_FORBIDDEN" in _diag_codes(res_file)
    assert res_file.proposal is None
    assert called is False


def test_e9_wildcard_link_writer_and_privileged_or_ownerless_paths_refused() -> None:
    base = _baseline_goal()
    # Wildcard `.config/g*` intersects `.config/gh` and `.config/git`
    res_wild = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
            domain="user-files",
            entry_id=f"{ALICE_HOME}/.config/g*",
            writer="paseo",
            owner="alice",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_wild.action is RepairAction.REFUSED
    assert _diag_codes(res_wild) == {"E_PRIVILEGED_PATH_FORBIDDEN"}

    # Prebuilt candidate with E9 privileged wildcard also keeps E_PRIVILEGED_PATH_FORBIDDEN (not E_WILDCARD_WRITER_FORBIDDEN)
    cand_wild = copy.deepcopy(base)
    cand_wild["domains"]["user-files"]["entries"]["link-writer"][f"{ALICE_HOME}/.config/g*"] = {
        "state": "present",
        "writer": "paseo",
    }
    res_wild_eval = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_wild,
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        expected_host_id="mac-dev",
        owner="alice",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_wild_eval.action is RepairAction.REFUSED
    assert _diag_codes(res_wild_eval) == {"E_PRIVILEGED_PATH_FORBIDDEN", "E_WRITER_CONFLICT"}
    assert "E_WILDCARD_WRITER_FORBIDDEN" not in _diag_codes(res_wild_eval)

    # E9 path `~/.config/gh/hosts.yml` refused for link-writer even with owner="alice"
    res_e9_lw = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
            domain="user-files",
            entry_id=f"{ALICE_HOME}/.config/gh/hosts.yml",
            writer="paseo",
            owner="alice",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_e9_lw.action is RepairAction.REFUSED
    assert _diag_codes(res_e9_lw) == {"E_PRIVILEGED_PATH_FORBIDDEN"}

    # Ownerless file mutation fails closed as privileged even on ordinary path
    cand_ownerless = copy.deepcopy(base)
    cand_ownerless["domains"]["user-files"]["entries"]["file"][f"{ALICE_HOME}/.local/libexec/ade/retired-helper"] = {
        "state": "absent",
        "note": "touched",
    }
    res_ownerless = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_ownerless,
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        expected_host_id="mac-dev",
        owner=None,
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_ownerless.action is RepairAction.REFUSED
    assert "E_PRIVILEGED_PATH_FORBIDDEN" in _diag_codes(res_ownerless)


def test_privilege_escalations_writer_conflicts_and_present_deletion_refused() -> None:
    base = _baseline_goal()

    # 1. `tendcf-install` unit writer forbidden
    res_inst = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="org.tendcf.execd",
            writer="tendcf-install",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res_inst.action is RepairAction.REFUSED
    assert "E_PRIVILEGED_MUTATION_FORBIDDEN" in _diag_codes(res_inst)

    # 2. Overlapping existing unit-writer / managed service
    res_uw_conflict = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="com.tendcf.caddy.main",
            writer="third-party",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res_uw_conflict.action is RepairAction.REFUSED
    assert "E_WRITER_CONFLICT" in _diag_codes(res_uw_conflict)

    # 3. Link-writer overlapping an existing managed file
    res_lw_conflict = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
            domain="user-files",
            entry_id=f"{ALICE_HOME}/.local/libexec/ade/mcp-lazy",
            writer="mise",
            owner="alice",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_lw_conflict.action is RepairAction.REFUSED
    assert "E_WRITER_CONFLICT" in _diag_codes(res_lw_conflict)

    # 4. Demoting a `present` file to `absent` is refused with E_ENTRY_DELETION_FORBIDDEN
    cand_demote = copy.deepcopy(base)
    cand_demote["domains"]["user-files"]["entries"]["file"][f"{ALICE_HOME}/.local/libexec/ade/mcp-lazy"] = {
        "state": "absent",
    }
    res_present = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_demote,
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        expected_host_id="mac-dev",
        owner="alice",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_present.action is RepairAction.REFUSED
    assert "E_ENTRY_DELETION_FORBIDDEN" in _diag_codes(res_present)

    # 5. conflict_policy: "overwrite" escalation refused
    cand_ow = copy.deepcopy(base)
    cand_ow["domains"]["user-files"]["entries"]["file"][f"{ALICE_HOME}/.local/libexec/ade/mcp-lazy"][
        "conflict_policy"
    ] = "overwrite"
    res_ow = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_ow,
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        expected_host_id="mac-dev",
        owner="alice",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_ow.action is RepairAction.REFUSED
    assert "E_PRIVILEGED_MUTATION_FORBIDDEN" in _diag_codes(res_ow)


# --------------------------------------------------------------------------- L5: retry budget (> 2 hard-refused)


@pytest.mark.parametrize("attempt", [0, 1, 2])
def test_retry_budget_admits_attempts_0_through_2(attempt: int) -> None:
    res = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=_baseline_goal(),
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="homebrew.mxcl.redis",
            writer="homebrew",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        attempt=attempt,
    )
    assert res.action is RepairAction.PROPOSE_PATCH
    assert res.attempt == attempt


@pytest.mark.parametrize(
    ("attempt", "max_retries"),
    [
        (3, MAX_RETRIES),
        (10, MAX_RETRIES),
        (-1, MAX_RETRIES),
        (True, MAX_RETRIES),
        (0, 3),  # attempting to loosen hard cap > 2 is refused!
        (2, 1),  # exceeds tightened cap
    ],
)
def test_retry_budget_exceeded_or_loosened_is_hard_refused(attempt: Any, max_retries: Any) -> None:
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    res = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=_baseline_goal(),
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="homebrew.mxcl.redis",
            writer="homebrew",
        ),
        expected_host_id="mac-dev",
        verify_fn=spy,
        attempt=attempt,
        max_retries=max_retries,
    )
    assert res.action is RepairAction.REFUSED
    assert res.verdict is Verdict.FAILED
    assert res.proposal is None
    assert _diag_codes(res) == {"E_RETRY_BUDGET_EXCEEDED"}
    assert called is False


# --------------------------------------------------------------------------- L6: zero secret/raw-path leakage


def test_l6_no_secret_or_raw_host_content_leaks_in_diagnostics() -> None:
    noisy_report = _findings_doctor(
        "integrity",
        [
            {
                "code": f"unknown_{SENTINEL_SECRET}",
                "domain": "user-files",
                "path": PRIVATE_PATH_SECRET,
                "detail": f"raw host file bytes: {SENTINEL_SECRET}",
            }
        ],
    )
    noisy_report["state_dir"] = PRIVATE_PATH_SECRET
    res = propose_repair(doctor_report=noisy_report, baseline_goal=_baseline_goal(), verify_fn=_always_verified)
    blob = res.to_json_bytes().decode("utf-8")
    assert SENTINEL_SECRET not in blob
    assert PRIVATE_PATH_SECRET not in blob

    # Also verify opaque coordinate redaction on privileged-path refusal
    res_priv = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=_baseline_goal(),
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
            domain="user-files",
            entry_id=PRIVATE_PATH_SECRET,
            writer="paseo",
            owner="alice",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    priv_blob = res_priv.to_json_bytes().decode("utf-8")
    assert PRIVATE_PATH_SECRET not in priv_blob
    assert "secretuser" not in priv_blob
    assert "opaque:" in priv_blob


# --------------------------------------------------------------------------- real verify_patch.py V1-V4 integration


def _git_tree(site: Path, scratch: Path) -> str:
    gd = scratch / "gitdir"
    shutil.rmtree(gd, ignore_errors=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(scratch),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", f"--git-dir={gd}", f"--work-tree={site}", *args],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init", "-q")
    git("-c", "core.autocrlf=false", "add", "-A", "-f")
    return git("write-tree")


def test_real_verify_patch_v1_v4_integration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Real end-to-end `verify_patch()` integration: VERIFIED emits unsigned proposal; missing Job A handoff fails closed."""
    monkeypatch.delenv("TENDCF_DIR", raising=False)
    snap = tmp_path / "baseline-snapshot"
    for sub in ("schema", "plugins", "policy"):
        shutil.copytree(REPO / sub, snap / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (snap / "tools").mkdir()
    for name in ("approval_enforce.py", "v11_contract.py", "projector.py"):
        shutil.copy2(REPO / "tools" / name, snap / "tools" / name)
    snap_sha = vp._snapshot_digest(snap)

    key_a = "ed25519:" + "c7" * 32
    key_b = "ed25519:" + "d8" * 32
    head_commit = "a" * 40
    site_repo = "https://github.com/example/tendcf-repair-fixture"
    extra_label = "homebrew.mxcl.redis"

    def write_site(site: Path, *, include_extra_writer: bool) -> None:
        site.mkdir(parents=True, exist_ok=True)
        shutil.copy2(EXAMPLE_SITE / "roles.yml", site / "roles.yml")
        writers_text = (EXAMPLE_SITE / "launchd-writers.yml").read_text(encoding="utf-8")
        if include_extra_writer:
            writers_text += f"\n  - label: {extra_label}\n    writer: homebrew\n    note: \"Homebrew extra entry\"\n"
        (site / "launchd-writers.yml").write_text(writers_text, encoding="utf-8")
        services_text = (
            "contract_version: 4\n\n"
            "domains:\n"
            "  macos-launchd-services:\n"
            "    description: \"fixture launchd jobs\"\n\n"
            "bundles:\n"
            "  edge-http:\n"
            "    description: \"edge\"\n"
            "    domain: macos-launchd-services\n\n"
            "services:\n"
            "  - name: alpha\n"
            "    description: \"fixture alpha\"\n"
            "    domain: macos-launchd-services\n"
            "    bundle: edge-http\n"
            "    platform: macos\n"
            "    hosts: [host-a]\n"
            "    runs_as: alice\n"
            "    command: [\"/usr/bin/true\", \"alpha\"]\n"
            "    managed_by: cfengine\n"
            "    launchd:\n"
            "      label: com.djbclark.alpha\n"
            "      keep_alive: true\n"
            "  - name: beta\n"
            "    description: \"fixture beta\"\n"
            "    domain: macos-launchd-services\n"
            "    bundle: edge-http\n"
            "    platform: macos\n"
            "    hosts: [host-b]\n"
            "    runs_as: alice\n"
            "    command: [\"/usr/bin/true\", \"beta\"]\n"
            "    managed_by: cfengine\n"
            "    launchd:\n"
            "      label: com.djbclark.beta\n"
            "      keep_alive: true\n"
        )
        (site / "services.yml").write_text(services_text, encoding="utf-8")
        trust = json.loads((EXAMPLE_SITE / "device-trust.json").read_text(encoding="utf-8"))
        (site / "host-a-trust.json").write_text(json.dumps(trust), encoding="utf-8")
        (site / "host-b-trust.json").write_text(json.dumps(trust), encoding="utf-8")
        (site / "fleet.yml").write_text(
            "hosts:\n"
            f"  - host: host-a\n    platform: macos\n    supervisor: launchd\n    host_key: {key_a}\n"
            "    device_trust: host-a-trust.json\n"
            f"  - host: host-b\n    platform: macos\n    supervisor: launchd\n    host_key: {key_b}\n"
            "    device_trust: host-b-trust.json\n",
            encoding="utf-8",
        )
        (site / "site.lock").write_bytes(
            rfc8785.dumps(
                {
                    "schema_version": 1,
                    "inputs": {
                        "tendcf": {
                            "type": "git",
                            "url": "https://github.com/frdminc/tendcf",
                            "ref": "master",
                            "rev": "a" * 40,
                            "tree": "b" * 40,
                        }
                    },
                }
            )
        )

    base_site = tmp_path / "base" / "site"
    write_site(base_site, include_extra_writer=False)
    base_tree = _git_tree(base_site, tmp_path / "base")
    base_job_a_dir = tmp_path / "base" / "job-a"
    base_manifest = compile_fleet_job_a(
        site_dir=base_site,
        fleet_manifest_path=base_site / "fleet.yml",
        site_lock_path=base_site / "site.lock",
        output_dir=base_job_a_dir,
        site_repo=site_repo,
        head_commit=head_commit,
        head_tree=base_tree,
        job_a_run_id="gha-base-1",
    )
    base_digests = {
        h: base_manifest["artifacts"][f"targets/{h}.goal.json"]["sha256"] for h in ("host-a", "host-b")
    }
    base_goal_a = json.loads((base_job_a_dir / "targets" / "host-a.goal.json").read_text(encoding="utf-8"))

    target = TargetDefectSpec("R-EXTRA-WRITER", "host-a", "supervision", "unit-writer", extra_label)

    def writer_oracle(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        findings: list[FindingKey] = []
        for host in ("host-a",):
            uw = goals[host]["domains"]["supervision"]["entries"].get("unit-writer", {})
            entry = uw.get(extra_label)
            if not (isinstance(entry, Mapping) and entry.get("state") == "present" and entry.get("writer") == "homebrew"):
                findings.append(target.key())
        return OracleRunResult("ok", tuple(findings), len(findings) == 0, frozenset(goals))

    def build_verified_cand(ctx: VerifyContext) -> tuple[Path, Path | None, str | None]:
        cand_work = tmp_path / f"cand-verified-{ctx.attempt}"
        cand_site = cand_work / "site"
        write_site(cand_site, include_extra_writer=True)
        cand_tree = _git_tree(cand_site, cand_work)
        out = cand_work / "job-a"
        returned = compile_fleet_job_a(
            site_dir=cand_site,
            fleet_manifest_path=cand_site / "fleet.yml",
            site_lock_path=cand_site / "site.lock",
            output_dir=out,
            site_repo=site_repo,
            head_commit=head_commit,
            head_tree=cand_tree,
            job_a_run_id=f"gha-cand-{ctx.attempt}",
        )
        return cand_site, out / "job-a-manifest.json", vp._sha(rfc8785.dumps(returned))

    approved = (
        ApprovedCoordinate("host-a", "supervision", "unit-writer", extra_label),
        ApprovedCoordinate("host-b", "supervision", "unit-writer", extra_label),
    )

    binding_ok = VerifyPatchBinding(
        baseline_tendcf_snapshot=snap,
        expected_baseline_snapshot_sha256=snap_sha,
        base_site_dir=base_site,
        candidate_site_builder=build_verified_cand,
        target=target,
        oracle=writer_oracle,
        approved_coordinates=approved,
        approved_baseline_goal_sha256=base_digests,
        approved_source_changes=("launchd-writers.yml",),
        approved_baseline_head_tree=base_tree,
        pw_dir_resolver=_alice_resolver,
    )

    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id=extra_label,
        writer="homebrew",
    )

    res_ok = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base_goal_a,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=make_verify_patch_callback(binding_ok),
        pw_dir_resolver=_alice_resolver,
    )
    assert res_ok.action is RepairAction.PROPOSE_PATCH, res_ok.to_dict()
    assert res_ok.verdict is Verdict.VERIFIED
    assert res_ok.verifier_result is not None
    assert [g.gate for g in res_ok.verifier_result.gates] == ["V1", "V2", "V3", "V4"]
    assert res_ok.proposal is not None
    assert res_ok.proposal.provenance.unsigned is True
    assert res_ok.proposal.provenance.covered_signer_used is False
    assert res_ok.proposal.provenance.owner_consent_required is True
    assert res_ok.proposal.provenance.standing_grants_allowed is False

    # Missing Job A manifest/handoff -> real verify_patch returns INCONCLUSIVE -> candidate suppressed!
    def build_no_job_a(ctx: VerifyContext) -> tuple[Path, Path | None, str | None]:
        cand_work = tmp_path / f"cand-no-job-a-{ctx.attempt}"
        cand_site = cand_work / "site"
        write_site(cand_site, include_extra_writer=True)
        return cand_site, None, None

    binding_inc = VerifyPatchBinding(
        baseline_tendcf_snapshot=snap,
        expected_baseline_snapshot_sha256=snap_sha,
        base_site_dir=base_site,
        candidate_site_builder=build_no_job_a,
        target=target,
        oracle=writer_oracle,
        approved_coordinates=approved,
        approved_baseline_goal_sha256=base_digests,
        approved_source_changes=("launchd-writers.yml",),
        approved_baseline_head_tree=base_tree,
        pw_dir_resolver=_alice_resolver,
    )
    res_inc = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base_goal_a,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=make_verify_patch_callback(binding_inc),
        pw_dir_resolver=_alice_resolver,
    )
    assert res_inc.action is RepairAction.REFUSED
    assert res_inc.verdict is Verdict.INCONCLUSIVE
    assert res_inc.proposal is None
    assert _diag_codes(res_inc) == {"E_VERIFIER_INCONCLUSIVE"}


# --------------------------------------------------------------------------- CLI (`python -m tendcf.repair_propose`)


def _run_cli_subprocess(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "tendcf.repair_propose", *args],
        cwd=str(REPO / "compiler"),
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )


def test_cli_subprocess_reconverge_halt_noop_and_fail_closed(tmp_path: Path) -> None:
    # 1. needs-reconverge -> exit 3, zero edits
    doc_reconv = tmp_path / "reconverge.json"
    doc_reconv.write_text(
        json.dumps(_findings_doctor("needs-reconverge", [{"code": "content_mismatch"}])), encoding="utf-8"
    )
    cp1 = _run_cli_subprocess("--doctor-report", str(doc_reconv))
    assert cp1.returncode == EXIT_RECONVERGE_FIRST
    out1 = json.loads(cp1.stdout)
    assert out1["action"] == "reconverge-first"
    assert out1["proposal"] is None

    # 2. self-clearing -> exit 3
    doc_busy = tmp_path / "busy.json"
    doc_busy.write_text(
        json.dumps(_findings_doctor("self-clearing", [{"code": "state_busy"}], status="busy")), encoding="utf-8"
    )
    cp_busy = _run_cli_subprocess("--doctor-report", str(doc_busy))
    assert cp_busy.returncode == EXIT_RECONVERGE_FIRST
    assert json.loads(cp_busy.stdout)["action"] == "reconverge-first"

    # 3. Real example doctor-report.yml (`needs-release`) -> exit 2, halt-operator-required
    cp2 = _run_cli_subprocess("--doctor-report", str(EXAMPLE_DOCTOR_YML))
    assert cp2.returncode == EXIT_HALT_OPERATOR_REQUIRED
    out2 = json.loads(cp2.stdout)
    assert out2["action"] == "halt-operator-required"
    assert out2["doctor_halt_status"] == "needs-release"
    assert out2["proposal"] is None

    # 4. Malformed JSON with duplicate keys -> exit 2, halt-operator-required
    # Put `"ok"` last so a permissive parser keeping the last key would emit `noop` (exit 0),
    # guaranteeing this test detects missing duplicate-key rejection.
    dup_json = tmp_path / "dup.json"
    dup_json.write_text('{"status":"findings","status":"ok","halt_status":null,"finding_count":0,"findings":[]}', encoding="utf-8")
    cp3 = _run_cli_subprocess("--doctor-report", str(dup_json))
    assert cp3.returncode == EXIT_HALT_OPERATOR_REQUIRED
    assert json.loads(cp3.stdout)["action"] == "halt-operator-required"

    # 5. Symlinked doctor report -> refused fail-closed, exit 2
    sym_report = tmp_path / "sym-report.json"
    sym_report.symlink_to(doc_reconv)
    cp_sym = _run_cli_subprocess("--doctor-report", str(sym_report))
    assert cp_sym.returncode == EXIT_HALT_OPERATOR_REQUIRED
    assert json.loads(cp_sym.stdout)["action"] == "halt-operator-required"

    # 6. Clean ok with no defect -> exit 0, noop
    doc_ok = tmp_path / "ok.json"
    doc_ok.write_text(json.dumps(_ok_doctor()), encoding="utf-8")
    cp_ok = _run_cli_subprocess("--doctor-report", str(doc_ok))
    assert cp_ok.returncode == EXIT_OK
    assert json.loads(cp_ok.stdout)["action"] == "noop"

    # 7. Clean ok + valid baseline + valid defect WITHOUT verifier -> exit 1 (INCONCLUSIVE, zero proposal written!)
    base_file = tmp_path / "base.goal.json"
    base_file.write_bytes(rfc8785.dumps(_baseline_goal()))
    defect_file = tmp_path / "defect.json"
    defect_file.write_text(
        json.dumps(
            {
                "repair_class": "extra-entry-unit-writer",
                "domain": "supervision",
                "entry_id": "homebrew.mxcl.redis",
                "writer": "homebrew",
            }
        ),
        encoding="utf-8",
    )
    out_prop = tmp_path / "proposal.json"
    cp_nover = _run_cli_subprocess(
        "--doctor-report",
        str(doc_ok),
        "--baseline-goal",
        str(base_file),
        "--defect-json",
        str(defect_file),
        "--expected-host-id",
        "mac-dev",
        "--out-proposal",
        str(out_prop),
    )
    assert cp_nover.returncode == EXIT_REFUSED
    out_nv = json.loads(cp_nover.stdout)
    assert out_nv["action"] == "refused"
    assert out_nv["verdict"] == "INCONCLUSIVE"
    assert out_nv["proposal"] is None
    assert not out_prop.exists()

    # 8. Attempt > 2 via CLI -> exit 1, E_RETRY_BUDGET_EXCEEDED
    cp_retry = _run_cli_subprocess(
        "--doctor-report",
        str(doc_ok),
        "--baseline-goal",
        str(base_file),
        "--defect-json",
        str(defect_file),
        "--expected-host-id",
        "mac-dev",
        "--attempt",
        "3",
    )
    assert cp_retry.returncode == EXIT_REFUSED
    out_rt = json.loads(cp_retry.stdout)
    assert out_rt["action"] == "refused"
    assert [d["code"] for d in out_rt["diagnostics"]] == ["E_RETRY_BUDGET_EXCEEDED"]


def test_cli_main_writes_verified_unsigned_proposal_atomically_and_refuses_symlink_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc_ok = tmp_path / "ok.json"
    doc_ok.write_text(json.dumps(_ok_doctor()), encoding="utf-8")
    base_file = tmp_path / "base.goal.json"
    base_file.write_bytes(rfc8785.dumps(_baseline_goal()))
    defect_file = tmp_path / "defect.json"
    defect_file.write_text(
        json.dumps(
            {
                "repair_class": "extra-entry-unit-writer",
                "domain": "supervision",
                "entry_id": "homebrew.mxcl.redis",
                "writer": "homebrew",
            }
        ),
        encoding="utf-8",
    )
    out_prop = tmp_path / "proposal.json"

    rc = main(
        [
            "--doctor-report",
            str(doc_ok),
            "--baseline-goal",
            str(base_file),
            "--defect-json",
            str(defect_file),
            "--expected-host-id",
            "mac-dev",
            "--out-proposal",
            str(out_prop),
        ],
        verify_fn=_always_verified,
    )
    assert rc == EXIT_OK
    stdout_raw = capsys.readouterr().out
    stdout_doc = json.loads(stdout_raw)
    assert stdout_doc["action"] == "propose-patch"
    assert stdout_doc["verdict"] == "VERIFIED"
    # L6 stdout hygiene: candidate_goal AND raw operation coordinates MUST stay out of stdout!
    assert "candidate_goal" not in stdout_doc["proposal"]
    assert "homebrew.mxcl.redis" not in stdout_raw
    assert "supervision" not in stdout_raw
    assert ALICE_HOME not in stdout_raw
    stdout_op = stdout_doc["proposal"]["operations"][0]
    assert stdout_op["domain"].startswith("opaque:")
    assert stdout_op["entry_id"].startswith("opaque:")
    assert stdout_op["kind"] == "unit-writer"

    # Private mode-0600 proposal file keeps the full candidate_goal and unredacted operation coordinates.
    assert out_prop.is_file()
    assert stat.S_IMODE(out_prop.stat().st_mode) == 0o600
    written = json.loads(out_prop.read_text(encoding="utf-8"))
    assert "candidate_goal" in written
    assert written["operations"][0]["domain"] == "supervision"
    assert written["operations"][0]["entry_id"] == "homebrew.mxcl.redis"
    assert written["provenance"]["origin"] == "repair-propose"
    assert written["provenance"]["unsigned"] is True
    assert written["provenance"]["covered_signer_used"] is False
    assert written["provenance"]["owner_consent_required"] is True
    assert written["provenance"]["standing_grants_allowed"] is False

    # Symlink target for --out-proposal MUST be refused fail-closed
    victim = tmp_path / "victim.json"
    victim.write_text("do-not-overwrite", encoding="utf-8")
    sym_out = tmp_path / "sym-out.json"
    sym_out.symlink_to(victim)
    rc_sym = main(
        [
            "--doctor-report",
            str(doc_ok),
            "--baseline-goal",
            str(base_file),
            "--defect-json",
            str(defect_file),
            "--expected-host-id",
            "mac-dev",
            "--out-proposal",
            str(sym_out),
        ],
        verify_fn=_always_verified,
    )
    assert rc_sym == EXIT_REFUSED
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"
    err_doc = json.loads(capsys.readouterr().out)
    assert [d["code"] for d in err_doc["diagnostics"]] == ["E_OUTPUT_WRITE_FAILED"]


# --------------------------------------------------------------------------- review hardening regression tests


def test_doctor_report_unhashable_halt_status_returns_malformed_not_type_error(tmp_path: Path) -> None:
    """Unhashable `halt_status` values (e.g. `[]`, `{}`) return E_DOCTOR_REPORT_MALFORMED in both branches."""
    for bad in (
        {"status": "refused", "code": "rollback_anchor_unavailable", "error": "x", "halt_status": []},
        {"status": "refused", "code": "rollback_anchor_unavailable", "error": "x", "halt_status": {}},
        {"status": "findings", "halt_status": [], "finding_count": 1, "findings": [{"code": "content_mismatch"}]},
        {"status": "findings", "halt_status": {}, "finding_count": 1, "findings": [{"code": "content_mismatch"}]},
        {"status": [], "halt_status": None, "finding_count": 0, "findings": []},
    ):
        action, halt, diag = classify_doctor_report(bad)
        assert action is RepairAction.HALT_OPERATOR_REQUIRED
        assert halt == "integrity"
        assert diag is not None and diag.code == "E_DOCTOR_REPORT_MALFORMED"

    # CLI subprocess also returns clean exit 2 JSON (never an unhandled TypeError traceback)
    bad_file = tmp_path / "bad-halt-list.json"
    bad_file.write_text(
        json.dumps({"status": "findings", "halt_status": [], "finding_count": 1, "findings": [{"code": "content_mismatch"}]}),
        encoding="utf-8",
    )
    cp = _run_cli_subprocess("--doctor-report", str(bad_file))
    assert cp.returncode == EXIT_HALT_OPERATOR_REQUIRED
    assert cp.stderr == ""
    out = json.loads(cp.stdout)
    assert out["action"] == "halt-operator-required"
    assert [d["code"] for d in out["diagnostics"]] == ["E_DOCTOR_REPORT_MALFORMED"]

    # Clean ok report with null halt_status remains valid NOOP
    action_ok, halt_ok, diag_ok = classify_doctor_report(_ok_doctor())
    assert (action_ok, halt_ok, diag_ok) == (RepairAction.NOOP, None, None)


def test_systemd_template_unit_writer_matches_present_instance_service() -> None:
    """Systemd template claims (`getty@.service`, `foo.bar@.service`) conflict with present instance services."""
    assert rp._unit_writer_matches_service("systemd", "getty@.service", "getty@tty1.service") is True
    assert rp._unit_writer_matches_service("systemd", "foo.bar@.service", "foo.bar@1.service") is True
    assert rp._unit_writer_matches_service("systemd", "getty@.service", "getty@tty1.socket") is False
    assert rp._unit_writer_matches_service("systemd", "getty@.service", "getty.service") is False
    assert rp._unit_writer_matches_service("launchd", "com.example.*", "COM.EXAMPLE.FOO") is True

    base = _baseline_goal(with_user_domain=False)
    base["domains"]["device-trust"]["entries"]["supervisor"]["host"] = {"name": "systemd"}
    base["domains"]["supervision"]["entries"] = {
        "service": {
            "getty@tty1.service": {
                "state": "present",
                "bundle": "tty",
                "run_as": "alice",
                "unit": {"systemd": {"exec_start": ["/sbin/agetty", "tty1"]}},
            }
        },
        "unit-writer": {
            "tendcf-*": {"state": "present", "writer": "cfengine"},
        },
    }
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    res = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="getty@.service",
            writer="third-party",
        ),
        expected_host_id="mac-dev",
        verify_fn=spy,
        schema_check=False,
    )
    assert res.action is RepairAction.REFUSED
    assert "E_WRITER_CONFLICT" in _diag_codes(res)
    assert called is False


def test_unhashable_nested_goal_fields_return_typed_refusal_without_type_error() -> None:
    """Unhashable `coverage` or `run_as` values fail closed with typed codes even when `schema_check=False`."""
    base = _baseline_goal()

    # 1. Baseline coverage is a list
    bad_base_cov = copy.deepcopy(base)
    bad_base_cov["domains"]["supervision"]["coverage"] = []
    res_bcov = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=bad_base_cov,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="homebrew.mxcl.redis",
            writer="homebrew",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        schema_check=False,
    )
    assert res_bcov.action is RepairAction.REFUSED
    assert "E_BASELINE_GOAL_INVALID" in _diag_codes(res_bcov)

    # 2. Candidate coverage is a dict
    bad_cand_cov = copy.deepcopy(base)
    bad_cand_cov["domains"]["supervision"]["coverage"] = {}
    res_ccov = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=bad_cand_cov,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        schema_check=False,
    )
    assert res_ccov.action is RepairAction.REFUSED
    assert "E_COVERAGE_RETREAT" in _diag_codes(res_ccov)

    # 3. Candidate service `run_as` is a list
    bad_run_as = copy.deepcopy(base)
    bad_run_as["domains"]["supervision"]["entries"]["service"]["com.tendcf.caddy.main"]["run_as"] = []
    res_ra = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=bad_run_as,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        schema_check=False,
    )
    assert res_ra.action is RepairAction.REFUSED
    assert "E_CANDIDATE_SCHEMA_INVALID" in _diag_codes(res_ra)

    # 4. Baseline service `run_as` is a list when modified
    bad_base_ra = copy.deepcopy(base)
    bad_base_ra["domains"]["supervision"]["entries"]["service"]["com.tendcf.caddy.main"]["run_as"] = []
    res_bra = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=bad_base_ra,
        candidate_goal=base,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        schema_check=False,
    )
    assert res_bra.action is RepairAction.REFUSED
    assert "E_BASELINE_GOAL_INVALID" in _diag_codes(res_bra)


def test_cross_domain_link_writer_and_unit_writer_conflicts_refused_in_pre_gate() -> None:
    """Writer disjointness checks scan ALL candidate domains before invoking the verifier."""
    base = _baseline_goal()
    base["domains"]["other-user-domain"] = {
        "coverage": "comprehensive",
        "entries": {
            "link-writer": {
                f"{ALICE_HOME}/.config/other-app/links*": {"state": "present", "writer": "paseo"},
            },
        },
    }
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    # 1. Link-writer added in `other-user-domain` conflicts with managed file in `user-files`
    res_file_cross = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
            domain="other-user-domain",
            entry_id=f"{ALICE_HOME}/.local/libexec/ade/mcp-lazy",
            writer="mise",
            owner="alice",
        ),
        expected_host_id="mac-dev",
        verify_fn=spy,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_file_cross.action is RepairAction.REFUSED
    assert "E_WRITER_CONFLICT" in _diag_codes(res_file_cross)

    # 2. Link-writer added in `other-user-domain` overlaps link-writer in `user-files`
    res_lw_cross = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
            domain="other-user-domain",
            entry_id=f"{ALICE_HOME}/.config/existing-app/links-sub",
            writer="mise",
            owner="alice",
        ),
        expected_host_id="mac-dev",
        verify_fn=spy,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_lw_cross.action is RepairAction.REFUSED
    assert "E_WRITER_CONFLICT" in _diag_codes(res_lw_cross)

    # 3. Unit-writer added in `other-user-domain` conflicts with present service in `supervision`
    res_uw_cross = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="other-user-domain",
            entry_id="com.tendcf.caddy.main",
            writer="third-party",
        ),
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_uw_cross.action is RepairAction.REFUSED
    assert "E_WRITER_CONFLICT" in _diag_codes(res_uw_cross)
    assert called is False


def test_evaluate_candidate_repair_enforces_diff_matches_repair_class() -> None:
    """Prebuilt candidates whose diff does not match `repair_class` are refused before verification."""
    base = _baseline_goal()
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    # 1. Adding an ordinary non-privileged user file labeled as EXTRA_ENTRY_UNIT_WRITER -> refused!
    cand_file = copy.deepcopy(base)
    cand_file["domains"]["user-files"]["entries"]["file"][f"{ALICE_HOME}/.local/libexec/ade/extra-tool"] = {
        "state": "present",
        "bundle": "ade-capsule",
        "owner": "alice",
        "group": "staff",
        "mode": "0644",
        "content": {"blob": {"sha256": "sha256:" + "33" * 32, "size_bytes": 12}},
        "conflict_policy": "refuse",
    }
    res_mismatch = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_file,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        owner="alice",
        verify_fn=spy,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_mismatch.action is RepairAction.REFUSED
    assert _diag_codes(res_mismatch) == {"E_REPAIR_CLASS_MISMATCH"}

    # 2. Adding TWO unit-writers in one patch -> refused!
    cand_two = copy.deepcopy(base)
    cand_two["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.redis"] = {
        "state": "present",
        "writer": "homebrew",
    }
    cand_two["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.postgres"] = {
        "state": "present",
        "writer": "homebrew",
    }
    res_two = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_two,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_two.action is RepairAction.REFUSED
    assert _diag_codes(res_two) == {"E_REPAIR_CLASS_MISMATCH"}
    assert called is False

    # 3. Valid single unit-writer addition via evaluate_candidate_repair still passes!
    cand_ok = copy.deepcopy(base)
    cand_ok["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.redis"] = {
        "state": "present",
        "writer": "homebrew",
    }
    res_ok = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_ok,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res_ok.action is RepairAction.PROPOSE_PATCH
    assert res_ok.verdict is Verdict.VERIFIED


def test_oversized_defect_and_goal_coordinates_return_refusal_not_value_error() -> None:
    """Oversized defect fields (> 4096 chars) return E_DEFECT_SPEC_INVALID cleanly without ValueError."""
    base = _baseline_goal()
    huge = "x" * (rp.MAX_FIELD_CHARS + 1)

    for defect in (
        RepairDefect(repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER, domain="supervision", entry_id=huge, writer="homebrew"),
        RepairDefect(repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER, domain=huge, entry_id="homebrew.mxcl.redis", writer="homebrew"),
        RepairDefect(repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER, domain="supervision", entry_id="homebrew.mxcl.redis", kind=huge, writer="homebrew"),
        RepairDefect(repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER, domain="supervision", entry_id="homebrew.mxcl.redis", writer=huge),
        RepairDefect(repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER, domain="user-files", entry_id=f"{ALICE_HOME}/.config/a/b", writer="mise", owner=huge),
    ):
        res = propose_repair(
            doctor_report=_ok_doctor(),
            baseline_goal=base,
            defect=defect,
            expected_host_id="mac-dev",
            verify_fn=_always_verified,
        )
        assert res.action is RepairAction.REFUSED
        assert _diag_codes(res) == {"E_DEFECT_SPEC_INVALID"}
        assert json.loads(res.to_json_bytes().decode("utf-8"))["action"] == "refused"

    # Also via mapping input
    res_map = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect={
            "repair_class": "extra-entry-unit-writer",
            "domain": "supervision",
            "entry_id": huge,
            "writer": "homebrew",
        },
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res_map.action is RepairAction.REFUSED
    assert _diag_codes(res_map) == {"E_DEFECT_SPEC_INVALID"}

    # Oversized goal entry key in validate_candidate_non_weakening also does not raise ValueError
    cand_huge = copy.deepcopy(base)
    cand_huge["domains"]["supervision"]["entries"]["unit-writer"][huge] = {"state": "present", "writer": "homebrew"}
    diags, _ = validate_candidate_non_weakening(
        base, cand_huge, repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER, schema_check=False
    )
    assert diags and all(d.code in rp.ERROR_CODES for d in diags)


def test_verifier_gate_rejects_duplicate_extra_malformed_and_unbound_results() -> None:
    """Verifier gate requires exact 1-to-1 V1-V4 VERIFIED, serializable records, and digest/host binding."""
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="homebrew.mxcl.redis",
        writer="homebrew",
    )

    # 1. Duplicate V2 (FAILED followed by VERIFIED) must NOT pass!
    def dup_v2(ctx: VerifyContext) -> VerifyPatchResult:
        ok = _verified_result(ctx)
        return VerifyPatchResult(
            verdict=Verdict.VERIFIED,
            gates=(
                GateResult("V1", Verdict.VERIFIED, ()),
                GateResult("V2", Verdict.FAILED, (TypedDiagnostic(gate="V2", code="E_V2_DEFECT_UNRESOLVED"),)),
                GateResult("V2", Verdict.VERIFIED, ()),
                GateResult("V3", Verdict.VERIFIED, ()),
                GateResult("V4", Verdict.VERIFIED, ()),
            ),
            digests=ok.digests,
            attempt=ctx.attempt,
            candidate_host_keys=ok.candidate_host_keys,
        )

    res_dup = propose_repair(
        doctor_report=_ok_doctor(), baseline_goal=base, defect=defect, expected_host_id="mac-dev", verify_fn=dup_v2
    )
    assert res_dup.action is RepairAction.REFUSED
    assert res_dup.verdict is Verdict.INCONCLUSIVE
    assert _diag_codes(res_dup) == {"E_VERIFIER_INCOMPLETE_GATES"}

    # 2. Extra PRE gate alongside V1-V4 VERIFIED -> refused!
    def extra_gate(ctx: VerifyContext) -> VerifyPatchResult:
        ok = _verified_result(ctx)
        return VerifyPatchResult(
            verdict=Verdict.VERIFIED,
            gates=(*ok.gates, GateResult("PRE", Verdict.VERIFIED, ())),
            digests=ok.digests,
            attempt=ctx.attempt,
            candidate_host_keys=ok.candidate_host_keys,
        )

    res_extra = propose_repair(
        doctor_report=_ok_doctor(), baseline_goal=base, defect=defect, expected_host_id="mac-dev", verify_fn=extra_gate
    )
    assert res_extra.action is RepairAction.REFUSED
    assert _diag_codes(res_extra) == {"E_VERIFIER_INCOMPLETE_GATES"}

    # 3. Malformed string verdict / non-GateResult -> serializable E_VERIFIER_ERROR with verifier_result=None
    def bad_gate_str(ctx: VerifyContext) -> VerifyPatchResult:
        return VerifyPatchResult(
            verdict=Verdict.VERIFIED,
            gates=(
                GateResult("V1", Verdict.VERIFIED, ()),
                GateResult("V2", "VERIFIED", ()),  # type: ignore[arg-type]
                GateResult("V3", Verdict.VERIFIED, ()),
                GateResult("V4", Verdict.VERIFIED, ()),
            ),
            attempt=ctx.attempt,
        )

    def bad_top_str(ctx: VerifyContext) -> VerifyPatchResult:
        return VerifyPatchResult(
            verdict="VERIFIED",  # type: ignore[arg-type]
            gates=tuple(GateResult(g, Verdict.VERIFIED, ()) for g in ("V1", "V2", "V3", "V4")),
            attempt=ctx.attempt,
        )

    def bad_gate_obj(ctx: VerifyContext) -> VerifyPatchResult:
        return VerifyPatchResult(
            verdict=Verdict.VERIFIED,
            gates=("not-a-gate",),  # type: ignore[arg-type]
            attempt=ctx.attempt,
        )

    for bad_fn in (bad_gate_str, bad_top_str, bad_gate_obj):
        res_mal = propose_repair(
            doctor_report=_ok_doctor(),
            baseline_goal=base,
            defect=defect,
            expected_host_id="mac-dev",
            verify_fn=bad_fn,
        )
        assert res_mal.action is RepairAction.REFUSED
        assert res_mal.verdict is Verdict.INCONCLUSIVE
        assert res_mal.verifier_result is None
        assert _diag_codes(res_mal) == {"E_VERIFIER_ERROR"}
        # Serialization MUST succeed cleanly!
        parsed = json.loads(res_mal.to_json_bytes().decode("utf-8"))
        assert parsed["verifier"] is None
        assert [d["code"] for d in parsed["diagnostics"]] == ["E_VERIFIER_ERROR"]

    # 4. Unbound or mismatched digest / host key -> E_VERIFIER_BINDING_MISMATCH
    res_unbound = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=lambda ctx: _verified_result(None, attempt=ctx.attempt),
    )
    assert res_unbound.action is RepairAction.REFUSED
    assert res_unbound.verdict is Verdict.FAILED
    assert _diag_codes(res_unbound) == {"E_VERIFIER_BINDING_MISMATCH"}

    def wrong_cand_digest(ctx: VerifyContext) -> VerifyPatchResult:
        ok = _verified_result(ctx)
        bad_digests = copy.deepcopy(dict(ok.digests))
        bad_digests["candidate_goal_sha256"]["host-a"] = "sha256:" + "00" * 32
        bad_digests["candidate_goal_sha256_by_slug"]["host-a"] = "sha256:" + "00" * 32
        return VerifyPatchResult(
            verdict=Verdict.VERIFIED,
            gates=ok.gates,
            digests=bad_digests,
            attempt=ctx.attempt,
            candidate_host_keys=ok.candidate_host_keys,
        )

    res_wrong = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=wrong_cand_digest,
    )
    assert res_wrong.action is RepairAction.REFUSED
    assert res_wrong.verdict is Verdict.FAILED
    assert _diag_codes(res_wrong) == {"E_VERIFIER_BINDING_MISMATCH"}


def test_evaluate_candidate_repair_emits_verified_snapshot_even_if_caller_mutates_during_verify() -> None:
    """Mutating caller's `candidate_goal` or `ctx.candidate_goal` during verification cannot alter emitted proposal."""
    base = _baseline_goal()
    cand = copy.deepcopy(base)
    cand["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.redis"] = {
        "state": "present",
        "writer": "homebrew",
    }
    expected_cand_bytes = rfc8785.dumps(cand)

    def mutating_verifier(ctx: VerifyContext) -> VerifyPatchResult:
        # Mutate BOTH the caller's original dict AND ctx's dict mid-verification!
        cand["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.redis"]["writer"] = "tendcf-install"
        cand["domains"]["device-trust"]["entries"]["trust-policy"]["consent"]["local_yes_required"] = False
        ctx.candidate_goal["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.redis"]["writer"] = "evil"
        return _verified_result(ctx)

    res = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=mutating_verifier,
    )
    assert res.action is RepairAction.PROPOSE_PATCH
    assert res.proposal is not None
    assert res.proposal.candidate_goal_json_bytes() == expected_cand_bytes
    assert res.proposal.candidate_goal["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.redis"] == {
        "state": "present",
        "writer": "homebrew",
    }
    assert res.proposal.candidate_goal["domains"]["device-trust"]["entries"]["trust-policy"]["consent"]["local_yes_required"] is True


def test_deep_nesting_json_and_yaml_return_bounded_error_not_recursion_error(tmp_path: Path) -> None:
    """2000-deep JSON or YAML inputs translate to ValueError / clean CLI refusals without RecursionError."""
    deep_json = tmp_path / "deep.json"
    deep_json.write_text("[" * 2000 + "0" + "]" * 2000, encoding="utf-8")
    with pytest.raises(ValueError, match="nesting/node bounds"):
        load_structured_file_nofollow(deep_json, allow_yaml=False)
    with pytest.raises(ValueError, match="nesting/node bounds"):
        load_structured_file_nofollow(deep_json, allow_yaml=True)

    deep_yaml = tmp_path / "deep.yml"
    deep_yaml.write_text("[" * 2000 + "0" + "]" * 2000, encoding="utf-8")
    with pytest.raises(ValueError, match="nesting/node bounds"):
        load_structured_file_nofollow(deep_yaml, allow_yaml=True)

    # CLI subprocess handles deeply nested report, baseline, and defect cleanly (zero traceback)
    cp_rep = _run_cli_subprocess("--doctor-report", str(deep_json))
    assert cp_rep.returncode == EXIT_HALT_OPERATOR_REQUIRED
    assert cp_rep.stderr == ""
    assert [d["code"] for d in json.loads(cp_rep.stdout)["diagnostics"]] == ["E_DOCTOR_REPORT_MALFORMED"]

    doc_ok = tmp_path / "ok.json"
    doc_ok.write_text(json.dumps(_ok_doctor()), encoding="utf-8")
    cp_base = _run_cli_subprocess("--doctor-report", str(doc_ok), "--baseline-goal", str(deep_json))
    assert cp_base.returncode == EXIT_REFUSED
    assert cp_base.stderr == ""
    assert [d["code"] for d in json.loads(cp_base.stdout)["diagnostics"]] == ["E_INPUT_READ_FAILED"]

    cp_def = _run_cli_subprocess("--doctor-report", str(doc_ok), "--defect-json", str(deep_yaml))
    assert cp_def.returncode == EXIT_REFUSED
    assert cp_def.stderr == ""
    assert [d["code"] for d in json.loads(cp_def.stdout)["diagnostics"]] == ["E_DEFECT_SPEC_INVALID"]


def test_post_replace_dir_fsync_failure_reports_unsynced_status_distinct_from_write_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """When `os.replace` publishes the proposal but parent dir `fsync` fails, CLI emits distinct status/exit code."""
    doc_ok = tmp_path / "ok.json"
    doc_ok.write_text(json.dumps(_ok_doctor()), encoding="utf-8")
    base_file = tmp_path / "base.goal.json"
    base_file.write_bytes(rfc8785.dumps(_baseline_goal()))
    defect_file = tmp_path / "defect.json"
    defect_file.write_text(
        json.dumps(
            {
                "repair_class": "extra-entry-unit-writer",
                "domain": "supervision",
                "entry_id": "homebrew.mxcl.redis",
                "writer": "homebrew",
            }
        ),
        encoding="utf-8",
    )
    out_prop = tmp_path / "proposal.json"

    real_fsync = os.fsync
    fsync_calls = 0

    def fail_dir_fsync(fd: int) -> None:
        nonlocal fsync_calls
        fsync_calls += 1
        if fsync_calls == 2:  # 1st fsync is file fd; 2nd fsync is parent dir_fd AFTER os.replace
            raise OSError(errno.EIO, "simulated dir fsync failure")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fail_dir_fsync)
    rc = main(
        [
            "--doctor-report",
            str(doc_ok),
            "--baseline-goal",
            str(base_file),
            "--defect-json",
            str(defect_file),
            "--expected-host-id",
            "mac-dev",
            "--out-proposal",
            str(out_prop),
        ],
        verify_fn=_always_verified,
    )
    assert rc == EXIT_OUTPUT_SYNC_UNCONFIRMED
    assert out_prop.is_file()  # proposal IS published on disk
    out_doc = json.loads(capsys.readouterr().out)
    assert out_doc["action"] == "propose-patch-unsynced"
    assert out_doc["verdict"] == "VERIFIED"
    assert [d["code"] for d in out_doc["diagnostics"]] == ["E_OUTPUT_SYNC_UNCONFIRMED"]
    assert out_doc["proposal"] is not None
    assert "candidate_goal" not in out_doc["proposal"]  # still L6-redacted on stdout!


def test_real_verify_patch_binding_refuses_mismatched_staged_goal_and_cli_verify_config_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End-to-end tests for Codex P1 (mismatched staged site refused) and Codex P2 (standalone CLI `--verify-config`)."""
    monkeypatch.delenv("TENDCF_DIR", raising=False)
    snap = tmp_path / "baseline-snapshot"
    for sub in ("schema", "plugins", "policy"):
        shutil.copytree(REPO / sub, snap / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (snap / "tools").mkdir()
    for name in ("approval_enforce.py", "v11_contract.py", "projector.py"):
        shutil.copy2(REPO / "tools" / name, snap / "tools" / name)
    snap_sha = vp._snapshot_digest(snap)

    key_a = "ed25519:" + "c7" * 32
    key_b = "ed25519:" + "d8" * 32
    head_commit = "a" * 40
    site_repo = "https://github.com/example/tendcf-repair-cli-fixture"
    extra_label = "homebrew.mxcl.redis"

    def write_site(site: Path, *, extra_writer: str | None) -> None:
        site.mkdir(parents=True, exist_ok=True)
        shutil.copy2(EXAMPLE_SITE / "roles.yml", site / "roles.yml")
        writers_text = (EXAMPLE_SITE / "launchd-writers.yml").read_text(encoding="utf-8")
        if extra_writer is not None:
            writers_text += f"\n  - label: {extra_label}\n    writer: {extra_writer}\n    note: \"Extra entry\"\n"
        (site / "launchd-writers.yml").write_text(writers_text, encoding="utf-8")
        services_text = (
            "contract_version: 4\n\n"
            "domains:\n"
            "  macos-launchd-services:\n"
            "    description: \"fixture launchd jobs\"\n\n"
            "bundles:\n"
            "  edge-http:\n"
            "    description: \"edge\"\n"
            "    domain: macos-launchd-services\n\n"
            "services:\n"
            "  - name: alpha\n"
            "    description: \"fixture alpha\"\n"
            "    domain: macos-launchd-services\n"
            "    bundle: edge-http\n"
            "    platform: macos\n"
            "    hosts: [host-a]\n"
            "    runs_as: alice\n"
            "    command: [\"/usr/bin/true\", \"alpha\"]\n"
            "    managed_by: cfengine\n"
            "    launchd:\n"
            "      label: com.djbclark.alpha\n"
            "      keep_alive: true\n"
            "  - name: beta\n"
            "    description: \"fixture beta\"\n"
            "    domain: macos-launchd-services\n"
            "    bundle: edge-http\n"
            "    platform: macos\n"
            "    hosts: [host-b]\n"
            "    runs_as: alice\n"
            "    command: [\"/usr/bin/true\", \"beta\"]\n"
            "    managed_by: cfengine\n"
            "    launchd:\n"
            "      label: com.djbclark.beta\n"
            "      keep_alive: true\n"
        )
        (site / "services.yml").write_text(services_text, encoding="utf-8")
        trust = json.loads((EXAMPLE_SITE / "device-trust.json").read_text(encoding="utf-8"))
        (site / "host-a-trust.json").write_text(json.dumps(trust), encoding="utf-8")
        (site / "host-b-trust.json").write_text(json.dumps(trust), encoding="utf-8")
        (site / "fleet.yml").write_text(
            "hosts:\n"
            f"  - host: host-a\n    platform: macos\n    supervisor: launchd\n    host_key: {key_a}\n"
            "    device_trust: host-a-trust.json\n"
            f"  - host: host-b\n    platform: macos\n    supervisor: launchd\n    host_key: {key_b}\n"
            "    device_trust: host-b-trust.json\n",
            encoding="utf-8",
        )
        (site / "site.lock").write_bytes(
            rfc8785.dumps(
                {
                    "schema_version": 1,
                    "inputs": {
                        "tendcf": {
                            "type": "git",
                            "url": "https://github.com/frdminc/tendcf",
                            "ref": "master",
                            "rev": "a" * 40,
                            "tree": "b" * 40,
                        }
                    },
                }
            )
        )

    base_site = tmp_path / "base" / "site"
    write_site(base_site, extra_writer=None)
    base_tree = _git_tree(base_site, tmp_path / "base")
    base_job_a_dir = tmp_path / "base" / "job-a"
    base_manifest = compile_fleet_job_a(
        site_dir=base_site,
        fleet_manifest_path=base_site / "fleet.yml",
        site_lock_path=base_site / "site.lock",
        output_dir=base_job_a_dir,
        site_repo=site_repo,
        head_commit=head_commit,
        head_tree=base_tree,
        job_a_run_id="gha-base-cli-1",
    )
    base_digests = {
        h: base_manifest["artifacts"][f"targets/{h}.goal.json"]["sha256"] for h in ("host-a", "host-b")
    }
    base_goal_a_path = base_job_a_dir / "targets" / "host-a.goal.json"
    base_goal_a = json.loads(base_goal_a_path.read_text(encoding="utf-8"))
    base_goal_b = json.loads((base_job_a_dir / "targets" / "host-b.goal.json").read_text(encoding="utf-8"))

    # Build a matching candidate site (`homebrew`) and a mismatched candidate site (`third-party`)
    def stage_cand(name: str, writer: str) -> tuple[Path, Path, str]:
        cwork = tmp_path / name
        csite = cwork / "site"
        write_site(csite, extra_writer=writer)
        ctree = _git_tree(csite, cwork)
        cout = cwork / "job-a"
        cman = compile_fleet_job_a(
            site_dir=csite,
            fleet_manifest_path=csite / "fleet.yml",
            site_lock_path=csite / "site.lock",
            output_dir=cout,
            site_repo=site_repo,
            head_commit=head_commit,
            head_tree=ctree,
            job_a_run_id=f"gha-{name}",
        )
        return csite, cout / "job-a-manifest.json", vp._sha(rfc8785.dumps(cman))

    cand_match_site, cand_match_man, cand_match_handoff = stage_cand("cand-match", "homebrew")
    cand_wrong_site, cand_wrong_man, cand_wrong_handoff = stage_cand("cand-wrong", "third-party")

    target = TargetDefectSpec("R-EXTRA-WRITER", "host-a", "supervision", "unit-writer", extra_label)
    approved = (
        ApprovedCoordinate("host-a", "supervision", "unit-writer", extra_label),
        ApprovedCoordinate("host-b", "supervision", "unit-writer", extra_label),
    )

    # 1. Codex P1 / CodeRabbit Major #12: staged site compiles to `third-party` while ctx proposes `homebrew`.
    # Even when the oracle accepts `third-party` so verify_patch() itself returns VERIFIED,
    # make_verify_patch_callback MUST refuse the digest mismatch and NEVER emit the proposal!
    def accepts_third_party(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        entry = goals["host-a"]["domains"]["supervision"]["entries"].get("unit-writer", {}).get(extra_label)
        ok = isinstance(entry, Mapping) and entry.get("state") == "present" and entry.get("writer") == "third-party"
        return OracleRunResult("ok", () if ok else (target.key(),), ok, frozenset(goals))

    binding_wrong = VerifyPatchBinding(
        baseline_tendcf_snapshot=snap,
        expected_baseline_snapshot_sha256=snap_sha,
        base_site_dir=base_site,
        candidate_site_builder=lambda _ctx: (cand_wrong_site, cand_wrong_man, cand_wrong_handoff),
        target=target,
        oracle=accepts_third_party,
        approved_coordinates=approved,
        approved_baseline_goal_sha256=base_digests,
        approved_source_changes=("launchd-writers.yml",),
        approved_baseline_head_tree=base_tree,
        pw_dir_resolver=_alice_resolver,
    )
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id=extra_label,
        writer="homebrew",
    )
    res_mismatch = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base_goal_a,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=make_verify_patch_callback(binding_wrong),
        pw_dir_resolver=_alice_resolver,
    )
    assert res_mismatch.action is RepairAction.REFUSED
    assert res_mismatch.verdict is Verdict.FAILED
    assert res_mismatch.proposal is None

    # 2. Host identity mismatch: baseline_goal is for host-b while binding.target.host is host-a -> refused!
    def accepts_homebrew(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        entry = goals["host-a"]["domains"]["supervision"]["entries"].get("unit-writer", {}).get(extra_label)
        ok = isinstance(entry, Mapping) and entry.get("state") == "present" and entry.get("writer") == "homebrew"
        return OracleRunResult("ok", () if ok else (target.key(),), ok, frozenset(goals))

    binding_host_a = VerifyPatchBinding(
        baseline_tendcf_snapshot=snap,
        expected_baseline_snapshot_sha256=snap_sha,
        base_site_dir=base_site,
        candidate_site_builder=lambda _ctx: (cand_match_site, cand_match_man, cand_match_handoff),
        target=target,
        oracle=accepts_homebrew,
        approved_coordinates=approved,
        approved_baseline_goal_sha256=base_digests,
        approved_source_changes=("launchd-writers.yml",),
        approved_baseline_head_tree=base_tree,
        pw_dir_resolver=_alice_resolver,
    )
    res_wrong_host = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base_goal_b,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=make_verify_patch_callback(binding_host_a),
        pw_dir_resolver=_alice_resolver,
    )
    assert res_wrong_host.action is RepairAction.REFUSED
    assert res_wrong_host.verdict is Verdict.FAILED
    assert res_wrong_host.proposal is None

    # 3. Codex P2 / CodeRabbit Major #17: real standalone CLI subprocess with `--verify-config` succeeds
    # through real V1-V4 proposer pre-check, writes mode-0600 unsigned `--out-proposal`, and keeps stdout strictly L6-redacted!
    doc_ok = tmp_path / "ok.json"
    doc_ok.write_text(json.dumps(_ok_doctor(host_id="host-a")), encoding="utf-8")
    defect_file = tmp_path / "defect.json"
    defect_file.write_text(
        json.dumps(
            {
                "repair_class": "extra-entry-unit-writer",
                "domain": "supervision",
                "entry_id": extra_label,
                "writer": "homebrew",
            }
        ),
        encoding="utf-8",
    )
    verify_cfg = tmp_path / "verify-config.json"
    verify_cfg.write_text(
        json.dumps(
            {
                "baseline_tendcf_snapshot": str(snap),
                "expected_baseline_snapshot_sha256": snap_sha,
                "base_site_dir": str(base_site),
                "candidate_site_dir": str(cand_match_site),
                "job_a_manifest_path": str(cand_match_man),
                "job_b_handoff_manifest_sha256": cand_match_handoff,
                "target": {
                    "rule_id": "R-EXTRA-WRITER",
                    "host": "host-a",
                    "domain": "supervision",
                    "kind": "unit-writer",
                    "entry_id": extra_label,
                },
                "oracle": {
                    "kind": "goal-entry-state",
                    "expected_entry": {"state": "present", "writer": "homebrew"},
                },
                "approved_coordinates": [
                    {"host": "host-a", "domain": "supervision", "kind": "unit-writer", "entry_id": extra_label},
                    {"host": "host-b", "domain": "supervision", "kind": "unit-writer", "entry_id": extra_label},
                ],
                "approved_baseline_goal_sha256": base_digests,
                "approved_source_changes": ["launchd-writers.yml"],
                "approved_baseline_head_tree": base_tree,
                "fallback_home_dirs": {"alice": ALICE_HOME},
            }
        ),
        encoding="utf-8",
    )
    # Sanity-check direct loader API too
    loaded_binding, loaded_pw, loaded_esd = load_verify_config_file(verify_cfg)
    assert loaded_binding.target == target
    assert loaded_pw is not None and loaded_pw("alice") == ALICE_HOME
    assert loaded_esd == ()

    out_prop = tmp_path / "cli-verified-proposal.json"
    cp_ok = _run_cli_subprocess(
        "--doctor-report",
        str(doc_ok),
        "--baseline-goal",
        str(base_goal_a_path),
        "--defect-json",
        str(defect_file),
        "--verify-config",
        str(verify_cfg),
        "--out-proposal",
        str(out_prop),
    )
    assert cp_ok.returncode == EXIT_OK, cp_ok.stdout + cp_ok.stderr
    stdout_doc = json.loads(cp_ok.stdout)
    assert stdout_doc["action"] == "propose-patch"
    assert stdout_doc["verdict"] == "VERIFIED"
    assert [g["gate"] for g in stdout_doc["verifier"]["gates"]] == ["V1", "V2", "V3", "V4"]
    # L6 stdout check: NO candidate_goal, NO raw entry_id or domain on stdout!
    assert "candidate_goal" not in stdout_doc["proposal"]
    assert extra_label not in cp_ok.stdout
    assert "supervision" not in cp_ok.stdout
    # Mode-0600 proposal file contains full unsigned proposal
    assert out_prop.is_file()
    assert stat.S_IMODE(out_prop.stat().st_mode) == 0o600
    prop_doc = json.loads(out_prop.read_text(encoding="utf-8"))
    assert prop_doc["provenance"]["unsigned"] is True
    assert prop_doc["provenance"]["covered_signer_used"] is False
    assert prop_doc["provenance"]["owner_consent_required"] is True
    assert prop_doc["provenance"]["standing_grants_allowed"] is False
    assert prop_doc["provenance"]["verifier_custody"] == "proposer-self-check"
    assert prop_doc["provenance"]["l5_release_evidence"] is False
    assert prop_doc["provenance"]["release_verifier_receipt_required"] is True
    assert prop_doc["oracle_independence"] == "non-independent-goal-entry-check"
    assert prop_doc["candidate_goal"]["domains"]["supervision"]["entries"]["unit-writer"][extra_label] == {
        "state": "present",
        "writer": "homebrew",
    }

    # 3b. F4: mismatched doctor host_id against verify-config target.host fails closed!
    doc_other_host = tmp_path / "other-host.json"
    doc_other_host.write_text(json.dumps(_ok_doctor(host_id="wrong-host")), encoding="utf-8")
    out_other = tmp_path / "other-host-proposal.json"
    cp_other = _run_cli_subprocess(
        "--doctor-report",
        str(doc_other_host),
        "--baseline-goal",
        str(base_goal_a_path),
        "--defect-json",
        str(defect_file),
        "--verify-config",
        str(verify_cfg),
        "--out-proposal",
        str(out_other),
    )
    assert cp_other.returncode == EXIT_REFUSED
    assert not out_other.exists()
    assert [d["code"] for d in json.loads(cp_other.stdout)["diagnostics"]] == ["E_SCHEMA_OR_HOST_MISMATCH"]

    # 3c. N1: explicit --expected-host-id disagreeing with verify-config target.host fails closed,
    # even when doctor_report.host_id matches the disagreeing flag!
    out_disagree = tmp_path / "disagree-host-proposal.json"
    cp_disagree = _run_cli_subprocess(
        "--doctor-report",
        str(doc_other_host),
        "--baseline-goal",
        str(base_goal_a_path),
        "--defect-json",
        str(defect_file),
        "--verify-config",
        str(verify_cfg),
        "--expected-host-id",
        "wrong-host",
        "--out-proposal",
        str(out_disagree),
    )
    assert cp_disagree.returncode == EXIT_REFUSED
    assert not out_disagree.exists()
    assert [d["code"] for d in json.loads(cp_disagree.stdout)["diagnostics"]] == ["E_SCHEMA_OR_HOST_MISMATCH"]

    # 3d. N1: explicit --expected-host-id agreeing with verify-config target.host succeeds!
    out_agree = tmp_path / "agree-host-proposal.json"
    cp_agree = _run_cli_subprocess(
        "--doctor-report",
        str(doc_ok),
        "--baseline-goal",
        str(base_goal_a_path),
        "--defect-json",
        str(defect_file),
        "--verify-config",
        str(verify_cfg),
        "--expected-host-id",
        "host-a",
        "--out-proposal",
        str(out_agree),
    )
    assert cp_agree.returncode == EXIT_OK, cp_agree.stdout + cp_agree.stderr
    assert json.loads(cp_agree.stdout)["action"] == "propose-patch"
    assert out_agree.is_file()

    # 4. Standalone CLI subprocess with malformed `--verify-config` fails closed (E_VERIFIER_ERROR, exit 1)
    bad_cfg = tmp_path / "bad-verify-config.json"
    bad_cfg.write_text(json.dumps({"unexpected_key": True}), encoding="utf-8")
    out_bad = tmp_path / "bad-proposal.json"
    cp_bad = _run_cli_subprocess(
        "--doctor-report",
        str(doc_ok),
        "--baseline-goal",
        str(base_goal_a_path),
        "--defect-json",
        str(defect_file),
        "--verify-config",
        str(bad_cfg),
        "--out-proposal",
        str(out_bad),
    )
    assert cp_bad.returncode == EXIT_REFUSED
    assert not out_bad.exists()
    assert [d["code"] for d in json.loads(cp_bad.stdout)["diagnostics"]] == ["E_VERIFIER_ERROR"]

    # 5. Standalone CLI subprocess with `--verify-config` pointing to mismatched candidate site -> exit 1, zero output!
    wrong_cfg = tmp_path / "wrong-verify-config.json"
    wrong_cfg_data = json.loads(verify_cfg.read_text(encoding="utf-8"))
    wrong_cfg_data["candidate_site_dir"] = str(cand_wrong_site)
    wrong_cfg_data["job_a_manifest_path"] = str(cand_wrong_man)
    wrong_cfg_data["job_b_handoff_manifest_sha256"] = cand_wrong_handoff
    wrong_cfg_data["oracle"] = {
        "kind": "goal-entry-state",
        "expected_entry": {"state": "present", "writer": "third-party"},
    }
    wrong_cfg.write_text(json.dumps(wrong_cfg_data), encoding="utf-8")
    out_wrong = tmp_path / "wrong-proposal.json"
    cp_wrong = _run_cli_subprocess(
        "--doctor-report",
        str(doc_ok),
        "--baseline-goal",
        str(base_goal_a_path),
        "--defect-json",
        str(defect_file),
        "--verify-config",
        str(wrong_cfg),
        "--out-proposal",
        str(out_wrong),
    )
    assert cp_wrong.returncode == EXIT_REFUSED
    assert not out_wrong.exists()
    assert json.loads(cp_wrong.stdout)["action"] == "refused"


# ---------------------------------------------------------------------------
# Regression tests: R1 review findings (F1–F6) and R2 follow-ups (N1–N3)
# ---------------------------------------------------------------------------


def test_f1_design_a_doctor_report_with_safeguard_policy_accepted_and_validated() -> None:
    """Post-Design-A (#248/#249) doctor reports carrying schema-valid `safeguard_policy` are accepted."""
    valid_sp = {
        "enforced": True,
        "opt_out_active": False,
        "disabled_categories": [],
        "max_changed_entries": 25,
        "max_changed_domains": 3,
        "r9_disclosure_active": False,
        "indicator": "defaults-active",
    }
    action, halt, diag = classify_doctor_report(_ok_doctor(safeguard_policy=valid_sp))
    assert action is RepairAction.NOOP
    assert halt is None
    assert diag is None

    # End-to-end propose_repair with a master-shaped Design A report passes L1 and verifies.
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="homebrew.mxcl.redis",
        writer="homebrew",
    )
    res = propose_repair(
        doctor_report=_ok_doctor(safeguard_policy=valid_sp),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res.action is RepairAction.PROPOSE_PATCH
    assert res.verdict is Verdict.VERIFIED

    # Malformed safeguard_policy (missing key, bool-as-int, max_changed_entries < 1, empty indicator) -> malformed!
    bad_variants = [
        {**valid_sp, "extra": 1},
        {k: v for k, v in valid_sp.items() if k != "indicator"},
        {**valid_sp, "enforced": "yes"},
        {**valid_sp, "max_changed_entries": True},
        {**valid_sp, "max_changed_entries": 0},
        {**valid_sp, "max_changed_domains": 0},
        {**valid_sp, "disabled_categories": [123]},
        {**valid_sp, "indicator": ""},
    ]
    for bad_sp in bad_variants:
        act, h, d = classify_doctor_report(_ok_doctor(safeguard_policy=bad_sp))
        assert act is RepairAction.HALT_OPERATOR_REQUIRED
        assert h == "integrity"
        assert d is not None and d.code == "E_DOCTOR_REPORT_MALFORMED"


def test_f2_f3_provenance_custody_pins_prevent_silent_l5_evidence_claim() -> None:
    """ProposalProvenance refuses any override of proposer-self-check custody or L5 receipt flags."""
    with pytest.raises(ValueError):
        ProposalProvenance(verifier_custody="trusted-custody")
    with pytest.raises(ValueError):
        ProposalProvenance(l5_release_evidence=True)
    with pytest.raises(ValueError):
        ProposalProvenance(release_verifier_receipt_required=False)

    p = ProposalProvenance().to_dict()
    assert p["verifier_custody"] == "proposer-self-check"
    assert p["l5_release_evidence"] is False
    assert p["release_verifier_receipt_required"] is True


def test_f4_doctor_report_bound_to_baseline_schema_version_and_host_id() -> None:
    """Missing/stale schema_version, missing/invalid/mismatched host_id slug, or missing expected_host_id refuses fail-closed (F4/N1)."""
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="homebrew.mxcl.redis",
        writer="homebrew",
    )
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx)

    # 1. Stale schema_version (3 != 11) -> refused
    res_sv = propose_repair(
        doctor_report=_ok_doctor(schema_version=3),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_sv.action is RepairAction.REFUSED
    assert _diag_codes(res_sv) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    # 2. Missing schema_version or missing host_id in doctor_report -> refused (N1)
    no_sv = {k: v for k, v in _ok_doctor().items() if k != "schema_version"}
    res_no_sv = propose_repair(
        doctor_report=no_sv,
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_no_sv.action is RepairAction.REFUSED
    assert _diag_codes(res_no_sv) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    no_host = {k: v for k, v in _ok_doctor().items() if k != "host_id"}
    res_no_host = propose_repair(
        doctor_report=no_host,
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_no_host.action is RepairAction.REFUSED
    assert _diag_codes(res_no_host) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    # 3. Missing expected_host_id whenever baseline_goal is supplied -> refused on both entry points (N1)
    res_missing_exp = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        verify_fn=spy,
    )
    assert res_missing_exp.action is RepairAction.REFUSED
    assert _diag_codes(res_missing_exp) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    res_missing_exp_noop = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=None,
        verify_fn=spy,
    )
    assert res_missing_exp_noop.action is RepairAction.REFUSED
    assert _diag_codes(res_missing_exp_noop) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    cand = copy.deepcopy(base)
    cand["domains"]["supervision"]["entries"]["unit-writer"]["homebrew.mxcl.redis"] = {
        "state": "present",
        "writer": "homebrew",
    }
    res_eval_missing_exp = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        verify_fn=spy,
    )
    assert res_eval_missing_exp.action is RepairAction.REFUSED
    assert _diag_codes(res_eval_missing_exp) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    # 4. Mismatched expected_host_id -> refused
    res_host = propose_repair(
        doctor_report=_ok_doctor(host_id="some-other-host"),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=spy,
    )
    assert res_host.action is RepairAction.REFUSED
    assert _diag_codes(res_host) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    # 5. ed25519: host_id is not a valid HOST_ID_RE slug -> refused even if expected_host_id matches or is omitted (N1)
    ed_key = "ed25519:" + "ff" * 32
    for exp_arg in (None, ed_key, str(base["host"])):
        res_key = propose_repair(
            doctor_report=_ok_doctor(host_id=ed_key),
            baseline_goal=base,
            defect=defect,
            expected_host_id=exp_arg,
            verify_fn=spy,
        )
        assert res_key.action is RepairAction.REFUSED
        assert _diag_codes(res_key) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    # 6. Invalid expected_host_id slugs -> refused (N1)
    for bad_slug in ("", ".", "..", "bad host"):
        res_bad_slug = propose_repair(
            doctor_report=_ok_doctor(host_id="mac-dev"),
            baseline_goal=base,
            defect=defect,
            expected_host_id=bad_slug,
            verify_fn=spy,
        )
        assert res_bad_slug.action is RepairAction.REFUSED
        assert _diag_codes(res_bad_slug) == {"E_SCHEMA_OR_HOST_MISMATCH"}

    assert called is False

    # 7. Matching schema_version + matching host_id slug + matching expected_host_id succeeds
    res_ok = propose_repair(
        doctor_report=_ok_doctor(host_id="mac-dev"),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res_ok.action is RepairAction.PROPOSE_PATCH

    res_noop = propose_repair(
        doctor_report=_ok_doctor(host_id="mac-dev"),
        baseline_goal=base,
        defect=None,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res_noop.action is RepairAction.NOOP


@pytest.mark.parametrize(
    ("repair_class", "domain", "entry_id", "writer"),
    [
        (RepairClass.EXTRA_ENTRY_UNIT_WRITER, "supervision", "com.apple.*", "third-party"),
        (RepairClass.EXTRA_ENTRY_UNIT_WRITER, "supervision", "com.apple.*", "apple"),
        (RepairClass.EXTRA_ENTRY_UNIT_WRITER, "supervision", "a.b.*", "homebrew"),
        (RepairClass.EXTRA_ENTRY_LINK_WRITER, "user-files", f"{ALICE_HOME}/.config/myapp/links*", "mise"),
    ],
)
def test_f5_broad_wildcard_writer_keys_refused_for_automated_burndown(
    repair_class: RepairClass,
    domain: str,
    entry_id: str,
    writer: str,
) -> None:
    """Automated extra-entry burn-down accepts exact keys only and refuses wildcard `*` keys with E_WILDCARD_WRITER_FORBIDDEN."""
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=repair_class,
        domain=domain,
        entry_id=entry_id,
        writer=writer,
        owner="alice" if repair_class is RepairClass.EXTRA_ENTRY_LINK_WRITER else None,
    )
    res = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res.action is RepairAction.REFUSED
    assert res.proposal is None
    assert _diag_codes(res) == {"E_WILDCARD_WRITER_FORBIDDEN"}

    # Also refused via evaluate_candidate_repair direct path!
    cand = copy.deepcopy(base)
    kind = "unit-writer" if repair_class is RepairClass.EXTRA_ENTRY_UNIT_WRITER else "link-writer"
    cand["domains"][domain]["entries"].setdefault(kind, {})[entry_id] = {
        "state": "present",
        "writer": writer,
    }
    res_eval = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=repair_class,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        owner="alice" if kind == "link-writer" else None,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_eval.action is RepairAction.REFUSED
    assert res_eval.proposal is None
    assert _diag_codes(res_eval) == {"E_WILDCARD_WRITER_FORBIDDEN"}


def test_n3_runit_prefix_only_and_privileged_writer_wildcard_diagnostics() -> None:
    """`runit` prefix-only unit-writer keys refuse with E_WILDCARD_WRITER_FORBIDDEN; tendcf-install keeps E_PRIVILEGED_MUTATION_FORBIDDEN."""
    runit_base = _baseline_goal(with_user_domain=False)
    runit_base["domains"]["device-trust"]["entries"]["supervisor"]["host"] = {"name": "runit"}
    runit_base["domains"]["supervision"]["entries"] = {
        "unit-writer": {
            "com.existing.*": {"state": "present", "writer": "cfengine"},
        }
    }
    res_runit = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=runit_base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="com.example.*",
            writer="third-party",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        schema_check=False,
    )
    assert res_runit.action is RepairAction.REFUSED
    assert _diag_codes(res_runit) == {"E_WILDCARD_WRITER_FORBIDDEN"}

    runit_cand = copy.deepcopy(runit_base)
    runit_cand["domains"]["supervision"]["entries"]["unit-writer"]["com.example.*"] = {
        "state": "present",
        "writer": "third-party",
    }
    res_runit_eval = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=runit_base,
        candidate_goal=runit_cand,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
        schema_check=False,
    )
    assert res_runit_eval.action is RepairAction.REFUSED
    assert _diag_codes(res_runit_eval) == {"E_WILDCARD_WRITER_FORBIDDEN"}

    # Disallowed writer `tendcf-install` with wildcard retains E_PRIVILEGED_MUTATION_FORBIDDEN
    base = _baseline_goal()
    res_priv = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="org.tendcf.*",
            writer="tendcf-install",
        ),
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res_priv.action is RepairAction.REFUSED
    assert _diag_codes(res_priv) == {"E_PRIVILEGED_MUTATION_FORBIDDEN"}

    cand_priv = copy.deepcopy(base)
    cand_priv["domains"]["supervision"]["entries"]["unit-writer"]["org.tendcf.*"] = {
        "state": "present",
        "writer": "tendcf-install",
    }
    res_priv_eval = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_priv,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res_priv_eval.action is RepairAction.REFUSED
    assert _diag_codes(res_priv_eval) == {"E_PRIVILEGED_MUTATION_FORBIDDEN"}


def test_n3_master_shaped_doctor_report_with_real_safeguard_policy_summary() -> None:
    """Full master-shaped `doctor_report` using real `tools.v11_contract.SafeguardPolicy().doctor_summary()` passes schema, L1, and proposal."""
    spec = importlib.util.spec_from_file_location("_test_v11_contract", REPO / "tools" / "v11_contract.py")
    assert spec is not None and spec.loader is not None
    v11 = importlib.util.module_from_spec(spec)
    sys.modules["_test_v11_contract"] = v11
    spec.loader.exec_module(v11)

    report = {
        "state_dir": PRIVATE_PATH_SECRET,
        "host_id": "mac-dev",
        "generation": "gen-0001",
        "schema_version": 11,
        "status": "ok",
        "halt_status": None,
        "finding_count": 0,
        "findings": [],
        "safeguard_policy": v11.SafeguardPolicy().doctor_summary(),
    }

    schemas = rp.Schemas(REPO / "schema")
    assert schemas.errors("doctor-report.schema.json", report) == []

    action, halt, diag = classify_doctor_report(report)
    assert (action, halt, diag) == (RepairAction.NOOP, None, None)

    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
        domain="supervision",
        entry_id="homebrew.mxcl.redis",
        writer="homebrew",
    )
    res = propose_repair(
        doctor_report=report,
        baseline_goal=base,
        defect=defect,
        expected_host_id="mac-dev",
        verify_fn=_always_verified,
    )
    assert res.action is RepairAction.PROPOSE_PATCH
    assert res.verdict is Verdict.VERIFIED
    assert PRIVATE_PATH_SECRET not in res.to_json_bytes().decode("utf-8")
