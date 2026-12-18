"""Comprehensive unit, adversarial, L1/L5/L6, CLI, and real `verify_patch` integration tests
for `tendcf.repair_propose` (Phase 3 Stage 11-12).
"""

from __future__ import annotations

import copy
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
    main,
    make_verify_patch_callback,
    propose_repair,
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


def _ok_doctor() -> dict[str, Any]:
    return {
        "status": "ok",
        "halt_status": None,
        "finding_count": 0,
        "findings": [],
        "schema_version": 11,
        "host_id": "mac-dev",
    }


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


def _verified_result(attempt: int = 0) -> VerifyPatchResult:
    return VerifyPatchResult(
        verdict=Verdict.VERIFIED,
        gates=tuple(GateResult(g, Verdict.VERIFIED, ()) for g in ("V1", "V2", "V3", "V4")),
        digests={"candidate_binding_sha256": "sha256:" + "ab" * 32},
        attempt=attempt,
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
    return _verified_result(ctx.attempt)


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
        return _verified_result(ctx.attempt)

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
        return _verified_result(ctx.attempt)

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
        return _verified_result(ctx.attempt)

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
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res.to_json_bytes() == res2.to_json_bytes()


def test_valid_extra_entry_link_writer_passes_verified() -> None:
    base = _baseline_goal()
    defect = RepairDefect(
        repair_class=RepairClass.EXTRA_ENTRY_LINK_WRITER,
        domain="user-files",
        entry_id=f"{ALICE_HOME}/.config/myapp/links*",
        writer="mise",
        owner="alice",
    )
    res = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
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
    lw = res.proposal.candidate_goal["domains"]["user-files"]["entries"]["link-writer"]
    assert lw[f"{ALICE_HOME}/.config/myapp/links*"] == {"state": "present", "writer": "mise"}


def test_valid_stale_tombstone_cleanup_file_symlink_and_service() -> None:
    base = _baseline_goal()
    # 1. Non-privileged file tombstone
    res_file = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="user-files",
            kind="file",
            entry_id=f"{ALICE_HOME}/.local/libexec/ade/retired-helper",
            owner="alice",
        ),
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_file.action is RepairAction.PROPOSE_PATCH
    assert res_file.proposal is not None
    assert res_file.proposal.operations[0].op == "remove-tombstone"
    assert (
        f"{ALICE_HOME}/.local/libexec/ade/retired-helper"
        not in res_file.proposal.candidate_goal["domains"]["user-files"]["entries"]["file"]
    )

    # 2. Non-privileged symlink tombstone (sole symlink entry -> empty symlink map pruned cleanly!)
    res_sym = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="user-files",
            kind="symlink",
            entry_id=f"{ALICE_HOME}/.local/libexec/ade/retired-link",
            owner="alice",
        ),
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_sym.action is RepairAction.PROPOSE_PATCH
    assert res_sym.proposal is not None
    assert "symlink" not in res_sym.proposal.candidate_goal["domains"]["user-files"]["entries"]

    # 3. Retired service tombstone
    res_svc = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="supervision",
            kind="service",
            entry_id="com.tendcf.caddy.retired",
        ),
        verify_fn=_always_verified,
    )
    assert res_svc.action is RepairAction.PROPOSE_PATCH
    assert res_svc.proposal is not None
    assert "com.tendcf.caddy.retired" not in res_svc.proposal.candidate_goal["domains"]["supervision"]["entries"]["service"]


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
    res_none = propose_repair(doctor_report=_ok_doctor(), baseline_goal=base, defect=defect, verify_fn=None)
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
        doctor_report=_ok_doctor(), baseline_goal=base, defect=defect, verify_fn=lambda _ctx: partial
    )
    assert res_partial.action is RepairAction.REFUSED
    assert res_partial.verdict is Verdict.INCONCLUSIVE
    assert res_partial.proposal is None
    assert _diag_codes(res_partial) == {"E_VERIFIER_INCOMPLETE_GATES"}

    # TimeoutError must not leak secret exception message (L6)
    def raises_timeout(_ctx: VerifyContext) -> VerifyPatchResult:
        raise TimeoutError(f"timed out reading {SENTINEL_SECRET}")

    res_to = propose_repair(doctor_report=_ok_doctor(), baseline_goal=base, defect=defect, verify_fn=raises_timeout)
    assert res_to.action is RepairAction.REFUSED
    assert res_to.verdict is Verdict.INCONCLUSIVE
    assert res_to.proposal is None
    assert _diag_codes(res_to) == {"E_VERIFIER_TIMEOUT"}
    assert SENTINEL_SECRET not in res_to.to_json_bytes().decode("utf-8")

    # Arbitrary exception or wrong return type
    def raises_boom(_ctx: VerifyContext) -> VerifyPatchResult:
        raise RuntimeError(f"boom {PRIVATE_PATH_SECRET}")

    res_err = propose_repair(doctor_report=_ok_doctor(), baseline_goal=base, defect=defect, verify_fn=raises_boom)
    assert res_err.action is RepairAction.REFUSED
    assert res_err.verdict is Verdict.INCONCLUSIVE
    assert res_err.proposal is None
    assert _diag_codes(res_err) == {"E_VERIFIER_ERROR"}
    assert PRIVATE_PATH_SECRET not in res_err.to_json_bytes().decode("utf-8")

    res_bad_ret = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=defect,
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
        return _verified_result(ctx.attempt)

    res = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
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
        repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
        verify_fn=_always_verified,
    )
    assert res1.action is RepairAction.REFUSED
    assert "E_COVERAGE_RETREAT" in _diag_codes(res1)

    # Emptying a domain via stale tombstone cleanup on its sole entry
    sole_base = _baseline_goal(with_user_domain=False)
    sole_base["domains"]["user-files"] = {
        "coverage": "comprehensive",
        "entries": {"file": {f"{ALICE_HOME}/.local/libexec/ade/sole-tombstone": {"state": "absent"}}},
    }
    res2 = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=sole_base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="user-files",
            kind="file",
            entry_id=f"{ALICE_HOME}/.local/libexec/ade/sole-tombstone",
            owner="alice",
        ),
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res2.action is RepairAction.REFUSED
    assert "E_COVERAGE_RETREAT" in _diag_codes(res2)
    assert res2.proposal is None


def test_interlock_drop_or_weakening_is_hard_refused() -> None:
    base = _baseline_goal()
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx.attempt)

    # 1. Drop interlock
    cand_drop = copy.deepcopy(base)
    del cand_drop["domains"]["supervision"]["entries"]["interlock"]
    res_drop = evaluate_candidate_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        candidate_goal=cand_drop,
        repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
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
        verify_fn=spy,
    )
    assert res_weak.action is RepairAction.REFUSED
    assert "E_INTERLOCK_WEAKENED" in _diag_codes(res_weak)
    assert res_weak.proposal is None

    # 3. Attempting stale-tombstone-cleanup against kind="interlock"
    res_il_defect = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="supervision",
            kind="interlock",
            entry_id="caddy-config-valid",
        ),
        verify_fn=spy,
    )
    assert res_il_defect.action is RepairAction.REFUSED
    assert "E_INTERLOCK_WEAKENED" in _diag_codes(res_il_defect)
    assert called is False


def test_device_trust_mutation_is_hard_refused() -> None:
    base = _baseline_goal()
    called = False

    def spy(ctx: VerifyContext) -> VerifyPatchResult:
        nonlocal called
        called = True
        return _verified_result(ctx.attempt)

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
        return _verified_result(ctx.attempt)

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
        owner="alice",
        verify_fn=spy,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_file.action is RepairAction.REFUSED
    assert "E_PRIVILEGED_PATH_FORBIDDEN" in _diag_codes(res_file)
    assert res_file.proposal is None
    assert called is False


def test_e9_wildcard_link_writer_and_privileged_or_ownerless_tombstone_refused() -> None:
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
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_wild.action is RepairAction.REFUSED
    assert _diag_codes(res_wild) == {"E_PRIVILEGED_PATH_FORBIDDEN"}

    # Stale tombstone cleanup on E9 path `~/.config/gh/hosts.yml` even with owner="alice"
    res_e9_tomb = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="user-files",
            kind="file",
            entry_id=f"{ALICE_HOME}/.config/gh/hosts.yml",
            owner="alice",
        ),
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_e9_tomb.action is RepairAction.REFUSED
    assert _diag_codes(res_e9_tomb) == {"E_PRIVILEGED_PATH_FORBIDDEN"}

    # Ownerless file tombstone cleanup fails closed even on ordinary path
    res_ownerless = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="user-files",
            kind="file",
            entry_id=f"{ALICE_HOME}/.local/libexec/ade/retired-helper",
            owner=None,
        ),
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_ownerless.action is RepairAction.REFUSED
    assert _diag_codes(res_ownerless) == {"E_PRIVILEGED_PATH_FORBIDDEN"}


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
            entry_id=f"{ALICE_HOME}/.local/libexec/ade/mcp*",
            writer="mise",
            owner="alice",
        ),
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_lw_conflict.action is RepairAction.REFUSED
    assert "E_WRITER_CONFLICT" in _diag_codes(res_lw_conflict)

    # 4. Stale tombstone cleanup targeting a `present` file is refused
    res_present = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=base,
        defect=RepairDefect(
            repair_class=RepairClass.STALE_TOMBSTONE_CLEANUP,
            domain="user-files",
            kind="file",
            entry_id=f"{ALICE_HOME}/.local/libexec/ade/mcp-lazy",
            owner="alice",
        ),
        verify_fn=_always_verified,
        pw_dir_resolver=_alice_resolver,
    )
    assert res_present.action is RepairAction.REFUSED
    assert _diag_codes(res_present) == {"E_TARGET_NOT_STALE_TOMBSTONE"}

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
        return _verified_result(ctx.attempt)

    res = propose_repair(
        doctor_report=_ok_doctor(),
        baseline_goal=_baseline_goal(),
        defect=RepairDefect(
            repair_class=RepairClass.EXTRA_ENTRY_UNIT_WRITER,
            domain="supervision",
            entry_id="homebrew.mxcl.redis",
            writer="homebrew",
        ),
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
        [sys.executable, "-m", "tendcf.repair_propose", *args],
        cwd=str(REPO / "compiler"),
        capture_output=True,
        text=True,
        check=False,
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
    dup_json = tmp_path / "dup.json"
    dup_json.write_text('{"status":"ok","status":"findings","halt_status":null,"finding_count":0,"findings":[]}', encoding="utf-8")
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
            "--out-proposal",
            str(out_prop),
        ],
        verify_fn=_always_verified,
    )
    assert rc == EXIT_OK
    stdout_doc = json.loads(capsys.readouterr().out)
    assert stdout_doc["action"] == "propose-patch"
    assert stdout_doc["verdict"] == "VERIFIED"
    assert out_prop.is_file()
    assert stat.S_IMODE(out_prop.stat().st_mode) == 0o600
    written = json.loads(out_prop.read_text(encoding="utf-8"))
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
            "--out-proposal",
            str(sym_out),
        ],
        verify_fn=_always_verified,
    )
    assert rc_sym == EXIT_REFUSED
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"
    err_doc = json.loads(capsys.readouterr().out)
    assert [d["code"] for d in err_doc["diagnostics"]] == ["E_OUTPUT_WRITE_FAILED"]
