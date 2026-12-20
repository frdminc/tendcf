"""Tests for Stage 8 decoupled `risk_score` + `prechange_review` -> `review_document` bridge."""

from __future__ import annotations

import ast
import copy
import itertools
import json
import os
import subprocess
import sys
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
import rfc8785

import tendcf.review_briefing_bridge as bridge_mod
from tendcf.prechange_review import (
    HunkCitation,
    PrechangeReviewResult,
    PrechangeVerdict,
)
from tendcf.review_briefing_bridge import (
    ADAPTER_AI_CAP,
    ReviewBriefingBridgeError,
    ReviewBriefingBundle,
    allocate_ai_deductions,
    build_review_briefing,
    is_risk_score_coverage_retreat,
    map_diff_key_path_to_review_key_path,
    reconcile_coverage_transition,
)
from tendcf.review_document import (
    MAX_AI_DEDUCTION,
    DisplayCompleteness,
    DisplayGap,
    parse_review_json_bytes,
    verify_briefing_sha256,
)
from tendcf.review_document import (
    is_coverage_retreat as doc_is_coverage_retreat,
)
from tendcf.risk_score import (
    DIFF_COVERAGE_VALUES,
    MAX_AI_AGGREGATE_DEDUCTION,
    REQUIRED_CHECKS,
    AIFinding,
    AIReviewReport,
    AppliedAIFinding,
    CheckStatus,
    IgnoredAIFinding,
    ScoreResult,
    ai_review_from_prechange_result,
    score_goal_diff,
)

HOST_KEY = "ed25519:" + "a1" * 32
OTHER_HOST = "ed25519:" + "f9" * 32
BASE_SHA = "sha256:" + "11" * 32
PROP_SHA = "sha256:" + "22" * 32
OTHER_SHA = "sha256:" + "33" * 32
BLOB_SHA_A = "sha256:" + "aa" * 32
BLOB_SHA_B = "sha256:" + "bb" * 32
TREE_SHA_A = "sha256:" + "cc" * 32
ADVISOR_KEY_1 = "ed25519:" + "b2" * 32

COMPLETE_DISPLAY = DisplayCompleteness(display_complete=True, reasons=())
INCOMPLETE_DISPLAY = DisplayCompleteness(
    display_complete=False,
    reasons=(DisplayGap(code="diff_lines_cap", scope="hunks", count=2),),
)


def _passing_checks() -> list[CheckStatus]:
    return [CheckStatus(name=name, status="passed") for name in REQUIRED_CHECKS]


def _ok_claude_review() -> AIReviewReport:
    return AIReviewReport(
        reviewer_id="r-claude",
        model="claude-opus-4",
        status="ok",
        overall_tier="plain",
    )


def _make_diff(
    *,
    hunks: dict[str, Any] | None = None,
    coverage_changes: dict[str, Any] | None = None,
    version_bump: dict[str, int] | None = None,
    schema_version: int = 11,
    host: str = HOST_KEY,
    baseline_sha256: str = BASE_SHA,
    proposed_sha256: str = PROP_SHA,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": schema_version,
        "host": host,
        "baseline_sha256": baseline_sha256,
        "proposed_sha256": proposed_sha256,
    }
    if version_bump is not None:
        doc["version_bump"] = version_bump
    if coverage_changes is not None:
        doc["coverage_changes"] = coverage_changes
    if hunks is not None:
        doc["hunks"] = hunks
    return doc


def _service_present(
    *,
    bundle: str = "web",
    run_as: str = "caddy",
    command: list[str] | None = None,
    working_dir: str = "/",
    unit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": bundle,
        "run_as": run_as,
        "command": command or ["/usr/bin/caddy", "run"],
        "working_dir": working_dir,
        "unit": unit
        or {
            "systemd": {
                "enabled": True,
                "restart": "on-failure",
                "wanted_by": "multi-user.target",
            }
        },
    }


def _file_present(
    *,
    owner: str = "alice",
    group: str = "staff",
    mode: str = "0644",
    sha256: str = BLOB_SHA_A,
    size_bytes: int = 128,
    conflict_policy: str = "refuse",
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": "dots",
        "owner": owner,
        "group": group,
        "mode": mode,
        "content": {"blob": {"sha256": sha256, "size_bytes": size_bytes}},
        "conflict_policy": conflict_policy,
    }


def _symlink_present(
    *,
    owner: str = "alice",
    group: str = "staff",
    target: dict[str, str] | None = None,
    conflict_policy: str = "refuse",
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": "dots",
        "owner": owner,
        "group": group,
        "target": target or {"tree": "tools-tree", "relpath": "app/config.toml"},
        "conflict_policy": conflict_policy,
    }


def _interlock_present() -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": "web",
        "pre_action": {
            "command": ["/usr/bin/caddy", "validate"],
            "expect_exit": 0,
            "timeout_seconds": 30,
        },
        "defines_class": "web_ok",
        "blocks": "enclosing-bundle",
        "report": True,
    }


def _plain_diff_95() -> dict[str, Any]:
    return _make_diff(
        coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "comprehensive"}}
    )


def _ordinary_file_diff() -> dict[str, Any]:
    return _make_diff(
        hunks={
            "dots": {
                "file": {
                    "/home/alice/notes.txt": {
                        "old": _file_present(sha256=BLOB_SHA_A),
                        "new": _file_present(sha256=BLOB_SHA_B),
                    }
                }
            }
        }
    )


def _make_prechange(
    *,
    verdict: PrechangeVerdict = PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
    rationale: str = "Intent matches canonical diff structure.",
    flagged_hunks: tuple[HunkCitation, ...] = (),
    risk_flags: tuple[str, ...] = (),
    cross_family_verified: bool = True,
    author_family: str = "anthropic",
    reviewer_family: str = "openai",
    host: str | None = HOST_KEY,
    baseline_sha256: str | None = BASE_SHA,
    proposed_sha256: str | None = PROP_SHA,
    error_code: str | None = None,
) -> PrechangeReviewResult:
    return PrechangeReviewResult(
        verdict=verdict,
        rationale=rationale,
        flagged_hunks=flagged_hunks,
        risk_flags=risk_flags,
        cross_family_verified=cross_family_verified,
        author_family=author_family,
        reviewer_family=reviewer_family,
        host=host,
        baseline_sha256=baseline_sha256,
        proposed_sha256=proposed_sha256,
        error_code=error_code,
    )


def _score(diff: dict[str, Any], **kwargs: Any) -> ScoreResult:
    kwargs.setdefault("checks", _passing_checks())
    kwargs.setdefault("ai_reviews", [_ok_claude_review()])
    return score_goal_diff(diff, **kwargs)


def _assert_round_trip(bundle: ReviewBriefingBundle) -> None:
    assert bundle.advisory_only is True
    assert bundle.owner_consent_required is True
    parsed_doc, parsed_sha = parse_review_json_bytes(
        bundle.json_text.encode("utf-8"),
        expected_briefing_sha256=bundle.briefing_sha256,
    )
    assert parsed_sha == bundle.briefing_sha256
    assert parsed_doc.to_dict() == bundle.document.to_dict()
    assert verify_briefing_sha256(bundle.json_text, bundle.briefing_sha256) == bundle.briefing_sha256
    assert bundle.briefing_sha256 in bundle.plain_text
    assert bundle.json_text.encode("utf-8") == bytes(rfc8785.dumps(json.loads(bundle.json_text)))


# ---------------------------------------------------------------------------
# 1. Happy paths across diff shapes, operations, and input encodings
# ---------------------------------------------------------------------------


def test_happy_path_coverage_tightening_95_and_input_encodings() -> None:
    diff = _plain_diff_95()
    res = _score(diff)
    assert res.score == 95
    assert res.if_wrong_summary == ()

    b_dict = build_review_briefing(
        diff,
        res,
        display_completeness=COMPLETE_DISPLAY,
        device="mac-mini.example",
        release="2026-12-19.1",
        nonce="nonce-001",
        ceremony_class="ordinary",
    )
    b_proxy = build_review_briefing(
        MappingProxyType(diff),
        res,
        display_completeness=COMPLETE_DISPLAY.to_dict(),
        device="mac-mini.example",
        release="2026-12-19.1",
        nonce="nonce-001",
        ceremony_class="ordinary",
    )
    diff_json = json.dumps(diff)
    b_str = build_review_briefing(
        diff_json,
        res,
        display_completeness=COMPLETE_DISPLAY,
        device="mac-mini.example",
        release="2026-12-19.1",
        nonce="nonce-001",
        ceremony_class="ordinary",
    )
    b_bytes = build_review_briefing(
        diff_json.encode("utf-8"),
        res,
        display_completeness=COMPLETE_DISPLAY,
        device="mac-mini.example",
        release="2026-12-19.1",
        nonce="nonce-001",
        ceremony_class="ordinary",
    )

    for b in (b_dict, b_proxy, b_str, b_bytes):
        _assert_round_trip(b)
        assert b.briefing_sha256 == b_dict.briefing_sha256
        assert b.json_text == b_dict.json_text
        assert b.plain_text == b_dict.plain_text
    assert b_dict.document.safety_score.score == 95
    assert b_dict.document.safety_score.if_wrong_summary == "no mechanical penalty recorded"
    assert b_dict.document.metadata.device == "mac-mini.example"
    assert b_dict.document.metadata.release == "2026-12-19.1"
    assert b_dict.document.metadata.rule_set_sha256 == res.rule_set_sha256
    assert "not-yet-migrated -> comprehensive" in b_dict.plain_text
    assert "[COVERAGE RETREAT]" not in b_dict.plain_text


def test_happy_path_default_metadata_uses_host_and_proposed_sha() -> None:
    diff = _plain_diff_95()
    res = _score(diff)
    bundle = build_review_briefing(diff, res, display_completeness=COMPLETE_DISPLAY)
    _assert_round_trip(bundle)
    assert bundle.document.metadata.device == HOST_KEY
    assert bundle.document.metadata.release == PROP_SHA
    assert bundle.document.metadata.baseline_sha256 == BASE_SHA
    assert bundle.document.metadata.candidate_sha256 == PROP_SHA
    assert bundle.document.metadata.scanner_version == f"risk-score:{res.rule_set_version}"


def test_version_bump_diff_and_ai_citation_mapping() -> None:
    diff = _make_diff(version_bump={"old": 9, "new": 11}, schema_version=11)
    review = AIReviewReport(
        reviewer_id="r-openai",
        model="gpt-5-codex",
        status="ok",
        overall_tier="danger",
        findings=(
            AIFinding(
                key_path="version_bump",
                deduction=10,
                reason="Confirm schema migration release.",
                tier="danger",
            ),
        ),
    )
    res = _score(diff, ai_reviews=[review])
    bundle = build_review_briefing(diff, res, display_completeness=COMPLETE_DISPLAY)
    _assert_round_trip(bundle)
    assert len(bundle.document.hunks) == 1
    hk = bundle.document.hunks[0]
    assert hk.key_path == "version_bump/version_bump/9-to-11"
    assert hk.old_value == {"schema_version": 9}
    assert hk.new_value == {"schema_version": 11}
    assert hk.labels == ("schema-migration",)
    assert bundle.document.ai_advisories[0].cited_key_paths == ("version_bump/version_bump/9-to-11",)
    assert bundle.document.safety_score.ai_deduction == 10


def test_all_section_9_8_hunk_operations_and_dev_path_warning() -> None:
    diff = _make_diff(
        hunks={
            "supervision": {
                "service": {
                    "added-svc": {"new": _service_present()},
                    "mod-svc": {
                        "old": _service_present(),
                        "new": _service_present(working_dir="/srv"),
                    },
                    "bare-svc": {"old": _service_present()},
                    "tomb-svc": {"old": _service_present(), "new": {"state": "absent"}},
                    "drop-svc": {"old": {"state": "absent"}},
                    "new-tomb-svc": {"new": {"state": "absent"}},
                },
                "interlock": {
                    "guard-1": {"old": _interlock_present()},
                },
            },
            "dots": {
                "symlink": {
                    "/home/alice/gen-link": {
                        "old": _symlink_present(target={"tree": "tools", "relpath": "a"})
                    },
                    "/home/alice/dev-link": {
                        "new": _symlink_present(target={"dev_path": "/home/alice/src/a"})
                    },
                },
                "file": {
                    "/home/alice/notes.txt": {
                        "old": _file_present(sha256=BLOB_SHA_A),
                        "new": _file_present(sha256=BLOB_SHA_B),
                    }
                },
            },
            "custom": {
                "mystery-kind": {
                    "m1": {"new": {"state": "present", "k": 1}},
                }
            },
        }
    )
    dom_cov = {"supervision": "comprehensive", "dots": "not-yet-migrated", "custom": "comprehensive"}
    res = _score(diff, domain_coverage=dom_cov)
    bundle = build_review_briefing(
        diff,
        res,
        display_completeness=COMPLETE_DISPLAY,
        domain_coverage=dom_cov,
    )
    _assert_round_trip(bundle)
    ops_by_kp = {h.key_path: h for h in bundle.document.hunks}
    assert ops_by_kp["supervision/service/added-svc"].operation == "add"
    assert ops_by_kp["supervision/service/mod-svc"].operation == "modify"
    assert ops_by_kp["supervision/service/bare-svc"].operation == "bare_delete"
    assert ops_by_kp["supervision/service/tomb-svc"].operation == "tombstone_remove"
    assert ops_by_kp["supervision/service/drop-svc"].operation == "tombstone_drop"
    assert ops_by_kp["supervision/service/new-tomb-svc"].operation == "tombstone_remove"
    assert "new-tombstone" in ops_by_kp["supervision/service/new-tomb-svc"].labels
    assert ops_by_kp["supervision/interlock/guard-1"].operation == "guard_remove"
    assert ops_by_kp["dots/symlink//home/alice/gen-link"].operation == "sweep_remove"
    assert "content not bound" in ops_by_kp["dots/symlink//home/alice/dev-link"].labels
    assert "uncovered-kind" in ops_by_kp["custom/mystery-kind/m1"].labels
    assert "STOPS BEING MANAGED (REMAINS)" in bundle.plain_text
    assert "SWEEP REMOVAL" in bundle.plain_text
    assert "GUARD REMOVED" in bundle.plain_text
    assert "TOMBSTONE DROPPED" in bundle.plain_text
    assert "content not bound" in bundle.plain_text


def test_dev_path_symlink_bare_delete_keeps_bare_delete_operation() -> None:
    diff = _make_diff(
        hunks={
            "dots": {
                "symlink": {
                    "/home/alice/dev-link": {
                        "old": _symlink_present(target={"dev_path": "/home/alice/src/a"})
                    }
                }
            }
        }
    )
    dom_cov = {"dots": "not-yet-migrated"}
    res = _score(diff, domain_coverage=dom_cov)
    bundle = build_review_briefing(
        diff, res, display_completeness=COMPLETE_DISPLAY, domain_coverage=dom_cov
    )
    _assert_round_trip(bundle)
    hk = bundle.document.hunks[0]
    assert hk.operation == "bare_delete"
    assert "content not bound" in hk.labels


def test_unknown_touched_domain_coverage_not_fabricated() -> None:
    diff = _ordinary_file_diff()
    res = _score(diff)  # domain_coverage omitted -> dots:unknown cap 80
    bundle = build_review_briefing(diff, res, display_completeness=COMPLETE_DISPLAY)
    _assert_round_trip(bundle)
    assert bundle.document.coverage == ()
    assert any(c.cap_id == "non_comprehensive_domain" and "dots:unknown" in c.reason for c in bundle.document.safety_score.caps_applied)
    assert bundle.document.safety_score.mechanical_ceiling == 80


# ---------------------------------------------------------------------------
# 2. Full coverage-retreat reconciliation matrix (`not-yet-migrated -> undeclared`)
# ---------------------------------------------------------------------------


def test_all_12_coverage_transitions_reconciliation_matrix() -> None:
    cov_vals = sorted(DIFF_COVERAGE_VALUES)
    non_noop = [(o, n) for o in cov_vals for n in cov_vals if o != n]
    assert len(non_noop) == 12

    conflicts: list[tuple[str, str]] = []
    for old_c, new_c in non_noop:
        diff = _make_diff(coverage_changes={"supervision": {"old": old_c, "new": new_c}})
        res = _score(diff)
        has_r_cov_1 = any(d.rule_id == "R-cov-1" for d in res.deductions)
        assert is_risk_score_coverage_retreat(old_c, new_c) == has_r_cov_1
        rec = reconcile_coverage_transition("supervision", old_c, new_c)
        assert rec.risk_score_retreat == has_r_cov_1
        assert rec.review_document_retreat == doc_is_coverage_retreat(old_c, new_c)

        if (old_c, new_c) == ("not-yet-migrated", "undeclared"):
            conflicts.append((old_c, new_c))
            assert rec.conflict is True
            assert rec.risk_score_retreat is True
            assert rec.review_document_retreat is False
            with pytest.raises(ReviewBriefingBridgeError) as exc_info:
                build_review_briefing(diff, res, display_completeness=COMPLETE_DISPLAY)
            assert exc_info.value.code == "coverage_retreat_semantics_conflict"
        else:
            assert rec.conflict is False
            bundle = build_review_briefing(diff, res, display_completeness=COMPLETE_DISPLAY)
            _assert_round_trip(bundle)
            cov_row = bundle.document.coverage[0]
            assert cov_row.retreat == has_r_cov_1
            if has_r_cov_1:
                assert "[COVERAGE RETREAT]" in bundle.plain_text
            else:
                assert "[COVERAGE RETREAT]" not in bundle.plain_text

    assert conflicts == [("not-yet-migrated", "undeclared")]


def test_mixed_coverage_changes_with_conflict_refuses_entire_briefing() -> None:
    diff = _make_diff(
        coverage_changes={
            "dots": {"old": "undeclared", "new": "comprehensive"},
            "supervision": {"old": "not-yet-migrated", "new": "undeclared"},
        }
    )
    res = _score(diff)
    with pytest.raises(ReviewBriefingBridgeError) as exc_info:
        build_review_briefing(diff, res, display_completeness=COMPLETE_DISPLAY)
    assert exc_info.value.code == "coverage_retreat_semantics_conflict"


def test_coverage_reconciliation_rejects_domain_coverage_contradictions() -> None:
    diff = _make_diff(
        coverage_changes={"supervision": {"old": "undeclared", "new": "not-yet-migrated"}}
    )
    res = _score(diff)
    with pytest.raises(ReviewBriefingBridgeError) as exc_info:
        build_review_briefing(
            diff,
            res,
            display_completeness=COMPLETE_DISPLAY,
            domain_coverage={"supervision": "comprehensive"},
        )
    assert exc_info.value.code == "domain_coverage_mismatch"

    # Claiming comprehensive in domain_coverage when score_result flagged dots:unknown.
    file_diff = _ordinary_file_diff()
    res_unknown = _score(file_diff)
    with pytest.raises(ReviewBriefingBridgeError) as exc_info2:
        build_review_briefing(
            file_diff,
            res_unknown,
            display_completeness=COMPLETE_DISPLAY,
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_info2.value.code == "score_coverage_mismatch"


def test_coverage_reconciliation_rejects_missing_r_cov_deduction() -> None:
    diff = _make_diff(
        coverage_changes={"supervision": {"old": "comprehensive", "new": "not-yet-migrated"}}
    )
    res = _score(diff)
    # Tamper ScoreResult to strip R-cov-1 while keeping arithmetic self-consistent.
    stripped = ScoreResult(
        score=40,
        base_score=95,
        band="caution",
        mechanical_penalty=0,
        mechanical_ceiling=40,
        raw_ai_deduction=0,
        ai_deduction=0,
        ai_deduction_capped=False,
        deductions=(),
        caps_applied=res.caps_applied,
        uncovered_kinds=(),
        hunk_tiers=res.hunk_tiers,
        ai_findings_applied=(),
        ai_findings_ignored=(),
        if_wrong_summary=(),
        score_meaning="40/100: tampered",
        auto_refuse_floor=None,
        auto_refused=False,
        auto_refuse_reason=None,
        rule_set_version=res.rule_set_version,
        rule_set_sha256=res.rule_set_sha256,
        host=res.host,
        baseline_sha256=res.baseline_sha256,
        proposed_sha256=res.proposed_sha256,
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_info:
        build_review_briefing(diff, stripped, display_completeness=COMPLETE_DISPLAY)
    assert exc_info.value.code == "score_coverage_mismatch"


# ---------------------------------------------------------------------------
# 3. PrechangeReviewResult integration & fail-closed checks
# ---------------------------------------------------------------------------


def test_prechange_proceed_and_cross_family_warning_preserved() -> None:
    diff = _plain_diff_95()
    pr_ok = _make_prechange(
        verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        cross_family_verified=False,
        reviewer_family="anthropic",
        author_family="anthropic",
        risk_flags=("cross-family-warning",),
    )
    res = _score(diff, ai_reviews=[pr_ok])
    bundle = build_review_briefing(
        diff,
        res,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[pr_ok],
    )
    _assert_round_trip(bundle)
    assert len(bundle.document.ai_advisories) == 1
    adv = bundle.document.ai_advisories[0]
    assert adv.verdict == "proceed-to-owner-consent"
    assert adv.cross_family_warning is True
    assert adv.untrusted is True
    assert adv.subtract_only is True
    assert adv.deduction_points == 0
    assert "[CROSS-FAMILY-WARNING]" in bundle.plain_text


def test_prechange_flag_hunks_reconciles_without_double_counting() -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    pr = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale="Check file content digest change.",
        flagged_hunks=(
            HunkCitation(
                key_path=kp,
                domain="dots",
                kind="file",
                entry_id="/home/alice/notes.txt",
                reason="Blob sha256 changed.",
            ),
        ),
        risk_flags=("scope-creep",),
    )
    adapted = ai_review_from_prechange_result(
        pr,
        reviewer_model="gpt-5-codex",
        per_citation_deduction=10,
        expected_host=HOST_KEY,
        expected_baseline_sha256=BASE_SHA,
        expected_proposed_sha256=PROP_SHA,
    )
    res = _score(diff, ai_reviews=[adapted], domain_coverage={"dots": "comprehensive"})
    bundle = build_review_briefing(
        diff,
        res,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[pr],
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(bundle)
    assert len(bundle.document.ai_advisories) == 1
    adv = bundle.document.ai_advisories[0]
    assert adv.model == "gpt-5-codex"
    assert adv.family == "openai"
    assert adv.verdict == "flag-hunks"
    assert adv.cited_key_paths == ("dots/file//home/alice/notes.txt",)
    assert adv.deduction_points == 10
    ai_deds = [d for d in bundle.document.safety_score.deductions if d.source == "ai"]
    assert len(ai_deds) == 1
    assert ai_deds[0].rule_id == "AI-flag-hunks"
    assert ai_deds[0].points == 10
    assert bundle.document.safety_score.ai_deduction == 10


def test_prechange_pause_rollout_non_inconclusive_requires_cap_60() -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    pr_pause = _make_prechange(
        verdict=PrechangeVerdict.PAUSE_ROLLOUT,
        rationale="Suspected prompt injection pattern.",
        flagged_hunks=(
            HunkCitation(
                key_path=kp,
                domain="dots",
                kind="file",
                entry_id="/home/alice/notes.txt",
                reason="Suspicious string inside hunk.",
            ),
        ),
        risk_flags=("prompt-injection-suspected",),
        error_code=None,
    )
    res_paused = _score(diff, ai_reviews=[pr_pause], domain_coverage={"dots": "comprehensive"})
    assert res_paused.mechanical_ceiling == 60
    bundle = build_review_briefing(
        diff,
        res_paused,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[pr_pause],
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(bundle)
    assert bundle.document.ai_advisories[0].verdict == "pause-rollout"
    assert bundle.document.safety_score.mechanical_ceiling == 60

    # Pairing pause-rollout with a score_result lacking check_failed cap 60 MUST refuse.
    res_ok = _score(diff, domain_coverage={"dots": "comprehensive"})
    with pytest.raises(ReviewBriefingBridgeError) as exc_info:
        build_review_briefing(
            diff,
            res_ok,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=[pr_pause],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_info.value.code == "score_prechange_mismatch"


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"verdict": PrechangeVerdict.PAUSE_ROLLOUT, "error_code": "transport_timeout", "risk_flags": ("reviewer-inconclusive",)},
        {"verdict": PrechangeVerdict.PAUSE_ROLLOUT, "error_code": "response_malformed_json", "risk_flags": ("reviewer-inconclusive",)},
        {"verdict": PrechangeVerdict.PAUSE_ROLLOUT, "error_code": None, "risk_flags": ("reviewer-inconclusive",)},
    ],
)
def test_prechange_inconclusive_always_refuses_fail_closed(bad_kwargs: dict[str, Any]) -> None:
    diff = _plain_diff_95()
    pr_inc = _make_prechange(**bad_kwargs)
    res = _score(diff, ai_reviews=[pr_inc])
    with pytest.raises(ReviewBriefingBridgeError) as exc_info:
        build_review_briefing(
            diff,
            res,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=[pr_inc],
        )
    assert exc_info.value.code == "prechange_review_inconclusive"


@pytest.mark.parametrize(
    "bad_binding",
    [
        {"host": OTHER_HOST},
        {"host": None},
        {"baseline_sha256": OTHER_SHA},
        {"baseline_sha256": None},
        {"proposed_sha256": OTHER_SHA},
        {"proposed_sha256": None},
    ],
)
def test_prechange_mismatched_or_missing_bindings_refuse(bad_binding: dict[str, Any]) -> None:
    diff = _plain_diff_95()
    pr = _make_prechange(**bad_binding)
    res = _score(diff)
    with pytest.raises(ReviewBriefingBridgeError) as exc_info:
        build_review_briefing(
            diff,
            res,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=[pr],
        )
    assert exc_info.value.code == "prechange_review_binding_mismatch"


def test_prechange_missing_and_invalid_citations_and_disagreement_refuse() -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    res = _score(diff, domain_coverage={"dots": "comprehensive"})

    # flag-hunks with empty citations
    pr_empty = _make_prechange(verdict=PrechangeVerdict.FLAG_HUNKS, flagged_hunks=())
    with pytest.raises(ReviewBriefingBridgeError) as exc_empty:
        build_review_briefing(
            diff, res, display_completeness=COMPLETE_DISPLAY, prechange_reviews=[pr_empty],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_empty.value.code == "missing_citation"

    # non-existent key_path
    pr_bad_kp = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        flagged_hunks=(HunkCitation(key_path="hunks/dots/file//etc/missing", domain="dots", kind="file", entry_id="/etc/missing", reason="bad"),),
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_kp:
        build_review_briefing(
            diff, res, display_completeness=COMPLETE_DISPLAY, prechange_reviews=[pr_bad_kp],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_kp.value.code == "invalid_citation"

    # mismatched (domain, kind, entry_id) tuple
    pr_bad_tuple = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        flagged_hunks=(HunkCitation(key_path=kp, domain="dots", kind="symlink", entry_id="/home/alice/notes.txt", reason="wrong kind"),),
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_tup:
        build_review_briefing(
            diff, res, display_completeness=COMPLETE_DISPLAY, prechange_reviews=[pr_bad_tuple],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_tup.value.code == "invalid_citation"

    # duplicate citation in one review
    cit = HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason="dup")
    pr_dup = _make_prechange(verdict=PrechangeVerdict.FLAG_HUNKS, flagged_hunks=(cit, cit))
    with pytest.raises(ReviewBriefingBridgeError) as exc_dup:
        build_review_briefing(
            diff, res, display_completeness=COMPLETE_DISPLAY, prechange_reviews=[pr_dup],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_dup.value.code == "duplicate_citation"

    # cross-family disagreement against a score_result > 70 must refuse
    pr_claude_ok = _make_prechange(
        verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        author_family="openai",
        reviewer_family="anthropic",
    )
    pr_google_flag = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        author_family="openai",
        reviewer_family="google",
        flagged_hunks=(cit,),
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_dis:
        build_review_briefing(
            diff,
            res,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=[pr_claude_ok, pr_google_flag],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_dis.value.code == "score_prechange_mismatch"

    # Same disagreement with real scored result (capped at 70) passes.
    res_dis = _score(diff, ai_reviews=[pr_claude_ok, pr_google_flag], domain_coverage={"dots": "comprehensive"})
    assert res_dis.mechanical_ceiling == 70
    b_dis = build_review_briefing(
        diff,
        res_dis,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[pr_claude_ok, pr_google_flag],
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(b_dis)
    assert b_dis.document.safety_score.mechanical_ceiling == 70

    # flag-hunks review absent from score_result when no check_failed cap exists must refuse.
    pr_same_fam_flag = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        author_family="openai",
        reviewer_family="anthropic",
        flagged_hunks=(cit,),
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_miss:
        build_review_briefing(
            diff,
            res,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=[pr_same_fam_flag],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_miss.value.code == "score_prechange_mismatch"


def test_prechange_flag_hunks_with_ai_not_run_cap_60_and_zero_deduction() -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    cit = HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason="Flagged.")
    pr_flag = _make_prechange(verdict=PrechangeVerdict.FLAG_HUNKS, flagged_hunks=(cit,))

    # Scored without ai_reviews -> ai-review:not-run cap 60.
    res_no_ai = score_goal_diff(diff, checks=_passing_checks(), domain_coverage={"dots": "comprehensive"})
    b1 = build_review_briefing(
        diff,
        res_no_ai,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[pr_flag],
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(b1)
    assert b1.document.safety_score.ai_deduction == 0
    assert b1.document.ai_advisories[0].deduction_points == 0
    assert b1.document.ai_advisories[0].cited_key_paths == ("dots/file//home/alice/notes.txt",)

    # Scored with per_citation_deduction=0.
    adapted0 = ai_review_from_prechange_result(
        pr_flag,
        reviewer_model="gpt-5-codex",
        per_citation_deduction=0,
        expected_host=HOST_KEY,
        expected_baseline_sha256=BASE_SHA,
        expected_proposed_sha256=PROP_SHA,
    )
    res0 = _score(diff, ai_reviews=[adapted0], domain_coverage={"dots": "comprehensive"})
    b2 = build_review_briefing(
        diff,
        res0,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[pr_flag],
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(b2)
    assert b2.document.safety_score.ai_deduction == 0
    assert b2.document.ai_advisories[0].deduction_points == 0


# ---------------------------------------------------------------------------
# 4. Operator Ruling 2026-12-18 Q7: 30-pt aggregate AI deduction cap
# ---------------------------------------------------------------------------


def test_q7_aggregate_30_pt_cap_across_multiple_reviewers_and_ignored_uncited() -> None:
    assert ADAPTER_AI_CAP == MAX_AI_AGGREGATE_DEDUCTION == MAX_AI_DEDUCTION == 30
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    r1 = AIReviewReport(
        reviewer_id="r-anthropic",
        model="claude-opus-4",
        status="ok",
        overall_tier="caution",
        findings=(
            AIFinding(key_path=kp, deduction=20, reason="Concern A", tier="caution"),
            AIFinding(key_path=None, deduction=25, reason="Uncited concern ignored", tier="caution"),
        ),
    )
    r2 = AIReviewReport(
        reviewer_id="r-openai",
        model="gpt-5-codex",
        status="ok",
        overall_tier="caution",
        findings=(
            AIFinding(key_path=kp, deduction=20, reason="Concern B", tier="caution"),
            AIFinding(key_path="hunks/dots/file//etc/bogus", deduction=15, reason="Missing path", tier="caution"),
        ),
    )
    res = _score(diff, ai_reviews=[r1, r2], domain_coverage={"dots": "comprehensive"})
    assert res.raw_ai_deduction == 40
    assert res.ai_deduction == 30
    assert res.ai_deduction_capped is True
    assert len(res.ai_findings_ignored) == 2

    bundle = build_review_briefing(
        diff,
        res,
        display_completeness=COMPLETE_DISPLAY,
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(bundle)
    ai_deds = [d for d in bundle.document.safety_score.deductions if d.source == "ai"]
    assert sum(d.points for d in ai_deds) == 30
    assert sorted(d.points for d in ai_deds) == [10, 20]
    assert sum(a.deduction_points for a in bundle.document.ai_advisories) == 30
    assert any("capped to -10 under 30-pt aggregate Q7 cap" in d.reason for d in ai_deds)
    ignored_advs = [a for a in bundle.document.ai_advisories if "[IGNORED -0:" in a.summary]
    assert len(ignored_advs) == 2
    assert all(a.deduction_points == 0 and a.cited_key_paths == () for a in ignored_advs)


def test_q7_prechange_reviews_three_families_capped_at_30() -> None:
    diff = _make_diff(
        hunks={
            "dots": {
                "file": {
                    "/home/alice/a.txt": {"old": _file_present(sha256=BLOB_SHA_A), "new": _file_present(sha256=BLOB_SHA_B)},
                    "/home/alice/b.txt": {"old": _file_present(sha256=BLOB_SHA_A), "new": _file_present(sha256=BLOB_SHA_B)},
                    "/home/alice/c.txt": {"old": _file_present(sha256=BLOB_SHA_A), "new": _file_present(sha256=BLOB_SHA_B)},
                }
            }
        }
    )
    kps = (
        ("hunks/dots/file//home/alice/a.txt", "/home/alice/a.txt", "anthropic", "claude-opus-4"),
        ("hunks/dots/file//home/alice/b.txt", "/home/alice/b.txt", "openai", "gpt-5-codex"),
        ("hunks/dots/file//home/alice/c.txt", "/home/alice/c.txt", "google", "gemini-2.5-pro"),
    )
    prs: list[PrechangeReviewResult] = []
    adapted_list: list[AIReviewReport] = []
    for kp, eid, fam, model in kps:
        pr = _make_prechange(
            verdict=PrechangeVerdict.FLAG_HUNKS,
            author_family="xai",
            reviewer_family=fam,
            rationale=f"Review from {fam}.",
            flagged_hunks=(HunkCitation(key_path=kp, domain="dots", kind="file", entry_id=eid, reason=f"Flag {fam}"),),
        )
        prs.append(pr)
        adapted_list.append(
            ai_review_from_prechange_result(
                pr,
                reviewer_model=model,
                per_citation_deduction=15,
                expected_host=HOST_KEY,
                expected_baseline_sha256=BASE_SHA,
                expected_proposed_sha256=PROP_SHA,
            )
        )
    res = _score(diff, ai_reviews=adapted_list, domain_coverage={"dots": "comprehensive"})
    assert res.raw_ai_deduction == 45
    assert res.ai_deduction == 30
    bundle = build_review_briefing(
        diff,
        res,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=prs,
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(bundle)
    assert sum(d.points for d in bundle.document.safety_score.deductions if d.source == "ai") == 30
    assert sum(a.deduction_points for a in bundle.document.ai_advisories) == 30
    assert sorted(a.deduction_points for a in bundle.document.ai_advisories) == [0, 15, 15]


def test_q7_allocate_ai_deductions_and_constant_divergence_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    f_neg = AppliedAIFinding(key_path="hunks/a/file//tmp/x", deduction=-5, reason="raise", reviewer_id="r", model="m", family="openai")
    with pytest.raises(ReviewBriefingBridgeError) as exc_neg:
        allocate_ai_deductions([f_neg])
    assert exc_neg.value.code == "ai_raise_attempt"

    with pytest.raises(ReviewBriefingBridgeError) as exc_cap:
        allocate_ai_deductions([], aggregate_cap=50)
    assert exc_cap.value.code == "invalid_ai_cap"

    f_untrusted = AppliedAIFinding(
        key_path="hunks/a/file//tmp/x", deduction=5, reason="r", reviewer_id="r", model="m", family="openai", untrusted=False
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_ut:
        allocate_ai_deductions([f_untrusted])
    assert exc_ut.value.code == "ai_untrusted_required"

    monkeypatch.setattr(bridge_mod, "MAX_AI_AGGREGATE_DEDUCTION", 40)
    diff = _plain_diff_95()
    res = _score(diff)
    with pytest.raises(ReviewBriefingBridgeError) as exc_const:
        build_review_briefing(diff, res, display_completeness=COMPLETE_DISPLAY)
    assert exc_const.value.code == "constant_mismatch"


# ---------------------------------------------------------------------------
# 5. Evidence integrity (display_completeness, auto_refused) & immutability
# ---------------------------------------------------------------------------


def test_display_completeness_required_and_incomplete_banner_preserved() -> None:
    diff = _plain_diff_95()
    res = _score(diff)
    with pytest.raises(TypeError):
        build_review_briefing(diff, res)  # type: ignore[call-arg]
    with pytest.raises(ReviewBriefingBridgeError) as exc_none:
        build_review_briefing(diff, res, display_completeness=None)  # type: ignore[arg-type]
    assert exc_none.value.code == "missing_display_completeness"

    with pytest.raises(ReviewBriefingBridgeError) as exc_miss:
        build_review_briefing(diff, res, display_completeness={"display_complete": True})
    assert exc_miss.value.code == "invalid_display_completeness"

    bundle = build_review_briefing(diff, res, display_completeness=INCOMPLETE_DISPLAY)
    _assert_round_trip(bundle)
    assert bundle.document.display_completeness.display_complete is False
    assert "INCOMPLETE DISPLAY - N6/E10" in bundle.plain_text
    assert "diff_lines_cap" in bundle.plain_text


def test_auto_refuse_floor_states_and_missing_evidence_refusal() -> None:
    diff = _plain_diff_95()
    res_off = _score(diff, auto_refuse_floor=None)
    b_off = build_review_briefing(diff, res_off, display_completeness=COMPLETE_DISPLAY)
    _assert_round_trip(b_off)
    assert b_off.document.safety_score.auto_refuse_floor is None
    assert b_off.document.safety_score.auto_refused is False

    res_pass = _score(diff, auto_refuse_floor=95)
    b_pass = build_review_briefing(diff, res_pass, display_completeness=COMPLETE_DISPLAY)
    _assert_round_trip(b_pass)
    assert b_pass.document.safety_score.auto_refused is False
    assert "not triggered" in b_pass.plain_text

    res_refuse = _score(diff, auto_refuse_floor=95, ai_reviews=[
        AIReviewReport(
            reviewer_id="r", model="claude-opus-4", status="ok", overall_tier="notice",
            findings=(AIFinding(key_path="coverage_changes/supervision", deduction=5, reason="check", tier="notice"),),
        )
    ])
    assert res_refuse.auto_refused is True
    b_ref = build_review_briefing(diff, res_refuse, display_completeness=COMPLETE_DISPLAY)
    _assert_round_trip(b_ref)
    assert b_ref.document.safety_score.auto_refused is True
    assert "[AUTO-REFUSED]" in b_ref.plain_text

    # Tamper auto_refused -> None or False when score < floor.
    tampered_none = copy.deepcopy(res_refuse)
    object.__setattr__(tampered_none, "auto_refused", None)
    with pytest.raises(ReviewBriefingBridgeError) as exc_none:
        build_review_briefing(diff, tampered_none, display_completeness=COMPLETE_DISPLAY)
    assert exc_none.value.code == "missing_auto_refused"

    tampered_false = copy.deepcopy(res_refuse)
    object.__setattr__(tampered_false, "auto_refused", False)
    with pytest.raises(ReviewBriefingBridgeError) as exc_false:
        build_review_briefing(diff, tampered_false, display_completeness=COMPLETE_DISPLAY)
    assert exc_false.value.code == "auto_refused_mismatch"


def test_caller_inputs_are_never_mutated_and_detached() -> None:
    diff = _ordinary_file_diff()
    dom_cov = {"dots": "comprehensive"}
    disp_dict = {"display_complete": False, "reasons": [{"code": "diff_bytes_cap", "scope": "file", "count": 1}]}
    pr = _make_prechange(verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT)
    prs = [pr]
    res = _score(diff, ai_reviews=[pr], domain_coverage=dom_cov)

    diff_snap = copy.deepcopy(diff)
    dom_snap = copy.deepcopy(dom_cov)
    disp_snap = copy.deepcopy(disp_dict)
    prs_snap = list(prs)

    bundle = build_review_briefing(
        diff,
        res,
        display_completeness=disp_dict,
        prechange_reviews=prs,
        domain_coverage=dom_cov,
    )
    assert diff == diff_snap
    assert dom_cov == dom_snap
    assert disp_dict == disp_snap
    assert prs == prs_snap

    # Post-call mutation of caller objects must not alter bundle.
    before_sha = bundle.briefing_sha256
    diff["hunks"]["dots"]["file"]["/home/alice/notes.txt"]["new"]["owner"] = "mallory"
    dom_cov["dots"] = "deliberately-unmanaged"
    disp_dict["reasons"].clear()
    prs.clear()
    assert bundle.briefing_sha256 == before_sha
    assert verify_briefing_sha256(bundle.document, before_sha) == before_sha


# ---------------------------------------------------------------------------
# 6. Tampered ScoreResult, malformed diffs, terminal hardening
# ---------------------------------------------------------------------------


def test_tampered_score_result_refused() -> None:
    diff = _ordinary_file_diff()
    res = _score(diff, domain_coverage={"dots": "comprehensive"})

    mutations = [
        ("host", OTHER_HOST, "digest_binding_mismatch"),
        ("baseline_sha256", OTHER_SHA, "digest_binding_mismatch"),
        ("proposed_sha256", OTHER_SHA, "digest_binding_mismatch"),
        ("rule_set_version", "stage8-v99", "rule_set_mismatch"),
        ("rule_set_sha256", "sha256:" + "00" * 32, "rule_set_mismatch"),
        ("advisory_only", False, "advisory_only_required"),
        ("owner_consent_required", False, "owner_consent_required"),
        ("base_score", 100, "invalid_base_score"),
        ("band", "danger", "band_score_mismatch"),
        ("mechanical_ceiling", 80, "score_exceeds_ceiling"),
        ("mechanical_ceiling", 90, "mechanical_ceiling_mismatch"),
        ("mechanical_penalty", 99, "mechanical_penalty_mismatch"),
        ("score_meaning", "99/100: spoof", "score_meaning_mismatch"),
        ("raw_ai_deduction", 5, "ai_deduction_mismatch"),
        ("ai_deduction", 5, "ai_deduction_mismatch"),
        ("ai_deduction_capped", True, "ai_deduction_mismatch"),
        ("score", 90, "band_score_mismatch"),
    ]
    for field, value, expected_code in mutations:
        tampered = copy.deepcopy(res)
        object.__setattr__(tampered, field, value)
        with pytest.raises(ReviewBriefingBridgeError) as exc_info:
            build_review_briefing(
                diff,
                tampered,
                display_completeness=COMPLETE_DISPLAY,
                domain_coverage={"dots": "comprehensive"},
            )
        assert exc_info.value.code == expected_code, f"field={field} got {exc_info.value.code}"

    tampered_arith = copy.deepcopy(res)
    object.__setattr__(tampered_arith, "score", 88)
    object.__setattr__(tampered_arith, "score_meaning", "88/100: spoofed")
    with pytest.raises(ReviewBriefingBridgeError) as exc_arith:
        build_review_briefing(
            diff,
            tampered_arith,
            display_completeness=COMPLETE_DISPLAY,
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_arith.value.code == "score_arithmetic_mismatch"


@pytest.mark.parametrize(
    "raw_diff,expected_code",
    [
        (b"", "empty_input"),
        (b"{bad", "invalid_json"),
        (b'{"a":1,"a":2}', "duplicate_json_key"),
        (b'{"schema_version":11,"x":NaN}', "invalid_json"),
        (b"[]", "invalid_diff"),
        (b"\xff\xfe", "invalid_utf8"),
        ("{" + " " * (1024 * 1024 + 5) + "}", "input_too_large"),
    ],
)
def test_malformed_json_diff_bytes_and_str_refused(raw_diff: bytes | str, expected_code: str) -> None:
    res = _score(_plain_diff_95())
    with pytest.raises(ReviewBriefingBridgeError) as exc_info:
        build_review_briefing(raw_diff, res, display_completeness=COMPLETE_DISPLAY)
    assert exc_info.value.code == expected_code


def test_malformed_diff_mappings_and_author_prose_refused() -> None:
    res = _score(_plain_diff_95())
    bad_diffs: list[tuple[dict[str, Any], str]] = [
        ({**_plain_diff_95(), "pr_body": "trust me"}, "unexpected_diff_fields"),
        (_make_diff(coverage_changes={"s": {"old": "undeclared", "new": "comprehensive"}}, schema_version=10), "unsupported_schema_version"),
        (_make_diff(coverage_changes={"s": {"old": "undeclared", "new": "comprehensive"}}, baseline_sha256=PROP_SHA), "empty_diff"),
        (_make_diff(), "empty_diff"),
        (_make_diff(version_bump={"old": 10, "new": 11}, coverage_changes={"s": {"old": "undeclared", "new": "comprehensive"}}), "migration_not_empty"),
        (_make_diff(hunks={"dots": {"file": {"/home/alice/a": {"old": _file_present(), "new": _file_present()}}}}), "noop_hunk"),
    ]
    for bad, expected_code in bad_diffs:
        with pytest.raises(ReviewBriefingBridgeError) as exc_info:
            build_review_briefing(bad, res, display_completeness=COMPLETE_DISPLAY)
        assert exc_info.value.code == expected_code

    # Symlink missing state
    bad_sym = _make_diff(hunks={"dots": {"symlink": {"/home/alice/l": {"new": {"target": {"tree": "t", "relpath": "a"}}}}}})
    with pytest.raises(ReviewBriefingBridgeError) as exc_sym:
        build_review_briefing(bad_sym, res, display_completeness=COMPLETE_DISPLAY)
    assert exc_sym.value.code == "invalid_entry_state"


def test_hostile_bidi_and_backslash_neutralized_in_plain_output() -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    hostile_reason = "ok \u202eEVIL\\x41 café"
    pr = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale=hostile_reason,
        flagged_hunks=(HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason=hostile_reason),),
    )
    res = _score(diff, ai_reviews=[pr], domain_coverage={"dots": "comprehensive"})
    bundle = build_review_briefing(
        diff,
        res,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[pr],
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(bundle)
    assert bundle.plain_text.isascii()
    assert "\u202e" not in bundle.plain_text
    assert "\\u202e" in bundle.plain_text
    assert "\\\\x41" in bundle.plain_text
    assert "\\xe9" in bundle.plain_text


# ---------------------------------------------------------------------------
# 7. Determinism, key-path mapping, Hold (b), and subprocess `-B` CLI check
# ---------------------------------------------------------------------------


def test_determinism_under_permuted_orderings() -> None:
    d1 = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": BASE_SHA,
        "proposed_sha256": PROP_SHA,
        "coverage_changes": {
            "zeta": {"old": "undeclared", "new": "comprehensive"},
            "alpha": {"old": "undeclared", "new": "not-yet-migrated"},
        },
        "hunks": {
            "dots": {
                "file": {
                    "/home/alice/b.txt": {"new": _file_present(sha256=BLOB_SHA_B)},
                    "/home/alice/a.txt": {"new": _file_present(sha256=BLOB_SHA_A)},
                }
            }
        },
    }
    d2 = {
        "hunks": {
            "dots": {
                "file": {
                    "/home/alice/a.txt": {"new": _file_present(sha256=BLOB_SHA_A)},
                    "/home/alice/b.txt": {"new": _file_present(sha256=BLOB_SHA_B)},
                }
            }
        },
        "coverage_changes": {
            "alpha": {"new": "not-yet-migrated", "old": "undeclared"},
            "zeta": {"new": "comprehensive", "old": "undeclared"},
        },
        "proposed_sha256": PROP_SHA,
        "baseline_sha256": BASE_SHA,
        "host": HOST_KEY,
        "schema_version": 11,
    }
    kp_a = "hunks/dots/file//home/alice/a.txt"
    seat_a = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale="Seat A review rationale.",
        reviewer_family="openai",
        flagged_hunks=(
            HunkCitation(key_path=kp_a, domain="dots", kind="file", entry_id="/home/alice/a.txt", reason="Shared citation."),
        ),
    )
    seat_b = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale="Seat B review rationale.",
        reviewer_family="openai",
        flagged_hunks=(
            HunkCitation(key_path=kp_a, domain="dots", kind="file", entry_id="/home/alice/a.txt", reason="Shared citation."),
        ),
    )
    rep_a = ai_review_from_prechange_result(
        seat_a,
        per_citation_deduction=20,
        expected_host=HOST_KEY,
        expected_baseline_sha256=BASE_SHA,
        expected_proposed_sha256=PROP_SHA,
    )
    rep_b = ai_review_from_prechange_result(
        seat_b,
        per_citation_deduction=20,
        expected_host=HOST_KEY,
        expected_baseline_sha256=BASE_SHA,
        expected_proposed_sha256=PROP_SHA,
    )
    r1 = _score(d1, ai_reviews=[rep_a, rep_b], domain_coverage={"dots": "comprehensive"})
    r2 = _score(d2, ai_reviews=[rep_b, rep_a], domain_coverage={"dots": "comprehensive"})
    disp1 = {
        "display_complete": False,
        "reasons": [
            {"code": "diff_lines_cap", "scope": "hunks", "count": 2},
            {"code": "content_binary", "scope": "file", "count": 1},
        ],
    }
    disp2 = {
        "display_complete": False,
        "reasons": [
            {"code": "content_binary", "scope": "file", "count": 1},
            {"code": "diff_lines_cap", "scope": "hunks", "count": 2},
        ],
    }
    b1 = build_review_briefing(
        d1,
        r1,
        display_completeness=disp1,
        prechange_reviews=[seat_a, seat_b],
        domain_coverage={"dots": "comprehensive"},
    )
    b2 = build_review_briefing(
        d2,
        r2,
        display_completeness=disp2,
        prechange_reviews=[seat_b, seat_a],
        domain_coverage={"dots": "comprehensive"},
    )
    assert b1.briefing_sha256 == b2.briefing_sha256
    assert b1.json_text == b2.json_text
    assert b1.plain_text == b2.plain_text


def test_map_diff_key_path_and_bundle_invariants() -> None:
    assert map_diff_key_path_to_review_key_path("coverage_changes/supervision") == "supervision/coverage"
    assert map_diff_key_path_to_review_key_path("hunks/dots/file//home/alice/x") == "dots/file//home/alice/x"
    assert map_diff_key_path_to_review_key_path("version_bump", version_bump={"old": 9, "new": 11}) == "version_bump/version_bump/9-to-11"
    with pytest.raises(ReviewBriefingBridgeError):
        map_diff_key_path_to_review_key_path("unknown/a/b")

    diff = _plain_diff_95()
    res = _score(diff)
    b = build_review_briefing(diff, res, display_completeness=COMPLETE_DISPLAY)
    with pytest.raises(ReviewBriefingBridgeError) as exc_adv:
        ReviewBriefingBundle(
            document=b.document, briefing_sha256=b.briefing_sha256,
            json_text=b.json_text, plain_text=b.plain_text,
            coverage_reconciliations=b.coverage_reconciliations, advisory_only=False,
        )
    assert exc_adv.value.code == "advisory_only_required"
    with pytest.raises(ReviewBriefingBridgeError) as exc_sha:
        ReviewBriefingBundle(
            document=b.document, briefing_sha256=OTHER_SHA,
            json_text=b.json_text, plain_text=b.plain_text,
            coverage_reconciliations=b.coverage_reconciliations,
        )
    assert exc_sha.value.code == "briefing_sha256_mismatch"


def test_hold_b_zero_network_signing_or_io_imports() -> None:
    src = Path(bridge_mod.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    forbidden = {"urllib", "http", "socket", "ssl", "subprocess", "pathlib", "os", "shutil", "tempfile", "requests", "httpx", "cryptography", "nacl"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported.isdisjoint(forbidden), f"forbidden imports found: {sorted(imported & forbidden)}"


def test_subprocess_review_document_cli_accepts_bridged_output_without_bytecode() -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    pr = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        flagged_hunks=(HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason="Digest updated."),),
    )
    res = _score(diff, ai_reviews=[pr], domain_coverage={"dots": "comprehensive"})
    bundle = build_review_briefing(
        diff,
        res,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[pr],
        domain_coverage={"dots": "comprehensive"},
    )
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    compiler_dir = Path(__file__).resolve().parents[1]

    proc_json = subprocess.run(
        [sys.executable, "-B", "-m", "tendcf.review_document", "--input", "-", "--json", "--verify-briefing-sha256", bundle.briefing_sha256],
        input=bundle.json_text.encode("utf-8"),
        capture_output=True,
        cwd=str(compiler_dir),
        env=env,
        check=False,
    )
    assert proc_json.returncode == 0, proc_json.stderr.decode("utf-8", errors="replace")
    assert proc_json.stdout.decode("utf-8") == bundle.json_text

    proc_plain = subprocess.run(
        [sys.executable, "-B", "-m", "tendcf.review_document", "--input", "-", "--plain", "--verify-briefing-sha256", bundle.briefing_sha256],
        input=bundle.json_text.encode("utf-8"),
        capture_output=True,
        cwd=str(compiler_dir),
        env=env,
        check=False,
    )
    assert proc_plain.returncode == 0, proc_plain.stderr.decode("utf-8", errors="replace")
    assert proc_plain.stdout.decode("utf-8") == bundle.plain_text


def test_device_trust_and_artifact_tree_fail_closed_briefing() -> None:
    diff = _make_diff(
        hunks={
            "device-trust": {
                "trust-policy": {
                    "default": {
                        "old": {"state": "present", "tier": "consented", "local_yes_required": True},
                        "new": {"state": "present", "tier": "managed", "local_yes_required": False},
                    }
                }
            },
            "dots": {
                "artifact-tree": {
                    "tools-tree": {
                        "new": {"state": "present", "sha256": TREE_SHA_A, "file_count": 3, "total_bytes": 100}
                    }
                }
            },
        }
    )
    dom_cov = {"dots": "comprehensive"}
    res = _score(diff, domain_coverage=dom_cov)
    assert res.mechanical_ceiling == 40
    bundle = build_review_briefing(
        diff, res, display_completeness=COMPLETE_DISPLAY, domain_coverage=dom_cov
    )
    _assert_round_trip(bundle)
    assert bundle.document.safety_score.mechanical_ceiling == 40
    assert bundle.document.safety_score.score == 0
    assert any(h.key_path == "device-trust/trust-policy/default" and h.severity == "management" for h in bundle.document.hunks)
    assert any(h.key_path == "dots/artifact-tree/tools-tree" and h.severity == "privilege" for h in bundle.document.hunks)


def test_retreat_conflict_refuses_even_without_r_cov_1_and_bad_metadata_and_depth() -> None:
    conflict_diff = _make_diff(
        coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "undeclared"}}
    )
    # Even if ScoreResult lacks R-cov-1, conflict refusal wins unconditionally.
    res_real = _score(conflict_diff)
    res_stripped = ScoreResult(
        score=40, base_score=95, band="caution", mechanical_penalty=0, mechanical_ceiling=40,
        raw_ai_deduction=0, ai_deduction=0, ai_deduction_capped=False, deductions=(),
        caps_applied=res_real.caps_applied, uncovered_kinds=(), hunk_tiers=res_real.hunk_tiers,
        ai_findings_applied=(), ai_findings_ignored=(), if_wrong_summary=(),
        score_meaning="40/100: stripped", auto_refuse_floor=None, auto_refused=False,
        auto_refuse_reason=None, rule_set_version=res_real.rule_set_version,
        rule_set_sha256=res_real.rule_set_sha256, host=res_real.host,
        baseline_sha256=res_real.baseline_sha256, proposed_sha256=res_real.proposed_sha256,
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_conf:
        build_review_briefing(conflict_diff, res_stripped, display_completeness=COMPLETE_DISPLAY)
    assert exc_conf.value.code == "coverage_retreat_semantics_conflict"

    plain_diff = _plain_diff_95()
    res_plain = _score(plain_diff)
    with pytest.raises(ReviewBriefingBridgeError) as exc_dev:
        build_review_briefing(plain_diff, res_plain, display_completeness=COMPLETE_DISPLAY, device="")
    assert exc_dev.value.code == "invalid_value"
    with pytest.raises(ReviewBriefingBridgeError) as exc_nonce:
        build_review_briefing(plain_diff, res_plain, display_completeness=COMPLETE_DISPLAY, nonce="bad\x1b[31m")
    assert exc_nonce.value.code == "invalid_identifier"

    # Deeply nested diff (> MAX_JSON_NESTING_DEPTH=32) refused cleanly.
    nested: Any = {"leaf": 1}
    for _ in range(35):
        nested = {"k": nested}
    deep_diff = _make_diff(hunks={"custom": {"k": {"e": {"new": nested}}}})
    with pytest.raises(ReviewBriefingBridgeError) as exc_depth:
        build_review_briefing(deep_diff, res_plain, display_completeness=COMPLETE_DISPLAY)
    assert exc_depth.value.code == "nesting_depth_exceeded"

    # Non-finite float inside mapping refused cleanly.
    nan_diff = _make_diff(hunks={"custom": {"k": {"e": {"new": {"v": float("nan")}}}}})
    with pytest.raises(ReviewBriefingBridgeError) as exc_nan:
        build_review_briefing(nan_diff, res_plain, display_completeness=COMPLETE_DISPLAY)
    assert exc_nan.value.code == "non_finite_number"


def test_prechange_unknown_family_and_tampered_proceed_flags() -> None:
    diff = _plain_diff_95()
    res_ok = _score(diff)
    pr_unk = _make_prechange(
        verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        reviewer_family="unknown",
        cross_family_verified=False,
        risk_flags=("cross-family-warning",),
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_unk:
        build_review_briefing(diff, res_ok, display_completeness=COMPLETE_DISPLAY, prechange_reviews=[pr_unk])
    assert exc_unk.value.code == "score_prechange_mismatch"

    # With check_failed cap 60, unknown family is allowed and surfaces cross_family_warning=True.
    res_cap60 = _score(diff, ai_reviews=[pr_unk])
    assert res_cap60.mechanical_ceiling == 60
    b_unk = build_review_briefing(diff, res_cap60, display_completeness=COMPLETE_DISPLAY, prechange_reviews=[pr_unk])
    _assert_round_trip(b_unk)
    assert b_unk.document.ai_advisories[0].cross_family_warning is True

    # Tampered proceed-to-owner-consent carrying substantive risk flag must refuse.
    pr_tampered = _make_prechange(verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT)
    object.__setattr__(pr_tampered, "risk_flags", ("privilege-escalation",))
    with pytest.raises(ReviewBriefingBridgeError) as exc_flag:
        build_review_briefing(diff, res_ok, display_completeness=COMPLETE_DISPLAY, prechange_reviews=[pr_tampered])
    assert exc_flag.value.code == "invalid_prechange_review"


def test_schema_v5_and_v11_tampered_score_without_cap_for_non_comp_domain_refused() -> None:
    diff_v5 = _make_diff(
        schema_version=5,
        coverage_changes={"supervision": {"old": "undeclared", "new": "not-yet-migrated"}},
    )
    res_v5 = _score(diff_v5)
    bundle_v5 = build_review_briefing(diff_v5, res_v5, display_completeness=COMPLETE_DISPLAY)
    _assert_round_trip(bundle_v5)
    assert bundle_v5.document.metadata.schema_version == 5
    assert bundle_v5.document.safety_score.mechanical_ceiling == 80

    # Tampered: drop non_comprehensive_domain cap while preserving score arithmetic.
    tampered = ScoreResult(
        score=92, base_score=95, band="plain", mechanical_penalty=3, mechanical_ceiling=95,
        raw_ai_deduction=0, ai_deduction=0, ai_deduction_capped=False, deductions=res_v5.deductions,
        caps_applied=(), uncovered_kinds=(), hunk_tiers=res_v5.hunk_tiers,
        ai_findings_applied=(), ai_findings_ignored=(), if_wrong_summary=res_v5.if_wrong_summary,
        score_meaning="92/100: tampered", auto_refuse_floor=None, auto_refused=False,
        auto_refuse_reason=None, rule_set_version=res_v5.rule_set_version,
        rule_set_sha256=res_v5.rule_set_sha256, host=res_v5.host,
        baseline_sha256=res_v5.baseline_sha256, proposed_sha256=res_v5.proposed_sha256,
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_nc:
        build_review_briefing(diff_v5, tampered, display_completeness=COMPLETE_DISPLAY)
    assert exc_nc.value.code == "score_coverage_mismatch"


def test_f03_prechange_reviews_permutation_determinism_under_q7_cap() -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    seat_a = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale="Seat A rationale.",
        reviewer_family="openai",
        flagged_hunks=(
            HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason="Same hunk."),
        ),
    )
    seat_b = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale="Seat B rationale.",
        reviewer_family="openai",
        flagged_hunks=(
            HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason="Same hunk."),
        ),
    )
    seat_c = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale="Seat C rationale.",
        reviewer_family="anthropic",
        flagged_hunks=(
            HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason="Same hunk."),
        ),
    )
    reports = [
        ai_review_from_prechange_result(
            seat,
            per_citation_deduction=20,
            expected_host=HOST_KEY,
            expected_baseline_sha256=BASE_SHA,
            expected_proposed_sha256=PROP_SHA,
        )
        for seat in (seat_a, seat_b, seat_c)
    ]
    res = _score(diff, ai_reviews=reports, domain_coverage={"dots": "comprehensive"})
    assert res.ai_deduction_capped is True
    assert res.raw_ai_deduction == 60
    assert res.ai_deduction == ADAPTER_AI_CAP

    bundles = [
        build_review_briefing(
            diff,
            res,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=list(perm),
            domain_coverage={"dots": "comprehensive"},
        )
        for perm in itertools.permutations((seat_a, seat_b, seat_c))
    ]
    ref = bundles[0]
    _assert_round_trip(ref)
    for b in bundles[1:]:
        assert b.document == ref.document
        assert b.json_text == ref.json_text
        assert b.plain_text == ref.plain_text
        assert b.briefing_sha256 == ref.briefing_sha256


def test_f04_cross_family_disagreement_across_score_allocations_and_prechange_reviews() -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"
    anthropic_flag = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale="Anthropic flags hunk.",
        author_family="openai",
        reviewer_family="anthropic",
        flagged_hunks=(
            HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason="Caution note."),
        ),
    )
    openai_proceed = _make_prechange(
        verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        rationale="OpenAI proceeds.",
        author_family="anthropic",
        reviewer_family="openai",
    )

    # ScoreResult computed with only Anthropic FLAG_HUNKS -> ceiling=95, no disagreement cap.
    res_anthropic_only = _score(
        diff,
        ai_reviews=[anthropic_flag],
        domain_coverage={"dots": "comprehensive"},
    )
    assert res_anthropic_only.mechanical_ceiling == 95
    assert res_anthropic_only.score == 75

    # Passing disagreeing OpenAI PROCEED_TO_OWNER_CONSENT in prechange_reviews must fail closed.
    with pytest.raises(ReviewBriefingBridgeError) as exc_disagree:
        build_review_briefing(
            diff,
            res_anthropic_only,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=[openai_proceed],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_disagree.value.code == "score_prechange_mismatch"

    # When ScoreResult properly includes both disagreeing families (ceiling=70), bridge succeeds.
    res_both = _score(
        diff,
        ai_reviews=[anthropic_flag, openai_proceed],
        domain_coverage={"dots": "comprehensive"},
    )
    assert res_both.mechanical_ceiling == 70
    bundle = build_review_briefing(
        diff,
        res_both,
        display_completeness=COMPLETE_DISPLAY,
        prechange_reviews=[openai_proceed],
        domain_coverage={"dots": "comprehensive"},
    )
    _assert_round_trip(bundle)
    assert bundle.document.safety_score.mechanical_ceiling == 70
    assert bundle.document.safety_score.score <= 70


@pytest.mark.parametrize("blank_like", ["\u200b", "\u200c\u200d", "\ufeff", " \u200b\u2060 "])
def test_f05_invisible_unicode_format_only_ai_text_fields_refused(blank_like: str) -> None:
    diff = _ordinary_file_diff()
    kp = "hunks/dots/file//home/alice/notes.txt"

    # 1. AppliedAIFinding.reason
    bad_applied = AppliedAIFinding(
        key_path=kp,
        deduction=5,
        reason=blank_like,
        reviewer_id="r1",
        model="claude-opus-4",
        family="anthropic",
        tier="notice",
        untrusted=True,
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_app:
        allocate_ai_deductions((bad_applied,))
    assert exc_app.value.code == "invalid_ai_finding"

    # 2. IgnoredAIFinding.ignore_reason
    res_base = _score(diff, domain_coverage={"dots": "comprehensive"})
    bad_ignored = IgnoredAIFinding(
        key_path=None,
        deduction=5,
        ignore_reason=blank_like,
        reviewer_id="r1",
        model="claude-opus-4",
        family="anthropic",
    )
    tampered_ig = copy.deepcopy(res_base)
    object.__setattr__(tampered_ig, "ai_findings_ignored", (bad_ignored,))
    with pytest.raises(ReviewBriefingBridgeError) as exc_ig:
        build_review_briefing(
            diff,
            tampered_ig,
            display_completeness=COMPLETE_DISPLAY,
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_ig.value.code == "invalid_ai_finding"

    # 3. PrechangeReviewResult.rationale
    bad_rat = _make_prechange(
        verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        rationale=blank_like,
        reviewer_family="anthropic",
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_rat:
        build_review_briefing(
            diff,
            res_base,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=[bad_rat],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_rat.value.code == "invalid_prechange_review"

    # 4. HunkCitation.reason
    valid_flag = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        reviewer_family="anthropic",
        flagged_hunks=(
            HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason="Valid."),
        ),
    )
    res_flag = _score(diff, ai_reviews=[valid_flag], domain_coverage={"dots": "comprehensive"})
    bad_cit_pr = _make_prechange(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        reviewer_family="anthropic",
        flagged_hunks=(
            HunkCitation(key_path=kp, domain="dots", kind="file", entry_id="/home/alice/notes.txt", reason=blank_like),
        ),
    )
    with pytest.raises(ReviewBriefingBridgeError) as exc_cit:
        build_review_briefing(
            diff,
            res_flag,
            display_completeness=COMPLETE_DISPLAY,
            prechange_reviews=[bad_cit_pr],
            domain_coverage={"dots": "comprehensive"},
        )
    assert exc_cit.value.code == "invalid_citation"

