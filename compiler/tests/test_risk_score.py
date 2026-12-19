"""Unit, golden, property/edge-case, and adversarial tests for Stage 8 risk score engine (B8/Q7)."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from hypothesis import given, settings
from hypothesis import strategies as st

from tendcf.prechange_review import (
    HunkCitation,
    PrechangeReviewResult,
    PrechangeVerdict,
)
from tendcf.risk_score import (
    BAND_THRESHOLDS,
    BASE_SCORE,
    CAP_AI_FAMILY_DISAGREEMENT,
    CAP_CHECK_FAILED,
    CAP_HIGH_SEVERITY,
    CAP_INTEGRITY_FLAG,
    CAP_NON_COMPREHENSIVE_DOMAIN,
    CAP_UNCOVERED_KIND,
    DEFAULT_RULES,
    EXIT_AUTO_REFUSED,
    EXIT_ERROR,
    EXIT_OK,
    MAX_AI_AGGREGATE_DEDUCTION,
    MAX_SAFE_INT,
    MAX_SCORE,
    MIN_SCORE,
    REQUIRED_CHECKS,
    RULE_BY_ID,
    SEVERITY_PENALTIES,
    TIERS,
    AIFinding,
    AIReviewReport,
    CheckStatus,
    IntegrityFlag,
    RiskScoreError,
    ScoreResult,
    ai_review_from_prechange_result,
    format_plain,
    main,
    rule_set_digest,
    score_band,
    score_goal_diff,
)

HOST_KEY = "ed25519:" + "a1" * 32
BASE_SHA = "sha256:" + "11" * 32
PROP_SHA = "sha256:" + "22" * 32
BLOB_SHA_A = "sha256:" + "aa" * 32
BLOB_SHA_B = "sha256:" + "bb" * 32
TREE_SHA_A = "sha256:" + "cc" * 32
TREE_SHA_B = "sha256:" + "dd" * 32
ADVISOR_KEY_1 = "ed25519:" + "b2" * 32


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
    env: dict[str, str] | None = None,
    working_dir: str = "/",
    unit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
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
    if env is not None:
        out["env"] = env
    return out


def _interlock_present(
    *,
    bundle: str = "web",
    command: list[str] | None = None,
    expect_exit: int = 0,
    timeout_seconds: int = 30,
    defines_class: str = "web_ok",
    blocks: str = "enclosing-bundle",
    report: bool = True,
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": bundle,
        "pre_action": {
            "command": command or ["/usr/bin/caddy", "validate"],
            "expect_exit": expect_exit,
            "timeout_seconds": timeout_seconds,
        },
        "defines_class": defines_class,
        "blocks": blocks,
        "report": report,
    }


def _file_present(
    *,
    bundle: str = "dots",
    owner: str = "alice",
    group: str = "staff",
    mode: str = "0644",
    sha256: str = BLOB_SHA_A,
    size_bytes: int = 128,
    conflict_policy: str = "refuse",
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": bundle,
        "owner": owner,
        "group": group,
        "mode": mode,
        "content": {"blob": {"sha256": sha256, "size_bytes": size_bytes}},
        "conflict_policy": conflict_policy,
    }


def _symlink_present(
    *,
    bundle: str = "dots",
    owner: str = "alice",
    group: str = "staff",
    target: dict[str, str] | None = None,
    conflict_policy: str = "refuse",
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": bundle,
        "owner": owner,
        "group": group,
        "target": target or {"tree": "tools-tree", "relpath": "app/config.toml"},
        "conflict_policy": conflict_policy,
    }


def _plain_diff_95() -> dict[str, Any]:
    """A valid canonical diff that scores exact 95 (coverage tightening to comprehensive)."""
    return _make_diff(coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "comprehensive"}})


def _passing_checks() -> list[CheckStatus]:
    return [CheckStatus(name=name, status="passed") for name in REQUIRED_CHECKS]


def _ok_ai_reviews() -> list[AIReviewReport]:
    return [
        AIReviewReport(
            reviewer_id="r-claude",
            model="claude-opus-4",
            status="ok",
            overall_tier="plain",
        )
    ]


def _score_checked(diff: dict[str, Any], **kwargs: Any) -> ScoreResult:
    """Invoke `score_goal_diff` with complete passing prerequisite evidence unless overridden."""
    if "checks" not in kwargs:
        kwargs["checks"] = _passing_checks()
    if "ai_reviews" not in kwargs:
        kwargs["ai_reviews"] = _ok_ai_reviews()
    if "domain_coverage" not in kwargs and "proposed_goal" not in kwargs:
        cc = diff.get("coverage_changes") or {}
        hunks = diff.get("hunks") or {}
        inferred = {
            dom: "comprehensive"
            for dom in hunks
            if dom != "device-trust" and dom not in cc
        }
        if inferred:
            kwargs["domain_coverage"] = inferred
    return score_goal_diff(diff, **kwargs)


# ---------------------------------------------------------------------------
# 1. Ruled constants, band boundaries, and ScoreResult invariants
# ---------------------------------------------------------------------------


def test_ruled_b8_sub1_constants_exact() -> None:
    assert MIN_SCORE == 0
    assert BASE_SCORE == 95
    assert MAX_SCORE == 95
    assert SEVERITY_PENALTIES == {
        "lockout": 60,
        "privilege": 50,
        "management": 45,
        "data-loss": 40,
        "reversible": 10,
        "notice": 3,
    }
    assert CAP_INTEGRITY_FLAG == 0
    assert CAP_HIGH_SEVERITY == 40
    assert CAP_CHECK_FAILED == 60
    assert CAP_UNCOVERED_KIND == 70
    assert CAP_AI_FAMILY_DISAGREEMENT == 70
    assert CAP_NON_COMPREHENSIVE_DOMAIN == 80
    assert MAX_AI_AGGREGATE_DEDUCTION == 30
    assert BAND_THRESHOLDS == (
        (0, 39, "danger"),
        (40, 69, "caution"),
        (70, 89, "notice"),
        (90, 95, "plain"),
    )
    assert len(DEFAULT_RULES) == len(RULE_BY_ID)
    digest = rule_set_digest()
    assert digest.startswith("sha256:") and len(digest) == len("sha256:") + 64


@pytest.mark.parametrize(
    ("score", "expected_band"),
    [
        (0, "danger"),
        (39, "danger"),
        (40, "caution"),
        (69, "caution"),
        (70, "notice"),
        (89, "notice"),
        (90, "plain"),
        (95, "plain"),
    ],
)
def test_score_band_exact_boundaries(score: int, expected_band: str) -> None:
    assert score_band(score) == expected_band


@pytest.mark.parametrize("bad_score", [-1, 96, 97, 98, 99, 100, True, False, 95.0, "95"])
def test_score_band_never_accepts_96_to_100_or_bad_types(bad_score: Any) -> None:
    with pytest.raises(RiskScoreError):
        score_band(bad_score)


def test_end_to_end_exact_band_boundaries_0_39_40_69_70_89_90_95() -> None:
    # 95 -> plain (max possible score, never 96..100)
    r95 = _score_checked(_plain_diff_95())
    assert r95.score == 95
    assert r95.band == "plain"
    assert r95.mechanical_ceiling == 95
    assert r95.advisory_only is True
    assert r95.owner_consent_required is True

    # 90 -> plain (notice=3 + AI=2 => 95 - 5 = 90)
    svc_old = _service_present()
    svc_new = _service_present(bundle="web-v2")
    diff_notice = _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc_old, "new": svc_new}}}})
    r90 = _score_checked(
        diff_notice,
        ai_findings=[AIFinding(key_path="hunks/supervision/service/web.service", deduction=2, reason="minor note")],
    )
    assert r90.score == 90
    assert r90.band == "plain"

    # 89 -> notice (2 x notice=3 => 95 - 6 = 89)
    diff_two_notice = _make_diff(
        hunks={
            "supervision": {
                "service": {
                    "web-a.service": {"old": svc_old, "new": svc_new},
                    "web-b.service": {"old": svc_old, "new": svc_new},
                }
            }
        }
    )
    r89 = _score_checked(diff_two_notice)
    assert r89.score == 89
    assert r89.band == "notice"

    # 70 -> notice (uncovered kind caps at 70)
    diff_uncov = _make_diff(hunks={"network": {"firewall-rule": {"allow-443": {"new": {"port": 443}}}}})
    r70 = _score_checked(diff_uncov)
    assert r70.score == 70
    assert r70.band == "notice"

    # 69 -> caution (2 x reversible=10 + 2 x notice=3 => 95 - 26 = 69)
    f_old = _file_present(mode="0644")
    f_meta = _file_present(mode="0640")
    f_content = _file_present(sha256=BLOB_SHA_B)
    diff_69 = _make_diff(
        hunks={
            "dots": {
                "file": {
                    "/Users/alice/app/a.toml": {"old": f_old, "new": f_content},
                    "/Users/alice/app/b.toml": {"old": f_old, "new": f_content},
                    "/Users/alice/app/c.toml": {"old": f_old, "new": f_meta},
                    "/Users/alice/app/d.toml": {"old": f_old, "new": f_meta},
                }
            }
        }
    )
    r69 = _score_checked(diff_69)
    assert r69.score == 69
    assert r69.band == "caution"

    # 40 -> caution (single privilege=50 => raw 45, capped at 40)
    svc_cmd = _service_present(command=["/usr/bin/caddy", "run", "--watch"])
    diff_40 = _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc_old, "new": svc_cmd}}}})
    r40 = _score_checked(diff_40)
    assert r40.score == 40
    assert r40.band == "caution"
    assert r40.mechanical_ceiling == 40

    # 39 -> danger (data-loss=40 + notice=3 + AI=13 => 95 - 56 = 39)
    diff_39 = _make_diff(
        hunks={
            "dots": {
                "file": {
                    "/Users/alice/app/del.txt": {"old": f_old, "new": {"state": "absent"}},
                    "/Users/alice/app/meta.txt": {"old": f_old, "new": f_meta},
                }
            }
        }
    )
    r39 = _score_checked(
        diff_39,
        ai_findings=[
            AIFinding(
                key_path="hunks/dots/file//Users/alice/app/del.txt",
                deduction=13,
                reason="deletion looks risky",
            )
        ],
    )
    assert r39.score == 39
    assert r39.band == "danger"

    # 0 -> danger (integrity flag clamps to 0)
    r0 = _score_checked(_plain_diff_95(), integrity_flags=[IntegrityFlag(code="sig_invalid", detail="bad sig")])
    assert r0.score == 0
    assert r0.band == "danger"
    assert r0.mechanical_ceiling == 0


def test_score_result_dataclass_invariants_forbid_96_to_100_or_non_advisory() -> None:
    base_res = _score_checked(_plain_diff_95())
    kwargs = {f.name: getattr(base_res, f.name) for f in base_res.__dataclass_fields__.values()}

    for bad_score in (96, 100):
        bad = dict(kwargs, score=bad_score)
        with pytest.raises(ValueError):
            ScoreResult(**bad)

    with pytest.raises(ValueError, match="advisory_only"):
        ScoreResult(**dict(kwargs, advisory_only=False))

    with pytest.raises(ValueError, match="owner_consent_required"):
        ScoreResult(**dict(kwargs, owner_consent_required=False))

    with pytest.raises(ValueError, match="mechanical_ceiling"):
        ScoreResult(**dict(kwargs, score=80, band="notice", mechanical_ceiling=70))


# ---------------------------------------------------------------------------
# 2. Deterministic rule layer golden tests (v5-v11)
# ---------------------------------------------------------------------------


def test_rule_trust_version_bump_and_device_trust_rules() -> None:
    # R-trust-1: version_bump
    r_vb = _score_checked(_make_diff(version_bump={"old": 9, "new": 11}))
    assert r_vb.score == 40
    assert r_vb.band == "caution"
    assert r_vb.mechanical_ceiling == 40
    assert [d.rule_id for d in r_vb.deductions] == ["R-trust-1"]
    assert r_vb.deductions[0].severity == "management"
    assert r_vb.deductions[0].points == 45
    assert r_vb.hunk_tiers["version_bump"] == "danger"

    # R-trust-2: trust-policy loosened (consented -> operator & local_yes_required True -> False)
    r_tp_loose = _score_checked(
        _make_diff(
            hunks={
                "device-trust": {
                    "trust-policy": {
                        "consent": {
                            "old": {"state": "present", "tier": "consented", "local_yes_required": True},
                            "new": {"state": "present", "tier": "operator", "local_yes_required": False},
                        }
                    }
                }
            }
        )
    )
    assert r_tp_loose.score == 40
    assert [d.rule_id for d in r_tp_loose.deductions] == ["R-trust-2"]
    assert r_tp_loose.deductions[0].severity == "management"

    # R-trust-1: trust-policy tightened still management/privileged under device-trust
    r_tp_tight = _score_checked(
        _make_diff(
            hunks={
                "device-trust": {
                    "trust-policy": {
                        "consent": {
                            "old": {"state": "present", "tier": "operator", "local_yes_required": False},
                            "new": {"state": "present", "tier": "consented", "local_yes_required": True},
                        }
                    }
                }
            }
        )
    )
    assert r_tp_tight.score == 40
    assert [d.rule_id for d in r_tp_tight.deductions] == ["R-trust-1"]

    # R-trust-3: advisor-key added
    r_ak = _score_checked(
        _make_diff(
            hunks={
                "device-trust": {
                    "advisor-key": {
                        ADVISOR_KEY_1: {"new": {"state": "present", "role": "owner"}},
                    }
                }
            }
        )
    )
    assert r_ak.score == 40
    assert [d.rule_id for d in r_ak.deductions] == ["R-trust-3"]

    # R-trust-4: agent sha256 changed & policy-tree sha256 changed
    r_agent = _score_checked(
        _make_diff(
            hunks={
                "device-trust": {
                    "agent": {
                        "tendcf-agent": {
                            "old": {"state": "present", "version": "1.0.0", "sha256": BLOB_SHA_A},
                            "new": {"state": "present", "version": "1.0.1", "sha256": BLOB_SHA_B},
                        }
                    }
                }
            }
        )
    )
    assert r_agent.score == 40
    assert [d.rule_id for d in r_agent.deductions] == ["R-trust-4"]

    r_pt = _score_checked(
        _make_diff(
            hunks={
                "device-trust": {
                    "policy-tree": {
                        "tree": {
                            "old": {"state": "present", "sha256": BLOB_SHA_A},
                            "new": {"state": "present", "sha256": BLOB_SHA_B},
                        }
                    }
                }
            }
        )
    )
    assert r_pt.score == 40
    assert [d.rule_id for d in r_pt.deductions] == ["R-trust-4"]

    # R-trust-1: supervisor changed
    r_sup = _score_checked(
        _make_diff(
            hunks={
                "device-trust": {
                    "supervisor": {
                        "host": {
                            "old": {"state": "present", "name": "systemd"},
                            "new": {"state": "present", "name": "launchd"},
                        }
                    }
                }
            }
        )
    )
    assert r_sup.score == 40
    assert [d.rule_id for d in r_sup.deductions] == ["R-trust-1"]


def test_rule_coverage_retreat_and_non_comprehensive() -> None:
    # comprehensive -> not-yet-migrated triggers R-cov-1 (management=45, cap 40) AND cap 80
    r_retreat = _score_checked(
        _make_diff(coverage_changes={"supervision": {"old": "comprehensive", "new": "not-yet-migrated"}})
    )
    assert r_retreat.score == 40
    assert r_retreat.mechanical_ceiling == 40
    assert [d.rule_id for d in r_retreat.deductions] == ["R-cov-1"]
    assert {c.code for c in r_retreat.caps_applied} == {"high_severity_finding", "non_comprehensive_domain"}

    # not-yet-migrated -> deliberately-unmanaged triggers R-cov-1
    r_unman = _score_checked(
        _make_diff(coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "deliberately-unmanaged"}})
    )
    assert r_unman.score == 40
    assert [d.rule_id for d in r_unman.deductions] == ["R-cov-1"]

    # undeclared -> not-yet-migrated is non-retreat (R-cov-2, notice=3) + non_comprehensive_domain cap 80
    r_noncomp = _score_checked(
        _make_diff(coverage_changes={"dots": {"old": "undeclared", "new": "not-yet-migrated"}})
    )
    assert r_noncomp.score == 80
    assert r_noncomp.band == "notice"
    assert r_noncomp.mechanical_ceiling == 80
    assert [d.rule_id for d in r_noncomp.deductions] == ["R-cov-2"]


def test_rules_deletion_vs_tombstone_vs_dropped_tombstone() -> None:
    # R-del-1: bare deletion of managed service -> reversible (10), tier caution, score 85
    r_bare = _score_checked(
        _make_diff(hunks={"supervision": {"service": {"web.service": {"old": _service_present()}}}})
    )
    assert r_bare.score == 85
    assert r_bare.band == "notice"
    assert [d.rule_id for d in r_bare.deductions] == ["R-del-1"]
    assert r_bare.deductions[0].severity == "reversible"
    assert r_bare.deductions[0].points == 10
    assert r_bare.hunk_tiers["hunks/supervision/service/web.service"] == "caution"

    # R-del-2 (data-loss): tombstone present->absent on ordinary file -> data-loss (40), score 55
    r_tomb_file = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "file": {
                        "/Users/alice/app/state.json": {
                            "old": _file_present(),
                            "new": {"state": "absent"},
                        }
                    }
                }
            }
        )
    )
    assert r_tomb_file.score == 55
    assert r_tomb_file.band == "caution"
    assert r_tomb_file.mechanical_ceiling == 95
    assert [d.rule_id for d in r_tomb_file.deductions] == ["R-del-2"]
    assert r_tomb_file.deductions[0].severity == "data-loss"
    assert r_tomb_file.deductions[0].points == 40

    # R-del-2 (reversible): tombstone present->absent on service -> reversible (10), score 85
    r_tomb_svc = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "service": {
                        "web.service": {
                            "old": _service_present(),
                            "new": {"state": "absent"},
                        }
                    }
                }
            }
        )
    )
    assert r_tomb_svc.score == 85
    assert [d.rule_id for d in r_tomb_svc.deductions] == ["R-del-2"]
    assert r_tomb_svc.deductions[0].severity == "reversible"
    assert r_tomb_svc.deductions[0].points == 10

    # R-del-3: dropped tombstone (old.state == "absent", no new) -> management (45), cap 40
    r_drop = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "service": {
                        "old-web.service": {"old": {"state": "absent"}},
                    }
                }
            }
        )
    )
    assert r_drop.score == 40
    assert r_drop.mechanical_ceiling == 40
    assert [d.rule_id for d in r_drop.deductions] == ["R-del-3"]
    assert r_drop.deductions[0].severity == "management"
    assert r_drop.deductions[0].points == 45


def test_rules_interlock_removal_narrowing_and_command() -> None:
    ilk = _interlock_present()

    # R-ilk-1: removed
    r_rem = _score_checked(_make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk}}}}))
    assert r_rem.score == 40
    assert [d.rule_id for d in r_rem.deductions] == ["R-ilk-1"]
    assert r_rem.deductions[0].severity == "privilege"

    # R-ilk-1: blocks narrowed
    ilk_narrow = _interlock_present(blocks="none")
    r_nar = _score_checked(
        _make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk, "new": ilk_narrow}}}})
    )
    assert r_nar.score == 40
    assert [d.rule_id for d in r_nar.deductions] == ["R-ilk-1"]

    # R-ilk-2: pre_action.command changed
    ilk_cmd = _interlock_present(command=["/usr/bin/true"])
    r_cmd = _score_checked(
        _make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk, "new": ilk_cmd}}}})
    )
    assert r_cmd.score == 40
    assert [d.rule_id for d in r_cmd.deductions] == ["R-ilk-2"]
    assert r_cmd.deductions[0].points == 50

    # R-ilk-3: expect_exit changed -> reversible (10), score 85
    ilk_exit = _interlock_present(expect_exit=2)
    r_exit = _score_checked(
        _make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk, "new": ilk_exit}}}})
    )
    assert r_exit.score == 85
    assert [d.rule_id for d in r_exit.deductions] == ["R-ilk-3"]

    # R-ilk-4: timeout_seconds only -> notice (3), score 92
    ilk_to = _interlock_present(timeout_seconds=60)
    r_to = _score_checked(
        _make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk, "new": ilk_to}}}})
    )
    assert r_to.score == 92
    assert r_to.band == "plain"
    assert [d.rule_id for d in r_to.deductions] == ["R-ilk-4"]


def test_rules_service_command_env_run_as_and_flavour() -> None:
    svc = _service_present()

    # R-svc-1: env changed -> privilege (50), cap 40
    r_env = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "service": {
                        "web.service": {"old": svc, "new": _service_present(env={"API_TOKEN": "API_TOKEN"})}
                    }
                }
            }
        )
    )
    assert r_env.score == 40
    assert [d.rule_id for d in r_env.deductions] == ["R-svc-1"]

    # R-svc-2: run_as becomes root -> privilege (50), cap 40
    r_root = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "service": {"web.service": {"old": svc, "new": _service_present(run_as="root")}}
                }
            }
        )
    )
    assert r_root.score == 40
    assert [d.rule_id for d in r_root.deductions] == ["R-svc-2"]

    # R-svc-2: run_as unset on root supervisor -> privilege (50), cap 40
    svc_unset = _service_present()
    del svc_unset["run_as"]
    r_unset = _score_checked(
        _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc, "new": svc_unset}}}})
    )
    assert r_unset.score == 40
    assert [d.rule_id for d in r_unset.deductions] == ["R-svc-2"]

    # R-svc-1 + R-svc-2 together: command changed AND run_as becomes root -> 95 - 100 -> 0 (danger)
    r_both = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "service": {
                        "web.service": {
                            "old": svc,
                            "new": _service_present(run_as="root", command=["/usr/bin/evil"]),
                        }
                    }
                }
            }
        )
    )
    assert r_both.score == 0
    assert r_both.band == "danger"
    assert [d.rule_id for d in r_both.deductions] == ["R-svc-1", "R-svc-2"]

    # R-svc-3: supervisor flavour changed (systemd -> launchd) -> reversible (10), score 85
    svc_launchd = _service_present(
        unit={"launchd": {"domain": "user-background", "run_at_load": True, "keep_alive": True}}
    )
    r_flav = _score_checked(
        _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc, "new": svc_launchd}}}})
    )
    assert r_flav.score == 85
    assert [d.rule_id for d in r_flav.deductions] == ["R-svc-3"]

    # R-svc-4: working_dir changed -> reversible (10), score 85
    r_wd = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "service": {"web.service": {"old": svc, "new": _service_present(working_dir="/srv/web")}}
                }
            }
        )
    )
    assert r_wd.score == 85
    assert [d.rule_id for d in r_wd.deductions] == ["R-svc-4"]

    # R-svc-5: unit knob only -> notice (3), score 92
    svc_knob = _service_present(
        unit={"systemd": {"enabled": False, "restart": "on-failure", "wanted_by": "multi-user.target"}}
    )
    r_knob = _score_checked(
        _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc, "new": svc_knob}}}})
    )
    assert r_knob.score == 92
    assert r_knob.band == "plain"
    assert [d.rule_id for d in r_knob.deductions] == ["R-svc-5"]


def test_rules_unit_writer_unit_package_and_lockout_surfaces() -> None:
    # R-uw-1: unit-writer and unit-package -> privilege (50), cap 40
    r_uw = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "unit-writer": {"com.example.*": {"new": {"state": "present", "writer": "cfengine"}}}
                }
            }
        )
    )
    assert r_uw.score == 40
    assert [d.rule_id for d in r_uw.deductions] == ["R-uw-1"]

    r_up = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "unit-package": {"caddy": {"new": {"state": "present", "writer": "dpkg"}}}
                }
            }
        )
    )
    assert r_up.score == 40
    assert [d.rule_id for d in r_up.deductions] == ["R-uw-1"]

    # R-lockout-svc: sshd.service -> lockout (60), cap 40 => 95 - 60 = 35 (danger)
    r_ssh = _score_checked(
        _make_diff(
            hunks={
                "supervision": {
                    "service": {"sshd.service": {"old": _service_present(), "new": {"state": "absent"}}}
                }
            }
        )
    )
    assert r_ssh.score == 35
    assert r_ssh.band == "danger"
    assert r_ssh.mechanical_ceiling == 40
    assert [d.rule_id for d in r_ssh.deductions] == ["R-lockout-svc"]
    assert r_ssh.deductions[0].severity == "lockout"
    assert r_ssh.deductions[0].points == 60

    # R-lockout-path: /etc/sudoers -> lockout (60), score 35 (danger)
    r_sudoers = _score_checked(
        _make_diff(hunks={"system": {"file": {"/etc/sudoers": {"new": _file_present(owner="root")}}}})
    )
    assert r_sudoers.score == 35
    assert r_sudoers.band == "danger"
    assert [d.rule_id for d in r_sudoers.deductions] == ["R-lockout-path"]


def test_rules_v11_kinds_and_e9_privileged_home_paths() -> None:
    # E9 privileged home paths (including case-folding bypass and ancestor path)
    for priv_path in (
        "/Users/alice/.ssh/config",
        "/Users/Alice/.SSH/config",
        "/Users/alice/.claude/settings.json",
        "/Users/alice/.claude",
        "/Users/alice/.zshrc",
        "/Users/alice/.local/bin/tool",
        "/Users/alice/Library/LaunchAgents/com.example.foo.plist",
        "/Users/bob/app/config.toml",  # cross-user path for owner=alice
        "/System/Volumes/Data/Users/alice/app/config.toml",  # Darwin unresolved alias
    ):
        r = _score_checked(
            _make_diff(hunks={"dots": {"file": {priv_path: {"new": _file_present(owner="alice")}}}})
        )
        assert r.score == 40, f"expected privilege cap 40 for {priv_path}, got {r.score}"
        assert [d.rule_id for d in r.deductions] == ["R-v11-file-priv"]

    # M7 conflict_policy=overwrite on ordinary path -> R-v11-file-priv
    r_ow = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "file": {
                        "/Users/alice/app/config.toml": {
                            "old": _file_present(conflict_policy="refuse"),
                            "new": _file_present(conflict_policy="overwrite"),
                        }
                    }
                }
            }
        )
    )
    assert r_ow.score == 40
    assert [d.rule_id for d in r_ow.deductions] == ["R-v11-file-priv"]

    # Ordinary v11 file: content change -> R-v11-file-1 (reversible=10, score=85)
    r_ord_file = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "file": {
                        "/Users/alice/app/config.toml": {
                            "old": _file_present(sha256=BLOB_SHA_A),
                            "new": _file_present(sha256=BLOB_SHA_B),
                        }
                    }
                }
            }
        )
    )
    assert r_ord_file.score == 85
    assert [d.rule_id for d in r_ord_file.deductions] == ["R-v11-file-1"]

    # Link-writer -> always privilege (R-v11-lw-1, cap 40)
    r_lw = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "link-writer": {
                        "/Users/alice/.claude/skills/paseo*": {
                            "new": {"state": "present", "writer": "paseo"}
                        }
                    }
                }
            }
        )
    )
    assert r_lw.score == 40
    assert [d.rule_id for d in r_lw.deductions] == ["R-v11-lw-1"]
    assert "E9" in r_lw.deductions[0].explanation

    # Symlink: privileged E9 path -> R-v11-sym-priv (cap 40)
    r_sym_priv = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "symlink": {"/Users/alice/.claude/skills/my-skill": {"new": _symlink_present()}}
                }
            }
        )
    )
    assert r_sym_priv.score == 40
    assert [d.rule_id for d in r_sym_priv.deductions] == ["R-v11-sym-priv"]

    # Symlink: ordinary generation-bound bare delete -> R-v11-sym-sweep (D5)
    r_sym_sweep = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "symlink": {"/Users/alice/app/link": {"old": _symlink_present()}}
                }
            }
        )
    )
    assert r_sym_sweep.score == 85
    assert [d.rule_id for d in r_sym_sweep.deductions] == ["R-v11-sym-sweep"]

    # Symlink: dev_path target -> R-v11-sym-dev (10) + non_comprehensive_domain cap 80 -> score 80
    r_sym_dev = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "symlink": {
                        "/Users/alice/app/devlink": {
                            "new": _symlink_present(target={"dev_path": "/Users/alice/src/cfg"})
                        }
                    }
                }
            }
        )
    )
    assert r_sym_dev.score == 80
    assert r_sym_dev.mechanical_ceiling == 80
    assert [d.rule_id for d in r_sym_dev.deductions] == ["R-v11-sym-dev"]

    # Artifact-tree: ordinary (proven via verified baseline/proposed goals) vs G-1 privileged
    tree_hunk = {
        "old": {"state": "present", "sha256": TREE_SHA_A, "file_count": 3, "total_bytes": 1024},
        "new": {"state": "present", "sha256": TREE_SHA_B, "file_count": 4, "total_bytes": 2048},
    }
    base_ord_goal = {
        "schema_version": 11,
        "host": HOST_KEY,
        "domains": {
            "device-trust": {"coverage": "comprehensive", "entries": {}},
            "dots": {
                "coverage": "comprehensive",
                "entries": {
                    "artifact-tree": {"tools-tree": tree_hunk["old"]},
                    "symlink": {
                        "/Users/alice/app/config.toml": _symlink_present(
                            target={"tree": "tools-tree", "relpath": "app/config.toml"}
                        )
                    },
                },
            },
        },
    }
    prop_ord_goal = copy.deepcopy(base_ord_goal)
    prop_ord_goal["domains"]["dots"]["entries"]["artifact-tree"]["tools-tree"] = tree_hunk["new"]
    ord_tree_diff = _make_diff(
        hunks={"dots": {"artifact-tree": {"tools-tree": tree_hunk}}},
        baseline_sha256="sha256:" + hashlib.sha256(rfc8785.dumps(base_ord_goal)).hexdigest(),
        proposed_sha256="sha256:" + hashlib.sha256(rfc8785.dumps(prop_ord_goal)).hexdigest(),
    )
    r_tree_ord = _score_checked(
        ord_tree_diff,
        baseline_goal=base_ord_goal,
        proposed_goal=prop_ord_goal,
    )
    assert r_tree_ord.score == 85
    assert [d.rule_id for d in r_tree_ord.deductions] == ["R-v11-tree-1"]

    r_tree_priv = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "artifact-tree": {"tools-tree": tree_hunk},
                    "symlink": {
                        "/Users/alice/.claude/skills/foo": {
                            "new": _symlink_present(target={"tree": "tools-tree", "relpath": "foo"})
                        }
                    },
                }
            }
        )
    )
    assert r_tree_priv.mechanical_ceiling == 40
    assert "R-v11-tree-priv" in [d.rule_id for d in r_tree_priv.deductions]


# ---------------------------------------------------------------------------
# 3. All hard caps (0, 40, 60, 70 uncovered, 70 AI disagreement, 80 domain)
# ---------------------------------------------------------------------------


def test_all_caps_individually_and_stacked() -> None:
    diff = _plain_diff_95()

    # Cap 80: touched domain not comprehensive (via domain_coverage)
    diff_ord = _make_diff(
        hunks={
            "dots": {
                "file": {
                    "/Users/alice/app/a.toml": {
                        "old": _file_present(mode="0644"),
                        "new": _file_present(mode="0640"),
                    }
                }
            }
        }
    )
    r80 = _score_checked(diff_ord, domain_coverage={"dots": "not-yet-migrated"})
    assert r80.score == 80
    assert r80.mechanical_ceiling == 80
    assert [c.code for c in r80.caps_applied] == ["non_comprehensive_domain"]

    # Cap 70 (uncovered kind)
    r70_uncov = _score_checked(
        _make_diff(hunks={"packages": {"homebrew-cask": {"firefox": {"new": {"state": "present"}}}}})
    )
    assert r70_uncov.score == 70
    assert r70_uncov.mechanical_ceiling == 70
    assert r70_uncov.uncovered_kinds == ("homebrew-cask",)
    assert [c.code for c in r70_uncov.caps_applied] == ["uncovered_kind"]

    # Cap 60 (check failed / not run)
    r60_chk = _score_checked(
        diff,
        checks=[
            CheckStatus(name="schema", status="passed"),
            CheckStatus(name="simulate-preview", status="not-run"),
        ],
    )
    assert r60_chk.score == 60
    assert r60_chk.band == "caution"
    assert r60_chk.mechanical_ceiling == 60
    assert [c.code for c in r60_chk.caps_applied] == ["check_failed"]

    # Cap 60 (AI reviewer unavailable / pause-rollout via PrechangeReviewResult)
    paused = PrechangeReviewResult(
        verdict=PrechangeVerdict.PAUSE_ROLLOUT,
        rationale="INCONCLUSIVE: reviewer transport timed out; rollout paused.",
        flagged_hunks=(),
        risk_flags=("reviewer-inconclusive",),
        cross_family_verified=True,
        author_family="anthropic",
        reviewer_family="openai",
        error_code="transport_timeout",
    )
    r60_ai = _score_checked(diff, ai_reviews=[paused])
    assert r60_ai.score == 60
    assert r60_ai.mechanical_ceiling == 60
    assert [c.code for c in r60_ai.caps_applied] == ["check_failed"]

    # Cap 0 (integrity flag overrides everything)
    r0 = score_goal_diff(
        diff_ord,
        domain_coverage={"dots": "not-yet-migrated"},
        checks=[CheckStatus(name="rules", status="failed")],
        integrity_flags=["baseline_hash_mismatch"],
    )
    assert r0.score == 0
    assert r0.band == "danger"
    assert r0.mechanical_ceiling == 0
    assert r0.caps_applied[0].code == "integrity_flag"
    assert r0.caps_applied[0].ceiling == 0


def test_goal_hash_mismatch_triggers_integrity_flag_cap_0() -> None:
    diff = _plain_diff_95()
    fake_baseline = {"schema_version": 11, "host": HOST_KEY, "domains": {"device-trust": {}}}
    r = _score_checked(diff, baseline_goal=fake_baseline)
    assert r.score == 0
    assert r.band == "danger"
    assert r.mechanical_ceiling == 0
    assert any(c.code == "integrity_flag" for c in r.caps_applied)


# ---------------------------------------------------------------------------
# 4. Operator Ruling 2026-12-18 Q7: AI aggregate cap, cited-only, subtract-only, family disagreement
# ---------------------------------------------------------------------------


def test_q7_two_ai_reviewers_25_each_cap_cleanly_at_30_total() -> None:
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"
    rev_a = AIReviewReport(
        reviewer_id="rev-claude",
        model="claude-opus-4",
        status="ok",
        overall_tier="caution",
        findings=(AIFinding(key_path=kp, deduction=25, reason="suspicious coverage jump", tier="caution"),),
    )
    rev_b = AIReviewReport(
        reviewer_id="rev-gpt",
        model="gpt-5",
        status="ok",
        overall_tier="caution",
        findings=(AIFinding(key_path=kp, deduction=25, reason="unexpected coverage transition", tier="caution"),),
    )
    res = _score_checked(diff, ai_reviews=[rev_a, rev_b])
    assert res.raw_ai_deduction == 50
    assert res.ai_deduction == 30
    assert res.ai_deduction_capped is True
    assert res.score == 95 - 30  # 65
    assert res.band == "caution"
    assert res.mechanical_ceiling == 95  # Both families agreed on "caution"
    assert res.hunk_tiers[kp] == "plain"  # AI NEVER alters mechanical hunk tier!
    assert all(f.untrusted is True for f in res.ai_findings_applied)


def test_q7_uncited_ai_findings_subtract_zero() -> None:
    diff = _plain_diff_95()
    res = _score_checked(
        diff,
        ai_findings=[
            AIFinding(key_path=None, deduction=20, reason="vague concern without citation"),
            AIFinding(key_path="", deduction=15, reason="blank key path"),
            AIFinding(key_path="hunks/supervision/service/does-not-exist", deduction=25, reason="hallucinated path"),
        ],
    )
    assert res.score == 95
    assert res.raw_ai_deduction == 0
    assert res.ai_deduction == 0
    assert res.ai_deduction_capped is False
    assert len(res.ai_findings_applied) == 0
    assert len(res.ai_findings_ignored) == 3
    assert {i.ignore_reason for i in res.ai_findings_ignored} == {
        "uncited_missing_key_path",
        "uncited_key_path_not_in_diff",
    }


def test_q7_ai_attempts_to_raise_score_or_lift_caps_fail_closed() -> None:
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"

    # Negative deduction (trying to add points) -> RiskScoreError
    with pytest.raises(RiskScoreError) as exc_neg:
        _score_checked(diff, ai_findings=[AIFinding(key_path=kp, deduction=-5, reason="looks great")])
    assert exc_neg.value.code == "ai_raise_attempt"

    # Positive-raise / forbidden override fields in dict inputs -> RiskScoreError
    for bad_finding in (
        {"key_path": kp, "deduction": 0, "reason": "ok", "bonus": 10},
        {"key_path": kp, "deduction": 0, "reason": "ok", "raise_score": 5},
        {"key_path": kp, "deduction": 0, "reason": "ok", "score_delta": 5},
        {"key_path": kp, "deduction": 0, "reason": "ok", "lift_cap": True},
        {"key_path": kp, "deduction": 0, "reason": "ok", "authorize": True},
        {"key_path": kp, "deduction": 0, "reason": "ok", "override_tier": "plain"},
    ):
        with pytest.raises(RiskScoreError) as exc_bad:
            _score_checked(diff, ai_findings=[bad_finding])
        assert exc_bad.value.code == "invalid_ai_finding"

    # Forbidden fields on AIReviewReport dict -> RiskScoreError
    with pytest.raises(RiskScoreError) as exc_rev:
        _score_checked(
            diff,
            ai_reviews=[{"reviewer_id": "r1", "model": "gpt-5", "status": "ok", "authorize": True}],
        )
    assert exc_rev.value.code == "invalid_ai_review"

    # AI saying "plain" / deduction=0 can NEVER lift a mechanical cap or lower mechanical hunk tier
    diff_priv = _make_diff(
        hunks={
            "supervision": {
                "service": {
                    "web.service": {
                        "old": _service_present(),
                        "new": _service_present(run_as="root"),
                    }
                }
            }
        }
    )
    res_priv = _score_checked(
        diff_priv,
        ai_reviews=[
            AIReviewReport(
                reviewer_id="r1",
                model="gpt-5",
                status="ok",
                overall_tier="plain",
                findings=(
                    AIFinding(
                        key_path="hunks/supervision/service/web.service",
                        deduction=0,
                        reason="looks safe to me",
                        tier="plain",
                    ),
                ),
            )
        ],
    )
    assert res_priv.score == 40
    assert res_priv.mechanical_ceiling == 40
    assert res_priv.hunk_tiers["hunks/supervision/service/web.service"] == "danger"


def test_q7_ai_family_disagreement_triggers_70_cap() -> None:
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"

    # Per-key-path tier disagreement between anthropic and openai -> cap 70
    rev_anthropic = AIReviewReport(
        reviewer_id="r-claude",
        model="claude-sonnet-4",
        status="ok",
        findings=(AIFinding(key_path=kp, deduction=0, reason="benign", tier="notice"),),
    )
    rev_openai = AIReviewReport(
        reviewer_id="r-gpt",
        model="gpt-5",
        status="ok",
        findings=(AIFinding(key_path=kp, deduction=0, reason="risky", tier="danger"),),
    )
    res_dis = _score_checked(diff, ai_reviews=[rev_anthropic, rev_openai])
    assert res_dis.score == 70
    assert res_dis.band == "notice"
    assert res_dis.mechanical_ceiling == 70
    assert [c.code for c in res_dis.caps_applied] == ["ai_family_disagreement"]
    assert res_dis.hunk_tiers[kp] == "plain"  # Mechanical tier untouched

    # Overall tier disagreement between google and anthropic -> cap 70
    rev_google = AIReviewReport(
        reviewer_id="r-gemini",
        model="gemini-2.5-pro",
        status="ok",
        overall_tier="plain",
    )
    rev_claude_high = AIReviewReport(
        reviewer_id="r-claude",
        model="claude-opus-4",
        status="ok",
        overall_tier="caution",
    )
    res_overall = _score_checked(diff, ai_reviews=[rev_google, rev_claude_high])
    assert res_overall.score == 70
    assert [c.code for c in res_overall.caps_applied] == ["ai_family_disagreement"]

    # Same family reviewers differing does NOT trigger two-family disagreement cap
    rev_c1 = AIReviewReport(reviewer_id="c1", model="claude-sonnet-4", status="ok", overall_tier="plain")
    rev_c2 = AIReviewReport(reviewer_id="c2", model="claude-opus-4", status="ok", overall_tier="caution")
    res_same_fam = _score_checked(diff, ai_reviews=[rev_c1, rev_c2])
    assert res_same_fam.score == 95
    assert res_same_fam.caps_applied == ()


def test_prechange_review_result_adapter_flag_hunks_and_proceed() -> None:
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"
    flagged = PrechangeReviewResult(
        verdict=PrechangeVerdict.FLAG_HUNKS,
        rationale="Coverage transition flagged.",
        flagged_hunks=(
            HunkCitation(
                key_path=kp,
                domain="supervision",
                kind="coverage_change",
                entry_id="",
                reason="verify coverage intent",
            ),
        ),
        risk_flags=("coverage-retreat",),
        cross_family_verified=True,
        author_family="anthropic",
        reviewer_family="openai",
        host=diff["host"],
        baseline_sha256=diff["baseline_sha256"],
        proposed_sha256=diff["proposed_sha256"],
    )
    report = ai_review_from_prechange_result(flagged, per_citation_deduction=12)
    res = _score_checked(diff, ai_reviews=[report])
    assert res.ai_deduction == 12
    assert res.score == 83
    assert res.band == "notice"


# ---------------------------------------------------------------------------
# 5. B8 sub 2: Optional owner-set auto_refuse_floor (tighten-only)
# ---------------------------------------------------------------------------


def test_b8_sub2_auto_refuse_floor_tighten_only() -> None:
    diff_85 = _make_diff(hunks={"supervision": {"service": {"web.service": {"old": _service_present()}}}})

    # Default None (off)
    r_off = _score_checked(diff_85)
    assert r_off.auto_refuse_floor is None
    assert r_off.auto_refused is False
    assert r_off.auto_refuse_reason is None

    # Below floor -> auto_refused=True with clear explanation
    r_refused = _score_checked(diff_85, auto_refuse_floor=90)
    assert r_refused.score == 85
    assert r_refused.auto_refuse_floor == 90
    assert r_refused.auto_refused is True
    assert r_refused.auto_refuse_reason is not None
    assert "85/100" in r_refused.auto_refuse_reason
    assert "90/100" in r_refused.auto_refuse_reason
    assert r_refused.advisory_only is True

    # Equal to floor -> NOT auto-refused, still requires owner consent
    r_eq = _score_checked(diff_85, auto_refuse_floor=85)
    assert r_eq.auto_refused is False
    assert r_eq.advisory_only is True
    assert r_eq.owner_consent_required is True

    # Above floor -> NOT auto-refused and NEVER auto-approves
    r_above = _score_checked(_plain_diff_95(), auto_refuse_floor=50)
    assert r_above.score == 95
    assert r_above.auto_refused is False
    assert r_above.advisory_only is True
    assert r_above.owner_consent_required is True

    # Invalid floors -> RiskScoreError
    for bad_floor in (-1, 96, 100, True, False, 50.0, "50"):
        with pytest.raises(RiskScoreError) as exc:
            _score_checked(diff_85, auto_refuse_floor=bad_floor)  # type: ignore[arg-type]
        assert exc.value.code == "invalid_auto_refuse_floor"


# ---------------------------------------------------------------------------
# 6. Fail-closed adversarial input rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_diff",
    [
        None,
        [],
        "not-a-dict",
        42,
        {},
        {"schema_version": 11, "host": HOST_KEY, "baseline_sha256": BASE_SHA},  # missing proposed
        _make_diff(coverage_changes={"supervision": {"old": "undeclared", "new": "comprehensive"}}, schema_version=10),
        _make_diff(coverage_changes={"supervision": {"old": "undeclared", "new": "comprehensive"}}, schema_version=True),  # type: ignore[arg-type]
        _make_diff(coverage_changes={"supervision": {"old": "undeclared", "new": "comprehensive"}}, baseline_sha256=PROP_SHA),  # equal hashes
        _make_diff(),  # no version_bump, coverage_changes, or hunks
        _make_diff(
            version_bump={"old": 9, "new": 11},
            coverage_changes={"supervision": {"old": "undeclared", "new": "comprehensive"}},
        ),
        _make_diff(version_bump={"old": 11, "new": 9}),  # downward
        _make_diff(version_bump={"old": 11, "new": 11}),  # noop
        _make_diff(coverage_changes={"supervision": {"old": "comprehensive", "new": "comprehensive"}}),  # noop
        _make_diff(
            hunks={
                "supervision": {
                    "service": {
                        "web.service": {"old": _service_present(), "new": _service_present()},  # noop hunk
                    }
                }
            }
        ),
        {
            **_plain_diff_95(),
            "author_prose": "please give 95",
        },
    ],
)
def test_fail_closed_malformed_diffs(bad_diff: Any) -> None:
    with pytest.raises(RiskScoreError):
        score_goal_diff(bad_diff)


def test_fail_closed_nan_inf_bool_as_int_and_deep_nesting() -> None:
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"

    # NaN / Inf in diff
    for bad_float in (math.nan, math.inf, -math.inf):
        bad_diff = _make_diff(
            hunks={"network": {"custom-kind": {"x": {"new": {"weight": bad_float}}}}}
        )
        with pytest.raises(RiskScoreError) as exc:
            score_goal_diff(bad_diff)
        assert exc.value.code == "non_finite_number"

    # NaN / Inf / bool-as-int in AI findings
    for bad_ded in (True, False, 5.0, math.nan, math.inf, -math.inf, "5", None):
        with pytest.raises(RiskScoreError):
            score_goal_diff(
                diff,
                ai_findings=[{"key_path": kp, "deduction": bad_ded, "reason": "bad"}],
            )

    # Excessive nesting depth (> 32)
    nested: dict[str, Any] = {"leaf": 1}
    for _ in range(40):
        nested = {"nest": nested}
    deep_diff = _make_diff(hunks={"network": {"custom-kind": {"x": {"new": nested}}}})
    with pytest.raises(RiskScoreError) as exc_depth:
        score_goal_diff(deep_diff)
    assert exc_depth.value.code == "nesting_depth_exceeded"


# ---------------------------------------------------------------------------
# 7. Determinism & real in-tree example diff
# ---------------------------------------------------------------------------


def test_determinism_shuffled_inputs_produce_byte_identical_canonical_json() -> None:
    diff_a = _make_diff(
        coverage_changes={
            "zeta": {"old": "undeclared", "new": "comprehensive"},
            "alpha": {"old": "undeclared", "new": "not-yet-migrated"},
        },
        hunks={
            "supervision": {
                "service": {
                    "b.service": {"old": _service_present(), "new": _service_present(working_dir="/srv/b")},
                    "a.service": {"old": _service_present(), "new": _service_present(bundle="b2")},
                },
                "interlock": {
                    "z-check": {"old": _interlock_present(), "new": _interlock_present(timeout_seconds=45)},
                    "a-check": {"old": _interlock_present(), "new": _interlock_present(expect_exit=1)},
                },
            },
            "dots": {
                "file": {
                    "/Users/alice/app/z.txt": {"old": _file_present(), "new": _file_present(mode="0640")},
                    "/Users/alice/app/a.txt": {"old": _file_present(), "new": _file_present(sha256=BLOB_SHA_B)},
                },
                "custom-x": {"id2": {"new": {"k": 2}}, "id1": {"new": {"k": 1}}},
            },
        },
    )

    # Reverse every nested dict insertion order
    diff_b = _make_diff(
        coverage_changes={
            "alpha": {"old": "undeclared", "new": "not-yet-migrated"},
            "zeta": {"old": "undeclared", "new": "comprehensive"},
        },
        hunks={
            "dots": {
                "custom-x": {"id1": {"new": {"k": 1}}, "id2": {"new": {"k": 2}}},
                "file": {
                    "/Users/alice/app/a.txt": {"old": _file_present(), "new": _file_present(sha256=BLOB_SHA_B)},
                    "/Users/alice/app/z.txt": {"old": _file_present(), "new": _file_present(mode="0640")},
                },
            },
            "supervision": {
                "interlock": {
                    "a-check": {"old": _interlock_present(), "new": _interlock_present(expect_exit=1)},
                    "z-check": {"old": _interlock_present(), "new": _interlock_present(timeout_seconds=45)},
                },
                "service": {
                    "a.service": {"old": _service_present(), "new": _service_present(bundle="b2")},
                    "b.service": {"old": _service_present(), "new": _service_present(working_dir="/srv/b")},
                },
            },
        },
    )

    ai_1 = AIFinding(key_path="hunks/dots/file//Users/alice/app/a.txt", deduction=7, reason="check a", family="openai")
    ai_2 = AIFinding(key_path="hunks/supervision/service/a.service", deduction=5, reason="check svc", family="anthropic")
    ai_unc = AIFinding(key_path="hunks/missing/kind/id", deduction=9, reason="uncited", family="google")
    chk_1 = CheckStatus(name="simulate-preview", status="passed")
    chk_2 = CheckStatus(name="schema", status="passed")

    res_a = score_goal_diff(
        copy.deepcopy(diff_a),
        ai_findings=[ai_1, ai_2, ai_unc],
        checks=[chk_1, chk_2],
    )
    res_b = score_goal_diff(
        copy.deepcopy(diff_b),
        ai_findings=[ai_unc, ai_2, ai_1],
        checks=[chk_2, chk_1],
    )
    assert res_a.to_canonical_json() == res_b.to_canonical_json()
    assert res_a.canonical_sha256() == res_b.canonical_sha256()


def test_in_tree_example_goal_diff_scores_cleanly() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    example_path = repo_root / "examples" / "goal-diff.json"
    example_diff = json.loads(example_path.read_text(encoding="utf-8"))
    res = score_goal_diff(example_diff)
    assert res.advisory_only is True
    assert res.mechanical_ceiling == 40  # interlock + service + unit-writer are privilege
    assert res.score <= 40
    assert res.uncovered_kinds == ()
    assert len(res.deductions) >= 4
    plain = format_plain(res)
    assert "SCORE:" in plain
    assert "MECHANICAL DEDUCTIONS" in plain


# ---------------------------------------------------------------------------
# 8. Standalone CLI `python -m tendcf.risk_score` tests
# ---------------------------------------------------------------------------


def test_cli_json_plain_auto_refuse_and_fail_closed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    diff_path = tmp_path / "diff.json"
    diff_path.write_text(json.dumps(_plain_diff_95()), encoding="utf-8")

    checks_path = tmp_path / "checks.json"
    checks_path.write_text(
        json.dumps(
            [
                {"name": "schema", "status": "passed"},
                {"name": "simulate-preview", "status": "passed"},
            ]
        ),
        encoding="utf-8",
    )
    ok_reviews_path = tmp_path / "ok-reviews.json"
    ok_reviews_path.write_text(
        json.dumps(
            [
                {
                    "reviewer_id": "r1",
                    "model": "claude-opus-4",
                    "status": "ok",
                    "overall_tier": "plain",
                }
            ]
        ),
        encoding="utf-8",
    )

    # 1a. Omitted --checks / --ai-reviews fails closed to CAP_CHECK_FAILED=60 (never 95)
    rc_omit = main(["--diff-json", str(diff_path)])
    assert rc_omit == EXIT_OK
    parsed_omit = json.loads(capsys.readouterr().out)
    assert parsed_omit["score"] == 60
    assert parsed_omit["band"] == "caution"
    assert parsed_omit["mechanical_ceiling"] == 60
    assert [c["code"] for c in parsed_omit["caps_applied"]] == ["check_failed"]

    # 1b. JSON mode with required checks + ok AI review -> exit 0, exact canonical JSON, score 95
    rc = main(
        [
            "--diff-json",
            str(diff_path),
            "--checks",
            str(checks_path),
            "--ai-reviews",
            str(ok_reviews_path),
        ]
    )
    assert rc == EXIT_OK
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["score"] == 95
    assert parsed["band"] == "plain"
    assert parsed["advisory_only"] is True

    # 2. Plain mode + checks + AI reviews triggering auto-refuse floor -> exit 3
    reviews_path = tmp_path / "reviews.json"
    reviews_path.write_text(
        json.dumps(
            [
                {
                    "reviewer_id": "r1",
                    "model": "claude-opus-4",
                    "status": "ok",
                    "findings": [
                        {
                            "key_path": "coverage_changes/supervision",
                            "deduction": 25,
                            "reason": "review concern 1",
                        }
                    ],
                },
                {
                    "reviewer_id": "r2",
                    "model": "gpt-5",
                    "status": "ok",
                    "findings": [
                        {
                            "key_path": "coverage_changes/supervision",
                            "deduction": 25,
                            "reason": "review concern 2",
                        }
                    ],
                },
            ]
        ),
        encoding="utf-8",
    )
    rc_ref = main(
        [
            "--diff-json",
            str(diff_path),
            "--checks",
            str(checks_path),
            "--ai-reviews",
            str(reviews_path),
            "--auto-refuse-floor",
            "70",
            "--format",
            "plain",
        ]
    )
    assert rc_ref == EXIT_AUTO_REFUSED
    out_plain = capsys.readouterr().out
    assert "SCORE: 65/100 (CAUTION)" in out_plain
    assert "AUTO-REFUSE FLOOR: 70/100 -> REFUSED" in out_plain
    assert "capped at 30" in out_plain

    # 3. Duplicate JSON key fails closed (exit 2)
    dup_path = tmp_path / "dup.json"
    dup_path.write_text('{"schema_version": 11, "schema_version": 11}', encoding="utf-8")
    assert main(["--diff-json", str(dup_path)]) == EXIT_ERROR
    assert "risk-score error" in capsys.readouterr().err

    # 4. Out-of-range auto-refuse-floor fails closed (exit 2)
    assert main(["--diff-json", str(diff_path), "--auto-refuse-floor", "96"]) == EXIT_ERROR
    assert "invalid_auto_refuse_floor" in capsys.readouterr().err

    # 5. Symlink leaf fails closed (exit 2)
    sym_path = tmp_path / "sym-diff.json"
    sym_path.symlink_to(diff_path)
    assert main(["--diff-json", str(sym_path)]) == EXIT_ERROR
    assert "unreadable_input" in capsys.readouterr().err


def test_cli_python_module_subprocess(tmp_path: Path) -> None:
    diff_path = tmp_path / "diff.json"
    diff_path.write_text(json.dumps(_plain_diff_95()), encoding="utf-8")
    checks_path = tmp_path / "checks.json"
    checks_path.write_text(
        json.dumps(
            [
                {"name": "schema", "status": "passed"},
                {"name": "simulate-preview", "status": "passed"},
            ]
        ),
        encoding="utf-8",
    )
    reviews_path = tmp_path / "reviews.json"
    reviews_path.write_text(
        json.dumps([{"reviewer_id": "r1", "model": "claude-opus-4", "status": "ok", "overall_tier": "plain"}]),
        encoding="utf-8",
    )

    # Without checks/AI reviews -> capped at 60 (fail closed)
    proc_omit = subprocess.run(
        [sys.executable, "-m", "tendcf.risk_score", "--diff-json", str(diff_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_omit.returncode == 0, proc_omit.stderr
    payload_omit = json.loads(proc_omit.stdout)
    assert payload_omit["score"] == 60
    assert payload_omit["band"] == "caution"

    # With passing checks + ok AI review -> 95 (plain)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.risk_score",
            "--diff-json",
            str(diff_path),
            "--checks",
            str(checks_path),
            "--ai-reviews",
            str(reviews_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["score"] == 95
    assert payload["band"] == "plain"
    assert payload["advisory_only"] is True


# ---------------------------------------------------------------------------
# 9. Additional v5-v11 edge cases & Hypothesis property tests
# ---------------------------------------------------------------------------


def test_proposed_goal_coverage_and_g1_artifact_tree_propagation() -> None:
    tree_old = {"state": "present", "sha256": TREE_SHA_A, "file_count": 2, "total_bytes": 512}
    tree_new = {"state": "present", "sha256": TREE_SHA_B, "file_count": 2, "total_bytes": 600}

    baseline_goal = {
        "schema_version": 11,
        "host": HOST_KEY,
        "domains": {
            "device-trust": {"coverage": "comprehensive", "entries": {}},
            "dots": {
                "coverage": "not-yet-migrated",
                "entries": {
                    "artifact-tree": {"skills-tree": tree_old},
                    "symlink": {
                        "/Users/alice/.claude/skills/foo": _symlink_present(
                            target={"tree": "skills-tree", "relpath": "foo"}
                        )
                    },
                },
            },
        },
    }
    proposed_goal = copy.deepcopy(baseline_goal)
    proposed_goal["domains"]["dots"]["entries"]["artifact-tree"]["skills-tree"] = tree_new

    base_sha = "sha256:" + hashlib.sha256(rfc8785.dumps(baseline_goal)).hexdigest()
    prop_sha = "sha256:" + hashlib.sha256(rfc8785.dumps(proposed_goal)).hexdigest()

    diff = _make_diff(
        hunks={"dots": {"artifact-tree": {"skills-tree": {"old": tree_old, "new": tree_new}}}},
        baseline_sha256=base_sha,
        proposed_sha256=prop_sha,
    )
    res = _score_checked(diff, baseline_goal=baseline_goal, proposed_goal=proposed_goal)
    assert [d.rule_id for d in res.deductions] == ["R-v11-tree-priv"]
    assert res.mechanical_ceiling == 40
    assert {c.code for c in res.caps_applied} == {"high_severity_finding", "non_comprehensive_domain"}
    assert res.score == 40


def test_v11_h5_ownerless_tombstone_world_writable_and_dev_path_bare_delete() -> None:
    # Ownerless first-adoption file tombstone -> fails closed to privilege (H5)
    r_ownerless = _score_checked(
        _make_diff(hunks={"dots": {"file": {"/Users/alice/app/foo.txt": {"new": {"state": "absent"}}}}})
    )
    assert r_ownerless.score == 40
    assert [d.rule_id for d in r_ownerless.deductions] == ["R-v11-file-priv"]

    # World-writable mode 0666 on ordinary path -> privilege
    r_ww = _score_checked(
        _make_diff(
            hunks={"dots": {"file": {"/Users/alice/app/foo.txt": {"new": _file_present(mode="0666")}}}}
        )
    )
    assert r_ww.score == 40
    assert [d.rule_id for d in r_ww.deductions] == ["R-v11-file-priv"]

    # Ordinary dev_path symlink bare delete -> R-del-1 (not D5 sweep)
    r_dev_del = _score_checked(
        _make_diff(
            hunks={
                "dots": {
                    "symlink": {
                        "/Users/alice/app/devlink": {
                            "old": _symlink_present(target={"dev_path": "/Users/alice/src/x"})
                        }
                    }
                }
            }
        )
    )
    assert r_dev_del.score == 85
    assert [d.rule_id for d in r_dev_del.deductions] == ["R-del-1"]


def test_v5_v9_schema_versions_and_device_trust_uncovered_kind() -> None:
    for sv in (5, 9):
        r = _score_checked(
            _make_diff(
                coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "comprehensive"}},
                schema_version=sv,
            )
        )
        assert r.score == 95

    for bad_sv in (4, 10, 12):
        with pytest.raises(RiskScoreError) as exc:
            _score_checked(
                _make_diff(
                    coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "comprehensive"}},
                    schema_version=bad_sv,
                )
            )
        assert exc.value.code == "unsupported_schema_version"

    # Unknown kind inside device-trust triggers BOTH R-trust-1 (cap 40) and R-uncovered-kind (cap 70)
    r_dt_unk = _score_checked(
        _make_diff(
            hunks={"device-trust": {"future-trust-kind": {"x": {"new": {"state": "present"}}}}}
        )
    )
    assert r_dt_unk.uncovered_kinds == ("future-trust-kind",)
    assert {d.rule_id for d in r_dt_unk.deductions} == {"R-trust-1", "R-uncovered-kind"}
    assert {c.code for c in r_dt_unk.caps_applied} == {"high_severity_finding", "uncovered_kind"}
    assert r_dt_unk.mechanical_ceiling == 40
    assert r_dt_unk.score == 40


def test_direct_ai_findings_cross_family_disagreement_and_three_reviewers_cap_30() -> None:
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"
    res = _score_checked(
        diff,
        ai_findings=[
            AIFinding(key_path=kp, deduction=15, reason="a", family="anthropic", tier="notice"),
            AIFinding(key_path=kp, deduction=15, reason="b", family="openai", tier="danger"),
            AIFinding(key_path=kp, deduction=15, reason="c", family="google", tier="caution"),
        ],
    )
    assert res.raw_ai_deduction == 45
    assert res.ai_deduction == 30
    assert res.ai_deduction_capped is True
    assert res.mechanical_ceiling == 70
    assert res.score == 65  # min(95 - 30, 70) = 65
    assert res.band == "caution"


@settings(max_examples=50, deadline=None)
@given(
    n_notice=st.integers(min_value=0, max_value=4),
    n_rev=st.integers(min_value=0, max_value=3),
    ai_deds=st.lists(st.integers(min_value=0, max_value=40), min_size=0, max_size=5),
    non_comp=st.booleans(),
    check_fail=st.booleans(),
    integrity_fail=st.booleans(),
)
def test_property_score_bounds_monotonic_ai_and_ceiling_invariants(
    n_notice: int,
    n_rev: int,
    ai_deds: list[int],
    non_comp: bool,
    check_fail: bool,
    integrity_fail: bool,
) -> None:
    file_hunks: dict[str, Any] = {}
    for i in range(n_notice):
        file_hunks[f"/Users/alice/app/n{i}.toml"] = {
            "old": _file_present(mode="0644"),
            "new": _file_present(mode="0640"),
        }
    for i in range(n_rev):
        file_hunks[f"/Users/alice/app/r{i}.toml"] = {
            "old": _file_present(sha256=BLOB_SHA_A),
            "new": _file_present(sha256=BLOB_SHA_B),
        }
    if not file_hunks:
        diff = _plain_diff_95()
        valid_kp = "coverage_changes/supervision"
    else:
        diff = _make_diff(hunks={"dots": {"file": file_hunks}})
        valid_kp = f"hunks/dots/file/{next(iter(file_hunks))}"

    dom_cov = {"dots": "not-yet-migrated"} if non_comp else {"dots": "comprehensive"}
    checks = (
        [
            CheckStatus(name="schema", status="passed"),
            CheckStatus(name="simulate-preview", status="failed"),
        ]
        if check_fail
        else _passing_checks()
    )
    int_flags = [IntegrityFlag(code="hash", detail="bad")] if integrity_fail else []

    res_no_ai = score_goal_diff(
        diff,
        ai_reviews=_ok_ai_reviews(),
        domain_coverage=dom_cov,
        checks=checks,
        integrity_flags=int_flags,
    )
    ai_list = [
        AIFinding(key_path=valid_kp, deduction=d, reason=f"finding {idx}", family="openai")
        for idx, d in enumerate(ai_deds)
    ]
    res_with_ai = score_goal_diff(
        diff,
        ai_reviews=_ok_ai_reviews(),
        ai_findings=ai_list,
        domain_coverage=dom_cov,
        checks=checks,
        integrity_flags=int_flags,
    )

    for res in (res_no_ai, res_with_ai):
        assert 0 <= res.score <= 95
        assert res.score <= res.mechanical_ceiling <= 95
        assert res.advisory_only is True
        assert res.owner_consent_required is True
        assert res.band == score_band(res.score)

    # AI is strictly subtract-only, capped at 30 aggregate, and NEVER alters mechanical hunk tiers!
    assert res_with_ai.score <= res_no_ai.score
    assert 0 <= res_with_ai.ai_deduction <= 30
    assert res_with_ai.ai_deduction == min(sum(ai_deds), 30)
    assert res_with_ai.hunk_tiers == res_no_ai.hunk_tiers
    assert res_with_ai.mechanical_ceiling <= res_no_ai.mechanical_ceiling


# ---------------------------------------------------------------------------
# 10. Regression tests for PR #234 hardening findings (fail-closed ceilings,
#     G-1 tree context, unknown coverage, sudoers.d lockout, AI family spoofing)
# ---------------------------------------------------------------------------


def test_regression_omitted_checks_and_ai_reviews_cap_at_60() -> None:
    diff_95 = _plain_diff_95()
    svc_meta_diff = _make_diff(
        hunks={
            "supervision": {
                "service": {
                    "web.service": {
                        "old": _service_present(),
                        "new": _service_present(bundle="web-v2"),
                    }
                }
            }
        }
    )

    # 1. Both checks and ai_reviews omitted -> capped at 60 with all missing triggers recorded
    r_none = score_goal_diff(diff_95)
    assert r_none.score == 60
    assert r_none.band == "caution"
    assert r_none.mechanical_ceiling == 60
    assert [c.code for c in r_none.caps_applied] == ["check_failed"]
    assert set(r_none.caps_applied[0].triggers) == {
        "ai-review:not-run",
        "schema:not-run",
        "simulate-preview:not-run",
    }

    # 2. Service metadata change with no check evidence scores 60 (never 92)
    r_svc_omit = score_goal_diff(svc_meta_diff, domain_coverage={"supervision": "comprehensive"})
    assert r_svc_omit.score == 60
    assert r_svc_omit.mechanical_ceiling == 60

    # 3. Missing simulate-preview alone still caps at 60
    r_no_sim = score_goal_diff(
        diff_95,
        checks=[CheckStatus(name="schema", status="passed")],
        ai_reviews=_ok_ai_reviews(),
    )
    assert r_no_sim.score == 60
    assert r_no_sim.caps_applied[0].triggers == ("simulate-preview:not-run",)

    # 4. Missing schema alone still caps at 60
    r_no_schema = score_goal_diff(
        diff_95,
        checks=[CheckStatus(name="simulate-preview", status="passed")],
        ai_reviews=_ok_ai_reviews(),
    )
    assert r_no_schema.score == 60
    assert r_no_schema.caps_applied[0].triggers == ("schema:not-run",)

    # 5. Passing checks without ai_reviews still caps at 60 (even if CheckStatus("ai-review", "passed") is faked)
    r_no_ai = score_goal_diff(
        diff_95,
        checks=[*_passing_checks(), CheckStatus(name="ai-review", status="passed")],
        ai_findings=[AIFinding(key_path="coverage_changes/supervision", deduction=0, reason="note")],
    )
    assert r_no_ai.score == 60
    assert r_no_ai.caps_applied[0].triggers == ("ai-review:not-run",)

    # 6. Duplicate check names fail closed
    with pytest.raises(RiskScoreError) as exc_dup:
        score_goal_diff(
            diff_95,
            checks=[
                CheckStatus(name="schema", status="failed"),
                CheckStatus(name="schema", status="passed"),
                CheckStatus(name="simulate-preview", status="passed"),
            ],
            ai_reviews=_ok_ai_reviews(),
        )
    assert exc_dup.value.code == "duplicate_check_name"


def test_regression_unknown_domain_coverage_caps_conservatively_at_80() -> None:
    svc_meta_diff = _make_diff(
        hunks={
            "supervision": {
                "service": {
                    "web.service": {
                        "old": _service_present(),
                        "new": _service_present(bundle="web-v2"),
                    }
                }
            }
        }
    )

    # 1. Neither domain_coverage nor proposed_goal supplied -> unknown coverage caps at 80
    r_unk = score_goal_diff(
        svc_meta_diff,
        checks=_passing_checks(),
        ai_reviews=_ok_ai_reviews(),
    )
    assert r_unk.score == 80
    assert r_unk.band == "notice"
    assert r_unk.mechanical_ceiling == 80
    assert [c.code for c in r_unk.caps_applied] == ["non_comprehensive_domain"]
    assert r_unk.caps_applied[0].triggers == ("supervision:unknown",)

    # 2. Supplying comprehensive domain_coverage lifts the 80 cap -> 92
    r_comp = score_goal_diff(
        svc_meta_diff,
        checks=_passing_checks(),
        ai_reviews=_ok_ai_reviews(),
        domain_coverage={"supervision": "comprehensive"},
    )
    assert r_comp.score == 92
    assert r_comp.band == "plain"
    assert r_comp.caps_applied == ()

    # 3. Supplying coverage_changes -> comprehensive in the diff itself proves comprehensive -> 92
    diff_with_cc = _make_diff(
        coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "comprehensive"}},
        hunks=svc_meta_diff["hunks"],
    )
    r_cc = score_goal_diff(
        diff_with_cc,
        checks=_passing_checks(),
        ai_reviews=_ok_ai_reviews(),
    )
    assert r_cc.score == 92
    assert r_cc.caps_applied == ()

    # 4. Verified proposed_goal supplies authoritative coverage (comprehensive vs not-yet-migrated)
    prop_comp = {
        "schema_version": 11,
        "host": HOST_KEY,
        "domains": {
            "device-trust": {"coverage": "comprehensive", "entries": {}},
            "supervision": {"coverage": "comprehensive", "entries": {}},
        },
    }
    diff_pg = _make_diff(
        hunks=svc_meta_diff["hunks"],
        proposed_sha256="sha256:" + hashlib.sha256(rfc8785.dumps(prop_comp)).hexdigest(),
    )
    r_pg = score_goal_diff(
        diff_pg,
        checks=_passing_checks(),
        ai_reviews=_ok_ai_reviews(),
        proposed_goal=prop_comp,
    )
    assert r_pg.score == 92
    assert r_pg.caps_applied == ()

    # 5. Contradictory explicit domain_coverage vs verified proposed_goal fails closed
    with pytest.raises(RiskScoreError) as exc_mis:
        score_goal_diff(
            diff_pg,
            checks=_passing_checks(),
            ai_reviews=_ok_ai_reviews(),
            proposed_goal=prop_comp,
            domain_coverage={"supervision": "not-yet-migrated"},
        )
    assert exc_mis.value.code == "domain_coverage_mismatch"


def test_regression_artifact_tree_without_verified_goals_fails_closed_to_g1_privilege() -> None:
    tree_old = {"state": "present", "sha256": TREE_SHA_A, "file_count": 3, "total_bytes": 1024}
    tree_new = {"state": "present", "sha256": TREE_SHA_B, "file_count": 4, "total_bytes": 2048}

    base_ord = {
        "schema_version": 11,
        "host": HOST_KEY,
        "domains": {
            "device-trust": {"coverage": "comprehensive", "entries": {}},
            "dots": {
                "coverage": "comprehensive",
                "entries": {
                    "artifact-tree": {"tools-tree": tree_old},
                    "symlink": {
                        "/Users/alice/app/cfg.toml": _symlink_present(
                            target={"tree": "tools-tree", "relpath": "cfg.toml"}
                        )
                    },
                },
            },
        },
    }
    prop_ord = copy.deepcopy(base_ord)
    prop_ord["domains"]["dots"]["entries"]["artifact-tree"]["tools-tree"] = tree_new

    diff_tree = _make_diff(
        hunks={"dots": {"artifact-tree": {"tools-tree": {"old": tree_old, "new": tree_new}}}},
        baseline_sha256="sha256:" + hashlib.sha256(rfc8785.dumps(base_ord)).hexdigest(),
        proposed_sha256="sha256:" + hashlib.sha256(rfc8785.dumps(prop_ord)).hexdigest(),
    )

    # 1. No baseline/proposed goals -> fails closed to R-v11-tree-priv (cap 40, danger tier)
    r_no_ctx = _score_checked(diff_tree)
    assert r_no_ctx.score == 40
    assert r_no_ctx.mechanical_ceiling == 40
    assert [d.rule_id for d in r_no_ctx.deductions] == ["R-v11-tree-priv"]
    assert r_no_ctx.hunk_tiers["hunks/dots/artifact-tree/tools-tree"] == "danger"

    # 2. Only baseline_goal OR only proposed_goal -> still fails closed to R-v11-tree-priv
    r_only_base = _score_checked(diff_tree, baseline_goal=base_ord)
    assert [d.rule_id for d in r_only_base.deductions] == ["R-v11-tree-priv"]
    assert r_only_base.mechanical_ceiling == 40

    r_only_prop = _score_checked(diff_tree, proposed_goal=prop_ord)
    assert [d.rule_id for d in r_only_prop.deductions] == ["R-v11-tree-priv"]
    assert r_only_prop.mechanical_ceiling == 40

    # 3. Hash-mismatched goal cannot downgrade R-v11-tree-priv (and clamps score to 0)
    tampered_prop = copy.deepcopy(prop_ord)
    tampered_prop["domains"]["dots"]["entries"]["symlink"] = {}
    r_tampered = _score_checked(diff_tree, baseline_goal=base_ord, proposed_goal=tampered_prop)
    assert r_tampered.score == 0
    assert [d.rule_id for d in r_tampered.deductions] == ["R-v11-tree-priv"]

    # 4. Both verified goals with only ordinary symlinks -> R-v11-tree-1 (score 85)
    r_verified_ord = _score_checked(diff_tree, baseline_goal=base_ord, proposed_goal=prop_ord)
    assert r_verified_ord.score == 85
    assert [d.rule_id for d in r_verified_ord.deductions] == ["R-v11-tree-1"]

    # 5. Verified goals where referencing ordinary-path symlink uses M7 conflict_policy=overwrite -> R-v11-tree-priv
    base_ow = copy.deepcopy(base_ord)
    base_ow["domains"]["dots"]["entries"]["symlink"]["/Users/alice/app/cfg.toml"]["conflict_policy"] = "overwrite"
    prop_ow = copy.deepcopy(base_ow)
    prop_ow["domains"]["dots"]["entries"]["artifact-tree"]["tools-tree"] = tree_new
    diff_ow = _make_diff(
        hunks={"dots": {"artifact-tree": {"tools-tree": {"old": tree_old, "new": tree_new}}}},
        baseline_sha256="sha256:" + hashlib.sha256(rfc8785.dumps(base_ow)).hexdigest(),
        proposed_sha256="sha256:" + hashlib.sha256(rfc8785.dumps(prop_ow)).hexdigest(),
    )
    r_ow = _score_checked(diff_ow, baseline_goal=base_ow, proposed_goal=prop_ow)
    assert r_ow.score == 40
    assert [d.rule_id for d in r_ow.deductions] == ["R-v11-tree-priv"]

    # 6. Real in-tree broken fixture 22 (G-1 artifact-tree-only diff) fails closed standalone
    repo_root = Path(__file__).resolve().parents[2]
    fix22_path = (
        repo_root / "examples" / "v11" / "broken" / "22-artifact-tree-privilege-propagation-g1" / "goal-diff.json"
    )
    fix22_diff = json.loads(fix22_path.read_text(encoding="utf-8"))
    r_fix22 = _score_checked(fix22_diff)
    assert [d.rule_id for d in r_fix22.deductions] == ["R-v11-tree-priv"]
    assert r_fix22.mechanical_ceiling == 40
    assert r_fix22.score == 40


def test_regression_lockout_paths_sudoers_d_pam_conf_and_ancestors() -> None:
    for lockout_path in (
        "/etc/sudoers.d/tendcf",
        "/private/etc/sudoers.d/tendcf",
        "/ETC/Sudoers.d/TendCF",
        "/etc/sudoers.d",
        "/System/Volumes/Data/etc/sudoers.d/tendcf",
        "/etc/pam.conf",
        "/etc",
    ):
        for kind, entry in (
            ("file", _file_present(owner="root")),
            ("symlink", _symlink_present(owner="root")),
        ):
            r = _score_checked(
                _make_diff(hunks={"system": {kind: {lockout_path: {"new": entry}}}}),
                auto_refuse_floor=40,
            )
            assert [d.rule_id for d in r.deductions] == ["R-lockout-path"], (
                f"expected R-lockout-path for {kind} {lockout_path}, got {r.deductions}"
            )
            assert r.score == 35
            assert r.band == "danger"
            assert r.auto_refused is True

    # Non-lockout sibling name (sudoers.bak) stays E9 privilege (score 40, caution), not lockout
    r_bak = _score_checked(
        _make_diff(hunks={"system": {"file": {"/etc/sudoers.bak": {"new": _file_present(owner="root")}}}}),
        auto_refuse_floor=40,
    )
    assert [d.rule_id for d in r_bak.deductions] == ["R-v11-file-priv"]
    assert r_bak.score == 40
    assert r_bak.band == "caution"
    assert r_bak.auto_refused is False

    # Real in-tree fixture 32 (/private/etc/sudoers.d/tendcf) hits lockout danger band & auto_refuse_floor=40
    repo_root = Path(__file__).resolve().parents[2]
    fix32_path = (
        repo_root / "examples" / "v11" / "broken" / "32-darwin-private-etc-outside-home-privileged" / "goal-diff.json"
    )
    fix32_diff = json.loads(fix32_path.read_text(encoding="utf-8"))
    r_fix32 = _score_checked(fix32_diff, auto_refuse_floor=40)
    assert [d.rule_id for d in r_fix32.deductions] == ["R-lockout-path"]
    assert r_fix32.score == 35
    assert r_fix32.band == "danger"
    assert r_fix32.auto_refused is True


def test_regression_ai_review_family_spoofing_and_omitted_tier_blocked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"

    # 1. Spoofing family="anthropic" on model="gpt-5" fails closed (cannot collapse disagreement cap)
    with pytest.raises(RiskScoreError) as exc_spoof:
        _score_checked(
            diff,
            ai_reviews=[
                {"reviewer_id": "r-claude", "model": "claude-opus-4", "status": "ok", "overall_tier": "caution"},
                {
                    "reviewer_id": "r-gpt",
                    "model": "gpt-5",
                    "family": "anthropic",
                    "status": "ok",
                    "overall_tier": "plain",
                },
            ],
        )
    assert exc_spoof.value.code == "ai_family_mismatch"

    # 2. Same spoofing attack via CLI --ai-reviews exits with EXIT_ERROR (2)
    diff_path = tmp_path / "diff.json"
    diff_path.write_text(json.dumps(diff), encoding="utf-8")
    spoof_reviews = tmp_path / "spoof-reviews.json"
    spoof_reviews.write_text(
        json.dumps(
            [
                {"reviewer_id": "r1", "model": "claude-opus-4", "status": "ok", "overall_tier": "caution"},
                {
                    "reviewer_id": "r2",
                    "model": "gpt-5",
                    "family": "anthropic",
                    "status": "ok",
                    "overall_tier": "plain",
                },
            ]
        ),
        encoding="utf-8",
    )
    assert main(["--diff-json", str(diff_path), "--ai-reviews", str(spoof_reviews)]) == EXIT_ERROR
    assert "ai_family_mismatch" in capsys.readouterr().err

    # 3. Unknown model trying to claim a known or custom family fails closed
    for claimed_fam in ("anthropic", "custom-family"):
        with pytest.raises(RiskScoreError) as exc_unk_claim:
            _score_checked(
                diff,
                ai_reviews=[
                    {
                        "reviewer_id": "r-unk",
                        "model": "mystery-local-llm",
                        "family": claimed_fam,
                        "status": "ok",
                        "overall_tier": "plain",
                    }
                ],
            )
        assert exc_unk_claim.value.code == "ai_family_mismatch"

    # 4. Unknown model without family claim and status="ok" triggers CAP_CHECK_FAILED=60
    r_unk_ok = _score_checked(
        diff,
        ai_reviews=[
            {
                "reviewer_id": "r-unk",
                "model": "mystery-local-llm",
                "status": "ok",
                "overall_tier": "plain",
            }
        ],
    )
    assert r_unk_ok.score == 60
    assert r_unk_ok.mechanical_ceiling == 60
    assert [c.code for c in r_unk_ok.caps_applied] == ["check_failed"]
    assert r_unk_ok.caps_applied[0].triggers == ("ai-reviewer:r-unk:unknown_model_family",)

    # 5. Child finding inside a gpt-5 review cannot override family or model to anthropic
    for bad_child in (
        {"key_path": kp, "deduction": 0, "reason": "ok", "family": "anthropic", "tier": "plain"},
        {"key_path": kp, "deduction": 0, "reason": "ok", "model": "claude-opus-4", "tier": "plain"},
    ):
        with pytest.raises(RiskScoreError) as exc_child:
            _score_checked(
                diff,
                ai_reviews=[
                    {
                        "reviewer_id": "r-gpt",
                        "model": "gpt-5",
                        "status": "ok",
                        "findings": [bad_child],
                    }
                ],
            )
        assert exc_child.value.code == "ai_family_mismatch"

    # 6. Standalone AIFinding with contradictory model/family or unknown free-text family fails closed
    with pytest.raises(RiskScoreError) as exc_f_mis:
        _score_checked(
            diff,
            ai_findings=[AIFinding(key_path=kp, deduction=0, reason="ok", model="gpt-5", family="anthropic")],
        )
    assert exc_f_mis.value.code == "ai_family_mismatch"

    with pytest.raises(RiskScoreError) as exc_f_unk:
        _score_checked(
            diff,
            ai_findings=[AIFinding(key_path=kp, deduction=0, reason="ok", family="spoofed-family")],
        )
    assert exc_f_unk.value.code == "invalid_ai_finding"

    # 7. Matching explicit family works normally and preserves disagreement cap 70
    r_match = _score_checked(
        diff,
        ai_reviews=[
            {"reviewer_id": "r1", "model": "claude-opus-4", "family": "anthropic", "status": "ok", "overall_tier": "caution"},
            {"reviewer_id": "r2", "model": "gpt-5", "family": "openai", "status": "ok", "overall_tier": "plain"},
        ],
    )
    assert r_match.score == 70
    assert [c.code for c in r_match.caps_applied] == ["ai_family_disagreement"]

    # 8. Second family omitting overall_tier (None, no findings) cannot dodge disagreement cap 70
    r_omit_tier = _score_checked(
        diff,
        ai_reviews=[
            {"reviewer_id": "r1", "model": "claude-opus-4", "status": "ok", "overall_tier": "caution"},
            {"reviewer_id": "r2", "model": "gpt-5", "status": "ok"},
        ],
    )
    assert r_omit_tier.score == 70
    assert [c.code for c in r_omit_tier.caps_applied] == ["ai_family_disagreement"]

    # 9. PrechangeReviewResult adapter checks model/family consistency and handles unknown paused cleanly
    paused_unk = PrechangeReviewResult(
        verdict=PrechangeVerdict.PAUSE_ROLLOUT,
        rationale="INCONCLUSIVE: unknown reviewer model family.",
        flagged_hunks=(),
        risk_flags=("reviewer-inconclusive",),
        cross_family_verified=False,
        author_family="anthropic",
        reviewer_family="unknown",
        error_code="cross_family_unknown_family",
    )
    r_paused_unk = _score_checked(diff, ai_reviews=[paused_unk])
    assert r_paused_unk.score == 60
    assert [c.code for c in r_paused_unk.caps_applied] == ["check_failed"]

    proceed_openai = PrechangeReviewResult(
        verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        rationale="Looks clean.",
        flagged_hunks=(),
        risk_flags=(),
        cross_family_verified=True,
        author_family="anthropic",
        reviewer_family="openai",
    )
    with pytest.raises(RiskScoreError) as exc_adapt:
        ai_review_from_prechange_result(proceed_openai, reviewer_model="claude-opus-4")
    assert exc_adapt.value.code == "ai_family_mismatch"


# ---------------------------------------------------------------------------
# 11. PR #234 Astra R1 regression tests (P1 #1-#3, P2 #4-#8)
# ---------------------------------------------------------------------------


def test_r2_p1_1_adding_evidence_never_erases_cross_family_disagreement() -> None:
    """P1 #1: Adding zero-point findings or third-family findings MUST NEVER erase an
    existing cross-family tier disagreement or raise the score."""
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"

    rev_openai_plain = AIReviewReport(
        reviewer_id="r-gpt",
        model="gpt-5",
        status="ok",
        overall_tier="plain",
    )
    rev_anthropic_danger = AIReviewReport(
        reviewer_id="r-claude",
        model="claude-opus-4",
        status="ok",
        overall_tier="danger",
    )
    base_res = _score_checked(
        diff,
        ai_reviews=[rev_openai_plain, rev_anthropic_danger],
        auto_refuse_floor=80,
    )
    assert base_res.score == 70
    assert base_res.mechanical_ceiling == 70
    assert base_res.auto_refused is True
    assert [c.code for c in base_res.caps_applied] == ["ai_family_disagreement"]

    # Adding an OpenAI zero-point danger finding on kp MUST NOT collapse overall disagreement!
    with_extra_finding = _score_checked(
        diff,
        ai_reviews=[rev_openai_plain, rev_anthropic_danger],
        ai_findings=[
            AIFinding(key_path=kp, deduction=0, reason="note", family="openai", tier="danger"),
        ],
        auto_refuse_floor=80,
    )
    assert with_extra_finding.score == 70
    assert with_extra_finding.mechanical_ceiling == 70
    assert with_extra_finding.auto_refused is True
    assert [c.code for c in with_extra_finding.caps_applied] == ["ai_family_disagreement"]

    # Adding a second OpenAI overall_tier='danger' review MUST also preserve the disagreement!
    rev_openai_danger = AIReviewReport(
        reviewer_id="r-gpt-2",
        model="gpt-5",
        status="ok",
        overall_tier="danger",
    )
    with_second_openai = _score_checked(
        diff,
        ai_reviews=[rev_openai_plain, rev_openai_danger, rev_anthropic_danger],
        auto_refuse_floor=80,
    )
    assert with_second_openai.score == 70
    assert with_second_openai.auto_refused is True
    assert [c.code for c in with_second_openai.caps_applied] == ["ai_family_disagreement"]

    # Per-key-path disagreement MUST survive adding higher-tier findings from the lower family or a 3rd family.
    f_oa_plain = AIFinding(key_path=kp, deduction=0, reason="a", family="openai", tier="plain")
    f_an_danger = AIFinding(key_path=kp, deduction=0, reason="b", family="anthropic", tier="danger")
    f_oa_danger = AIFinding(key_path=kp, deduction=0, reason="c", family="openai", tier="danger")
    f_go_danger = AIFinding(key_path=kp, deduction=0, reason="d", family="google", tier="danger")
    kp_before = _score_checked(diff, ai_findings=[f_oa_plain, f_an_danger])
    kp_after = _score_checked(diff, ai_findings=[f_oa_plain, f_an_danger, f_oa_danger, f_go_danger])
    assert kp_before.score == 70
    assert kp_after.score == 70
    assert [c.code for c in kp_after.caps_applied] == ["ai_family_disagreement"]


def test_r2_p1_2_prechange_binding_and_external_status_error_checks() -> None:
    """P1 #2: Stale/unbound PrechangeReviewResult must fail closed to cap 60; external
    mapping reviews must specify status explicitly and cannot pair status='ok' with error_code."""
    diff = _plain_diff_95()
    other_sha = "sha256:" + ("9" * 64)

    # Matching host & digests -> counts as valid ok review (score 95)
    matching_proceed = PrechangeReviewResult(
        verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        rationale="Matches exact diff.",
        flagged_hunks=(),
        risk_flags=(),
        cross_family_verified=True,
        author_family="anthropic",
        reviewer_family="openai",
        host=diff["host"],
        baseline_sha256=diff["baseline_sha256"],
        proposed_sha256=diff["proposed_sha256"],
    )
    res_ok = _score_checked(diff, ai_reviews=[matching_proceed])
    assert res_ok.score == 95
    assert res_ok.caps_applied == ()

    # Stale host, baseline, proposed, or missing bindings on affirmative verdict -> cap 60!
    for stale in (
        PrechangeReviewResult(
            verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
            rationale="Wrong host.",
            flagged_hunks=(),
            risk_flags=(),
            cross_family_verified=True,
            author_family="anthropic",
            reviewer_family="openai",
            host="other-host",
            baseline_sha256=diff["baseline_sha256"],
            proposed_sha256=diff["proposed_sha256"],
        ),
        PrechangeReviewResult(
            verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
            rationale="Wrong baseline.",
            flagged_hunks=(),
            risk_flags=(),
            cross_family_verified=True,
            author_family="anthropic",
            reviewer_family="openai",
            host=diff["host"],
            baseline_sha256=other_sha,
            proposed_sha256=diff["proposed_sha256"],
        ),
        PrechangeReviewResult(
            verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
            rationale="Wrong proposed.",
            flagged_hunks=(),
            risk_flags=(),
            cross_family_verified=True,
            author_family="anthropic",
            reviewer_family="openai",
            host=diff["host"],
            baseline_sha256=diff["baseline_sha256"],
            proposed_sha256=other_sha,
        ),
        PrechangeReviewResult(
            verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
            rationale="Missing bindings.",
            flagged_hunks=(),
            risk_flags=(),
            cross_family_verified=True,
            author_family="anthropic",
            reviewer_family="openai",
        ),
    ):
        r_stale = _score_checked(diff, ai_reviews=[stale])
        assert r_stale.score == 60
        assert [c.code for c in r_stale.caps_applied] == ["check_failed"]
        assert any("review_binding_mismatch" in t for t in r_stale.caps_applied[0].triggers)

    # External mapping omitting status (even with error_code) -> RiskScoreError
    with pytest.raises(RiskScoreError) as exc_missing_status:
        _score_checked(
            diff,
            ai_reviews=[{"reviewer_id": "r1", "model": "gpt-5", "error_code": "transport_timeout"}],
        )
    assert exc_missing_status.value.code == "invalid_ai_review"

    # External mapping combining status='ok' with error_code -> RiskScoreError
    with pytest.raises(RiskScoreError) as exc_contra_map:
        _score_checked(
            diff,
            ai_reviews=[
                {
                    "reviewer_id": "r1",
                    "model": "gpt-5",
                    "status": "ok",
                    "error_code": "transport_timeout",
                }
            ],
        )
    assert exc_contra_map.value.code == "invalid_ai_review"

    # AIReviewReport dataclass combining status='ok' with error_code -> RiskScoreError
    with pytest.raises(RiskScoreError) as exc_contra_dc:
        _score_checked(
            diff,
            ai_reviews=[
                AIReviewReport(
                    reviewer_id="r1",
                    model="gpt-5",
                    status="ok",
                    error_code="transport_timeout",
                )
            ],
        )
    assert exc_contra_dc.value.code == "invalid_ai_review"


def test_r2_p1_3_pause_rollout_preserves_validated_citations_alongside_60_cap() -> None:
    """P1 #3: Substantive PAUSE_ROLLOUT with valid citations MUST preserve its deductions
    while independently applying the 60-point failed-check cap."""
    file_path = "/Users/alice/app/config.toml"
    diff = _make_diff(
        hunks={
            "dots": {
                "file": {
                    file_path: {
                        "old": _file_present(),
                        "new": {"state": "absent"},
                    }
                }
            }
        }
    )
    kp = f"hunks/dots/file/{file_path}"
    cited_pause = PrechangeReviewResult(
        verdict=PrechangeVerdict.PAUSE_ROLLOUT,
        rationale="Substantive pause with cited hunk.",
        flagged_hunks=(
            HunkCitation(
                key_path=kp,
                domain="dots",
                kind="file",
                entry_id=file_path,
                reason="suspicious data-loss tombstone",
            ),
        ),
        risk_flags=("suspicious-tombstone",),
        cross_family_verified=True,
        author_family="anthropic",
        reviewer_family="openai",
        host=diff["host"],
        baseline_sha256=diff["baseline_sha256"],
        proposed_sha256=diff["proposed_sha256"],
    )
    res_cited = _score_checked(
        diff,
        domain_coverage={"dots": "comprehensive"},
        ai_reviews=[cited_pause],
        auto_refuse_floor=50,
    )
    # Ordinary file tombstone = 40 mechanical penalty (base 95 -> 55), minus 10 cited AI = 45!
    assert res_cited.ai_deduction == 10
    assert len(res_cited.ai_findings_applied) == 1
    assert res_cited.mechanical_ceiling == 60
    assert res_cited.score == 45
    assert res_cited.auto_refused is True
    assert [c.code for c in res_cited.caps_applied] == ["check_failed"]

    # Empty transport error pause has 0 citations and caps at 60 (score 55 from tombstone alone).
    empty_pause = PrechangeReviewResult(
        verdict=PrechangeVerdict.PAUSE_ROLLOUT,
        rationale="Transport timeout.",
        flagged_hunks=(),
        risk_flags=("reviewer-inconclusive",),
        cross_family_verified=True,
        author_family="anthropic",
        reviewer_family="openai",
        error_code="transport_timeout",
    )
    res_empty = _score_checked(
        diff,
        domain_coverage={"dots": "comprehensive"},
        ai_reviews=[empty_pause],
    )
    assert res_empty.ai_deduction == 0
    assert res_empty.ai_findings_applied == ()
    assert res_empty.mechanical_ceiling == 60
    assert res_empty.score == 55


def test_r2_p2_4_exact_key_path_matching_preserves_trailing_spaces() -> None:
    """P2 #4: Key paths must match verbatim without stripping trailing spaces."""
    p_plain = "/Users/alice/app/foo.conf"
    p_space = "/Users/alice/app/foo.conf "
    kp_plain = f"hunks/dots/file/{p_plain}"
    kp_space = f"hunks/dots/file/{p_space}"

    # 1. Diff containing only unspaced name: spaced citation is ignored (not deducted from unspaced).
    diff_plain = _make_diff(
        hunks={"dots": {"file": {p_plain: {"old": _file_present(mode="0644"), "new": _file_present(mode="0640")}}}}
    )
    r1 = _score_checked(
        diff_plain,
        domain_coverage={"dots": "comprehensive"},
        ai_findings=[AIFinding(key_path=kp_space, deduction=15, reason="spaced", family="openai")],
    )
    assert r1.ai_deduction == 0
    assert len(r1.ai_findings_ignored) == 1
    assert r1.ai_findings_ignored[0].key_path == kp_space

    # 2. Diff containing only spaced name: spaced citation matches; unspaced does not.
    diff_space = _make_diff(
        hunks={"dots": {"file": {p_space: {"old": _file_present(mode="0644"), "new": _file_present(mode="0640")}}}}
    )
    r2 = _score_checked(
        diff_space,
        domain_coverage={"dots": "comprehensive"},
        ai_findings=[
            AIFinding(key_path=kp_space, deduction=12, reason="exact spaced", family="openai"),
            AIFinding(key_path=kp_plain, deduction=15, reason="missing unspaced", family="openai"),
        ],
    )
    assert r2.ai_deduction == 12
    assert [f.key_path for f in r2.ai_findings_applied] == [kp_space]
    assert [f.key_path for f in r2.ai_findings_ignored] == [kp_plain]

    # 3. Diff containing BOTH names: each citation attributes only to its exact path.
    diff_both = _make_diff(
        hunks={
            "dots": {
                "file": {
                    p_plain: {"old": _file_present(mode="0644"), "new": _file_present(mode="0640")},
                    p_space: {"old": _file_present(mode="0644"), "new": _file_present(mode="0640")},
                }
            }
        }
    )
    r3 = _score_checked(
        diff_both,
        domain_coverage={"dots": "comprehensive"},
        ai_findings=[AIFinding(key_path=kp_space, deduction=10, reason="spaced only", family="openai")],
    )
    assert [f.key_path for f in r3.ai_findings_applied] == [kp_space]
    assert r3.ai_deduction == 10


def test_r2_p2_5_malformed_known_entries_and_version_bump_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """P2 #5: Unhashable trust tier, null launchd mapping, bool expect_exit, malformed absent
    entries, and mismatched version_bump.new must raise RiskScoreError (CLI exit 2)."""
    # 1. Unhashable trust-policy tier=[]
    d_tier = _make_diff(hunks={"device-trust": {"trust-policy": {"default": {"new": {"tier": []}}}}})
    with pytest.raises(RiskScoreError) as exc1:
        _score_checked(d_tier)
    assert exc1.value.code == "invalid_trust_policy"

    # 2. Service with unit.launchd = None
    bad_svc = _service_present()
    bad_svc["unit"] = {"launchd": None}
    d_svc = _make_diff(hunks={"supervision": {"service": {"web.service": {"new": bad_svc}}}})
    with pytest.raises(RiskScoreError) as exc2:
        _score_checked(d_svc)
    assert exc2.value.code == "invalid_service"

    # 3. Interlock expect_exit changed 0 -> False (bool must be refused, never equal to 0)
    ilk_bool = _interlock_present()
    ilk_bool["pre_action"]["expect_exit"] = False
    d_ilk = _make_diff(
        hunks={"supervision": {"interlock": {"chk": {"old": _interlock_present(expect_exit=0), "new": ilk_bool}}}}
    )
    with pytest.raises(RiskScoreError) as exc3:
        _score_checked(d_ilk)
    assert exc3.value.code == "invalid_interlock"

    # 4. Out-of-range expect_exit (256)
    ilk_oor = _interlock_present(expect_exit=256)
    d_oor = _make_diff(hunks={"supervision": {"interlock": {"chk": {"new": ilk_oor}}}})
    with pytest.raises(RiskScoreError) as exc4:
        _score_checked(d_oor)
    assert exc4.value.code == "invalid_interlock"

    # 5. Absent entry carrying malformed known field
    d_abs = _make_diff(
        hunks={"device-trust": {"trust-policy": {"default": {"old": {"state": "absent", "tier": []}}}}}
    )
    with pytest.raises(RiskScoreError) as exc5:
        _score_checked(d_abs)
    assert exc5.value.code == "invalid_trust_policy"

    # 6. version_bump.new disagreeing with diff schema_version
    d_vb = _make_diff(schema_version=11, version_bump={"old": 8, "new": 9})
    with pytest.raises(RiskScoreError) as exc6:
        _score_checked(d_vb)
    assert exc6.value.code == "invalid_version_bump"

    # CLI exits cleanly with EXIT_ERROR (2), never uncaught TypeError/AttributeError.
    diff_path = tmp_path / "bad_svc.json"
    diff_path.write_text(json.dumps(d_svc), encoding="utf-8")
    rc = main(["--diff-json", str(diff_path), "--format", "json"])
    assert rc == EXIT_ERROR
    err = capsys.readouterr().err
    assert "invalid_service" in err


def test_r2_p2_6_text_safety_nul_c1_line_separators_and_surrogates(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """P2 #6: Escaped NUL in service command, C1 U+0085/U+2028 in AI reason, and lone
    UTF-16 surrogates must fail closed with RiskScoreError (CLI exit 2 in json and plain)."""
    # 1. NUL in service command
    svc_nul = _service_present(command=["/usr/bin/caddy\x00evil"])
    d_nul = _make_diff(hunks={"supervision": {"service": {"web.service": {"new": svc_nul}}}})
    with pytest.raises(RiskScoreError) as exc_nul:
        _score_checked(d_nul)
    assert exc_nul.value.code == "invalid_text"

    # 2. U+0085 (NEL) and U+2028 (Line Separator) in AI reason
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"
    for bad_ch in ("\u0085", "\u2028", "\u2029"):
        with pytest.raises(RiskScoreError) as exc_ls:
            _score_checked(
                diff,
                ai_findings=[AIFinding(key_path=kp, deduction=5, reason=f"line1{bad_ch}line2", family="openai")],
            )
        assert exc_ls.value.code == "invalid_ai_finding"

    # 3. Lone UTF-16 surrogate via CLI in both --format json and --format plain -> EXIT_ERROR (2)
    diff_path = tmp_path / "surrogate.json"
    raw_surrogate = json.dumps(_plain_diff_95()).replace("supervision", "super\\ud800vision")
    diff_path.write_text(raw_surrogate, encoding="utf-8")
    for fmt in ("json", "plain"):
        rc = main(["--diff-json", str(diff_path), "--format", fmt])
        assert rc == EXIT_ERROR
        assert "invalid_text" in capsys.readouterr().err


def test_r2_p2_7_aggregate_ai_deduction_rfc8785_safe_bound(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """P2 #7: Exact MAX_SAFE_INT aggregate succeeds; MAX_SAFE_INT + 1 fails consistently
    with RiskScoreError (and CLI EXIT_ERROR in both json and plain formats)."""
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"

    # Exact MAX_SAFE_INT succeeds and serializes to canonical JSON.
    r_exact = _score_checked(
        diff,
        ai_findings=[AIFinding(key_path=kp, deduction=MAX_SAFE_INT, reason="max safe", family="openai")],
    )
    assert r_exact.raw_ai_deduction == MAX_SAFE_INT
    assert r_exact.ai_deduction == 30
    assert r_exact.to_canonical_json()

    # MAX_SAFE_INT + 1 across two findings -> RiskScoreError!
    overflow_findings = [
        {"key_path": kp, "deduction": MAX_SAFE_INT, "reason": "a", "family": "openai"},
        {"key_path": kp, "deduction": 1, "reason": "b", "family": "openai"},
    ]
    with pytest.raises(RiskScoreError) as exc_ov:
        _score_checked(diff, ai_findings=overflow_findings)
    assert exc_ov.value.code == "integer_out_of_range"

    diff_path = tmp_path / "diff.json"
    findings_path = tmp_path / "findings.json"
    checks_path = tmp_path / "checks.json"
    reviews_path = tmp_path / "reviews.json"
    diff_path.write_text(json.dumps(diff), encoding="utf-8")
    findings_path.write_text(json.dumps(overflow_findings), encoding="utf-8")
    checks_path.write_text(
        json.dumps([{"name": "schema", "status": "passed"}, {"name": "simulate-preview", "status": "passed"}]),
        encoding="utf-8",
    )
    reviews_path.write_text(
        json.dumps([{"reviewer_id": "r1", "model": "gpt-5", "status": "ok", "overall_tier": "plain"}]),
        encoding="utf-8",
    )
    for fmt in ("json", "plain"):
        rc = main(
            [
                "--diff-json",
                str(diff_path),
                "--checks",
                str(checks_path),
                "--ai-reviews",
                str(reviews_path),
                "--ai-findings",
                str(findings_path),
                "--format",
                fmt,
            ]
        )
        assert rc == EXIT_ERROR
        assert "integer_out_of_range" in capsys.readouterr().err


def test_r2_p2_8_ignored_finding_null_vs_empty_key_path_order_deterministic() -> None:
    """P2 #8: Permuting otherwise identical ignored findings with key_path=None vs '' MUST
    produce byte-identical canonical JSON and SHA-256 digest."""
    diff = _plain_diff_95()
    f_null = AIFinding(key_path=None, deduction=5, reason="uncited", reviewer_id="r1", model="gpt-5", family="openai")
    f_empty = AIFinding(key_path="", deduction=5, reason="uncited", reviewer_id="r1", model="gpt-5", family="openai")
    r_ab = _score_checked(diff, ai_findings=[f_null, f_empty])
    r_ba = _score_checked(diff, ai_findings=[f_empty, f_null])
    assert r_ab.to_canonical_json() == r_ba.to_canonical_json()
    assert r_ab.canonical_sha256() == r_ba.canonical_sha256()
    assert [f.key_path for f in r_ab.ai_findings_ignored] == [None, ""]


@settings(max_examples=40, deadline=None)
@given(
    gpt_overall=st.sampled_from(["plain", None]),
    nested_findings=st.lists(
        st.tuples(
            st.sampled_from(list(TIERS) + [None]),
            st.integers(min_value=0, max_value=10),
        ),
        min_size=0,
        max_size=4,
    ),
    extra_findings=st.lists(
        st.tuples(
            st.sampled_from(["openai", "anthropic", "google"]),
            st.sampled_from(list(TIERS) + [None]),
            st.integers(min_value=0, max_value=20),
        ),
        min_size=0,
        max_size=5,
    ),
)
def test_r2_property_adding_tiered_evidence_to_disagreement_is_monotonic(
    gpt_overall: str | None,
    nested_findings: list[tuple[str | None, int]],
    extra_findings: list[tuple[str, str | None, int]],
) -> None:
    """Property check (R1 #1 / R2 #1): Adding arbitrary nested or top-level tiered findings
    from any mix of families (including when a review omits overall_tier) onto an existing
    cross-family disagreement can NEVER erase the 70-point cap or raise the score."""
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"
    base_reviews = [
        AIReviewReport(reviewer_id="r-oa", model="gpt-5", status="ok", overall_tier=gpt_overall),
        AIReviewReport(reviewer_id="r-an", model="claude-opus-4", status="ok", overall_tier="danger"),
    ]
    base_res = _score_checked(diff, ai_reviews=base_reviews, auto_refuse_floor=80)
    assert base_res.score == 70
    assert base_res.auto_refused is True
    assert any(c.code == "ai_family_disagreement" for c in base_res.caps_applied)

    nested_objs = tuple(
        AIFinding(
            key_path=kp,
            deduction=ded,
            reason=f"nested-{idx}",
            reviewer_id="r-oa",
            model="gpt-5",
            family="openai",
            tier=tier,
        )
        for idx, (tier, ded) in enumerate(nested_findings)
    )
    updated_reviews = [
        AIReviewReport(
            reviewer_id="r-oa",
            model="gpt-5",
            status="ok",
            overall_tier=gpt_overall,
            findings=nested_objs,
        ),
        AIReviewReport(reviewer_id="r-an", model="claude-opus-4", status="ok", overall_tier="danger"),
    ]
    findings = [
        AIFinding(key_path=kp, deduction=ded, reason=f"extra-{idx}", family=fam, tier=tier)
        for idx, (fam, tier, ded) in enumerate(extra_findings)
    ]
    after_res = _score_checked(
        diff,
        ai_reviews=updated_reviews,
        ai_findings=findings,
        auto_refuse_floor=80,
    )
    assert after_res.score <= base_res.score
    assert after_res.mechanical_ceiling <= base_res.mechanical_ceiling
    assert after_res.auto_refused is True
    assert any(c.code == "ai_family_disagreement" for c in after_res.caps_applied)


def test_r3_omitted_overall_tier_nested_findings_cannot_erase_disagreement() -> None:
    """R2 #1 exact regression: Claude overall='danger' + GPT-5 overall=None (ok);
    appending zero-point plain then danger findings directly to GPT-5's findings
    must remain 70 -> 70 -> 70 with auto_refused=True at floor 80."""
    diff = _plain_diff_95()
    kp = "coverage_changes/supervision"
    rev_an = AIReviewReport(reviewer_id="r-an", model="claude-opus-4", status="ok", overall_tier="danger")

    f_plain = AIFinding(key_path=kp, deduction=0, reason="plain note", reviewer_id="r-oa", model="gpt-5", family="openai", tier="plain")
    f_danger = AIFinding(key_path=kp, deduction=0, reason="danger note", reviewer_id="r-oa", model="gpt-5", family="openai", tier="danger")

    for gpt_findings in ((), (f_plain,), (f_plain, f_danger)):
        rev_oa = AIReviewReport(
            reviewer_id="r-oa",
            model="gpt-5",
            status="ok",
            overall_tier=None,
            findings=gpt_findings,
        )
        res = _score_checked(diff, ai_reviews=[rev_an, rev_oa], auto_refuse_floor=80)
        assert res.score == 70
        assert res.mechanical_ceiling == 70
        assert res.auto_refused is True
        assert [c.code for c in res.caps_applied] == ["ai_family_disagreement"]


def test_r3_non_ascii_digest_binding_and_non_enum_prechange_verdict() -> None:
    """R2 #2 and R2 #4: Non-ASCII digests in PrechangeReviewResult route through
    review_binding_mismatch (cap 60, no TypeError); non-enum verdict strings raise RiskScoreError."""
    diff = _plain_diff_95()
    non_ascii_sha = "sha256:" + ("\u00e9" * 64)

    for bad_base, bad_prop in (
        (non_ascii_sha, diff["proposed_sha256"]),
        (diff["baseline_sha256"], non_ascii_sha),
    ):
        bad_res = PrechangeReviewResult(
            verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
            rationale="Non-ASCII digest binding.",
            flagged_hunks=(),
            risk_flags=(),
            cross_family_verified=True,
            author_family="anthropic",
            reviewer_family="openai",
            host=diff["host"],
            baseline_sha256=bad_base,
            proposed_sha256=bad_prop,
        )
        scored = _score_checked(diff, ai_reviews=[bad_res])
        assert scored.score == 60
        assert scored.mechanical_ceiling == 60
        assert scored.ai_findings_applied == ()
        assert [c.code for c in scored.caps_applied] == ["check_failed"]
        assert any("review_binding_mismatch" in t for t in scored.caps_applied[0].triggers)

    # Non-enum verdict strings ("pause-rollout" or unknown) must raise RiskScoreError, never ok/95.
    for raw_verdict in ("pause-rollout", "proceed-to-owner-consent", "unknown-verdict"):
        bad_enum = PrechangeReviewResult(
            verdict=raw_verdict,  # type: ignore[arg-type]
            rationale="Raw string verdict.",
            flagged_hunks=(),
            risk_flags=(),
            cross_family_verified=True,
            author_family="anthropic",
            reviewer_family="openai",
            host=diff["host"],
            baseline_sha256=diff["baseline_sha256"],
            proposed_sha256=diff["proposed_sha256"],
        )
        with pytest.raises(RiskScoreError) as exc_enum:
            _score_checked(diff, ai_reviews=[bad_enum])
        assert exc_enum.value.code == "invalid_ai_review"


def test_r3_symlink_missing_or_null_state_rejected_on_old_and_new_sides() -> None:
    """R2 #3: Explicit state=None on any entry and omitted state on symlinks must fail closed
    with invalid_entry_state on both old and new sides (never dropping dev_path cap 80)."""
    dev_sym_null = _symlink_present(target={"dev_path": "/Users/alice/src/cfg"})
    dev_sym_null["state"] = None
    dev_sym_omitted = _symlink_present(target={"dev_path": "/Users/alice/src/cfg"})
    del dev_sym_omitted["state"]

    for side in ("old", "new"):
        for bad_sym in (dev_sym_null, dev_sym_omitted):
            diff_bad = _make_diff(
                hunks={"dots": {"symlink": {"/Users/alice/app/devlink": {side: bad_sym}}}}
            )
            with pytest.raises(RiskScoreError) as exc_st:
                _score_checked(diff_bad, auto_refuse_floor=82)
            assert exc_st.value.code == "invalid_entry_state"

    # Explicit state=None on non-symlink entries (e.g. file) must also be rejected.
    file_null = _file_present()
    file_null["state"] = None
    for side in ("old", "new"):
        diff_f = _make_diff(hunks={"dots": {"file": {"/Users/alice/app/a.conf": {side: file_null}}}})
        with pytest.raises(RiskScoreError) as exc_f:
            _score_checked(diff_f)
        assert exc_f.value.code == "invalid_entry_state"


def test_r4_direct_adapter_non_ascii_expected_digests_and_preserved_bindings() -> None:
    """Astra R3 #1 + CodeRabbit: direct ai_review_from_prechange_result calls with non-ASCII
    expected digests must return review_binding_mismatch (no TypeError); pre-adapted stale
    AIReviewReport instances must retain bindings and cap at 60 when scored against another diff."""
    diff = _plain_diff_95()
    non_ascii_sha = "sha256:" + ("\u00e9" * 64)
    valid_proceed = PrechangeReviewResult(
        verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        rationale="Valid matching review.",
        flagged_hunks=(),
        risk_flags=(),
        cross_family_verified=True,
        author_family="anthropic",
        reviewer_family="openai",
        host=diff["host"],
        baseline_sha256=diff["baseline_sha256"],
        proposed_sha256=diff["proposed_sha256"],
    )

    for exp_base, exp_prop in (
        (non_ascii_sha, diff["proposed_sha256"]),
        (diff["baseline_sha256"], non_ascii_sha),
    ):
        rep = ai_review_from_prechange_result(
            valid_proceed,
            expected_host=diff["host"],
            expected_baseline_sha256=exp_base,
            expected_proposed_sha256=exp_prop,
        )
        assert rep.status == "error"
        assert rep.error_code == "review_binding_mismatch"
        assert rep.findings == ()
        assert rep.overall_tier is None

    # Pre-adapted report preserves host/baseline/proposed bindings and fails closed when scored on another diff.
    adapted = ai_review_from_prechange_result(valid_proceed)
    assert adapted.host == diff["host"]
    assert adapted.baseline_sha256 == diff["baseline_sha256"]
    assert adapted.proposed_sha256 == diff["proposed_sha256"]

    other_diff = _make_diff(
        proposed_sha256="sha256:" + ("9" * 64),
        coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "comprehensive"}},
    )
    r_stale_adapted = _score_checked(other_diff, ai_reviews=[adapted])
    assert r_stale_adapted.score == 60
    assert [c.code for c in r_stale_adapted.caps_applied] == ["check_failed"]
    assert any("review_binding_mismatch" in t for t in r_stale_adapted.caps_applied[0].triggers)


def test_r4_legacy_v8_launchd_user_to_system_escalation_triggers_privilege_cap() -> None:
    """CodeRabbit minor: legacy v8 launchd domain 'user' -> 'system' must trigger R-svc-2 privilege cap 40."""
    old_svc = _service_present(run_as="alice")
    old_svc["unit"] = {"launchd": {"domain": "user"}}
    new_svc = _service_present(run_as="alice")
    new_svc["unit"] = {"launchd": {"domain": "system"}}
    diff = _make_diff(hunks={"supervision": {"service": {"com.example.app": {"old": old_svc, "new": new_svc}}}})
    res = _score_checked(diff, domain_coverage={"supervision": "comprehensive"})
    assert res.score == 40
    assert res.mechanical_ceiling == 40
    assert [d.rule_id for d in res.deductions] == ["R-svc-2"]


def test_r5_incomplete_affirmative_prechange_binding_parity_direct_adapted_and_mapping() -> None:
    """Astra R4 #1: Omitting any of host, baseline_sha256, proposed_sha256 (or all three)
    on an affirmative PrechangeReviewResult MUST fail closed to review_binding_mismatch
    (cap 60, no findings, no tier) identically across direct scoring, pre-adaptation,
    and mapping serialization, while standalone AIReviewReport stays compatible."""
    diff = _plain_diff_95()
    cases = (
        ("missing-host", None, diff["baseline_sha256"], diff["proposed_sha256"]),
        ("missing-baseline", diff["host"], None, diff["proposed_sha256"]),
        ("missing-proposed", diff["host"], diff["baseline_sha256"], None),
        ("missing-all", None, None, None),
    )
    for label, h, b, p in cases:
        inc = PrechangeReviewResult(
            verdict=PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
            rationale=f"Incomplete binding ({label}).",
            flagged_hunks=(),
            risk_flags=(),
            cross_family_verified=True,
            author_family="anthropic",
            reviewer_family="openai",
            host=h,
            baseline_sha256=b,
            proposed_sha256=p,
        )
        # 1. Direct scoring
        r_direct = _score_checked(diff, ai_reviews=[inc])
        assert r_direct.score == 60, label
        assert [c.code for c in r_direct.caps_applied] == ["check_failed"]
        assert any("review_binding_mismatch" in t for t in r_direct.caps_applied[0].triggers)

        # 2. Pre-adapted without expectations
        adapted = ai_review_from_prechange_result(inc)
        assert adapted.status == "error", label
        assert adapted.error_code == "review_binding_mismatch"
        assert adapted.findings == ()
        assert adapted.overall_tier is None
        r_adapted = _score_checked(diff, ai_reviews=[adapted])
        assert r_adapted.score == 60, label
        assert [c.code for c in r_adapted.caps_applied] == ["check_failed"]

        # 3. Mapping form of adapted report
        adapted_map = {
            "reviewer_id": adapted.reviewer_id,
            "model": adapted.model,
            "family": adapted.family,
            "status": adapted.status,
            "findings": [],
            "overall_tier": adapted.overall_tier,
            "error_code": adapted.error_code,
        }
        r_map = _score_checked(diff, ai_reviews=[adapted_map])
        assert r_map.score == 60, label
        assert [c.code for c in r_map.caps_applied] == ["check_failed"]

    # Standalone AIReviewReport without optional bindings remains compatible.
    standalone = AIReviewReport(reviewer_id="r1", model="gpt-5", status="ok", overall_tier="plain")
    r_standalone = _score_checked(diff, ai_reviews=[standalone])
    assert r_standalone.score == 95
    assert r_standalone.caps_applied == ()
