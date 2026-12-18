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
    MAX_SCORE,
    MIN_SCORE,
    RULE_BY_ID,
    SEVERITY_PENALTIES,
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
    r95 = score_goal_diff(_plain_diff_95())
    assert r95.score == 95
    assert r95.band == "plain"
    assert r95.mechanical_ceiling == 95
    assert r95.advisory_only is True
    assert r95.owner_consent_required is True

    # 90 -> plain (notice=3 + AI=2 => 95 - 5 = 90)
    svc_old = _service_present()
    svc_new = _service_present(bundle="web-v2")
    diff_notice = _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc_old, "new": svc_new}}}})
    r90 = score_goal_diff(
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
    r89 = score_goal_diff(diff_two_notice)
    assert r89.score == 89
    assert r89.band == "notice"

    # 70 -> notice (uncovered kind caps at 70)
    diff_uncov = _make_diff(hunks={"network": {"firewall-rule": {"allow-443": {"new": {"port": 443}}}}})
    r70 = score_goal_diff(diff_uncov)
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
    r69 = score_goal_diff(diff_69)
    assert r69.score == 69
    assert r69.band == "caution"

    # 40 -> caution (single privilege=50 => raw 45, capped at 40)
    svc_cmd = _service_present(command=["/usr/bin/caddy", "run", "--watch"])
    diff_40 = _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc_old, "new": svc_cmd}}}})
    r40 = score_goal_diff(diff_40)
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
    r39 = score_goal_diff(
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
    r0 = score_goal_diff(_plain_diff_95(), integrity_flags=[IntegrityFlag(code="sig_invalid", detail="bad sig")])
    assert r0.score == 0
    assert r0.band == "danger"
    assert r0.mechanical_ceiling == 0


def test_score_result_dataclass_invariants_forbid_96_to_100_or_non_advisory() -> None:
    base_res = score_goal_diff(_plain_diff_95())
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
    r_vb = score_goal_diff(_make_diff(version_bump={"old": 9, "new": 11}))
    assert r_vb.score == 40
    assert r_vb.band == "caution"
    assert r_vb.mechanical_ceiling == 40
    assert [d.rule_id for d in r_vb.deductions] == ["R-trust-1"]
    assert r_vb.deductions[0].severity == "management"
    assert r_vb.deductions[0].points == 45
    assert r_vb.hunk_tiers["version_bump"] == "danger"

    # R-trust-2: trust-policy loosened (consented -> operator & local_yes_required True -> False)
    r_tp_loose = score_goal_diff(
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
    r_tp_tight = score_goal_diff(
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
    r_ak = score_goal_diff(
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
    r_agent = score_goal_diff(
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

    r_pt = score_goal_diff(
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
    r_sup = score_goal_diff(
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
    r_retreat = score_goal_diff(
        _make_diff(coverage_changes={"supervision": {"old": "comprehensive", "new": "not-yet-migrated"}})
    )
    assert r_retreat.score == 40
    assert r_retreat.mechanical_ceiling == 40
    assert [d.rule_id for d in r_retreat.deductions] == ["R-cov-1"]
    assert {c.code for c in r_retreat.caps_applied} == {"high_severity_finding", "non_comprehensive_domain"}

    # not-yet-migrated -> deliberately-unmanaged triggers R-cov-1
    r_unman = score_goal_diff(
        _make_diff(coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "deliberately-unmanaged"}})
    )
    assert r_unman.score == 40
    assert [d.rule_id for d in r_unman.deductions] == ["R-cov-1"]

    # undeclared -> not-yet-migrated is non-retreat (R-cov-2, notice=3) + non_comprehensive_domain cap 80
    r_noncomp = score_goal_diff(
        _make_diff(coverage_changes={"dots": {"old": "undeclared", "new": "not-yet-migrated"}})
    )
    assert r_noncomp.score == 80
    assert r_noncomp.band == "notice"
    assert r_noncomp.mechanical_ceiling == 80
    assert [d.rule_id for d in r_noncomp.deductions] == ["R-cov-2"]


def test_rules_deletion_vs_tombstone_vs_dropped_tombstone() -> None:
    # R-del-1: bare deletion of managed service -> reversible (10), tier caution, score 85
    r_bare = score_goal_diff(
        _make_diff(hunks={"supervision": {"service": {"web.service": {"old": _service_present()}}}})
    )
    assert r_bare.score == 85
    assert r_bare.band == "notice"
    assert [d.rule_id for d in r_bare.deductions] == ["R-del-1"]
    assert r_bare.deductions[0].severity == "reversible"
    assert r_bare.deductions[0].points == 10
    assert r_bare.hunk_tiers["hunks/supervision/service/web.service"] == "caution"

    # R-del-2 (data-loss): tombstone present->absent on ordinary file -> data-loss (40), score 55
    r_tomb_file = score_goal_diff(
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
    r_tomb_svc = score_goal_diff(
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
    r_drop = score_goal_diff(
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
    r_rem = score_goal_diff(_make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk}}}}))
    assert r_rem.score == 40
    assert [d.rule_id for d in r_rem.deductions] == ["R-ilk-1"]
    assert r_rem.deductions[0].severity == "privilege"

    # R-ilk-1: blocks narrowed
    ilk_narrow = _interlock_present(blocks="none")
    r_nar = score_goal_diff(
        _make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk, "new": ilk_narrow}}}})
    )
    assert r_nar.score == 40
    assert [d.rule_id for d in r_nar.deductions] == ["R-ilk-1"]

    # R-ilk-2: pre_action.command changed
    ilk_cmd = _interlock_present(command=["/usr/bin/true"])
    r_cmd = score_goal_diff(
        _make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk, "new": ilk_cmd}}}})
    )
    assert r_cmd.score == 40
    assert [d.rule_id for d in r_cmd.deductions] == ["R-ilk-2"]
    assert r_cmd.deductions[0].points == 50

    # R-ilk-3: expect_exit changed -> reversible (10), score 85
    ilk_exit = _interlock_present(expect_exit=2)
    r_exit = score_goal_diff(
        _make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk, "new": ilk_exit}}}})
    )
    assert r_exit.score == 85
    assert [d.rule_id for d in r_exit.deductions] == ["R-ilk-3"]

    # R-ilk-4: timeout_seconds only -> notice (3), score 92
    ilk_to = _interlock_present(timeout_seconds=60)
    r_to = score_goal_diff(
        _make_diff(hunks={"supervision": {"interlock": {"web-check": {"old": ilk, "new": ilk_to}}}})
    )
    assert r_to.score == 92
    assert r_to.band == "plain"
    assert [d.rule_id for d in r_to.deductions] == ["R-ilk-4"]


def test_rules_service_command_env_run_as_and_flavour() -> None:
    svc = _service_present()

    # R-svc-1: env changed -> privilege (50), cap 40
    r_env = score_goal_diff(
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
    r_root = score_goal_diff(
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
    r_unset = score_goal_diff(
        _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc, "new": svc_unset}}}})
    )
    assert r_unset.score == 40
    assert [d.rule_id for d in r_unset.deductions] == ["R-svc-2"]

    # R-svc-1 + R-svc-2 together: command changed AND run_as becomes root -> 95 - 100 -> 0 (danger)
    r_both = score_goal_diff(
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
    r_flav = score_goal_diff(
        _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc, "new": svc_launchd}}}})
    )
    assert r_flav.score == 85
    assert [d.rule_id for d in r_flav.deductions] == ["R-svc-3"]

    # R-svc-4: working_dir changed -> reversible (10), score 85
    r_wd = score_goal_diff(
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
    r_knob = score_goal_diff(
        _make_diff(hunks={"supervision": {"service": {"web.service": {"old": svc, "new": svc_knob}}}})
    )
    assert r_knob.score == 92
    assert r_knob.band == "plain"
    assert [d.rule_id for d in r_knob.deductions] == ["R-svc-5"]


def test_rules_unit_writer_unit_package_and_lockout_surfaces() -> None:
    # R-uw-1: unit-writer and unit-package -> privilege (50), cap 40
    r_uw = score_goal_diff(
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

    r_up = score_goal_diff(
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
    r_ssh = score_goal_diff(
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
    r_sudoers = score_goal_diff(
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
        r = score_goal_diff(
            _make_diff(hunks={"dots": {"file": {priv_path: {"new": _file_present(owner="alice")}}}})
        )
        assert r.score == 40, f"expected privilege cap 40 for {priv_path}, got {r.score}"
        assert [d.rule_id for d in r.deductions] == ["R-v11-file-priv"]

    # M7 conflict_policy=overwrite on ordinary path -> R-v11-file-priv
    r_ow = score_goal_diff(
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
    r_ord_file = score_goal_diff(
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
    r_lw = score_goal_diff(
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
    r_sym_priv = score_goal_diff(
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
    r_sym_sweep = score_goal_diff(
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
    r_sym_dev = score_goal_diff(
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

    # Artifact-tree: ordinary vs G-1 privileged propagation via sibling symlink hunk
    tree_hunk = {
        "old": {"state": "present", "sha256": TREE_SHA_A, "file_count": 3, "total_bytes": 1024},
        "new": {"state": "present", "sha256": TREE_SHA_B, "file_count": 4, "total_bytes": 2048},
    }
    r_tree_ord = score_goal_diff(
        _make_diff(hunks={"dots": {"artifact-tree": {"tools-tree": tree_hunk}}})
    )
    assert r_tree_ord.score == 85
    assert [d.rule_id for d in r_tree_ord.deductions] == ["R-v11-tree-1"]

    r_tree_priv = score_goal_diff(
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
    r80 = score_goal_diff(diff_ord, domain_coverage={"dots": "not-yet-migrated"})
    assert r80.score == 80
    assert r80.mechanical_ceiling == 80
    assert [c.code for c in r80.caps_applied] == ["non_comprehensive_domain"]

    # Cap 70 (uncovered kind)
    r70_uncov = score_goal_diff(
        _make_diff(hunks={"packages": {"homebrew-cask": {"firefox": {"new": {"state": "present"}}}}})
    )
    assert r70_uncov.score == 70
    assert r70_uncov.mechanical_ceiling == 70
    assert r70_uncov.uncovered_kinds == ("homebrew-cask",)
    assert [c.code for c in r70_uncov.caps_applied] == ["uncovered_kind"]

    # Cap 60 (check failed / not run)
    r60_chk = score_goal_diff(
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
    r60_ai = score_goal_diff(diff, ai_reviews=[paused])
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
    r = score_goal_diff(diff, baseline_goal=fake_baseline)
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
    res = score_goal_diff(diff, ai_reviews=[rev_a, rev_b])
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
    res = score_goal_diff(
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
        score_goal_diff(diff, ai_findings=[AIFinding(key_path=kp, deduction=-5, reason="looks great")])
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
            score_goal_diff(diff, ai_findings=[bad_finding])
        assert exc_bad.value.code == "invalid_ai_finding"

    # Forbidden fields on AIReviewReport dict -> RiskScoreError
    with pytest.raises(RiskScoreError) as exc_rev:
        score_goal_diff(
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
    res_priv = score_goal_diff(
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
    res_dis = score_goal_diff(diff, ai_reviews=[rev_anthropic, rev_openai])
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
    res_overall = score_goal_diff(diff, ai_reviews=[rev_google, rev_claude_high])
    assert res_overall.score == 70
    assert [c.code for c in res_overall.caps_applied] == ["ai_family_disagreement"]

    # Same family reviewers differing does NOT trigger two-family disagreement cap
    rev_c1 = AIReviewReport(reviewer_id="c1", model="claude-sonnet-4", status="ok", overall_tier="plain")
    rev_c2 = AIReviewReport(reviewer_id="c2", model="claude-opus-4", status="ok", overall_tier="caution")
    res_same_fam = score_goal_diff(diff, ai_reviews=[rev_c1, rev_c2])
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
    )
    report = ai_review_from_prechange_result(flagged, per_citation_deduction=12)
    res = score_goal_diff(diff, ai_reviews=[report])
    assert res.ai_deduction == 12
    assert res.score == 83
    assert res.band == "notice"


# ---------------------------------------------------------------------------
# 5. B8 sub 2: Optional owner-set auto_refuse_floor (tighten-only)
# ---------------------------------------------------------------------------


def test_b8_sub2_auto_refuse_floor_tighten_only() -> None:
    diff_85 = _make_diff(hunks={"supervision": {"service": {"web.service": {"old": _service_present()}}}})

    # Default None (off)
    r_off = score_goal_diff(diff_85)
    assert r_off.auto_refuse_floor is None
    assert r_off.auto_refused is False
    assert r_off.auto_refuse_reason is None

    # Below floor -> auto_refused=True with clear explanation
    r_refused = score_goal_diff(diff_85, auto_refuse_floor=90)
    assert r_refused.score == 85
    assert r_refused.auto_refuse_floor == 90
    assert r_refused.auto_refused is True
    assert r_refused.auto_refuse_reason is not None
    assert "85/100" in r_refused.auto_refuse_reason
    assert "90/100" in r_refused.auto_refuse_reason
    assert r_refused.advisory_only is True

    # Equal to floor -> NOT auto-refused, still requires owner consent
    r_eq = score_goal_diff(diff_85, auto_refuse_floor=85)
    assert r_eq.auto_refused is False
    assert r_eq.advisory_only is True
    assert r_eq.owner_consent_required is True

    # Above floor -> NOT auto-refused and NEVER auto-approves
    r_above = score_goal_diff(_plain_diff_95(), auto_refuse_floor=50)
    assert r_above.score == 95
    assert r_above.auto_refused is False
    assert r_above.advisory_only is True
    assert r_above.owner_consent_required is True

    # Invalid floors -> RiskScoreError
    for bad_floor in (-1, 96, 100, True, False, 50.0, "50"):
        with pytest.raises(RiskScoreError) as exc:
            score_goal_diff(diff_85, auto_refuse_floor=bad_floor)  # type: ignore[arg-type]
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
    chk_1 = CheckStatus(name="simulate", status="passed")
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

    # 1. JSON mode -> exit 0, exact canonical JSON
    rc = main(["--diff-json", str(diff_path)])
    assert rc == EXIT_OK
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["score"] == 95
    assert parsed["band"] == "plain"
    assert parsed["advisory_only"] is True

    # 2. Plain mode + AI reviews triggering auto-refuse floor -> exit 3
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
    proc = subprocess.run(
        [sys.executable, "-m", "tendcf.risk_score", "--diff-json", str(diff_path)],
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
    res = score_goal_diff(diff, baseline_goal=baseline_goal, proposed_goal=proposed_goal)
    assert [d.rule_id for d in res.deductions] == ["R-v11-tree-priv"]
    assert res.mechanical_ceiling == 40
    assert {c.code for c in res.caps_applied} == {"high_severity_finding", "non_comprehensive_domain"}
    assert res.score == 40


def test_v11_h5_ownerless_tombstone_world_writable_and_dev_path_bare_delete() -> None:
    # Ownerless first-adoption file tombstone -> fails closed to privilege (H5)
    r_ownerless = score_goal_diff(
        _make_diff(hunks={"dots": {"file": {"/Users/alice/app/foo.txt": {"new": {"state": "absent"}}}}})
    )
    assert r_ownerless.score == 40
    assert [d.rule_id for d in r_ownerless.deductions] == ["R-v11-file-priv"]

    # World-writable mode 0666 on ordinary path -> privilege
    r_ww = score_goal_diff(
        _make_diff(
            hunks={"dots": {"file": {"/Users/alice/app/foo.txt": {"new": _file_present(mode="0666")}}}}
        )
    )
    assert r_ww.score == 40
    assert [d.rule_id for d in r_ww.deductions] == ["R-v11-file-priv"]

    # Ordinary dev_path symlink bare delete -> R-del-1 (not D5 sweep)
    r_dev_del = score_goal_diff(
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
        r = score_goal_diff(
            _make_diff(
                coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "comprehensive"}},
                schema_version=sv,
            )
        )
        assert r.score == 95

    for bad_sv in (4, 10, 12):
        with pytest.raises(RiskScoreError) as exc:
            score_goal_diff(
                _make_diff(
                    coverage_changes={"supervision": {"old": "not-yet-migrated", "new": "comprehensive"}},
                    schema_version=bad_sv,
                )
            )
        assert exc.value.code == "unsupported_schema_version"

    # Unknown kind inside device-trust triggers BOTH R-trust-1 (cap 40) and R-uncovered-kind (cap 70)
    r_dt_unk = score_goal_diff(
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
    res = score_goal_diff(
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
    checks = [CheckStatus(name="simulate", status="failed")] if check_fail else []
    int_flags = [IntegrityFlag(code="hash", detail="bad")] if integrity_fail else []

    res_no_ai = score_goal_diff(
        diff,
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

