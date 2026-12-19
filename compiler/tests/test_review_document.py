"""Golden, contract, and adversarial tests for Stage 8 R14 review-document renderer."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf.review_document import (
    BAND_MARKERS,
    BAND_ORDER,
    BASE_SCORE,
    DEFAULT_Q7_AI_DEDUCTION_NOTE,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    EXIT_VALIDATION_ERROR,
    MAX_SAFE_JSON_INT,
    SEVERITY_BADGES,
    SEVERITY_ORDER,
    AIAdvisoryFinding,
    DisplayCompleteness,
    DisplayGap,
    DomainCoverage,
    ReviewDocument,
    ReviewDocumentError,
    ReviewHunk,
    ReviewMetadata,
    SafetyScore,
    ScoreCap,
    ScoreDeduction,
    band_for_score,
    build_review_document,
    canonical_document_bytes,
    compute_briefing_sha256,
    is_coverage_retreat,
    main,
    parse_review_json_bytes,
    render_json,
    render_plain,
    sanitize_plain_text,
    to_envelope,
    verify_briefing_sha256,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "review_document"
GOLDEN_SCENARIOS = (
    "plain_ordinary_update",
    "caution_bare_delete_and_coverage",
    "danger_privilege_and_integrity",
)


def _sample_metadata(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "device": "host-test.example",
        "release": "2026-12-18.9",
        "baseline_sha256": "sha256:" + "1" * 64,
        "candidate_sha256": "sha256:" + "2" * 64,
        "schema_version": 11,
        "nonce": "nonce-test-0123456789abcdef",
        "ceremony_class": "ordinary",
    }
    base.update(overrides)
    return base


def _sample_hunk(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "domain": "supervision",
        "kind": "service",
        "entry_id": "demo-svc",
        "operation": "modify",
        "tier": "plain",
        "severity": "notice",
        "summary": "Ordinary reversible change",
        "ceremony_class": "ordinary",
        "rule_ids": ["R-svc-3"],
        "diff_lines": ["- restart: on-failure", "+ restart: always"],
    }
    base.update(overrides)
    return base


def _sample_score(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "score": 92,
        "band": "plain",
        "mechanical_ceiling": 95,
        "ai_deduction": 0,
        "deductions": [
            {
                "source": "mechanical",
                "rule_id": "R-svc-3",
                "points": 3,
                "severity": "notice",
                "key_path": "supervision/service/demo-svc",
                "reason": "Ordinary reversible update",
            }
        ],
        "caps_applied": [],
        "if_wrong_summary": "easily undone",
        "advisory_only": True,
        "auto_refuse_floor": None,
        "auto_refused": False,
    }
    base.update(overrides)
    return base


def _sample_display_completeness(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "display_complete": True,
        "reasons": [],
    }
    base.update(overrides)
    return base


def _sample_coverage(
    domain: str = "supervision",
    old_coverage: str = "comprehensive",
    new_coverage: str = "comprehensive",
    retreat: bool = False,
) -> dict[str, Any]:
    return {
        "domain": domain,
        "old_coverage": old_coverage,
        "new_coverage": new_coverage,
        "retreat": retreat,
    }


# ---------------------------------------------------------------------------
# 1. Paired Golden Fixture Verification (Byte-for-Byte)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scenario", GOLDEN_SCENARIOS)
def test_golden_fixtures_match_byte_for_byte(scenario: str) -> None:
    json_path = FIXTURES_DIR / f"{scenario}.json"
    plain_path = FIXTURES_DIR / f"{scenario}.plain.txt"
    assert json_path.is_file(), f"missing golden JSON fixture: {json_path}"
    assert plain_path.is_file(), f"missing golden plain fixture: {plain_path}"

    raw_json_bytes = json_path.read_bytes()
    expected_plain_bytes = plain_path.read_bytes()

    # 1. Golden JSON is exact RFC 8785 JCS (idempotent, no trailing newline).
    parsed_env = json.loads(raw_json_bytes.decode("utf-8"))
    assert bytes(rfc8785.dumps(parsed_env)) == raw_json_bytes
    assert not raw_json_bytes.endswith(b"\n")

    # 2. Parse and verify briefing_sha256 binding.
    doc, briefing_sha = parse_review_json_bytes(raw_json_bytes)
    assert briefing_sha == parsed_env["briefing_sha256"]
    assert briefing_sha == compute_briefing_sha256(doc)
    assert verify_briefing_sha256(raw_json_bytes, briefing_sha) == briefing_sha

    # 3. Byte-for-byte parity for both dumb renderers (including exact LF line endings).
    actual_json = render_json(doc)
    actual_plain = render_plain(doc)
    assert actual_json.encode("utf-8") == raw_json_bytes
    assert actual_plain.encode("utf-8") == expected_plain_bytes

    # 4. Exact same briefing_sha256 appears in the --plain footer.
    assert f"Briefing SHA256: {briefing_sha}\n" in actual_plain

    # 5. --plain output is strictly ASCII-safe.
    assert all(ch == "\n" or (0x20 <= ord(ch) <= 0x7E) for ch in actual_plain)


def test_golden_semantic_highlights() -> None:
    plain_txt = (FIXTURES_DIR / "plain_ordinary_update.plain.txt").read_text(encoding="utf-8")
    assert "[PLAIN 90-95]" in plain_txt
    assert "92/100" in plain_txt
    assert "COMPLETE (zero truncation)" in plain_txt
    assert "Auto-refuse floor:  off (default)" in plain_txt

    caution_txt = (FIXTURES_DIR / "caution_bare_delete_and_coverage.plain.txt").read_text(encoding="utf-8")
    assert "[CAUTION 40-69]" in caution_txt
    assert "55/100" in caution_txt
    assert "STOPS BEING MANAGED (REMAINS): stops being managed; the thing REMAINS" in caution_txt
    assert "TOMBSTONE REMOVAL: will be stopped and removed" in caution_txt
    assert "[cap-non-comprehensive]" in caution_txt
    assert "not triggered (score 55 >= floor 40)" in caution_txt
    assert "UNTRUSTED / SUBTRACT-ONLY SECOND OPINION" in caution_txt

    danger_txt = (FIXTURES_DIR / "danger_privilege_and_integrity.plain.txt").read_text(encoding="utf-8")
    assert "[DANGER 0-39]" in danger_txt
    assert "0/100" in danger_txt
    assert "[AUTO-REFUSED]" in danger_txt
    assert "[COVERAGE RETREAT]" in danger_txt
    assert "[PRIVILEGE]" in danger_txt
    assert "[cap-integrity]" in danger_txt
    assert "[cap-privilege-management]" in danger_txt


# ---------------------------------------------------------------------------
# 2. Bands, Severities, Operations, First Adoption, & Display Completeness
# ---------------------------------------------------------------------------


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
def test_band_boundaries(score: int, expected_band: str) -> None:
    assert band_for_score(score) == expected_band


def test_all_severity_badges_and_operations_render() -> None:
    hunks = [
        _sample_hunk(entry_id="h-lockout", operation="modify", tier="danger", severity="lockout"),
        _sample_hunk(entry_id="h-priv", operation="guard_remove", tier="danger", severity="privilege"),
        _sample_hunk(entry_id="h-mgmt", operation="tombstone_drop", tier="danger", severity="management"),
        _sample_hunk(entry_id="h-data", operation="tombstone_remove", tier="caution", severity="data-loss", new_value={"state": "absent"}),
        _sample_hunk(
            entry_id="h-rev",
            operation="sweep_remove",
            tier="notice",
            severity="reversible",
            labels=["content not bound"],
        ),
        _sample_hunk(entry_id="h-notice", operation="add", tier="plain", severity="notice", new_value={"state": "present"}),
    ]
    doc = build_review_document(
        metadata=_sample_metadata(baseline_sha256=None, nonce=None),
        hunks=hunks,
        coverage=[_sample_coverage(old_coverage="undeclared", new_coverage="comprehensive", retreat=False)],
        safety_score=_sample_score(
            score=75,
            band="notice",
            mechanical_ceiling=80,
            deductions=[],
            caps_applied=[{"cap_id": "cap-demo", "ceiling": 80, "reason": "Demo notice band"}],
        ),
        display_completeness=_sample_display_completeness(),
    )
    plain = render_plain(doc)
    assert "Baseline SHA256:  none (first adoption)" in plain
    assert BAND_MARKERS["notice"] in plain
    for sev in SEVERITY_ORDER:
        assert SEVERITY_BADGES[sev] in plain
    assert "GUARD REMOVED: guard or writer declaration removed" in plain
    assert "TOMBSTONE DROPPED: stops enforcing absence (tombstone dropped)" in plain
    assert "TOMBSTONE REMOVAL: will be stopped and removed" in plain
    assert "SWEEP REMOVAL: will be removed (skipped if repointed)" in plain
    assert "Labels:    content not bound" in plain

    # Hunks are ordered strictly by severity_rank (lockout -> privilege -> management -> data-loss -> reversible -> notice).
    assert [h.severity for h in doc.hunks] == list(SEVERITY_ORDER)


def test_display_incomplete_n6_e10_loud_banner() -> None:
    doc = build_review_document(
        metadata=_sample_metadata(),
        hunks=[_sample_hunk()],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(),
        display_completeness=DisplayCompleteness(
            display_complete=False,
            reasons=(
                DisplayGap(code="content_binary", scope="file", count=2),
                DisplayGap(code="diff_lines_cap", scope="tree", count=1),
            ),
        ),
    )
    plain = render_plain(doc)
    assert "Display status:   INCOMPLETE (display_complete=false)" in plain
    assert "!!! [INCOMPLETE DISPLAY - N6/E10] WARNING: display_complete=false !!!" in plain
    assert "scope=file code=content_binary count=2" in plain
    assert "scope=tree code=diff_lines_cap count=1" in plain

    env = json.loads(render_json(doc))
    assert env["document"]["display_completeness"]["display_complete"] is False
    assert len(env["document"]["display_completeness"]["reasons"]) == 2


def test_zero_truncation_large_hunk_list() -> None:
    total_hunks = 150
    hunks = [
        _sample_hunk(
            entry_id=f"svc-{i:03d}",
            summary=f"Update service number {i:03d}",
            diff_lines=[f"- line_old_{i:03d}", f"+ line_new_{i:03d}"],
        )
        for i in range(total_hunks)
    ]
    doc = build_review_document(
        metadata=_sample_metadata(),
        hunks=hunks,
        coverage=[_sample_coverage()],
        safety_score=_sample_score(deductions=[]),
        display_completeness=_sample_display_completeness(),
    )
    plain = render_plain(doc)
    assert f"AUTHORITATIVE STRUCTURAL DIFF HUNKS ({total_hunks})" in plain
    assert "..." not in plain
    for i in range(total_hunks):
        assert f"supervision/service/svc-{i:03d}" in plain
        assert f"+ line_new_{i:03d}" in plain


def test_dumb_renderer_does_not_recompute_score() -> None:
    """Renderer formats pre-computed score/ceiling verbatim without recomputing from deductions."""
    doc = build_review_document(
        metadata=_sample_metadata(),
        hunks=[_sample_hunk()],
        coverage=[_sample_coverage()],
        # Pre-computed score=61 with zero itemized deductions (e.g. external rule engine output):
        # a computing renderer would change 61 to 95; a dumb renderer keeps 61 verbatim.
        safety_score=_sample_score(
            score=61,
            band="caution",
            mechanical_ceiling=70,
            ai_deduction=0,
            deductions=[],
            caps_applied=[],
        ),
        display_completeness=_sample_display_completeness(),
    )
    plain = render_plain(doc)
    assert "Score:              61/100 [CAUTION 40-69]" in plain
    assert "Mechanical ceiling: 70/100" in plain


# ---------------------------------------------------------------------------
# 3. Adversarial Terminal Escape, BiDi Override, & Line Injection Sanitization
# ---------------------------------------------------------------------------


def test_sanitize_plain_text_neutralizes_ansi_c1_bidi_and_newlines() -> None:
    hostile = (
        "\x1b[31mRED\x1b[0m"
        "\x1b]52;c;c2VjcmV0\x07"
        "\x9b2J"
        "ok\rScore: 95/100"
        "\nBriefing SHA256: sha256:" + "0" * 64 +
        "\u202eevil\u202c\u2066iso\u2069\u200f\u061c"
        "\u200b\ufeff\u2028\u2029\U0001f4a3"
    )
    cleaned = sanitize_plain_text(hostile)
    assert all(0x20 <= ord(ch) <= 0x7E for ch in cleaned)
    for forbidden in ("\x1b", "\x07", "\x9b", "\r", "\n", "\u202e", "\u2066", "\u200f", "\u061c", "\u200b", "\ufeff", "\u2028", "\u2029"):
        assert forbidden not in cleaned
    # Hostile sequences remain visibly escaped rather than silently dropped.
    assert "\\x1b[31mRED\\x1b[0m" in cleaned
    assert "\\x9b2J" in cleaned
    assert "\\x0dScore: 95/100" in cleaned
    assert "\\u202e" in cleaned
    assert "\\U0001f4a3" in cleaned


def test_render_plain_neutralizes_hostile_diff_and_ai_injection() -> None:
    fake_footer = "safe\nBriefing SHA256: sha256:" + "f" * 64
    hostile_eid = "svc-\x1b[32mgreen\x1b[0m-\u202eevil"
    hostile_kp = f"supervision/service/{hostile_eid}"
    doc = build_review_document(
        metadata=_sample_metadata(),
        hunks=[
            _sample_hunk(
                entry_id=hostile_eid,
                summary=f"\x1b[2J\x1b[H{fake_footer}",
                old_value={"cmd": ["/bin/sh", "-c", "echo \x1b]8;;https://evil.example\x07click\x1b]8;;\x07"]},
                new_value={"cmd": ["/bin/sh", "-c", "echo \u202e\rScore: 95/100 [PLAIN 90-95]"]},
                diff_lines=[
                    "+ \x1b[31mFAKE PASS\x1b[0m",
                    "+ \x9b31m8BIT-CSI",
                    "+ \u202eTROJAN-BIDI\u2066",
                    "+ line1\nScore: 95/100 [PLAIN 90-95]",
                ],
                labels=["\x1b[1mSPOOFED\x1b[0m"],
            )
        ],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(
            score=35,
            band="danger",
            mechanical_ceiling=40,
            ai_deduction=5,
            deductions=[
                {
                    "source": "ai",
                    "rule_id": "AI-flag",
                    "points": 5,
                    "severity": "privilege",
                    "key_path": hostile_kp,
                    "reason": "Flagged \x1b[31minjection\x1b[0m\r\nFAKE",
                }
            ],
            caps_applied=[
                {
                    "cap_id": "cap-privilege-management",
                    "ceiling": 40,
                    "reason": "Privilege hunk \u202ecap",
                }
            ],
            if_wrong_summary="privilege \x1b[5mblink\x1b[0m",
        ),
        display_completeness=_sample_display_completeness(),
        ai_advisories=[
            {
                "model": "gpt-6-astra",
                "family": "openai",
                "verdict": "flag-hunks",
                "cited_key_paths": [hostile_kp],
                "deduction_points": 5,
                "summary": "Untrusted \x1b[31mANSI\x1b[0m and \u202eBiDi\nBriefing SHA256: sha256:" + "0" * 64,
                "untrusted": True,
                "subtract_only": True,
            }
        ],
    )
    plain = render_plain(doc)

    # Zero raw control chars, ESC, C1, CR, BiDi, or non-ASCII anywhere in plain output.
    assert all(ch == "\n" or (0x20 <= ord(ch) <= 0x7E) for ch in plain)
    assert "\x1b" not in plain
    assert "\x9b" not in plain
    assert "\r" not in plain
    assert "\u202e" not in plain
    assert "\u2066" not in plain

    # Exactly ONE real Briefing SHA256 footer line (injected newlines cannot forge a second footer).
    footer_lines = [ln for ln in plain.splitlines() if ln.startswith("Briefing SHA256: ")]
    assert footer_lines == [f"Briefing SHA256: {compute_briefing_sha256(doc)}"]

    # JSON envelope still round-trips cleanly with exact briefing_sha256 binding.
    json_out = render_json(doc)
    parsed_doc, sha = parse_review_json_bytes(json_out.encode("utf-8"))
    assert parsed_doc == doc
    assert sha == compute_briefing_sha256(doc)


def _decode_sanitized_plain_text(encoded: str) -> str:
    """Inverse of `sanitize_plain_text` to prove strict injectivity."""
    out: list[str] = []
    idx = 0
    n = len(encoded)
    while idx < n:
        ch = encoded[idx]
        if ch != "\\":
            assert 0x20 <= ord(ch) <= 0x7E
            out.append(ch)
            idx += 1
            continue
        assert idx + 1 < n, f"truncated escape at index {idx} in {encoded!r}"
        tag = encoded[idx + 1]
        if tag == "\\":
            out.append("\\")
            idx += 2
        elif tag == "x":
            out.append(chr(int(encoded[idx + 2 : idx + 4], 16)))
            idx += 4
        elif tag == "u":
            out.append(chr(int(encoded[idx + 2 : idx + 6], 16)))
            idx += 6
        elif tag == "U":
            out.append(chr(int(encoded[idx + 2 : idx + 10], 16)))
            idx += 10
        else:
            raise AssertionError(f"unexpected escape tag {tag!r} at index {idx} in {encoded!r}")
    return "".join(out)


def test_sanitize_plain_text_escapes_literal_backslashes_unambiguously() -> None:
    assert sanitize_plain_text("") == ""
    assert sanitize_plain_text("\\") == "\\\\"
    assert sanitize_plain_text("\\\\") == "\\\\\\\\"

    # Distinct inputs that would collide without escaping literal backslashes.
    distinct_pairs = [
        ("café", r"caf\xe9", r"caf\xe9", r"caf\\xe9"),
        ("a\nb", r"a\x0ab", r"a\x0ab", r"a\\x0ab"),
        ("\x1b[31m", r"\x1b[31m", r"\x1b[31m", r"\\x1b[31m"),
        ("\u202e", r"\u202e", r"\u202e", r"\\u202e"),
        ("\U0001f4a3", r"\U0001f4a3", r"\U0001f4a3", r"\\U0001f4a3"),
        ("\\\n", r"\\x0a", r"\\\x0a", r"\\\\x0a"),
    ]
    for real_str, literal_str, exp_real, exp_literal in distinct_pairs:
        sanitized_real = sanitize_plain_text(real_str)
        sanitized_literal = sanitize_plain_text(literal_str)
        assert sanitized_real == exp_real
        assert sanitized_literal == exp_literal
        assert sanitized_real != sanitized_literal

    # Prove strict injectivity via unambiguous left-to-right decoding across a wide corpus.
    corpus = [
        "",
        "plain ASCII 0123456789 !@#$%^&*()",
        "\\",
        "\\\\",
        r"\n",
        r"\x0a",
        r"\x1b[31m",
        r"\u202e",
        r"\U0001f4a3",
        r"\\x0a",
        "\\\n",
        "café",
        r"caf\xe9",
        "a\nb",
        "a\r\nb",
        "\x00\x07\x1b\x7f\x80\x9b\xff",
        "\u0100\u2028\u2029\u202e\ufeff",
        "\U00010000\U0001f4a3",
        r"C:\Users\admin\x00\u0041\n",
    ]
    encoded_values = [sanitize_plain_text(sample) for sample in corpus]
    assert len(set(encoded_values)) == len(corpus)
    for sample, encoded in zip(corpus, encoded_values, strict=True):
        assert all(0x20 <= ord(ch) <= 0x7E for ch in encoded)
        assert _decode_sanitized_plain_text(encoded) == sample


def test_render_plain_distinguishes_literal_backslash_escapes_in_hunks_and_diffs() -> None:
    # 1. Single document with both distinct entry_ids ('café' and literal 'caf\\xe9')
    #    and diff lines mixing real control chars with literal escape text.
    doc_both = build_review_document(
        metadata=_sample_metadata(),
        hunks=[
            _sample_hunk(
                entry_id="café",
                summary="Real UTF-8 entry ID",
                diff_lines=[
                    "+ line\nbreak",
                    "+ \x1b[31mred",
                ],
                old_value={"path": "café"},
                new_value={"path": "a\nb"},
            ),
            _sample_hunk(
                entry_id=r"caf\xe9",
                summary=r"Literal backslash escape entry ID \xe9",
                diff_lines=[
                    r"+ line\x0abreak",
                    r"+ \x1b[31mred",
                ],
                old_value={"path": r"caf\xe9"},
                new_value={"path": r"a\nb"},
            ),
        ],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(deductions=[]),
        display_completeness=_sample_display_completeness(),
    )
    plain_both = render_plain(doc_both)
    assert all(ch == "\n" or (0x20 <= ord(ch) <= 0x7E) for ch in plain_both)

    # Hunk headers are visually distinct.
    assert "| supervision/service/caf\\xe9\n" in plain_both
    assert "| supervision/service/caf\\\\xe9\n" in plain_both

    # Diff lines are visually distinct.
    assert "      + line\\x0abreak\n" in plain_both
    assert "      + line\\\\x0abreak\n" in plain_both
    assert "      + \\x1b[31mred\n" in plain_both
    assert "      + \\\\x1b[31mred\n" in plain_both

    # 2. Two single-hunk documents differing only by 'café' vs literal 'caf\\xe9'
    #    must differ in rendered body lines (independent of the Briefing SHA256 footer).
    doc_real = build_review_document(
        metadata=_sample_metadata(),
        hunks=[_sample_hunk(entry_id="café", diff_lines=["+ \x1b[0m"])],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(deductions=[]),
        display_completeness=_sample_display_completeness(),
    )
    doc_lit = build_review_document(
        metadata=_sample_metadata(),
        hunks=[_sample_hunk(entry_id=r"caf\xe9", diff_lines=[r"+ \x1b[0m"])],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(deductions=[]),
        display_completeness=_sample_display_completeness(),
    )
    body_real = [ln for ln in render_plain(doc_real).splitlines() if not ln.startswith("Briefing SHA256: ")]
    body_lit = [ln for ln in render_plain(doc_lit).splitlines() if not ln.startswith("Briefing SHA256: ")]
    assert body_real != body_lit


# ---------------------------------------------------------------------------
# 4. Fail-Closed Validation & Tamper Detection Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_score", [-1, 96, 100, 101, True, False, 92.0, "92"])
def test_fail_closed_invalid_score_values(bad_score: Any) -> None:
    with pytest.raises(ReviewDocumentError):
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(score=bad_score, band="plain"),
            display_completeness=_sample_display_completeness(),
        )


def test_fail_closed_band_score_mismatch() -> None:
    with pytest.raises(ReviewDocumentError) as exc_info:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(score=35, band="plain"),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info.value.code == "band_score_mismatch"


def test_fail_closed_score_above_mechanical_ceiling_or_cap() -> None:
    with pytest.raises(ReviewDocumentError) as exc_info:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(score=85, band="notice", mechanical_ceiling=80),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info.value.code == "score_exceeds_ceiling"

    with pytest.raises(ReviewDocumentError) as exc_info2:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(
                score=75,
                band="notice",
                mechanical_ceiling=80,
                caps_applied=[{"cap_id": "cap-uncovered", "ceiling": 70, "reason": "Uncovered kind"}],
            ),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info2.value.code == "score_exceeds_cap"


def test_fail_closed_advisory_only_base_score_ai_deduction_auto_refuse() -> None:
    with pytest.raises(ReviewDocumentError) as exc_info:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(advisory_only=False),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info.value.code == "advisory_only_required"

    with pytest.raises(ReviewDocumentError) as exc_info2:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(base_score=100),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info2.value.code == "invalid_base_score"

    with pytest.raises(ReviewDocumentError) as exc_info3:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(ai_deduction=31, score=60, band="caution"),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info3.value.code == "invalid_ai_deduction"

    with pytest.raises(ReviewDocumentError) as exc_info4:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(score=35, band="danger", auto_refuse_floor=40, auto_refused=False),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info4.value.code == "auto_refused_mismatch"

    with pytest.raises(ReviewDocumentError) as exc_info5:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(auto_refuse_floor=None, auto_refused=True),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info5.value.code == "auto_refused_mismatch"

    # Settled Q7 ruling note check (Operator Ruling 2026-12-18, parity with risk_score.py).
    assert "aggregate-30" in DEFAULT_Q7_AI_DEDUCTION_NOTE
    assert "deferred" not in DEFAULT_Q7_AI_DEDUCTION_NOTE.lower()


def test_fail_closed_display_completeness_and_coverage_retreat_inconsistencies() -> None:
    with pytest.raises(ReviewDocumentError) as exc_info:
        DisplayCompleteness(
            display_complete=True,
            reasons=(DisplayGap(code="content_binary", scope="file", count=1),),
        )
    assert exc_info.value.code == "display_completeness_mismatch"

    with pytest.raises(ReviewDocumentError) as exc_info2:
        DisplayCompleteness(display_complete=False, reasons=())
    assert exc_info2.value.code == "display_completeness_mismatch"

    assert is_coverage_retreat("comprehensive", "not-yet-migrated") is True
    assert is_coverage_retreat("not-yet-migrated", "deliberately-unmanaged") is True
    assert is_coverage_retreat("not-yet-migrated", "comprehensive") is False

    with pytest.raises(ReviewDocumentError) as exc_info3:
        DomainCoverage(
            domain="supervision",
            old_coverage="comprehensive",
            new_coverage="not-yet-migrated",
            retreat=False,
        )
    assert exc_info3.value.code == "coverage_retreat_mismatch"


def test_fail_closed_ai_advisory_invariants() -> None:
    with pytest.raises(ReviewDocumentError) as exc_info:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(),
            display_completeness=_sample_display_completeness(),
            ai_advisories=[
                {
                    "model": "gpt-6-astra",
                    "family": "openai",
                    "verdict": "flag-hunks",
                    "deduction_points": 10,
                    "cited_key_paths": [],
                    "summary": "Missing citation",
                }
            ],
        )
    assert exc_info.value.code == "ai_missing_citation"

    with pytest.raises(ReviewDocumentError) as exc_info2:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(),
            display_completeness=_sample_display_completeness(),
            ai_advisories=[
                {
                    "model": "gpt-6-astra",
                    "family": "openai",
                    "verdict": "flag-hunks",
                    "deduction_points": 10,
                    "cited_key_paths": ["supervision/service/nonexistent"],
                    "summary": "Hallucinated citation",
                }
            ],
        )
    assert exc_info2.value.code == "ai_invalid_citation"

    with pytest.raises(ReviewDocumentError) as exc_info3:
        AIAdvisoryFinding(
            model="gpt-6-astra",
            family="openai",
            verdict="advisory",
            summary="Attempt to mark trusted",
            untrusted=False,
        )
    assert exc_info3.value.code == "ai_untrusted_required"

    with pytest.raises(ReviewDocumentError) as exc_info4:
        AIAdvisoryFinding(
            model="gpt-6-astra",
            family="openai",
            verdict="advisory",
            summary="Attempt to disable subtract-only",
            subtract_only=False,
        )
    assert exc_info4.value.code == "ai_subtract_only_required"


def test_fail_closed_operation_value_and_json_integrity() -> None:
    with pytest.raises(ReviewDocumentError) as exc_info:
        ReviewHunk(
            domain="supervision",
            kind="service",
            entry_id="x",
            operation="bare_delete",
            tier="caution",
            severity="reversible",
            summary="Bad bare delete",
            new_value={"state": "absent"},
        )
    assert exc_info.value.code == "operation_value_mismatch"

    with pytest.raises(ReviewDocumentError) as exc_info2:
        ReviewHunk(
            domain="supervision",
            kind="service",
            entry_id="x",
            operation="tombstone_remove",
            tier="caution",
            severity="reversible",
            summary="Bad tombstone",
            new_value={"state": "present"},
        )
    assert exc_info2.value.code == "operation_value_mismatch"

    # Duplicate JSON keys rejected fail-closed.
    dup_json = b'{"briefing_sha256":"sha256:' + b"0" * 64 + b'","briefing_sha256":"sha256:' + b"1" * 64 + b'"}'
    with pytest.raises(ReviewDocumentError) as exc_info3:
        parse_review_json_bytes(dup_json)
    assert exc_info3.value.code == "duplicate_json_key"

    # Non-standard JSON constant NaN rejected fail-closed.
    with pytest.raises(ReviewDocumentError) as exc_info4:
        parse_review_json_bytes(b'{"a": NaN}')
    assert exc_info4.value.code == "invalid_json"

    # Trailing newline in SHA-256 rejected fail-closed (issue #55 pattern).
    with pytest.raises(ReviewDocumentError) as exc_info5:
        ReviewMetadata(
            device="host.example",
            release="1",
            baseline_sha256=None,
            candidate_sha256="sha256:" + "a" * 64 + "\n",
            schema_version=11,
        )
    assert exc_info5.value.code == "invalid_sha256"

    # Slashes forbidden in domain/kind identifiers.
    with pytest.raises(ReviewDocumentError) as exc_info6:
        ReviewHunk(
            domain="super/vision",
            kind="service",
            entry_id="x",
            operation="modify",
            tier="plain",
            severity="notice",
            summary="Bad domain",
        )
    assert exc_info6.value.code == "invalid_identifier"

    with pytest.raises(ReviewDocumentError) as exc_info7:
        DomainCoverage(
            domain="super/vision",
            old_coverage="comprehensive",
            new_coverage="comprehensive",
            retreat=False,
        )
    assert exc_info7.value.code == "invalid_identifier"

    # Duplicate hunk key_path and duplicate cap_id rejected fail-closed.
    with pytest.raises(ReviewDocumentError) as exc_info8:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk(entry_id="dup"), _sample_hunk(entry_id="dup")],
            coverage=[],
            safety_score=_sample_score(deductions=[]),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_info8.value.code == "duplicate_hunk"

    with pytest.raises(ReviewDocumentError) as exc_info9:
        SafetyScore(
            score=40,
            band="caution",
            mechanical_ceiling=40,
            ai_deduction=0,
            deductions=(),
            caps_applied=(
                ScoreCap(cap_id="cap-same", ceiling=40, reason="First"),
                ScoreCap(cap_id="cap-same", ceiling=40, reason="Second"),
            ),
            if_wrong_summary="privilege",
            auto_refused=False,
        )
    assert exc_info9.value.code == "duplicate_cap"

    # AI deduction item > 30 rejected fail-closed (Q7 aggregate-30 cap).
    with pytest.raises(ReviewDocumentError) as exc_info10:
        ScoreDeduction(
            source="ai",
            rule_id="AI-1",
            points=31,
            severity="privilege",
            key_path="supervision/service/demo-svc",
            reason="Over 30 cap",
        )
    assert exc_info10.value.code == "invalid_deduction_points"

    # Ruled constants check (B8 sub 1).
    assert BASE_SCORE == 95
    assert BAND_ORDER == ("danger", "caution", "notice", "plain")
    assert isinstance(
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(),
            display_completeness=_sample_display_completeness(),
        ),
        ReviewDocument,
    )


def test_fail_closed_tampered_briefing_sha256_and_envelope() -> None:
    raw = (FIXTURES_DIR / "caution_bare_delete_and_coverage.json").read_bytes()
    env = json.loads(raw.decode("utf-8"))

    # 1. Flip one hex character in briefing_sha256.
    bad_env = copy.deepcopy(env)
    orig_sha = bad_env["briefing_sha256"]
    bad_char = "0" if orig_sha[-1] != "0" else "1"
    bad_env["briefing_sha256"] = orig_sha[:-1] + bad_char
    with pytest.raises(ReviewDocumentError) as exc_info:
        parse_review_json_bytes(bytes(rfc8785.dumps(bad_env)))
    assert exc_info.value.code == "briefing_sha256_mismatch"

    # 2. Tamper with a field inside document while leaving briefing_sha256 unchanged.
    tampered_doc = copy.deepcopy(env)
    tampered_doc["document"]["metadata"]["release"] = "2026-12-18.999"
    with pytest.raises(ReviewDocumentError) as exc_info2:
        parse_review_json_bytes(bytes(rfc8785.dumps(tampered_doc)))
    assert exc_info2.value.code == "briefing_sha256_mismatch"

    # 3. Reorder hunks inside an envelope -> non-canonical order rejected fail-closed.
    reordered = copy.deepcopy(env)
    reordered["document"]["hunks"] = list(reversed(reordered["document"]["hunks"]))
    with pytest.raises(ReviewDocumentError) as exc_info3:
        parse_review_json_bytes(bytes(rfc8785.dumps(reordered)))
    assert exc_info3.value.code == "non_canonical_order"

    # 4. verify_briefing_sha256 rejects wrong expected hash.
    with pytest.raises(ReviewDocumentError) as exc_info4:
        verify_briefing_sha256(raw, "sha256:" + "0" * 64)
    assert exc_info4.value.code == "briefing_sha256_mismatch"


# ---------------------------------------------------------------------------
# 5. Determinism Across Input Key & List Orderings
# ---------------------------------------------------------------------------


def test_determinism_across_input_key_and_list_order() -> None:
    hunk_a = {
        "summary": "A reversible change",
        "severity": "reversible",
        "tier": "notice",
        "operation": "modify",
        "entry_id": "alpha",
        "kind": "service",
        "domain": "supervision",
        "rule_ids": ["R-svc-3", "R-svc-1"],
        "labels": ["z-label", "a-label"],
        "new_value": {"z": 1, "a": 2},
    }
    hunk_b = {
        "domain": "supervision",
        "kind": "service",
        "entry_id": "beta",
        "operation": "bare_delete",
        "tier": "caution",
        "severity": "privilege",
        "summary": "B privilege change",
        "rule_ids": ["R-del-1"],
        "labels": [],
    }
    cov_a = {"domain": "supervision", "old_coverage": "comprehensive", "new_coverage": "comprehensive", "retreat": False}
    cov_b = {"new_coverage": "not-yet-migrated", "old_coverage": "not-yet-migrated", "domain": "files", "retreat": False}
    ded_a = {
        "source": "mechanical",
        "rule_id": "R-del-1",
        "points": 10,
        "severity": "reversible",
        "key_path": "supervision/service/beta",
        "reason": "Bare delete",
    }
    ded_b = {
        "reason": "AI note",
        "key_path": "supervision/service/alpha",
        "severity": "reversible",
        "points": 15,
        "rule_id": "AI-1",
        "source": "ai",
    }
    cap_a = {"cap_id": "cap-non-comprehensive", "ceiling": 80, "reason": "Non-comprehensive"}
    cap_b = {"reason": "Privilege cap", "ceiling": 40, "cap_id": "cap-privilege-management"}
    ai_a = {
        "model": "gpt-6-astra",
        "family": "openai",
        "verdict": "flag-hunks",
        "cited_key_paths": ["supervision/service/beta", "supervision/service/alpha"],
        "deduction_points": 15,
        "summary": "OpenAI advisory",
    }
    ai_b = {
        "summary": "Anthropic advisory",
        "deduction_points": 0,
        "cited_key_paths": ["supervision/service/alpha"],
        "verdict": "proceed-to-owner-consent",
        "family": "anthropic",
        "model": "claude-opus-4-6",
    }

    doc1 = build_review_document(
        metadata=_sample_metadata(),
        hunks=[hunk_a, hunk_b],
        coverage=[cov_a, cov_b],
        safety_score=_sample_score(
            score=35,
            band="danger",
            mechanical_ceiling=40,
            ai_deduction=15,
            deductions=[ded_a, ded_b],
            caps_applied=[cap_a, cap_b],
        ),
        display_completeness=_sample_display_completeness(),
        ai_advisories=[ai_a, ai_b],
    )
    doc2 = build_review_document(
        metadata=dict(reversed(list(_sample_metadata().items()))),
        hunks=[dict(reversed(list(hunk_b.items()))), dict(reversed(list(hunk_a.items())))],
        coverage=[cov_b, cov_a],
        safety_score=_sample_score(
            score=35,
            band="danger",
            mechanical_ceiling=40,
            ai_deduction=15,
            deductions=[ded_b, ded_a],
            caps_applied=[cap_b, cap_a],
        ),
        display_completeness=_sample_display_completeness(),
        ai_advisories=[ai_b, ai_a],
    )

    assert doc1 == doc2
    assert canonical_document_bytes(doc1) == canonical_document_bytes(doc2)
    assert compute_briefing_sha256(doc1) == compute_briefing_sha256(doc2)
    assert render_json(doc1) == render_json(doc2)
    assert render_plain(doc1) == render_plain(doc2)
    assert to_envelope(doc1) == to_envelope(doc2)
    # Privilege hunk sorts before reversible hunk regardless of input order.
    assert [h.entry_id for h in doc1.hunks] == ["beta", "alpha"]
    # Coverage sorted alphabetically by domain.
    assert [c.domain for c in doc1.coverage] == ["files", "supervision"]


# ---------------------------------------------------------------------------
# 6. CLI Entrypoint (`python -m tendcf.review_document`) Tests
# ---------------------------------------------------------------------------


def test_cli_plain_json_verify_and_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    json_path = FIXTURES_DIR / "danger_privilege_and_integrity.json"
    plain_path = FIXTURES_DIR / "danger_privilege_and_integrity.plain.txt"
    expected_plain = plain_path.read_text(encoding="utf-8")
    expected_json = json_path.read_text(encoding="utf-8")
    expected_sha = json.loads(expected_json)["briefing_sha256"]

    # 1. --format plain with --verify-briefing-sha256 (matching).
    rc = main(["--input", str(json_path), "--format", "plain", "--verify-briefing-sha256", expected_sha])
    assert rc == EXIT_OK
    assert capsys.readouterr().out == expected_plain

    # 2. --format json to --output file.
    out_file = tmp_path / "rendered.json"
    rc2 = main(["--input", str(json_path), "--format", "json", "--output", str(out_file)])
    assert rc2 == EXIT_OK
    assert out_file.read_text(encoding="utf-8") == expected_json

    # 3. --verify-briefing-sha256 mismatch -> exit 1.
    rc3 = main(["--input", str(json_path), "--format", "plain", "--verify-briefing-sha256", "sha256:" + "0" * 64])
    assert rc3 == EXIT_VALIDATION_ERROR
    assert "briefing_sha256_mismatch" in capsys.readouterr().err

    # 4. Missing input file -> exit 2.
    rc4 = main(["--input", str(tmp_path / "does-not-exist.json"), "--format", "plain"])
    assert rc4 == EXIT_USAGE_ERROR
    assert "IO error" in capsys.readouterr().err


def test_cli_subprocess_module_invocation_and_stdin() -> None:
    json_path = FIXTURES_DIR / "plain_ordinary_update.json"
    plain_path = FIXTURES_DIR / "plain_ordinary_update.plain.txt"
    raw_bytes = json_path.read_bytes()
    expected_sha = json.loads(raw_bytes.decode("utf-8"))["briefing_sha256"]

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.review_document",
            "--input",
            "-",
            "--format",
            "plain",
            "--verify-briefing-sha256",
            expected_sha,
        ],
        input=raw_bytes,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr.decode("utf-8", errors="replace")
    assert proc.stdout.decode("utf-8") == plain_path.read_text(encoding="utf-8")

    # Verify bare (non-envelope) document JSON also works via CLI --format json.
    bare_doc_bytes = bytes(rfc8785.dumps(json.loads(raw_bytes.decode("utf-8"))["document"]))
    proc2 = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.review_document",
            "--input",
            "-",
            "--format",
            "json",
            "--verify-briefing-sha256",
            expected_sha,
        ],
        input=bare_doc_bytes,
        capture_output=True,
        check=False,
    )
    assert proc2.returncode == EXIT_OK, proc2.stderr.decode("utf-8", errors="replace")
    assert proc2.stdout == raw_bytes


# ---------------------------------------------------------------------------
# 7. Round 2 Hardening Regressions (Evidence, Total Order, Freeze, CLI, JCS)
# ---------------------------------------------------------------------------


def test_fail_closed_omitted_authoritative_status_flags() -> None:
    # 1. build_review_document requires display_completeness (cannot default to COMPLETE).
    with pytest.raises(TypeError):
        build_review_document(  # type: ignore[call-arg]
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(),
        )
    with pytest.raises(ReviewDocumentError) as exc_none_disp:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[],
            safety_score=_sample_score(),
            display_completeness=None,  # type: ignore[arg-type]
        )
    assert exc_none_disp.value.code == "missing_required_field"

    # 2. SafetyScore dataclass rejects omitted auto_refused.
    with pytest.raises(ReviewDocumentError) as exc_dc_ar:
        SafetyScore(
            score=92,
            band="plain",
            mechanical_ceiling=95,
            ai_deduction=0,
            deductions=(),
            caps_applied=(),
            if_wrong_summary="easily undone",
        )
    assert exc_dc_ar.value.code == "missing_required_field"

    # 3. Bare JSON omitting display_completeness, display_completeness.reasons,
    #    safety_score.auto_refused (even when score < floor), or coverage[].retreat fails closed.
    base_raw = json.loads((FIXTURES_DIR / "plain_ordinary_update.json").read_text(encoding="utf-8"))["document"]

    no_disp = copy.deepcopy(base_raw)
    del no_disp["display_completeness"]
    with pytest.raises(ReviewDocumentError) as exc_bare_disp:
        parse_review_json_bytes(bytes(rfc8785.dumps(no_disp)))
    assert exc_bare_disp.value.code == "missing_required_field"

    no_reasons = copy.deepcopy(base_raw)
    del no_reasons["display_completeness"]["reasons"]
    with pytest.raises(ReviewDocumentError) as exc_bare_reasons:
        parse_review_json_bytes(bytes(rfc8785.dumps(no_reasons)))
    assert exc_bare_reasons.value.code == "missing_required_field"

    no_auto_refused = copy.deepcopy(base_raw)
    no_auto_refused["safety_score"]["score"] = 35
    no_auto_refused["safety_score"]["band"] = "danger"
    no_auto_refused["safety_score"]["score_meaning"] = (
        "35/100: how much of this change passed tendcf's named checks, "
        "weighted by what goes wrong if it is wrong. It is not the chance this change is safe."
    )
    no_auto_refused["safety_score"]["auto_refuse_floor"] = 40
    del no_auto_refused["safety_score"]["auto_refused"]
    with pytest.raises(ReviewDocumentError) as exc_bare_ar:
        parse_review_json_bytes(bytes(rfc8785.dumps(no_auto_refused)))
    assert exc_bare_ar.value.code == "missing_required_field"

    no_retreat = copy.deepcopy(base_raw)
    del no_retreat["coverage"][0]["retreat"]
    with pytest.raises(ReviewDocumentError) as exc_bare_retreat:
        parse_review_json_bytes(bytes(rfc8785.dumps(no_retreat)))
    assert exc_bare_retreat.value.code == "missing_required_field"


def test_fail_closed_unexplained_positive_ai_deduction() -> None:
    # Bare ordinary document with ai_deduction=5, matching score/band/meaning, only mechanical
    # deduction, and no AI advisories must fail closed without recomputing score.
    base_doc = json.loads((FIXTURES_DIR / "plain_ordinary_update.json").read_text(encoding="utf-8"))["document"]
    unexplained = copy.deepcopy(base_doc)
    unexplained["safety_score"]["score"] = 87
    unexplained["safety_score"]["band"] = "notice"
    unexplained["safety_score"]["ai_deduction"] = 5
    unexplained["safety_score"]["score_meaning"] = (
        "87/100: how much of this change passed tendcf's named checks, "
        "weighted by what goes wrong if it is wrong. It is not the chance this change is safe."
    )
    unexplained["ai_advisories"] = []
    with pytest.raises(ReviewDocumentError) as exc_info:
        parse_review_json_bytes(bytes(rfc8785.dumps(unexplained)))
    assert exc_info.value.code == "ai_missing_citation"

    # A zero-point advisory alone still does not justify a positive ai_deduction.
    zero_adv = copy.deepcopy(unexplained)
    zero_adv["ai_advisories"] = [
        {
            "model": "gpt-6-astra",
            "family": "openai",
            "verdict": "advisory",
            "summary": "Zero-point note",
            "cited_key_paths": ["supervision/service/metrics-exporter"],
            "deduction_points": 0,
            "untrusted": True,
            "subtract_only": True,
            "cross_family_warning": False,
        }
    ]
    with pytest.raises(ReviewDocumentError) as exc_info2:
        parse_review_json_bytes(bytes(rfc8785.dumps(zero_adv)))
    assert exc_info2.value.code == "ai_missing_citation"


def test_total_ordering_breaks_ties_on_severity_verdict_and_cross_family_warning() -> None:
    ded_priv = {
        "source": "mechanical",
        "rule_id": "R-same",
        "points": 10,
        "severity": "privilege",
        "key_path": "supervision/service/demo-svc",
        "reason": "Identical reason",
    }
    ded_rev = {
        "source": "mechanical",
        "rule_id": "R-same",
        "points": 10,
        "severity": "reversible",
        "key_path": "supervision/service/demo-svc",
        "reason": "Identical reason",
    }
    adv_a = {
        "model": "gpt-6-astra",
        "family": "openai",
        "verdict": "flag-hunks",
        "summary": "Same summary",
        "cited_key_paths": ["supervision/service/demo-svc"],
        "deduction_points": 5,
        "cross_family_warning": False,
    }
    adv_b = {
        "model": "gpt-6-astra",
        "family": "openai",
        "verdict": "pause-rollout",
        "summary": "Same summary",
        "cited_key_paths": ["supervision/service/demo-svc"],
        "deduction_points": 5,
        "cross_family_warning": False,
    }
    adv_c = {
        "model": "gpt-6-astra",
        "family": "openai",
        "verdict": "flag-hunks",
        "summary": "Same summary",
        "cited_key_paths": ["supervision/service/demo-svc"],
        "deduction_points": 5,
        "cross_family_warning": True,
    }

    doc1 = build_review_document(
        metadata=_sample_metadata(),
        hunks=[_sample_hunk()],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(
            score=70,
            band="notice",
            mechanical_ceiling=80,
            ai_deduction=5,
            deductions=[ded_priv, ded_rev],
        ),
        display_completeness=_sample_display_completeness(),
        ai_advisories=[adv_a, adv_b, adv_c],
    )
    doc2 = build_review_document(
        metadata=_sample_metadata(),
        hunks=[_sample_hunk()],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(
            score=70,
            band="notice",
            mechanical_ceiling=80,
            ai_deduction=5,
            deductions=[ded_rev, ded_priv],
        ),
        display_completeness=_sample_display_completeness(),
        ai_advisories=[adv_b, adv_c, adv_a],
    )

    assert doc1 == doc2
    assert canonical_document_bytes(doc1) == canonical_document_bytes(doc2)
    assert compute_briefing_sha256(doc1) == compute_briefing_sha256(doc2)
    assert render_json(doc1) == render_json(doc2)
    assert render_plain(doc1) == render_plain(doc2)
    assert [d.severity for d in doc1.safety_score.deductions] == ["privilege", "reversible"]
    assert [(a.verdict, a.cross_family_warning) for a in doc1.ai_advisories] == [
        ("flag-hunks", False),
        ("flag-hunks", True),
        ("pause-rollout", False),
    ]

    # Strict envelope validation rejects reversed tied pairs.
    env = to_envelope(doc1)
    bad_deds_env = copy.deepcopy(env)
    bad_deds_env["document"]["safety_score"]["deductions"].reverse()
    with pytest.raises(ReviewDocumentError) as exc_deds:
        parse_review_json_bytes(bytes(rfc8785.dumps(bad_deds_env)))
    assert exc_deds.value.code == "non_canonical_order"

    bad_advs_env = copy.deepcopy(env)
    bad_advs_env["document"]["ai_advisories"].reverse()
    with pytest.raises(ReviewDocumentError) as exc_advs:
        parse_review_json_bytes(bytes(rfc8785.dumps(bad_advs_env)))
    assert exc_advs.value.code == "non_canonical_order"


def test_nested_hunk_values_are_deeply_frozen_and_detached() -> None:
    # 1. Parsed golden fixture forbids in-place mutation of nested mapping/list values.
    raw = (FIXTURES_DIR / "plain_ordinary_update.json").read_bytes()
    parsed_doc, orig_sha = parse_review_json_bytes(raw)
    with pytest.raises(TypeError):
        parsed_doc.hunks[0].new_value["restart"] = "never"
    assert compute_briefing_sha256(parsed_doc) == orig_sha

    # 2. Caller mutation of nested dict/list passed into ReviewHunk / build_review_document
    #    cannot alter the constructed frozen document or its digest.
    caller_old = {"cmd": ["/bin/echo", "old"], "nested": {"flag": True}}
    caller_new = {"cmd": ["/bin/echo", "new"], "nested": {"flag": False}}
    typed_hunk = ReviewHunk(
        domain="supervision",
        kind="service",
        entry_id="demo-svc",
        operation="modify",
        tier="plain",
        severity="notice",
        summary="Deep freeze test",
        old_value=caller_old,
        new_value=caller_new,
    )
    doc = build_review_document(
        metadata=_sample_metadata(),
        hunks=[typed_hunk],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(),
        display_completeness=_sample_display_completeness(),
    )
    sha_before = compute_briefing_sha256(doc)
    json_before = render_json(doc)

    # Mutate caller-owned containers aggressively.
    caller_old["cmd"].append("--tampered")
    caller_old["nested"]["flag"] = False
    caller_new["extra"] = "injected"

    assert compute_briefing_sha256(doc) == sha_before
    assert render_json(doc) == json_before
    with pytest.raises(TypeError):
        doc.hunks[0].new_value["nested"]["flag"] = True

    # Mutating exported to_dict() containers does not affect the frozen document.
    exported = doc.to_dict()
    exported["hunks"][0]["new_value"]["cmd"].append("--mutated-export")
    assert compute_briefing_sha256(doc) == sha_before


def test_malformed_enum_types_and_unsafe_diagnostics_fail_closed_safely() -> None:
    base_doc = json.loads((FIXTURES_DIR / "plain_ordinary_update.json").read_text(encoding="utf-8"))["document"]

    # 1. JSON array in hunk.tier -> coded ReviewDocumentError (never uncaught TypeError)
    #    and clean CLI refusal via stdin with empty stdout and no Python traceback.
    bad_tier = copy.deepcopy(base_doc)
    bad_tier["hunks"][0]["tier"] = ["danger"]
    bad_tier_bytes = bytes(rfc8785.dumps(bad_tier))

    with pytest.raises(ReviewDocumentError) as exc_tier:
        parse_review_json_bytes(bad_tier_bytes)
    assert exc_tier.value.code == "invalid_tier"

    proc_tier = subprocess.run(
        [sys.executable, "-m", "tendcf.review_document", "--input", "-", "--plain"],
        input=bad_tier_bytes,
        capture_output=True,
        check=False,
    )
    assert proc_tier.returncode == EXIT_VALIDATION_ERROR
    assert proc_tier.stdout == b""
    stderr_tier = proc_tier.stderr.decode("utf-8")
    assert "Traceback" not in stderr_tier
    assert "review_document: REFUSED: invalid_tier:" in stderr_tier
    assert len(stderr_tier.splitlines()) == 1

    # 2. Additional non-string enum types (unhashable list/dict) stay on ReviewDocumentError path.
    for mutator, expected_code in (
        (lambda d: d["hunks"][0].__setitem__("operation", ["modify"]), "invalid_operation"),
        (lambda d: d["hunks"][0].__setitem__("severity", {"bad": 1}), "invalid_severity"),
        (lambda d: d["metadata"].__setitem__("ceremony_class", ["ordinary"]), "invalid_ceremony_class"),
        (lambda d: d["coverage"][0].__setitem__("old_coverage", ["comprehensive"]), "invalid_coverage"),
        (lambda d: d["safety_score"]["deductions"][0].__setitem__("source", ["mechanical"]), "invalid_deduction_source"),
    ):
        cand = copy.deepcopy(base_doc)
        mutator(cand)
        with pytest.raises(ReviewDocumentError) as exc_enum:
            parse_review_json_bytes(bytes(rfc8785.dumps(cand)))
        assert exc_enum.value.code == expected_code

    # 3. Unexpected field name containing ESC and newline must be escaped in stderr (single safe line).
    bad_key = copy.deepcopy(base_doc)
    bad_key["evil\x1b[31m\nFAKE"] = 1
    bad_key_bytes = bytes(rfc8785.dumps(bad_key))
    proc_key = subprocess.run(
        [sys.executable, "-m", "tendcf.review_document", "--input", "-", "--json"],
        input=bad_key_bytes,
        capture_output=True,
        check=False,
    )
    assert proc_key.returncode == EXIT_VALIDATION_ERROR
    assert proc_key.stdout == b""
    stderr_key = proc_key.stderr.decode("utf-8")
    assert "\x1b" not in stderr_key
    assert len(stderr_key.splitlines()) == 1
    assert all(ch == "\n" or (0x20 <= ord(ch) <= 0x7E) for ch in stderr_key)
    assert "review_document: REFUSED: unexpected_field:" in stderr_key
    assert "\\x1b[31m\\x0aFAKE" in stderr_key


def test_cli_json_stdout_canonical_utf8_under_latin1_and_format_aliases(tmp_path: Path) -> None:
    doc = build_review_document(
        metadata=_sample_metadata(),
        hunks=[_sample_hunk(summary="Update café metrics exporter")],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(),
        display_completeness=_sample_display_completeness(),
    )
    input_bytes = render_json(doc).encode("utf-8")
    expected_sha = compute_briefing_sha256(doc)
    out_file = tmp_path / "canonical.json"

    import os

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "latin-1"

    proc_stdout = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.review_document",
            "--input",
            "-",
            "--json",
            "--verify-briefing-sha256",
            expected_sha,
        ],
        input=input_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc_stdout.returncode == EXIT_OK, proc_stdout.stderr.decode("utf-8", errors="replace")

    proc_file = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.review_document",
            "--input",
            "-",
            "--format",
            "json",
            "--output",
            str(out_file),
        ],
        input=input_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc_file.returncode == EXIT_OK, proc_file.stderr.decode("utf-8", errors="replace")
    assert proc_stdout.stdout == out_file.read_bytes()
    assert proc_stdout.stdout == input_bytes
    assert "café".encode("utf-8") in proc_stdout.stdout
    parsed_doc, parsed_sha = parse_review_json_bytes(proc_stdout.stdout, expected_briefing_sha256=expected_sha)
    assert parsed_doc == doc
    assert parsed_sha == expected_sha

    # --plain alias matches --format plain; conflicting flags fail closed with EXIT_USAGE_ERROR.
    proc_plain = subprocess.run(
        [sys.executable, "-m", "tendcf.review_document", "--input", "-", "--plain"],
        input=input_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc_plain.returncode == EXIT_OK
    assert proc_plain.stdout == render_plain(doc).encode("utf-8")

    proc_conflict = subprocess.run(
        [sys.executable, "-m", "tendcf.review_document", "--input", "-", "--plain", "--json"],
        input=input_bytes,
        capture_output=True,
        check=False,
    )
    assert proc_conflict.returncode == EXIT_USAGE_ERROR
    assert proc_conflict.stdout == b""


@pytest.mark.parametrize("bad_num", [1e20, -1e20, float(2**53), 2**53, -(2**53)])
def test_fail_closed_non_roundtrippable_jcs_numbers(bad_num: int | float) -> None:
    with pytest.raises(ReviewDocumentError) as exc_build:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk(new_value={"val": bad_num})],
            coverage=[_sample_coverage()],
            safety_score=_sample_score(),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_build.value.code == "invalid_number"

    base_doc = json.loads((FIXTURES_DIR / "plain_ordinary_update.json").read_text(encoding="utf-8"))["document"]
    base_doc["hunks"][0]["new_value"] = {"val": bad_num}
    with pytest.raises(ReviewDocumentError) as exc_parse:
        parse_review_json_bytes(json.dumps(base_doc).encode("utf-8"))
    assert exc_parse.value.code == "invalid_number"


def test_supported_jcs_numbers_roundtrip_parse_render_parse() -> None:
    good_values = {
        "zero": 0,
        "max_safe": MAX_SAFE_JSON_INT,
        "min_safe": -MAX_SAFE_JSON_INT,
        "frac": 3.5,
        "sci_float": 1e21,
    }
    doc = build_review_document(
        metadata=_sample_metadata(),
        hunks=[_sample_hunk(new_value=good_values)],
        coverage=[_sample_coverage()],
        safety_score=_sample_score(),
        display_completeness=_sample_display_completeness(),
    )
    first_json = render_json(doc).encode("utf-8")
    parsed_doc, sha1 = parse_review_json_bytes(first_json)
    second_json = render_json(parsed_doc).encode("utf-8")
    _, sha2 = parse_review_json_bytes(second_json, expected_briefing_sha256=sha1)
    assert first_json == second_json
    assert sha1 == sha2


# ---------------------------------------------------------------------------
# 8. Round 3 Hardening Regressions (G-4 Dev-Path Label, Strict Defaults, Bounds, Usage Safety)
# ---------------------------------------------------------------------------


def test_dev_path_symlink_requires_content_not_bound_label_on_both_sides() -> None:
    dev_val = {"state": "present", "target": {"dev_path": "/Users/demo/src/test"}}
    base_doc = json.loads((FIXTURES_DIR / "plain_ordinary_update.json").read_text(encoding="utf-8"))["document"]

    # 1. new_value with target.dev_path without label -> refused on bare parse and builder.
    bare_new = copy.deepcopy(base_doc)
    bare_new["coverage"] = [
        {"domain": "dots", "old_coverage": "not-yet-migrated", "new_coverage": "not-yet-migrated", "retreat": False}
    ]
    bare_new["hunks"] = [
        {
            "domain": "dots",
            "kind": "symlink",
            "entry_id": "/Users/demo/.config/demo",
            "operation": "add",
            "tier": "notice",
            "severity": "reversible",
            "summary": "Add developer-link symlink",
            "new_value": dev_val,
        }
    ]
    bare_new["safety_score"]["deductions"] = []
    with pytest.raises(ReviewDocumentError) as exc_new:
        parse_review_json_bytes(bytes(rfc8785.dumps(bare_new)))
    assert exc_new.value.code == "missing_dev_path_warning"

    with pytest.raises(ReviewDocumentError) as exc_new_b:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[
                _sample_hunk(
                    domain="dots",
                    kind="symlink",
                    entry_id="/Users/demo/.config/demo",
                    operation="add",
                    new_value=dev_val,
                    labels=[],
                )
            ],
            coverage=[_sample_coverage(domain="dots", old_coverage="not-yet-migrated", new_coverage="not-yet-migrated")],
            safety_score=_sample_score(deductions=[]),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_new_b.value.code == "missing_dev_path_warning"

    # Supplying exact "content not bound" label succeeds and renders visibly.
    bare_new_ok = copy.deepcopy(bare_new)
    bare_new_ok["hunks"][0]["labels"] = ["content not bound"]
    doc_new_ok, _ = parse_review_json_bytes(bytes(rfc8785.dumps(bare_new_ok)))
    assert "Labels:    content not bound" in render_plain(doc_new_ok)

    # 2. old_value with target.dev_path without label -> refused on bare parse and builder.
    bare_old = copy.deepcopy(bare_new)
    bare_old["hunks"][0] = {
        "domain": "dots",
        "kind": "symlink",
        "entry_id": "/Users/demo/.config/demo",
        "operation": "tombstone_remove",
        "tier": "caution",
        "severity": "reversible",
        "summary": "Remove developer-link symlink",
        "old_value": dev_val,
        "new_value": {"state": "absent"},
    }
    with pytest.raises(ReviewDocumentError) as exc_old:
        parse_review_json_bytes(bytes(rfc8785.dumps(bare_old)))
    assert exc_old.value.code == "missing_dev_path_warning"

    bare_old_ok = copy.deepcopy(bare_old)
    bare_old_ok["hunks"][0]["labels"] = ["content not bound"]
    doc_old_ok, _ = parse_review_json_bytes(bytes(rfc8785.dumps(bare_old_ok)))
    assert "Labels:    content not bound" in render_plain(doc_old_ok)


@pytest.mark.parametrize("bad_val", [False, 0, None, [], {}])
def test_malformed_key_path_and_score_meaning_rejected_not_defaulted(bad_val: Any) -> None:
    base_doc = json.loads((FIXTURES_DIR / "plain_ordinary_update.json").read_text(encoding="utf-8"))["document"]

    # 1. Bare JSON parser rejects non-string key_path and score_meaning.
    bad_kp_doc = copy.deepcopy(base_doc)
    bad_kp_doc["hunks"][0]["key_path"] = bad_val
    with pytest.raises(ReviewDocumentError) as exc_kp:
        parse_review_json_bytes(bytes(rfc8785.dumps(bad_kp_doc)))
    assert exc_kp.value.code == "invalid_type"

    bad_sm_doc = copy.deepcopy(base_doc)
    bad_sm_doc["safety_score"]["score_meaning"] = bad_val
    with pytest.raises(ReviewDocumentError) as exc_sm:
        parse_review_json_bytes(bytes(rfc8785.dumps(bad_sm_doc)))
    assert exc_sm.value.code == "invalid_type"

    # 2. Builder rejects non-string key_path and score_meaning too.
    with pytest.raises(ReviewDocumentError) as exc_kp_b:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk(key_path=bad_val)],
            coverage=[_sample_coverage()],
            safety_score=_sample_score(),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_kp_b.value.code == "invalid_type"

    with pytest.raises(ReviewDocumentError) as exc_sm_b:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk()],
            coverage=[_sample_coverage()],
            safety_score=_sample_score(score_meaning=bad_val),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_sm_b.value.code == "invalid_type"


def test_envelope_nesting_depth_and_size_bounds_roundtrip_consistently(monkeypatch: pytest.MonkeyPatch) -> None:
    def _nest(levels: int) -> Any:
        val: Any = 0
        for _ in range(levels):
            val = [val]
        return val

    base_doc = json.loads((FIXTURES_DIR / "plain_ordinary_update.json").read_text(encoding="utf-8"))["document"]

    # 60 nested arrays inside hunk.new_value -> envelope depth == 4 + 60 == 64 -> succeeds and round-trips.
    doc60_dict = copy.deepcopy(base_doc)
    doc60_dict["hunks"][0]["new_value"] = _nest(60)
    doc60_bare = bytes(rfc8785.dumps(doc60_dict))
    doc60, sha60 = parse_review_json_bytes(doc60_bare)
    env60_bytes = render_json(doc60).encode("utf-8")
    doc60_rt, sha60_rt = parse_review_json_bytes(env60_bytes, expected_briefing_sha256=sha60)
    assert doc60_rt == doc60
    assert sha60_rt == sha60

    # 61 nested arrays -> envelope depth == 65 > 64 -> refused consistently on BOTH bare parse and builder.
    doc61_dict = copy.deepcopy(base_doc)
    doc61_dict["hunks"][0]["new_value"] = _nest(61)
    with pytest.raises(ReviewDocumentError) as exc_bare61:
        parse_review_json_bytes(bytes(rfc8785.dumps(doc61_dict)))
    assert exc_bare61.value.code == "nesting_depth_exceeded"

    with pytest.raises(ReviewDocumentError) as exc_build61:
        build_review_document(
            metadata=_sample_metadata(),
            hunks=[_sample_hunk(new_value=_nest(61))],
            coverage=[_sample_coverage()],
            safety_score=_sample_score(),
            display_completeness=_sample_display_completeness(),
        )
    assert exc_build61.value.code == "nesting_depth_exceeded"

    # Byte-size envelope boundary: bare input that fits under MAX_INPUT_BYTES but whose
    # {briefing_sha256, document} envelope exceeds MAX_INPUT_BYTES fails closed before emission.
    import tendcf.review_document as rd_mod

    bare_normal = bytes(rfc8785.dumps(base_doc))
    normal_doc, _ = parse_review_json_bytes(bare_normal)
    normal_env_len = len(render_json(normal_doc).encode("utf-8"))
    assert len(bare_normal) < normal_env_len
    monkeypatch.setattr(rd_mod, "MAX_INPUT_BYTES", len(bare_normal))
    with pytest.raises(ReviewDocumentError) as exc_size_bare:
        parse_review_json_bytes(bare_normal)
    assert exc_size_bare.value.code == "input_too_large"
    with pytest.raises(ReviewDocumentError) as exc_size_emit:
        render_json(normal_doc)
    assert exc_size_emit.value.code == "input_too_large"


def test_cli_usage_errors_escape_controls_and_reject_repeated_conflicting_format() -> None:
    raw = (FIXTURES_DIR / "plain_ordinary_update.json").read_bytes()

    # Unknown option containing literal ESC and LF must be sanitized to one printable ASCII line.
    proc_bad_opt = subprocess.run(
        [sys.executable, "-m", "tendcf.review_document", "--input", "-", "--bad\x1b[31m\nFAKE"],
        input=raw,
        capture_output=True,
        check=False,
    )
    assert proc_bad_opt.returncode == EXIT_USAGE_ERROR
    assert proc_bad_opt.stdout == b""
    stderr_opt = proc_bad_opt.stderr.decode("utf-8")
    assert "\x1b" not in stderr_opt
    assert len(stderr_opt.splitlines()) == 1
    assert all(ch == "\n" or (0x20 <= ord(ch) <= 0x7E) for ch in stderr_opt)
    assert "review_document: usage error:" in stderr_opt
    assert "\\x1b[31m\\x0aFAKE" in stderr_opt

    # Repeated conflicting --format plain --format json fails closed with EXIT_USAGE_ERROR.
    proc_rep = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.review_document",
            "--input",
            "-",
            "--format",
            "plain",
            "--format",
            "json",
        ],
        input=raw,
        capture_output=True,
        check=False,
    )
    assert proc_rep.returncode == EXIT_USAGE_ERROR
    assert proc_rep.stdout == b""
    assert "conflicting format flags" in proc_rep.stderr.decode("utf-8")
