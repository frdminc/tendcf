"""Stage 8 decoupled adapter bridge: `risk_score` + `prechange_review` -> `review_document`.

Builds a validated, canonical R14 `review_document.ReviewDocument` (plus RFC 8785 JCS
`{briefing_sha256, document}` JSON, terminal-safe ASCII `--plain` text, and deterministic
`briefing_sha256`) from:
- a canonical `goal-diff` document (Schema v5-v11, mapping or strict JSON bytes/str),
- a pre-computed `risk_score.ScoreResult`,
- required explicit `review_document.DisplayCompleteness` evidence (never fabricated), and
- optional `prechange_review.PrechangeReviewResult` records.

Security & governance invariants (strictly decoupled; zero edits to sibling modules):
- **Hold (b) / Advisory-only (`X-safety-05`, `E4`, `D29`):** strictly display/advisory-only;
  always preserves `advisory_only=True`, `owner_consent_required=True`, `untrusted=True`,
  and `subtract_only=True`. Zero signing authority, zero approval records, zero network
  calls, zero filesystem writes, zero mutation of caller inputs.
- **Coverage-retreat reconciliation (`E3` vs `§9.7`):** `risk_score.py` classifies
  `not-yet-migrated -> undeclared` as a coverage retreat (`R-cov-1`, management -45, cap 40),
  whereas `review_document.is_coverage_retreat` returns `False` and `DomainCoverage` refuses
  `retreat=True` for that transition. Rather than silently downgrading `retreat` to `False`
  or weakening either module's invariants, this bridge explicitly fails closed with
  `ReviewBriefingBridgeError(code="coverage_retreat_semantics_conflict")` whenever
  `not-yet-migrated -> undeclared` appears, and verifies `R-cov-1` / `R-cov-2` parity on
  all other coverage transitions.
- **Operator Ruling 2026-12-18 `Q7` (30-pt aggregate AI cap):** verifies
  `risk_score.MAX_AI_AGGREGATE_DEDUCTION == review_document.MAX_AI_DEDUCTION == 30`,
  verifies `raw_ai_deduction` / `ai_deduction` / `ai_deduction_capped` consistency across
  all applied key-path-cited AI findings, and deterministically allocates the aggregate
  30-pt cap across reviewers so neither `SafetyScore.deductions` (`source="ai"`) nor
  `ReviewDocument.ai_advisories` ever exceeds 30 points in total.
- **Fail-closed verification:** refuses `INCONCLUSIVE` pre-change reviews (`error_code`
  set or `"reviewer-inconclusive"` flag), malformed inputs, duplicate JSON keys, non-finite
  numbers, mismatched host/baseline/proposed digests, missing or non-existent citations,
  fabricated or missing `display_completeness` / `auto_refused` evidence, score/cap/band
  tampering, cross-family disagreements missing cap 70, and `pause-rollout` / unknown-family
  reviews missing cap 60.

Key-path mapping (lossless across modules):
- `hunks/<domain>/<kind>/<entry_id>` -> `<domain>/<kind>/<entry_id>`
- `coverage_changes/<domain>` -> `<domain>/coverage`
- `version_bump` -> `version_bump/version_bump/<old>-to-<new>`
"""

from __future__ import annotations

import copy
import hmac
import json
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import rfc8785

from .prechange_review import (
    SUBSTANTIVE_RISK_FLAGS,
    HunkCitation,
    PrechangeReviewResult,
    PrechangeVerdict,
)
from .review_document import (
    BASE_SCORE as DOC_BASE_SCORE,
)
from .review_document import (
    MAX_AI_DEDUCTION as DOC_MAX_AI_DEDUCTION,
)
from .review_document import (
    SCORE_MAX,
    SCORE_MIN,
    AIAdvisoryFinding,
    DisplayCompleteness,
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
    compute_briefing_sha256,
    render_json,
    render_plain,
    sanitize_plain_text,
    validate_review_document,
)
from .review_document import (
    SEVERITY_RANK as DOC_SEVERITY_RANK,
)
from .review_document import (
    is_coverage_retreat as doc_is_coverage_retreat,
)
from .risk_score import (
    BASE_SCORE as RISK_BASE_SCORE,
)
from .risk_score import (
    CAP_AI_FAMILY_DISAGREEMENT,
    CAP_CHECK_FAILED,
    CAP_HIGH_SEVERITY,
    CAP_NON_COMPREHENSIVE_DOMAIN,
    DIFF_COVERAGE_VALUES,
    MAX_AI_AGGREGATE_DEDUCTION,
    MAX_INPUT_BYTES,
    MAX_JSON_NESTING_DEPTH,
    MAX_JSON_NODES,
    MAX_SAFE_INT,
    RULE_SET_VERSION,
    SUPPORTED_DIFF_SCHEMA_VERSIONS,
    TRUST_DOMAIN,
    AppliedAIFinding,
    CapApplied,
    Deduction,
    IgnoredAIFinding,
    RiskScoreError,
    ScoreResult,
    ai_review_from_prechange_result,
    collect_diff_key_paths,
    rule_set_digest,
    score_band,
)
from .risk_score import (
    TIER_RANK as RISK_TIER_RANK,
)

__all__ = [
    "ADAPTER_AI_CAP",
    "AllocatedAIFinding",
    "CoverageTransitionReconciliation",
    "ReviewBriefingBridgeError",
    "ReviewBriefingBundle",
    "allocate_ai_deductions",
    "build_review_briefing",
    "is_risk_score_coverage_retreat",
    "map_diff_key_path_to_review_key_path",
    "reconcile_coverage_transition",
]

ADAPTER_AI_CAP = 30

_ALLOWED_DIFF_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "host",
        "baseline_sha256",
        "proposed_sha256",
        "version_bump",
        "coverage_changes",
        "hunks",
    }
)
_GUARD_KINDS: frozenset[str] = frozenset({"interlock", "unit-writer", "unit-package", "link-writer"})
_TRUST_TIER_STRICTNESS_VALUES: frozenset[str] = frozenset({"operator", "managed", "consented"})
_CONFLICT_POLICIES: frozenset[str] = frozenset({"refuse", "backup", "overwrite"})
_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
_HOST_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")

_VERDICT_TO_TIER: dict[PrechangeVerdict, str] = {
    PrechangeVerdict.PROCEED_TO_OWNER_CONSENT: "plain",
    PrechangeVerdict.FLAG_HUNKS: "caution",
    PrechangeVerdict.PAUSE_ROLLOUT: "danger",
}
_AI_TIER_TO_DOC_SEVERITY: dict[str, str] = {
    "danger": "management",
    "caution": "reversible",
    "notice": "notice",
    "plain": "notice",
}


class ReviewBriefingBridgeError(ValueError):
    """Fail-closed typed error raised when bridging diff, score, and review inputs."""

    def __init__(self, code: str, message: str) -> None:
        safe_code = _safe_diag(code)
        safe_message = _safe_diag(message)
        self.code = safe_code
        self.message = safe_message
        super().__init__(f"{safe_code}: {safe_message}")


@dataclass(frozen=True)
class CoverageTransitionReconciliation:
    """Comparison of `risk_score` (`E3`) and `review_document` (`§9.7`) retreat classification."""

    domain: str
    old_coverage: str
    new_coverage: str
    risk_score_retreat: bool
    review_document_retreat: bool
    conflict: bool
    reason: str


@dataclass(frozen=True)
class AllocatedAIFinding:
    """One applied key-path-cited AI finding with its capped Q7 point allocation."""

    finding: AppliedAIFinding
    applied_points: int
    trimmed_points: int

    def __post_init__(self) -> None:
        if not isinstance(self.finding, AppliedAIFinding):
            raise ReviewBriefingBridgeError("invalid_ai_finding", "finding must be AppliedAIFinding")
        if not _is_exact_int(self.applied_points) or not (0 <= self.applied_points <= ADAPTER_AI_CAP):
            raise ReviewBriefingBridgeError(
                "invalid_ai_deduction",
                f"applied_points must be exact int in 0..{ADAPTER_AI_CAP}",
            )
        if not _is_exact_int(self.trimmed_points) or self.trimmed_points < 0:
            raise ReviewBriefingBridgeError(
                "invalid_ai_deduction",
                "trimmed_points must be a non-negative exact int",
            )
        if self.applied_points + self.trimmed_points != self.finding.deduction:
            raise ReviewBriefingBridgeError(
                "ai_deduction_mismatch",
                "applied_points + trimmed_points must equal finding.deduction",
            )


@dataclass(frozen=True)
class ReviewBriefingBundle:
    """Canonical advisory-only Stage 8 review briefing derived from verified inputs."""

    document: ReviewDocument
    briefing_sha256: str
    json_text: str
    plain_text: str
    coverage_reconciliations: tuple[CoverageTransitionReconciliation, ...]
    advisory_only: bool = True
    owner_consent_required: bool = True

    def __post_init__(self) -> None:
        if type(self.advisory_only) is not bool or self.advisory_only is not True:
            raise ReviewBriefingBridgeError(
                "advisory_only_required",
                "ReviewBriefingBundle.advisory_only must always be True",
            )
        if type(self.owner_consent_required) is not bool or self.owner_consent_required is not True:
            raise ReviewBriefingBridgeError(
                "owner_consent_required",
                "ReviewBriefingBundle.owner_consent_required must always be True",
            )
        if not isinstance(self.document, ReviewDocument):
            raise ReviewBriefingBridgeError("invalid_document", "document must be ReviewDocument")
        if not isinstance(self.briefing_sha256, str) or not _SHA256_RE.match(self.briefing_sha256):
            raise ReviewBriefingBridgeError("invalid_sha256", "briefing_sha256 must match sha256:<64-hex>")
        computed = compute_briefing_sha256(self.document)
        if not hmac.compare_digest(self.briefing_sha256, computed):
            raise ReviewBriefingBridgeError(
                "briefing_sha256_mismatch",
                f"briefing_sha256 {self.briefing_sha256} disagrees with computed {computed}",
            )


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def _safe_diag(value: Any) -> str:
    if isinstance(value, str):
        try:
            return sanitize_plain_text(value)
        except ReviewDocumentError:
            return sanitize_plain_text(repr(value))
    return sanitize_plain_text(repr(value))


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def _is_exact_bool(value: Any) -> bool:
    return type(value) is bool


_INVISIBLE_UNICODE_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp", "Zs"})


def _has_control_chars(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F) or (0xD800 <= cp <= 0xDFFF) or cp in (0x2028, 0x2029):
            return True
    return False


def _has_visible_char(text: str) -> bool:
    return any(unicodedata.category(ch) not in _INVISIBLE_UNICODE_CATEGORIES for ch in text)


def _verify_cross_module_constants() -> None:
    if (
        MAX_AI_AGGREGATE_DEDUCTION != ADAPTER_AI_CAP
        or DOC_MAX_AI_DEDUCTION != ADAPTER_AI_CAP
    ):
        raise ReviewBriefingBridgeError(
            "constant_mismatch",
            (
                f"Q7 AI deduction cap constants diverged "
                f"(risk_score={MAX_AI_AGGREGATE_DEDUCTION}, "
                f"review_document={DOC_MAX_AI_DEDUCTION}, expected={ADAPTER_AI_CAP})"
            ),
        )
    if RISK_BASE_SCORE != DOC_BASE_SCORE or DOC_BASE_SCORE != SCORE_MAX:
        raise ReviewBriefingBridgeError(
            "constant_mismatch",
            f"base score constants diverged (risk_score={RISK_BASE_SCORE}, review_document={DOC_BASE_SCORE})",
        )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ReviewBriefingBridgeError("duplicate_json_key", f"duplicate JSON object key {k!r}")
        obj[k] = v
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ReviewBriefingBridgeError("invalid_json", f"non-standard JSON constant {token!r} is forbidden")


def _check_json_value_safety(value: Any, *, label: str) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > MAX_JSON_NESTING_DEPTH:
            raise ReviewBriefingBridgeError(
                "nesting_depth_exceeded",
                f"{label} exceeds maximum JSON nesting depth ({MAX_JSON_NESTING_DEPTH})",
            )
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise ReviewBriefingBridgeError(
                "node_budget_exceeded",
                f"{label} exceeds maximum JSON node count ({MAX_JSON_NODES})",
            )
        if cur is None or _is_exact_bool(cur):
            continue
        if isinstance(cur, str):
            if _has_control_chars(cur):
                raise ReviewBriefingBridgeError(
                    "invalid_text",
                    f"{label} contains forbidden control character, surrogate, or line separator",
                )
            continue
        if _is_exact_int(cur):
            if abs(cur) > MAX_SAFE_INT:
                raise ReviewBriefingBridgeError(
                    "integer_out_of_range",
                    f"{label} contains integer outside RFC 8785 safe range",
                )
            continue
        if isinstance(cur, float):
            if not math.isfinite(cur):
                raise ReviewBriefingBridgeError(
                    "non_finite_number",
                    f"{label} contains non-finite float {cur!r}",
                )
            continue
        if isinstance(cur, Mapping):
            next_depth = depth + 1
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise ReviewBriefingBridgeError(
                        "non_string_key",
                        f"{label} contains non-string mapping key {type(k).__name__}",
                    )
                if _has_control_chars(k):
                    raise ReviewBriefingBridgeError(
                        "invalid_text",
                        f"{label} contains mapping key with forbidden control character, surrogate, or line separator",
                    )
                stack.append((v, next_depth))
            continue
        if isinstance(cur, (list, tuple)):
            next_depth = depth + 1
            for item in cur:
                stack.append((item, next_depth))
            continue
        raise ReviewBriefingBridgeError(
            "unsupported_json_type",
            f"{label} contains unsupported value type {type(cur).__name__}",
        )


def _jcs_bytes(value: Any, *, label: str) -> bytes:
    try:
        return bytes(rfc8785.dumps(value))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ReviewBriefingBridgeError("jcs_error", f"{label} is not JCS-representable: {exc}") from exc


def _jcs_equal(a: Any, b: Any, *, label: str) -> bool:
    return hmac.compare_digest(_jcs_bytes(a, label=label), _jcs_bytes(b, label=label))


def _jcs_text(value: Any, *, label: str) -> str:
    return _jcs_bytes(value, label=label).decode("utf-8")


def _clone_json_container(value: Any, *, label: str) -> dict[str, Any]:
    """Detach caller mapping into fresh plain dicts/lists without mutating caller data."""
    _check_json_value_safety(value, label=label)
    if not isinstance(value, Mapping):
        raise ReviewBriefingBridgeError("invalid_diff", f"{label} must be a JSON object")

    def _detach(node: Any) -> Any:
        if node is None or _is_exact_bool(node) or _is_exact_int(node) or isinstance(node, (float, str)):
            return node
        if isinstance(node, Mapping):
            return {k: _detach(v) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [_detach(item) for item in node]
        raise ReviewBriefingBridgeError(
            "unsupported_json_type",
            f"{label} contains unsupported value type {type(node).__name__}",
        )

    detached = _detach(value)
    _jcs_bytes(detached, label=label)
    return detached


def is_risk_score_coverage_retreat(old_coverage: str, new_coverage: str) -> bool:
    """Return True iff `risk_score.py` classifies `old_coverage -> new_coverage` as a retreat (`R-cov-1`).

    Matches `tendcf.risk_score._is_coverage_retreat`:
    - leaving `comprehensive`,
    - entering `deliberately-unmanaged`, or
    - retreating `not-yet-migrated -> undeclared` (E3).
    """
    if not isinstance(old_coverage, str) or old_coverage not in DIFF_COVERAGE_VALUES:
        raise ReviewBriefingBridgeError("invalid_coverage", f"invalid old_coverage {old_coverage!r}")
    if not isinstance(new_coverage, str) or new_coverage not in DIFF_COVERAGE_VALUES:
        raise ReviewBriefingBridgeError("invalid_coverage", f"invalid new_coverage {new_coverage!r}")
    if old_coverage == "comprehensive" and new_coverage != "comprehensive":
        return True
    if old_coverage != "deliberately-unmanaged" and new_coverage == "deliberately-unmanaged":
        return True
    return old_coverage == "not-yet-migrated" and new_coverage == "undeclared"


def reconcile_coverage_transition(
    domain: str,
    old_coverage: str,
    new_coverage: str,
) -> CoverageTransitionReconciliation:
    """Explicitly compare `risk_score` (`E3`) and `review_document` (`§9.7`) retreat semantics."""
    if not isinstance(domain, str) or not _IDENTIFIER_RE.match(domain):
        raise ReviewBriefingBridgeError("invalid_coverage_domain", f"invalid domain identifier {domain!r}")
    risk_retreat = is_risk_score_coverage_retreat(old_coverage, new_coverage)
    try:
        doc_retreat = doc_is_coverage_retreat(old_coverage, new_coverage)
    except ReviewDocumentError as exc:
        raise ReviewBriefingBridgeError("invalid_coverage", exc.detail) from exc
    if old_coverage == new_coverage:
        raise ReviewBriefingBridgeError(
            "noop_coverage_change",
            f"coverage_changes/{domain} has identical old and new ({old_coverage!r})",
        )
    conflict = risk_retreat != doc_retreat
    if conflict:
        reason = (
            f"coverage_changes/{domain} transition {old_coverage} -> {new_coverage} is classified "
            f"as retreat={risk_retreat} by risk_score (E3 / R-cov-1) but retreat={doc_retreat} by "
            "review_document.is_coverage_retreat (§9.7); refusing fail-closed rather than weakening "
            "either module's invariants"
        )
    else:
        reason = "aligned"
    return CoverageTransitionReconciliation(
        domain=domain,
        old_coverage=old_coverage,
        new_coverage=new_coverage,
        risk_score_retreat=risk_retreat,
        review_document_retreat=doc_retreat,
        conflict=conflict,
        reason=reason,
    )


def map_diff_key_path_to_review_key_path(
    diff_key_path: str,
    *,
    version_bump: Mapping[str, int] | None = None,
) -> str:
    """Map a `risk_score`/`prechange_review` key path to its canonical `review_document` key path."""
    if not isinstance(diff_key_path, str) or not diff_key_path or _has_control_chars(diff_key_path):
        raise ReviewBriefingBridgeError("invalid_key_path", f"invalid diff key_path {diff_key_path!r}")
    if diff_key_path == "version_bump":
        if not isinstance(version_bump, Mapping) or set(version_bump.keys()) != {"old", "new"}:
            raise ReviewBriefingBridgeError(
                "invalid_key_path",
                "version_bump key_path requires version_bump={'old': int, 'new': int}",
            )
        old_v = version_bump["old"]
        new_v = version_bump["new"]
        if not _is_exact_int(old_v) or not _is_exact_int(new_v) or old_v < 1 or new_v <= old_v:
            raise ReviewBriefingBridgeError("invalid_version_bump", "invalid version_bump bounds")
        return f"version_bump/version_bump/{old_v}-to-{new_v}"
    if diff_key_path.startswith("coverage_changes/"):
        dom = diff_key_path[len("coverage_changes/") :]
        if not _IDENTIFIER_RE.match(dom):
            raise ReviewBriefingBridgeError("invalid_key_path", f"invalid coverage domain in {diff_key_path!r}")
        return f"{dom}/coverage"
    if diff_key_path.startswith("hunks/"):
        rest = diff_key_path[len("hunks/") :]
        parts = rest.split("/", 2)
        if len(parts) != 3 or not all(parts):
            raise ReviewBriefingBridgeError("invalid_key_path", f"malformed hunk key_path {diff_key_path!r}")
        dom, kind, _entry_id = parts
        if not _IDENTIFIER_RE.match(dom) or not _IDENTIFIER_RE.match(kind):
            raise ReviewBriefingBridgeError("invalid_key_path", f"invalid domain/kind in {diff_key_path!r}")
        return rest
    raise ReviewBriefingBridgeError("invalid_key_path", f"unsupported diff key_path prefix: {diff_key_path!r}")


def allocate_ai_deductions(
    findings: Sequence[AppliedAIFinding],
    *,
    aggregate_cap: int = ADAPTER_AI_CAP,
) -> tuple[tuple[AllocatedAIFinding, ...], int, int, bool]:
    """Deterministically allocate the Q7 30-pt aggregate AI cap across all applied findings."""
    if not _is_exact_int(aggregate_cap) or aggregate_cap != ADAPTER_AI_CAP:
        raise ReviewBriefingBridgeError(
            "invalid_ai_cap",
            f"aggregate_cap must equal ruled Q7 constant {ADAPTER_AI_CAP}, got {aggregate_cap!r}",
        )
    if isinstance(findings, (str, bytes, Mapping)) or not isinstance(findings, Sequence):
        raise ReviewBriefingBridgeError("invalid_ai_finding", "findings must be a sequence of AppliedAIFinding")
    checked: list[AppliedAIFinding] = []
    for idx, f in enumerate(findings):
        if not isinstance(f, AppliedAIFinding):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_applied[{idx}] must be AppliedAIFinding",
            )
        if not _is_exact_bool(f.untrusted) or f.untrusted is not True:
            raise ReviewBriefingBridgeError(
                "ai_untrusted_required",
                f"ai_findings_applied[{idx}].untrusted must be True",
            )
        if not isinstance(f.key_path, str) or not f.key_path or _has_control_chars(f.key_path):
            raise ReviewBriefingBridgeError(
                "missing_citation",
                f"ai_findings_applied[{idx}] missing valid key_path citation",
            )
        if not _is_exact_int(f.deduction):
            raise ReviewBriefingBridgeError(
                "invalid_ai_deduction",
                f"ai_findings_applied[{idx}].deduction must be an exact int",
            )
        if f.deduction < 0:
            raise ReviewBriefingBridgeError(
                "ai_raise_attempt",
                f"ai_findings_applied[{idx}].deduction={f.deduction} is negative; AI is subtract-only",
            )
        if f.deduction > MAX_SAFE_INT:
            raise ReviewBriefingBridgeError(
                "invalid_ai_deduction",
                f"ai_findings_applied[{idx}].deduction exceeds safe integer range",
            )
        if (
            not isinstance(f.reason, str)
            or not f.reason.strip()
            or _has_control_chars(f.reason)
            or not _has_visible_char(f.reason)
        ):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_applied[{idx}].reason must be a non-empty single-line string",
            )
        if not isinstance(f.family, str) or not f.family.strip() or _has_control_chars(f.family):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_applied[{idx}].family must be a non-empty single-line string",
            )
        if not isinstance(f.reviewer_id, str) or _has_control_chars(f.reviewer_id):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_applied[{idx}].reviewer_id must be a single-line string",
            )
        if not isinstance(f.model, str) or _has_control_chars(f.model):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_applied[{idx}].model must be a single-line string",
            )
        if f.tier is not None and (not isinstance(f.tier, str) or f.tier not in RISK_TIER_RANK):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_applied[{idx}].tier invalid: {f.tier!r}",
            )
        checked.append(f)

    ordered = sorted(
        checked,
        key=lambda f: (f.key_path, f.family, f.reviewer_id, f.model, f.deduction, f.reason, f.tier or ""),
    )
    raw_total = sum(f.deduction for f in ordered)
    if raw_total > MAX_SAFE_INT:
        raise ReviewBriefingBridgeError(
            "integer_out_of_range",
            "aggregate raw_ai_deduction exceeds RFC 8785 safe integer range",
        )
    remaining = aggregate_cap
    allocations: list[AllocatedAIFinding] = []
    for f in ordered:
        applied = min(f.deduction, remaining)
        trimmed = f.deduction - applied
        remaining -= applied
        allocations.append(
            AllocatedAIFinding(
                finding=f,
                applied_points=applied,
                trimmed_points=trimmed,
            )
        )
    capped_total = min(raw_total, aggregate_cap)
    was_capped = raw_total > aggregate_cap
    return tuple(allocations), raw_total, capped_total, was_capped


# ---------------------------------------------------------------------------
# Strict input validation helpers
# ---------------------------------------------------------------------------


def _validate_entry_side_basics(
    dom: str,
    kind: str,
    entry_id: str,
    side: str,
    entry: Mapping[str, Any],
) -> None:
    where = f"hunks/{dom}/{kind}/{entry_id}.{side}"
    if "state" in entry:
        state = entry["state"]
        if not isinstance(state, str) or state not in ("present", "absent"):
            raise ReviewBriefingBridgeError("invalid_entry_state", f"{where}.state must be 'present' or 'absent'")
    elif kind == "symlink":
        raise ReviewBriefingBridgeError(
            "invalid_entry_state",
            f"{where}.state is required for symlink entries ('present' or 'absent')",
        )

    if dom == TRUST_DOMAIN and kind == "trust-policy":
        if "tier" in entry and (
            not isinstance(entry["tier"], str) or entry["tier"] not in _TRUST_TIER_STRICTNESS_VALUES
        ):
            raise ReviewBriefingBridgeError("invalid_trust_policy", f"{where}.tier invalid: {entry['tier']!r}")
        if "local_yes_required" in entry and not _is_exact_bool(entry["local_yes_required"]):
            raise ReviewBriefingBridgeError("invalid_trust_policy", f"{where}.local_yes_required must be bool")
    elif kind == "service":
        if "run_as" in entry and not isinstance(entry["run_as"], str):
            raise ReviewBriefingBridgeError("invalid_service", f"{where}.run_as must be string")
        if "working_dir" in entry and not isinstance(entry["working_dir"], str):
            raise ReviewBriefingBridgeError("invalid_service", f"{where}.working_dir must be string")
        if "command" in entry and (
            not isinstance(entry["command"], list)
            or not entry["command"]
            or not all(isinstance(arg, str) for arg in entry["command"])
        ):
            raise ReviewBriefingBridgeError("invalid_service", f"{where}.command must be non-empty list[str]")
        if "env" in entry and not isinstance(entry["env"], Mapping):
            raise ReviewBriefingBridgeError("invalid_service", f"{where}.env must be mapping")
        if "unit" in entry:
            unit = entry["unit"]
            if not isinstance(unit, Mapping):
                raise ReviewBriefingBridgeError("invalid_service", f"{where}.unit must be mapping")
            for flavour in ("launchd", "systemd", "runit"):
                if flavour in unit and not isinstance(unit[flavour], Mapping):
                    raise ReviewBriefingBridgeError(
                        "invalid_service",
                        f"{where}.unit.{flavour} must be mapping",
                    )
            if "launchd" in unit and "domain" in unit["launchd"] and not isinstance(unit["launchd"]["domain"], str):
                raise ReviewBriefingBridgeError("invalid_service", f"{where}.unit.launchd.domain must be string")
    elif kind == "interlock":
        for fld in ("blocks", "bundle", "defines_class"):
            if fld in entry and not isinstance(entry[fld], str):
                raise ReviewBriefingBridgeError("invalid_interlock", f"{where}.{fld} must be string")
        if "pre_action" in entry:
            pa = entry["pre_action"]
            if not isinstance(pa, Mapping):
                raise ReviewBriefingBridgeError("invalid_interlock", f"{where}.pre_action must be mapping")
            if "command" in pa and (
                not isinstance(pa["command"], list)
                or not pa["command"]
                or not all(isinstance(arg, str) for arg in pa["command"])
            ):
                raise ReviewBriefingBridgeError(
                    "invalid_interlock",
                    f"{where}.pre_action.command must be non-empty list[str]",
                )
            if "expect_exit" in pa and (
                not _is_exact_int(pa["expect_exit"]) or not (0 <= pa["expect_exit"] <= 255)
            ):
                raise ReviewBriefingBridgeError(
                    "invalid_interlock",
                    f"{where}.pre_action.expect_exit must be exact int in 0..255",
                )
            if "timeout_seconds" in pa and (
                not _is_exact_int(pa["timeout_seconds"]) or pa["timeout_seconds"] < 1
            ):
                raise ReviewBriefingBridgeError(
                    "invalid_interlock",
                    f"{where}.pre_action.timeout_seconds must be exact int >= 1",
                )
        if "report" in entry and not _is_exact_bool(entry["report"]):
            raise ReviewBriefingBridgeError("invalid_interlock", f"{where}.report must be bool")
    elif kind in ("file", "symlink"):
        if "owner" in entry and not isinstance(entry["owner"], str):
            raise ReviewBriefingBridgeError("invalid_v11_entry", f"{where}.owner must be string")
        if "conflict_policy" in entry and (
            not isinstance(entry["conflict_policy"], str) or entry["conflict_policy"] not in _CONFLICT_POLICIES
        ):
            raise ReviewBriefingBridgeError(
                "invalid_v11_entry",
                f"{where}.conflict_policy invalid: {entry['conflict_policy']!r}",
            )
        if kind == "file" and "mode" in entry and not isinstance(entry["mode"], str):
            raise ReviewBriefingBridgeError("invalid_v11_entry", f"{where}.mode must be string")
        if kind == "symlink" and "target" in entry and not isinstance(entry["target"], Mapping):
            raise ReviewBriefingBridgeError("invalid_v11_entry", f"{where}.target must be mapping")


def _load_and_validate_diff(diff: Mapping[str, Any] | bytes | bytearray | str) -> dict[str, Any]:
    if isinstance(diff, (bytes, bytearray)):
        raw = bytes(diff)
        if not raw:
            raise ReviewBriefingBridgeError("empty_input", "goal diff bytes are empty")
        if len(raw) > MAX_INPUT_BYTES:
            raise ReviewBriefingBridgeError(
                "input_too_large",
                f"goal diff exceeds maximum input size ({MAX_INPUT_BYTES} bytes)",
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReviewBriefingBridgeError("invalid_utf8", f"goal diff is not valid UTF-8: {exc}") from exc
        try:
            parsed = json.loads(
                text,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except ReviewBriefingBridgeError:
            raise
        except (ValueError, RecursionError) as exc:
            raise ReviewBriefingBridgeError("invalid_json", f"goal diff failed strict JSON parse: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ReviewBriefingBridgeError("invalid_diff", "goal diff JSON root must be an object")
        diff_obj = parsed
        _check_json_value_safety(diff_obj, label="goal diff")
    elif isinstance(diff, str):
        try:
            raw = diff.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ReviewBriefingBridgeError("invalid_utf8", f"goal diff contains invalid Unicode: {exc}") from exc
        return _load_and_validate_diff(raw)
    elif isinstance(diff, Mapping):
        diff_obj = _clone_json_container(diff, label="goal diff")
    else:
        raise ReviewBriefingBridgeError(
            "invalid_diff",
            f"goal diff must be a mapping, JSON bytes, or JSON str, got {type(diff).__name__}",
        )

    extra_keys = set(diff_obj.keys()) - _ALLOWED_DIFF_TOP_KEYS
    if extra_keys:
        raise ReviewBriefingBridgeError(
            "unexpected_diff_fields",
            f"unexpected top-level goal-diff keys: {sorted(extra_keys)}",
        )
    for req in ("schema_version", "host", "baseline_sha256", "proposed_sha256"):
        if req not in diff_obj:
            raise ReviewBriefingBridgeError("missing_required_field", f"goal diff missing required key {req!r}")

    sv = diff_obj["schema_version"]
    if not _is_exact_int(sv) or sv not in SUPPORTED_DIFF_SCHEMA_VERSIONS:
        raise ReviewBriefingBridgeError(
            "unsupported_schema_version",
            f"schema_version must be in {sorted(SUPPORTED_DIFF_SCHEMA_VERSIONS)}, got {sv!r}",
        )
    host = diff_obj["host"]
    if not isinstance(host, str) or not _HOST_RE.match(host):
        raise ReviewBriefingBridgeError("invalid_host", f"invalid diff host key_id: {host!r}")
    base_sha = diff_obj["baseline_sha256"]
    prop_sha = diff_obj["proposed_sha256"]
    if not isinstance(base_sha, str) or not _SHA256_RE.match(base_sha):
        raise ReviewBriefingBridgeError("invalid_baseline_sha256", "invalid baseline_sha256")
    if not isinstance(prop_sha, str) or not _SHA256_RE.match(prop_sha):
        raise ReviewBriefingBridgeError("invalid_proposed_sha256", "invalid proposed_sha256")
    if hmac.compare_digest(base_sha, prop_sha):
        raise ReviewBriefingBridgeError("empty_diff", "baseline_sha256 and proposed_sha256 must differ")

    has_vb = "version_bump" in diff_obj
    has_cc = "coverage_changes" in diff_obj
    has_hunks = "hunks" in diff_obj
    if not (has_vb or has_cc or has_hunks):
        raise ReviewBriefingBridgeError(
            "empty_diff",
            "goal diff must carry at least one of version_bump, coverage_changes, or hunks",
        )
    if has_vb and (has_cc or has_hunks):
        raise ReviewBriefingBridgeError(
            "migration_not_empty",
            "version_bump diff must not carry hunks or coverage_changes",
        )

    if has_vb:
        vb = diff_obj["version_bump"]
        if not isinstance(vb, Mapping) or set(vb.keys()) != {"old", "new"}:
            raise ReviewBriefingBridgeError(
                "invalid_version_bump",
                "version_bump must be an object with exact keys 'old' and 'new'",
            )
        old_v, new_v = vb["old"], vb["new"]
        if (
            not _is_exact_int(old_v)
            or not _is_exact_int(new_v)
            or old_v < 1
            or new_v <= old_v
            or new_v not in SUPPORTED_DIFF_SCHEMA_VERSIONS
            or new_v != sv
        ):
            raise ReviewBriefingBridgeError(
                "invalid_version_bump",
                f"invalid version_bump transition {old_v!r} -> {new_v!r} for schema_version {sv!r}",
            )

    if has_cc:
        cc = diff_obj["coverage_changes"]
        if not isinstance(cc, Mapping) or not cc:
            raise ReviewBriefingBridgeError("invalid_coverage_changes", "coverage_changes must be a non-empty mapping")
        for dom, trans in cc.items():
            if not isinstance(dom, str) or not _IDENTIFIER_RE.match(dom):
                raise ReviewBriefingBridgeError(
                    "invalid_coverage_domain",
                    f"invalid coverage_changes domain identifier {dom!r}",
                )
            if not isinstance(trans, Mapping) or set(trans.keys()) != {"old", "new"}:
                raise ReviewBriefingBridgeError(
                    "invalid_coverage_change",
                    f"coverage_changes/{dom} must have exact keys 'old' and 'new'",
                )
            old_c, new_c = trans["old"], trans["new"]
            if (
                not isinstance(old_c, str)
                or not isinstance(new_c, str)
                or old_c not in DIFF_COVERAGE_VALUES
                or new_c not in DIFF_COVERAGE_VALUES
            ):
                raise ReviewBriefingBridgeError(
                    "invalid_coverage_value",
                    f"coverage_changes/{dom} has unsupported coverage value ({old_c!r} -> {new_c!r})",
                )
            if old_c == new_c:
                raise ReviewBriefingBridgeError(
                    "noop_coverage_change",
                    f"coverage_changes/{dom} has identical old and new ({old_c!r})",
                )

    if has_hunks:
        hunks = diff_obj["hunks"]
        if not isinstance(hunks, Mapping) or not hunks:
            raise ReviewBriefingBridgeError("invalid_hunks", "hunks must be a non-empty mapping")
        for dom, kinds in hunks.items():
            if not isinstance(dom, str) or not _IDENTIFIER_RE.match(dom):
                raise ReviewBriefingBridgeError("invalid_hunk_domain", f"invalid hunk domain {dom!r}")
            if not isinstance(kinds, Mapping) or not kinds:
                raise ReviewBriefingBridgeError("invalid_hunks", f"hunks/{dom} must be a non-empty mapping")
            for kind, entries in kinds.items():
                if not isinstance(kind, str) or not _IDENTIFIER_RE.match(kind):
                    raise ReviewBriefingBridgeError("invalid_hunk_kind", f"invalid hunk kind {kind!r} under {dom}")
                if not isinstance(entries, Mapping) or not entries:
                    raise ReviewBriefingBridgeError("invalid_hunks", f"hunks/{dom}/{kind} must be a non-empty mapping")
                for entry_id, hunk in entries.items():
                    if not isinstance(entry_id, str) or not entry_id or _has_control_chars(entry_id):
                        raise ReviewBriefingBridgeError(
                            "invalid_hunk_entry_id",
                            f"invalid entry_id under hunks/{dom}/{kind}: {entry_id!r}",
                        )
                    if (
                        not isinstance(hunk, Mapping)
                        or not hunk
                        or not set(hunk.keys()).issubset({"old", "new"})
                    ):
                        raise ReviewBriefingBridgeError(
                            "invalid_hunk",
                            f"hunk hunks/{dom}/{kind}/{entry_id} must carry non-empty subset of old/new",
                        )
                    for side in ("old", "new"):
                        if side in hunk:
                            side_val = hunk[side]
                            if not isinstance(side_val, Mapping):
                                raise ReviewBriefingBridgeError(
                                    "invalid_hunk_side",
                                    f"hunk hunks/{dom}/{kind}/{entry_id}.{side} must be an object",
                                )
                            _validate_entry_side_basics(dom, kind, entry_id, side, side_val)
                    if "old" in hunk and "new" in hunk and _jcs_equal(
                        hunk["old"], hunk["new"], label=f"hunks/{dom}/{kind}/{entry_id}"
                    ):
                        raise ReviewBriefingBridgeError(
                            "noop_hunk",
                            f"hunk hunks/{dom}/{kind}/{entry_id} has identical old and new",
                        )
    return diff_obj


def _normalize_display_completeness(display_completeness: Any) -> DisplayCompleteness:
    if display_completeness is None:
        raise ReviewBriefingBridgeError(
            "missing_display_completeness",
            "display_completeness is required (cannot fabricate COMPLETE without evidence)",
        )
    if isinstance(display_completeness, DisplayCompleteness):
        try:
            return DisplayCompleteness.from_dict(display_completeness.to_dict(), normalize=False)
        except ReviewDocumentError as exc:
            raise ReviewBriefingBridgeError("invalid_display_completeness", exc.detail) from exc
    if isinstance(display_completeness, Mapping):
        cloned = _clone_json_container(display_completeness, label="display_completeness")
        try:
            return DisplayCompleteness.from_dict(cloned, normalize=True)
        except ReviewDocumentError as exc:
            raise ReviewBriefingBridgeError("invalid_display_completeness", exc.detail) from exc
    raise ReviewBriefingBridgeError(
        "invalid_display_completeness",
        f"display_completeness must be DisplayCompleteness or mapping, got {type(display_completeness).__name__}",
    )


def _normalize_domain_coverage(
    domain_coverage: Mapping[str, str] | None,
) -> dict[str, str]:
    if domain_coverage is None:
        return {}
    if not isinstance(domain_coverage, Mapping):
        raise ReviewBriefingBridgeError("invalid_domain_coverage", "domain_coverage must be a mapping")
    out: dict[str, str] = {}
    for dom, cov in domain_coverage.items():
        if not isinstance(dom, str) or not _IDENTIFIER_RE.match(dom):
            raise ReviewBriefingBridgeError("invalid_domain_coverage", f"invalid domain key {dom!r}")
        if not isinstance(cov, str) or cov not in DIFF_COVERAGE_VALUES:
            raise ReviewBriefingBridgeError(
                "invalid_domain_coverage",
                f"invalid coverage {cov!r} for domain {dom!r}",
            )
        out[dom] = cov
    return out


def _validate_score_result(
    score_result: Any,
    *,
    diff_obj: Mapping[str, Any],
    valid_diff_paths: Mapping[str, tuple[str, str, str]],
) -> tuple[tuple[AllocatedAIFinding, ...], dict[str, CapApplied]]:
    if not isinstance(score_result, ScoreResult):
        raise ReviewBriefingBridgeError(
            "invalid_score_result",
            f"score_result must be a risk_score.ScoreResult instance, got {type(score_result).__name__}",
        )
    if not _is_exact_bool(score_result.advisory_only) or score_result.advisory_only is not True:
        raise ReviewBriefingBridgeError(
            "advisory_only_required",
            "score_result.advisory_only must be True",
        )
    if not _is_exact_bool(score_result.owner_consent_required) or score_result.owner_consent_required is not True:
        raise ReviewBriefingBridgeError(
            "owner_consent_required",
            "score_result.owner_consent_required must be True",
        )
    if not _is_exact_int(score_result.base_score) or score_result.base_score != DOC_BASE_SCORE:
        raise ReviewBriefingBridgeError(
            "invalid_base_score",
            f"score_result.base_score must equal {DOC_BASE_SCORE}",
        )
    if not _is_exact_int(score_result.score) or not (SCORE_MIN <= score_result.score <= SCORE_MAX):
        raise ReviewBriefingBridgeError(
            "score_out_of_range",
            f"score_result.score must lie in {SCORE_MIN}..{SCORE_MAX}, got {score_result.score!r}",
        )
    try:
        expected_risk_band = score_band(score_result.score)
        expected_doc_band = band_for_score(score_result.score)
    except (RiskScoreError, ReviewDocumentError) as exc:
        raise ReviewBriefingBridgeError("score_out_of_range", str(exc)) from exc
    if expected_risk_band != expected_doc_band or score_result.band != expected_doc_band:
        raise ReviewBriefingBridgeError(
            "band_score_mismatch",
            f"score_result.band {score_result.band!r} disagrees with score {score_result.score} ({expected_doc_band!r})",
        )
    if not isinstance(score_result.host, str) or not _HOST_RE.match(score_result.host):
        raise ReviewBriefingBridgeError("invalid_host", "score_result.host is malformed")
    if not hmac.compare_digest(score_result.host, diff_obj["host"]):
        raise ReviewBriefingBridgeError(
            "digest_binding_mismatch",
            "score_result.host does not match diff host",
        )
    if not isinstance(score_result.baseline_sha256, str) or not _SHA256_RE.match(score_result.baseline_sha256):
        raise ReviewBriefingBridgeError("invalid_baseline_sha256", "score_result.baseline_sha256 is malformed")
    if not hmac.compare_digest(score_result.baseline_sha256, diff_obj["baseline_sha256"]):
        raise ReviewBriefingBridgeError(
            "digest_binding_mismatch",
            "score_result.baseline_sha256 does not match diff baseline_sha256",
        )
    if not isinstance(score_result.proposed_sha256, str) or not _SHA256_RE.match(score_result.proposed_sha256):
        raise ReviewBriefingBridgeError("invalid_proposed_sha256", "score_result.proposed_sha256 is malformed")
    if not hmac.compare_digest(score_result.proposed_sha256, diff_obj["proposed_sha256"]):
        raise ReviewBriefingBridgeError(
            "digest_binding_mismatch",
            "score_result.proposed_sha256 does not match diff proposed_sha256",
        )
    if not isinstance(score_result.rule_set_version, str) or score_result.rule_set_version != RULE_SET_VERSION:
        raise ReviewBriefingBridgeError(
            "rule_set_mismatch",
            f"unsupported rule_set_version {score_result.rule_set_version!r} (expected {RULE_SET_VERSION!r})",
        )
    if not isinstance(score_result.rule_set_sha256, str) or not _SHA256_RE.match(score_result.rule_set_sha256):
        raise ReviewBriefingBridgeError("rule_set_mismatch", "score_result.rule_set_sha256 is malformed")
    if not hmac.compare_digest(score_result.rule_set_sha256, rule_set_digest()):
        raise ReviewBriefingBridgeError(
            "rule_set_mismatch",
            "score_result.rule_set_sha256 does not match current DEFAULT_RULES digest",
        )

    if not _is_exact_int(score_result.mechanical_ceiling) or not (
        SCORE_MIN <= score_result.mechanical_ceiling <= SCORE_MAX
    ):
        raise ReviewBriefingBridgeError("invalid_mechanical_ceiling", "mechanical_ceiling out of range 0..95")
    if score_result.score > score_result.mechanical_ceiling:
        raise ReviewBriefingBridgeError("score_exceeds_ceiling", "score exceeds mechanical_ceiling")

    if isinstance(score_result.caps_applied, (str, bytes, Mapping)) or not isinstance(
        score_result.caps_applied, tuple
    ):
        raise ReviewBriefingBridgeError("invalid_caps", "score_result.caps_applied must be a tuple")
    caps_by_code: dict[str, CapApplied] = {}
    for idx, cap in enumerate(score_result.caps_applied):
        if not isinstance(cap, CapApplied):
            raise ReviewBriefingBridgeError("invalid_caps", f"caps_applied[{idx}] must be CapApplied")
        if not isinstance(cap.code, str) or not cap.code or _has_control_chars(cap.code):
            raise ReviewBriefingBridgeError("invalid_caps", f"caps_applied[{idx}].code invalid")
        if cap.code in caps_by_code:
            raise ReviewBriefingBridgeError("duplicate_cap", f"duplicate cap code {cap.code!r}")
        if not _is_exact_int(cap.ceiling) or not (SCORE_MIN <= cap.ceiling <= SCORE_MAX):
            raise ReviewBriefingBridgeError("invalid_caps", f"caps_applied[{idx}].ceiling out of range")
        if not isinstance(cap.reason, str) or not cap.reason.strip() or _has_control_chars(cap.reason):
            raise ReviewBriefingBridgeError("invalid_caps", f"caps_applied[{idx}].reason invalid")
        if not isinstance(cap.triggers, tuple) or not all(
            isinstance(t, str) and not _has_control_chars(t) for t in cap.triggers
        ):
            raise ReviewBriefingBridgeError("invalid_caps", f"caps_applied[{idx}].triggers invalid")
        if score_result.score > cap.ceiling:
            raise ReviewBriefingBridgeError(
                "score_exceeds_cap",
                f"score {score_result.score} exceeds cap {cap.code!r} ceiling {cap.ceiling}",
            )
        caps_by_code[cap.code] = cap

    expected_ceiling = min([DOC_BASE_SCORE, *(c.ceiling for c in score_result.caps_applied)])
    if score_result.mechanical_ceiling != expected_ceiling:
        raise ReviewBriefingBridgeError(
            "mechanical_ceiling_mismatch",
            f"mechanical_ceiling ({score_result.mechanical_ceiling}) disagrees with applied caps ({expected_ceiling})",
        )

    if not isinstance(score_result.deductions, tuple):
        raise ReviewBriefingBridgeError("invalid_deductions", "score_result.deductions must be a tuple")
    mech_sum = 0
    for idx, ded in enumerate(score_result.deductions):
        if not isinstance(ded, Deduction):
            raise ReviewBriefingBridgeError("invalid_deductions", f"deductions[{idx}] must be Deduction")
        if not isinstance(ded.rule_id, str) or not ded.rule_id or _has_control_chars(ded.rule_id):
            raise ReviewBriefingBridgeError("invalid_deductions", f"deductions[{idx}].rule_id invalid")
        if not isinstance(ded.key_path, str) or ded.key_path not in valid_diff_paths:
            raise ReviewBriefingBridgeError(
                "deduction_key_path_mismatch",
                f"deductions[{idx}].key_path {ded.key_path!r} not present in diff",
            )
        if not isinstance(ded.severity, str) or ded.severity not in DOC_SEVERITY_RANK:
            raise ReviewBriefingBridgeError("invalid_deductions", f"deductions[{idx}].severity invalid")
        if not isinstance(ded.tier, str) or ded.tier not in RISK_TIER_RANK:
            raise ReviewBriefingBridgeError("invalid_deductions", f"deductions[{idx}].tier invalid")
        if not _is_exact_int(ded.points) or not (0 <= ded.points <= SCORE_MAX):
            raise ReviewBriefingBridgeError(
                "invalid_deductions",
                f"deductions[{idx}].points must be exact int in 0..{SCORE_MAX}",
            )
        if not isinstance(ded.explanation, str) or not ded.explanation.strip() or _has_control_chars(ded.explanation):
            raise ReviewBriefingBridgeError("invalid_deductions", f"deductions[{idx}].explanation invalid")
        if not isinstance(ded.if_wrong, str) or _has_control_chars(ded.if_wrong):
            raise ReviewBriefingBridgeError("invalid_deductions", f"deductions[{idx}].if_wrong invalid")
        mech_sum += ded.points

    if not _is_exact_int(score_result.mechanical_penalty) or score_result.mechanical_penalty != mech_sum:
        raise ReviewBriefingBridgeError(
            "mechanical_penalty_mismatch",
            f"mechanical_penalty ({score_result.mechanical_penalty}) disagrees with deductions sum ({mech_sum})",
        )

    if not isinstance(score_result.hunk_tiers, Mapping):
        raise ReviewBriefingBridgeError("invalid_hunk_tiers", "score_result.hunk_tiers must be a mapping")
    if set(score_result.hunk_tiers.keys()) != set(valid_diff_paths.keys()):
        raise ReviewBriefingBridgeError(
            "hunk_tiers_mismatch",
            "score_result.hunk_tiers keys do not match diff citable key paths",
        )
    for kp, tier in score_result.hunk_tiers.items():
        if not isinstance(tier, str) or tier not in RISK_TIER_RANK:
            raise ReviewBriefingBridgeError("invalid_hunk_tiers", f"invalid tier {tier!r} at {kp!r}")

    if not isinstance(score_result.uncovered_kinds, tuple) or not all(
        isinstance(k, str) and k and not _has_control_chars(k) for k in score_result.uncovered_kinds
    ):
        raise ReviewBriefingBridgeError("invalid_uncovered_kinds", "score_result.uncovered_kinds invalid")

    if not isinstance(score_result.if_wrong_summary, tuple) or not all(
        isinstance(s, str) and s.strip() and not _has_control_chars(s) for s in score_result.if_wrong_summary
    ):
        raise ReviewBriefingBridgeError("invalid_if_wrong_summary", "score_result.if_wrong_summary invalid")

    if not isinstance(score_result.score_meaning, str) or _has_control_chars(score_result.score_meaning):
        raise ReviewBriefingBridgeError("invalid_score_meaning", "score_result.score_meaning invalid")
    if not score_result.score_meaning.startswith(f"{score_result.score}/100:"):
        raise ReviewBriefingBridgeError(
            "score_meaning_mismatch",
            f"score_result.score_meaning must start with '{score_result.score}/100:'",
        )

    # Validate auto_refuse_floor / auto_refused strictly (never fabricate missing evidence).
    floor = score_result.auto_refuse_floor
    if floor is not None and (not _is_exact_int(floor) or not (SCORE_MIN <= floor <= SCORE_MAX)):
        raise ReviewBriefingBridgeError(
            "invalid_auto_refuse_floor",
            f"score_result.auto_refuse_floor must be None or exact int in {SCORE_MIN}..{SCORE_MAX}",
        )
    if not _is_exact_bool(score_result.auto_refused):
        raise ReviewBriefingBridgeError(
            "missing_auto_refused",
            "score_result.auto_refused must be an explicit boolean",
        )
    expected_auto_refused = floor is not None and score_result.score < floor
    if score_result.auto_refused != expected_auto_refused:
        raise ReviewBriefingBridgeError(
            "auto_refused_mismatch",
            f"score_result.auto_refused={score_result.auto_refused!r} disagrees with score={score_result.score} and floor={floor!r}",
        )
    if score_result.auto_refuse_reason is not None and (
        not isinstance(score_result.auto_refuse_reason, str) or _has_control_chars(score_result.auto_refuse_reason)
    ):
        raise ReviewBriefingBridgeError("invalid_auto_refuse_reason", "score_result.auto_refuse_reason invalid")

    # Validate AI findings & Q7 30-pt aggregate cap.
    if not isinstance(score_result.ai_findings_ignored, tuple):
        raise ReviewBriefingBridgeError("invalid_ai_finding", "score_result.ai_findings_ignored must be a tuple")
    for idx, ig in enumerate(score_result.ai_findings_ignored):
        if not isinstance(ig, IgnoredAIFinding):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_ignored[{idx}] must be IgnoredAIFinding",
            )
        if not _is_exact_int(ig.deduction) or ig.deduction < 0 or ig.deduction > MAX_SAFE_INT:
            raise ReviewBriefingBridgeError(
                "invalid_ai_deduction",
                f"ai_findings_ignored[{idx}].deduction invalid",
            )
        if ig.key_path is not None and (not isinstance(ig.key_path, str) or _has_control_chars(ig.key_path)):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_ignored[{idx}].key_path invalid",
            )
        if (
            not isinstance(ig.ignore_reason, str)
            or not ig.ignore_reason.strip()
            or _has_control_chars(ig.ignore_reason)
            or not _has_visible_char(ig.ignore_reason)
        ):
            raise ReviewBriefingBridgeError(
                "invalid_ai_finding",
                f"ai_findings_ignored[{idx}].ignore_reason invalid",
            )
        for field_name, val in (("reviewer_id", ig.reviewer_id), ("model", ig.model), ("family", ig.family)):
            if not isinstance(val, str) or _has_control_chars(val):
                raise ReviewBriefingBridgeError(
                    "invalid_ai_finding",
                    f"ai_findings_ignored[{idx}].{field_name} invalid",
                )

    allocations, raw_total, capped_total, was_capped = allocate_ai_deductions(
        score_result.ai_findings_applied,
        aggregate_cap=ADAPTER_AI_CAP,
    )
    for alloc in allocations:
        if alloc.finding.key_path not in valid_diff_paths:
            raise ReviewBriefingBridgeError(
                "ai_invalid_citation",
                f"applied AI finding cites key_path {alloc.finding.key_path!r} not in diff",
            )
    if not _is_exact_int(score_result.raw_ai_deduction) or score_result.raw_ai_deduction != raw_total:
        raise ReviewBriefingBridgeError(
            "ai_deduction_mismatch",
            f"raw_ai_deduction ({score_result.raw_ai_deduction}) disagrees with applied sum ({raw_total})",
        )
    if not _is_exact_int(score_result.ai_deduction) or score_result.ai_deduction != capped_total:
        raise ReviewBriefingBridgeError(
            "ai_deduction_mismatch",
            f"ai_deduction ({score_result.ai_deduction}) disagrees with capped aggregate ({capped_total})",
        )
    if not _is_exact_bool(score_result.ai_deduction_capped) or score_result.ai_deduction_capped != was_capped:
        raise ReviewBriefingBridgeError(
            "ai_deduction_mismatch",
            f"ai_deduction_capped ({score_result.ai_deduction_capped!r}) disagrees with expected {was_capped!r}",
        )

    raw_score = max(SCORE_MIN, DOC_BASE_SCORE - mech_sum - capped_total)
    expected_final = min(raw_score, expected_ceiling)
    if score_result.score != expected_final:
        raise ReviewBriefingBridgeError(
            "score_arithmetic_mismatch",
            (
                f"score_result.score ({score_result.score}) disagrees with "
                f"min(max(0, {DOC_BASE_SCORE} - {mech_sum} - {capped_total}), {expected_ceiling}) = {expected_final}"
            ),
        )

    return allocations, caps_by_code


def _reconcile_coverage(
    *,
    diff_obj: Mapping[str, Any],
    domain_coverage: Mapping[str, str],
    deductions_by_kp: Mapping[str, list[Deduction]],
    caps_by_code: Mapping[str, CapApplied],
) -> tuple[tuple[DomainCoverage, ...], tuple[CoverageTransitionReconciliation, ...]]:
    reconciliations: list[CoverageTransitionReconciliation] = []
    coverage_rows: list[DomainCoverage] = []
    cc = diff_obj.get("coverage_changes") or {}
    non_comp_cap = caps_by_code.get("non_comprehensive_domain")
    non_comp_triggers = set(non_comp_cap.triggers) if non_comp_cap is not None else set()

    for dom in sorted(cc.keys()):
        old_c = cc[dom]["old"]
        new_c = cc[dom]["new"]
        rec = reconcile_coverage_transition(dom, old_c, new_c)
        reconciliations.append(rec)
        if rec.conflict:
            raise ReviewBriefingBridgeError("coverage_retreat_semantics_conflict", rec.reason)
        if dom in domain_coverage and domain_coverage[dom] != new_c:
            raise ReviewBriefingBridgeError(
                "domain_coverage_mismatch",
                f"domain_coverage[{dom!r}]={domain_coverage[dom]!r} contradicts coverage_changes new={new_c!r}",
            )
        kp = f"coverage_changes/{dom}"
        dom_deds = deductions_by_kp.get(kp, [])
        rule_ids = {d.rule_id for d in dom_deds}
        if rec.review_document_retreat:
            if "R-cov-1" not in rule_ids:
                raise ReviewBriefingBridgeError(
                    "score_coverage_mismatch",
                    f"coverage retreat at {kp} missing R-cov-1 deduction in score_result",
                )
            if "high_severity_finding" not in caps_by_code or caps_by_code["high_severity_finding"].ceiling > CAP_HIGH_SEVERITY:
                raise ReviewBriefingBridgeError(
                    "score_coverage_mismatch",
                    f"coverage retreat at {kp} missing high_severity_finding cap (<= {CAP_HIGH_SEVERITY})",
                )
        elif new_c == "comprehensive":
            if "R-cov-1" in rule_ids or "R-cov-2" in rule_ids:
                raise ReviewBriefingBridgeError(
                    "score_coverage_mismatch",
                    f"coverage tightening at {kp} unexpectedly carries {sorted(rule_ids)}",
                )
        else:
            if "R-cov-2" not in rule_ids:
                raise ReviewBriefingBridgeError(
                    "score_coverage_mismatch",
                    f"non-retreat non-comprehensive coverage change at {kp} missing R-cov-2 deduction",
                )
        if new_c != "comprehensive" and (
            non_comp_cap is None
            or non_comp_cap.ceiling > CAP_NON_COMPREHENSIVE_DOMAIN
            or dom not in non_comp_triggers
        ):
            raise ReviewBriefingBridgeError(
                "score_coverage_mismatch",
                f"non-comprehensive coverage_changes/{dom} ({new_c}) missing non_comprehensive_domain cap (<= 80)",
            )
        coverage_rows.append(
            DomainCoverage(
                domain=dom,
                old_coverage=old_c,
                new_coverage=new_c,
                retreat=rec.review_document_retreat,
            )
        )

    hunks = diff_obj.get("hunks") or {}
    for dom in sorted(domain_coverage.keys()):
        if dom in cc:
            continue
        cov = domain_coverage[dom]
        if dom in hunks and dom != TRUST_DOMAIN:
            if cov != "comprehensive":
                if (
                    non_comp_cap is None
                    or non_comp_cap.ceiling > CAP_NON_COMPREHENSIVE_DOMAIN
                    or dom not in non_comp_triggers
                ):
                    raise ReviewBriefingBridgeError(
                        "score_coverage_mismatch",
                        f"touched non-comprehensive domain {dom!r} ({cov}) missing non_comprehensive_domain cap (<= 80)",
                    )
            else:
                if dom in non_comp_triggers or f"{dom}:unknown" in non_comp_triggers:
                    raise ReviewBriefingBridgeError(
                        "score_coverage_mismatch",
                        f"domain_coverage[{dom!r}]='comprehensive' contradicts non_comprehensive_domain trigger",
                    )
        coverage_rows.append(
            DomainCoverage(
                domain=dom,
                old_coverage=cov,
                new_coverage=cov,
                retreat=False,
            )
        )

    coverage_rows.sort(key=lambda c: c.domain)
    return tuple(coverage_rows), tuple(reconciliations)


def _has_symlink_dev_path(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    target = value.get("target")
    return isinstance(target, Mapping) and "dev_path" in target


def _derive_hunk_operation(
    kind: str,
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
) -> str:
    if old_entry is None and new_entry is not None:
        if new_entry.get("state") == "absent":
            return "tombstone_remove"
        return "add"
    if old_entry is not None and new_entry is None:
        if old_entry.get("state") == "absent":
            return "tombstone_drop"
        if kind in _GUARD_KINDS:
            return "guard_remove"
        if kind == "symlink":
            old_target = old_entry.get("target")
            if isinstance(old_target, Mapping) and "tree" in old_target:
                return "sweep_remove"
        return "bare_delete"
    assert old_entry is not None and new_entry is not None
    if new_entry.get("state") == "absent" and old_entry.get("state") != "absent":
        return "tombstone_remove"
    return "modify"


def _build_hunks(
    *,
    diff_obj: Mapping[str, Any],
    score_result: ScoreResult,
    deductions_by_kp: Mapping[str, list[Deduction]],
) -> tuple[ReviewHunk, ...]:
    hunks: list[ReviewHunk] = []
    vb = diff_obj.get("version_bump")
    if isinstance(vb, Mapping):
        old_v, new_v = vb["old"], vb["new"]
        diff_kp = "version_bump"
        deds = deductions_by_kp.get(diff_kp, [])
        tier = score_result.hunk_tiers[diff_kp]
        severity = min((d.severity for d in deds), key=lambda s: DOC_SEVERITY_RANK[s]) if deds else "management"
        rule_ids = tuple(sorted({d.rule_id for d in deds}))
        summary = (
            " | ".join(sorted({d.explanation for d in deds}))
            if deds
            else f"Schema version migration {old_v} -> {new_v}"
        )
        hunks.append(
            ReviewHunk(
                domain="version_bump",
                kind="version_bump",
                entry_id=f"{old_v}-to-{new_v}",
                operation="modify",
                tier=tier,
                severity=severity,
                summary=summary,
                rule_ids=rule_ids,
                old_value={"schema_version": old_v},
                new_value={"schema_version": new_v},
                diff_lines=(f"- schema_version: {old_v}", f"+ schema_version: {new_v}"),
                labels=("schema-migration",),
            )
        )

    raw_hunks = diff_obj.get("hunks") or {}
    for dom in sorted(raw_hunks.keys()):
        kinds = raw_hunks[dom]
        for kind in sorted(kinds.keys()):
            entries = kinds[kind]
            for entry_id in sorted(entries.keys()):
                hunk = entries[entry_id]
                old_entry = hunk.get("old")
                new_entry = hunk.get("new")
                diff_kp = f"hunks/{dom}/{kind}/{entry_id}"
                review_kp = map_diff_key_path_to_review_key_path(diff_kp)
                operation = _derive_hunk_operation(kind, old_entry, new_entry)
                deds = deductions_by_kp.get(diff_kp, [])
                tier = score_result.hunk_tiers[diff_kp]
                severity = (
                    min((d.severity for d in deds), key=lambda s: DOC_SEVERITY_RANK[s])
                    if deds
                    else "notice"
                )
                rule_ids = tuple(sorted({d.rule_id for d in deds}))
                summary = (
                    " | ".join(sorted({d.explanation for d in deds}))
                    if deds
                    else f"{operation} on {review_kp}"
                )
                labels: set[str] = set()
                if kind == "symlink" and (
                    _has_symlink_dev_path(old_entry) or _has_symlink_dev_path(new_entry)
                ):
                    labels.add("content not bound")
                if kind in score_result.uncovered_kinds or "R-uncovered-kind" in rule_ids:
                    labels.add("uncovered-kind")
                if old_entry is None and new_entry is not None and new_entry.get("state") == "absent":
                    labels.add("new-tombstone")

                if operation == "add":
                    diff_lines = (f"+ {_jcs_text(new_entry, label=diff_kp)}",)
                elif operation == "bare_delete":
                    diff_lines = (
                        f"- [bare_delete] {review_kp} (stops being managed; the thing REMAINS)",
                        f"- {_jcs_text(old_entry, label=diff_kp)}",
                    )
                elif operation == "tombstone_drop":
                    diff_lines = (
                        f"- [tombstone_drop] {review_kp} (stops enforcing absence)",
                        f"- {_jcs_text(old_entry, label=diff_kp)}",
                    )
                elif operation == "sweep_remove":
                    diff_lines = (
                        f"- [sweep_remove] {review_kp} (will be removed; skipped if repointed)",
                        f"- {_jcs_text(old_entry, label=diff_kp)}",
                    )
                elif operation == "guard_remove":
                    diff_lines = (
                        f"- [guard_remove] {review_kp} (guard or writer declaration removed)",
                        f"- {_jcs_text(old_entry, label=diff_kp)}",
                    )
                elif operation == "tombstone_remove":
                    if old_entry is not None:
                        diff_lines = (
                            f"- {_jcs_text(old_entry, label=diff_kp)}",
                            f"+ {_jcs_text(new_entry, label=diff_kp)} (tombstone)",
                        )
                    else:
                        diff_lines = (f"+ {_jcs_text(new_entry, label=diff_kp)} (tombstone)",)
                else:
                    diff_lines = (
                        f"- {_jcs_text(old_entry, label=diff_kp)}",
                        f"+ {_jcs_text(new_entry, label=diff_kp)}",
                    )

                hunks.append(
                    ReviewHunk(
                        domain=dom,
                        kind=kind,
                        entry_id=entry_id,
                        operation=operation,
                        tier=tier,
                        severity=severity,
                        summary=summary,
                        rule_ids=rule_ids,
                        old_value=copy.deepcopy(old_entry) if old_entry is not None else None,
                        new_value=copy.deepcopy(new_entry) if new_entry is not None else None,
                        diff_lines=diff_lines,
                        labels=tuple(sorted(labels)),
                    )
                )

    hunks.sort(key=lambda h: h.sort_key())
    return tuple(hunks)


def _format_trimmed_note(raw_pts: int, applied_pts: int) -> str:
    return f" [raw -{raw_pts}; capped to -{applied_pts} under {ADAPTER_AI_CAP}-pt aggregate Q7 cap]"


def _validate_and_reconcile_ai(
    *,
    diff_obj: Mapping[str, Any],
    valid_diff_paths: Mapping[str, tuple[str, str, str]],
    score_result: ScoreResult,
    allocations: tuple[AllocatedAIFinding, ...],
    caps_by_code: Mapping[str, CapApplied],
    prechange_reviews: Sequence[PrechangeReviewResult] | None,
) -> tuple[tuple[ScoreDeduction, ...], tuple[AIAdvisoryFinding, ...]]:
    vb = diff_obj.get("version_bump") if isinstance(diff_obj.get("version_bump"), Mapping) else None
    check_failed_cap = caps_by_code.get("check_failed")
    has_check_failed_cap = check_failed_cap is not None and check_failed_cap.ceiling <= CAP_CHECK_FAILED
    disagree_cap = caps_by_code.get("ai_family_disagreement")
    has_disagree_cap = disagree_cap is not None and disagree_cap.ceiling <= CAP_AI_FAMILY_DISAGREEMENT

    validated_reviews: list[tuple[PrechangeReviewResult, str, tuple[str, ...]]] = []
    if prechange_reviews is not None:
        if isinstance(prechange_reviews, (str, bytes, Mapping)) or not isinstance(prechange_reviews, Sequence):
            raise ReviewBriefingBridgeError(
                "invalid_prechange_review",
                "prechange_reviews must be a sequence of PrechangeReviewResult",
            )
        fam_verdict_tiers: dict[str, set[str]] = {}
        for idx, res in enumerate(prechange_reviews):
            if not isinstance(res, PrechangeReviewResult):
                raise ReviewBriefingBridgeError(
                    "invalid_prechange_review",
                    f"prechange_reviews[{idx}] must be PrechangeReviewResult",
                )
            if not _is_exact_bool(res.advisory_only) or res.advisory_only is not True:
                raise ReviewBriefingBridgeError(
                    "advisory_only_required",
                    f"prechange_reviews[{idx}].advisory_only must be True",
                )
            if not _is_exact_bool(res.owner_consent_required) or res.owner_consent_required is not True:
                raise ReviewBriefingBridgeError(
                    "owner_consent_required",
                    f"prechange_reviews[{idx}].owner_consent_required must be True",
                )
            if not isinstance(res.verdict, PrechangeVerdict):
                raise ReviewBriefingBridgeError(
                    "invalid_prechange_review",
                    f"prechange_reviews[{idx}].verdict must be PrechangeVerdict enum",
                )
            if (
                res.inconclusive
                or res.error_code is not None
                or "reviewer-inconclusive" in res.risk_flags
            ):
                raise ReviewBriefingBridgeError(
                    "prechange_review_inconclusive",
                    f"prechange_reviews[{idx}] is INCONCLUSIVE (error_code={res.error_code!r}); refusing fail-closed",
                )
            if (
                not isinstance(res.host, str)
                or not _HOST_RE.match(res.host)
                or not hmac.compare_digest(res.host, diff_obj["host"])
            ):
                raise ReviewBriefingBridgeError(
                    "prechange_review_binding_mismatch",
                    f"prechange_reviews[{idx}].host is missing, malformed, or disagrees with diff host",
                )
            if (
                not isinstance(res.baseline_sha256, str)
                or not _SHA256_RE.match(res.baseline_sha256)
                or not hmac.compare_digest(res.baseline_sha256, diff_obj["baseline_sha256"])
            ):
                raise ReviewBriefingBridgeError(
                    "prechange_review_binding_mismatch",
                    f"prechange_reviews[{idx}].baseline_sha256 is missing, malformed, or disagrees with diff",
                )
            if (
                not isinstance(res.proposed_sha256, str)
                or not _SHA256_RE.match(res.proposed_sha256)
                or not hmac.compare_digest(res.proposed_sha256, diff_obj["proposed_sha256"])
            ):
                raise ReviewBriefingBridgeError(
                    "prechange_review_binding_mismatch",
                    f"prechange_reviews[{idx}].proposed_sha256 is missing, malformed, or disagrees with diff",
                )
            if (
                not isinstance(res.rationale, str)
                or not res.rationale.strip()
                or _has_control_chars(res.rationale)
                or not _has_visible_char(res.rationale)
            ):
                raise ReviewBriefingBridgeError(
                    "invalid_prechange_review",
                    f"prechange_reviews[{idx}].rationale must be a non-empty single-line string",
                )
            if not _is_exact_bool(res.cross_family_verified):
                raise ReviewBriefingBridgeError(
                    "invalid_prechange_review",
                    f"prechange_reviews[{idx}].cross_family_verified must be a bool",
                )
            if not isinstance(res.flagged_hunks, tuple):
                raise ReviewBriefingBridgeError(
                    "invalid_prechange_review",
                    f"prechange_reviews[{idx}].flagged_hunks must be a tuple",
                )
            if not isinstance(res.risk_flags, tuple) or not all(
                isinstance(fl, str) and not _has_control_chars(fl) for fl in res.risk_flags
            ):
                raise ReviewBriefingBridgeError(
                    "invalid_prechange_review",
                    f"prechange_reviews[{idx}].risk_flags must be a tuple of single-line strings",
                )

            if res.verdict is PrechangeVerdict.PROCEED_TO_OWNER_CONSENT:
                if res.flagged_hunks:
                    raise ReviewBriefingBridgeError(
                        "invalid_prechange_review",
                        f"prechange_reviews[{idx}] proceed-to-owner-consent must not carry flagged_hunks",
                    )
                if any(fl in SUBSTANTIVE_RISK_FLAGS for fl in res.risk_flags):
                    raise ReviewBriefingBridgeError(
                        "invalid_prechange_review",
                        f"prechange_reviews[{idx}] proceed-to-owner-consent carries substantive risk flags",
                    )
            if res.verdict is PrechangeVerdict.FLAG_HUNKS and not res.flagged_hunks:
                raise ReviewBriefingBridgeError(
                    "missing_citation",
                    f"prechange_reviews[{idx}] flag-hunks must cite at least one hunk",
                )

            seen_cites: set[str] = set()
            cite_paths: list[str] = []
            for c_idx, cit in enumerate(res.flagged_hunks):
                if not isinstance(cit, HunkCitation):
                    raise ReviewBriefingBridgeError(
                        "invalid_citation",
                        f"prechange_reviews[{idx}].flagged_hunks[{c_idx}] must be HunkCitation",
                    )
                if (
                    not isinstance(cit.key_path, str)
                    or not cit.key_path
                    or _has_control_chars(cit.key_path)
                    or cit.key_path not in valid_diff_paths
                ):
                    raise ReviewBriefingBridgeError(
                        "invalid_citation",
                        f"prechange_reviews[{idx}].flagged_hunks[{c_idx}] cites invalid key_path {cit.key_path!r}",
                    )
                if cit.key_path in seen_cites:
                    raise ReviewBriefingBridgeError(
                        "duplicate_citation",
                        f"prechange_reviews[{idx}] cites duplicate key_path {cit.key_path!r}",
                    )
                exp_dom, exp_kind, exp_eid = valid_diff_paths[cit.key_path]
                if (cit.domain, cit.kind, cit.entry_id) != (exp_dom, exp_kind, exp_eid):
                    raise ReviewBriefingBridgeError(
                        "invalid_citation",
                        f"prechange_reviews[{idx}].flagged_hunks[{c_idx}] (domain, kind, entry_id) disagrees with diff",
                    )
                if (
                    not isinstance(cit.reason, str)
                    or not cit.reason.strip()
                    or _has_control_chars(cit.reason)
                    or not _has_visible_char(cit.reason)
                ):
                    raise ReviewBriefingBridgeError(
                        "invalid_citation",
                        f"prechange_reviews[{idx}].flagged_hunks[{c_idx}].reason invalid",
                    )
                seen_cites.add(cit.key_path)
                cite_paths.append(cit.key_path)

            try:
                adapted = ai_review_from_prechange_result(
                    res,
                    expected_host=diff_obj["host"],
                    expected_baseline_sha256=diff_obj["baseline_sha256"],
                    expected_proposed_sha256=diff_obj["proposed_sha256"],
                )
            except RiskScoreError as exc:
                raise ReviewBriefingBridgeError("invalid_prechange_review", f"prechange_reviews[{idx}]: {exc.message}") from exc
            if adapted.status == "error" or adapted.error_code == "review_binding_mismatch":
                raise ReviewBriefingBridgeError(
                    "prechange_review_binding_mismatch",
                    f"prechange_reviews[{idx}] failed risk_score adapter binding check ({adapted.error_code!r})",
                )
            if (res.verdict is PrechangeVerdict.PAUSE_ROLLOUT or adapted.family == "unknown") and not has_check_failed_cap:
                raise ReviewBriefingBridgeError(
                    "score_prechange_mismatch",
                    (
                        f"prechange_reviews[{idx}] ({res.verdict.value}, family={adapted.family}) "
                        f"requires check_failed cap (<= {CAP_CHECK_FAILED}) in score_result"
                    ),
                )
            if adapted.family != "unknown":
                fam_verdict_tiers.setdefault(adapted.family, set()).add(_VERDICT_TO_TIER[res.verdict])
            validated_reviews.append((res, adapted.family, tuple(cite_paths)))

        if validated_reviews:
            for alloc in allocations:
                if alloc.finding.family != "unknown":
                    fam_verdict_tiers.setdefault(alloc.finding.family, set()).add(
                        alloc.finding.tier or "caution"
                    )

        # Cross-family verdict disagreement requires cap 70 in score_result (or tighter check_failed).
        fams = sorted(fam_verdict_tiers.items())
        for i, (fam_a, tiers_a) in enumerate(fams):
            for fam_b, tiers_b in fams[i + 1 :]:
                if (
                    (len(tiers_a) > 1 or len(tiers_b) > 1 or tiers_a != tiers_b)
                    and not has_disagree_cap
                    and score_result.mechanical_ceiling > CAP_AI_FAMILY_DISAGREEMENT
                ):
                    raise ReviewBriefingBridgeError(
                        "score_prechange_mismatch",
                        (
                            f"cross-family disagreement between {fam_a} and {fam_b} "
                            f"requires ceiling <= {CAP_AI_FAMILY_DISAGREEMENT} in score_result"
                        ),
                    )

        validated_reviews.sort(
            key=lambda item: (
                item[1],
                item[0].verdict.value,
                tuple((c.key_path, c.reason.strip()) for c in item[0].flagged_hunks),
                item[0].rationale.strip(),
                item[0].risk_flags,
                item[0].cross_family_verified,
                item[0].reviewer_family.strip(),
                item[0].author_family.strip(),
            )
        )

    # Match applied AI allocations to validated PrechangeReviewResult records without double-counting.
    matched_alloc_indices: set[int] = set()
    alloc_rule_id: dict[int, str] = {}
    ai_advisories: list[AIAdvisoryFinding] = []

    for res, fam, cite_paths in validated_reviews:
        review_matched: list[int] = []
        cite_reason_by_kp = {c.key_path: c.reason.strip() for c in res.flagged_hunks}
        for kp in cite_paths:
            hit_idx: int | None = None
            target_reason = cite_reason_by_kp[kp]
            for a_idx, alloc in enumerate(allocations):
                if a_idx in matched_alloc_indices:
                    continue
                if (
                    alloc.finding.family == fam
                    and alloc.finding.key_path == kp
                    and alloc.finding.reason == target_reason
                ):
                    hit_idx = a_idx
                    break
            if hit_idx is None:
                for a_idx, alloc in enumerate(allocations):
                    if a_idx in matched_alloc_indices:
                        continue
                    if alloc.finding.family == fam and alloc.finding.key_path == kp:
                        hit_idx = a_idx
                        break
            if hit_idx is not None:
                matched_alloc_indices.add(hit_idx)
                alloc_rule_id[hit_idx] = f"AI-{res.verdict.value}"
                review_matched.append(hit_idx)
            elif res.verdict is PrechangeVerdict.FLAG_HUNKS and not has_check_failed_cap:
                raise ReviewBriefingBridgeError(
                    "score_prechange_mismatch",
                    (
                        f"flag-hunks review ({fam}) cites {kp!r}, which is absent from "
                        "score_result.ai_findings_applied without a check_failed cap"
                    ),
                )

        mapped_cited = tuple(
            sorted({map_diff_key_path_to_review_key_path(kp, version_bump=vb) for kp in cite_paths})
        )
        raw_pts = sum(allocations[i].finding.deduction for i in review_matched)
        applied_pts = sum(allocations[i].applied_points for i in review_matched)
        models = sorted({allocations[i].finding.model for i in review_matched if allocations[i].finding.model})
        model_label = models[0] if models else f"prechange:{fam}"
        summary_text = res.rationale.strip()
        if raw_pts > applied_pts:
            summary_text = f"{summary_text}{_format_trimmed_note(raw_pts, applied_pts)}"
        cross_warn = (not res.cross_family_verified) or ("cross-family-warning" in res.risk_flags)
        ai_advisories.append(
            AIAdvisoryFinding(
                model=model_label,
                family=fam,
                verdict=res.verdict.value,
                summary=summary_text,
                cited_key_paths=mapped_cited,
                deduction_points=applied_pts,
                untrusted=True,
                subtract_only=True,
                cross_family_warning=cross_warn,
            )
        )

    # Emit remaining applied AI findings not already represented by a PrechangeReviewResult.
    for a_idx, alloc in enumerate(allocations):
        if a_idx in matched_alloc_indices:
            continue
        f = alloc.finding
        mapped_kp = map_diff_key_path_to_review_key_path(f.key_path, version_bump=vb)
        model_label = f.model or f.reviewer_id or f.family
        summary_text = f.reason
        if alloc.trimmed_points > 0:
            summary_text = f"{summary_text}{_format_trimmed_note(f.deduction, alloc.applied_points)}"
        ai_advisories.append(
            AIAdvisoryFinding(
                model=model_label,
                family=f.family,
                verdict="advisory",
                summary=summary_text,
                cited_key_paths=(mapped_kp,),
                deduction_points=alloc.applied_points,
                untrusted=True,
                subtract_only=True,
                cross_family_warning=(f.family == "unknown"),
            )
        )

    # Surface uncited ignored findings transparently as -0 advisories (Q7).
    for ig in score_result.ai_findings_ignored:
        fam_label = ig.family or "unknown"
        model_label = ig.model or ig.reviewer_id or fam_label
        cited_note = f" (invalid key_path={ig.key_path})" if ig.key_path else " (missing key_path)"
        ai_advisories.append(
            AIAdvisoryFinding(
                model=model_label,
                family=fam_label,
                verdict="advisory",
                summary=f"[IGNORED -0: {ig.ignore_reason}]{cited_note} raw=-{ig.deduction}",
                cited_key_paths=(),
                deduction_points=0,
                untrusted=True,
                subtract_only=True,
                cross_family_warning=(fam_label == "unknown"),
            )
        )

    ai_score_deductions: list[ScoreDeduction] = []
    for a_idx, alloc in enumerate(allocations):
        f = alloc.finding
        mapped_kp = map_diff_key_path_to_review_key_path(f.key_path, version_bump=vb)
        reason_text = f.reason
        if alloc.trimmed_points > 0:
            reason_text = f"{reason_text}{_format_trimmed_note(f.deduction, alloc.applied_points)}"
        sev = _AI_TIER_TO_DOC_SEVERITY[f.tier] if f.tier is not None else "notice"
        ai_score_deductions.append(
            ScoreDeduction(
                source="ai",
                rule_id=alloc_rule_id.get(a_idx, "AI-advisory"),
                points=alloc.applied_points,
                severity=sev,
                key_path=mapped_kp,
                reason=reason_text,
            )
        )

    # Final aggregate Q7 invariant check across BOTH deductions and advisories.
    ai_ded_sum = sum(d.points for d in ai_score_deductions)
    ai_adv_sum = sum(a.deduction_points for a in ai_advisories)
    if ai_ded_sum != score_result.ai_deduction or ai_adv_sum != score_result.ai_deduction:
        raise ReviewBriefingBridgeError(
            "ai_deduction_mismatch",
            (
                f"reconciled AI totals (deductions={ai_ded_sum}, advisories={ai_adv_sum}) "
                f"disagree with score_result.ai_deduction={score_result.ai_deduction}"
            ),
        )
    if ai_ded_sum > ADAPTER_AI_CAP or ai_adv_sum > ADAPTER_AI_CAP:
        raise ReviewBriefingBridgeError(
            "ai_cap_exceeded",
            f"aggregate AI deduction exceeded {ADAPTER_AI_CAP}-pt Q7 cap",
        )

    ai_score_deductions.sort(key=lambda d: d.sort_key())
    ai_advisories.sort(key=lambda a: a.sort_key())
    return tuple(ai_score_deductions), tuple(ai_advisories)


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------


def build_review_briefing(
    diff: Mapping[str, Any] | bytes | bytearray | str,
    score_result: ScoreResult,
    *,
    display_completeness: DisplayCompleteness | Mapping[str, Any],
    prechange_reviews: Sequence[PrechangeReviewResult] | None = None,
    domain_coverage: Mapping[str, str] | None = None,
    device: str | None = None,
    release: str | None = None,
    nonce: str | None = None,
    ceremony_class: str | None = None,
    scanner_version: str | None = None,
) -> ReviewBriefingBundle:
    """Build a canonical, validated Stage 8 R14 briefing bundle from decoupled inputs.

    Never mutates caller inputs, never performs network or filesystem I/O, never fabricates
    missing `display_completeness` or `auto_refused` evidence, and fails closed on every
    contract violation including `not-yet-migrated -> undeclared` retreat divergence,
    `INCONCLUSIVE` reviews, digest mismatches, missing citations, and >30-pt AI deductions.
    """
    _verify_cross_module_constants()
    diff_obj = _load_and_validate_diff(diff)
    disp_obj = _normalize_display_completeness(display_completeness)
    norm_dom_cov = _normalize_domain_coverage(domain_coverage)
    valid_diff_paths = collect_diff_key_paths(diff_obj)

    allocations, caps_by_code = _validate_score_result(
        score_result,
        diff_obj=diff_obj,
        valid_diff_paths=valid_diff_paths,
    )

    deductions_by_kp: dict[str, list[Deduction]] = {}
    for ded in score_result.deductions:
        deductions_by_kp.setdefault(ded.key_path, []).append(ded)

    coverage_rows, reconciliations = _reconcile_coverage(
        diff_obj=diff_obj,
        domain_coverage=norm_dom_cov,
        deductions_by_kp=deductions_by_kp,
        caps_by_code=caps_by_code,
    )
    hunks = _build_hunks(
        diff_obj=diff_obj,
        score_result=score_result,
        deductions_by_kp=deductions_by_kp,
    )
    ai_score_deductions, ai_advisories = _validate_and_reconcile_ai(
        diff_obj=diff_obj,
        valid_diff_paths=valid_diff_paths,
        score_result=score_result,
        allocations=allocations,
        caps_by_code=caps_by_code,
        prechange_reviews=prechange_reviews,
    )

    vb = diff_obj.get("version_bump") if isinstance(diff_obj.get("version_bump"), Mapping) else None
    mech_score_deductions = [
        ScoreDeduction(
            source="mechanical",
            rule_id=ded.rule_id,
            points=ded.points,
            severity=ded.severity,
            key_path=map_diff_key_path_to_review_key_path(ded.key_path, version_bump=vb),
            reason=ded.explanation,
        )
        for ded in score_result.deductions
    ]
    all_score_deductions = sorted(
        (*mech_score_deductions, *ai_score_deductions),
        key=lambda d: d.sort_key(),
    )
    all_score_caps = sorted(
        (
            ScoreCap(
                cap_id=cap.code,
                ceiling=cap.ceiling,
                reason=(
                    f"{cap.reason} (triggers: {', '.join(cap.triggers)})"
                    if cap.triggers
                    else cap.reason
                ),
            )
            for cap in score_result.caps_applied
        ),
        key=lambda c: c.sort_key(),
    )

    if score_result.if_wrong_summary:
        if_wrong_text = "; ".join(score_result.if_wrong_summary)
    elif score_result.caps_applied:
        if_wrong_text = "no mechanical penalty recorded; hard caps still limit score"
    else:
        if_wrong_text = "no mechanical penalty recorded"

    eff_device = diff_obj["host"] if device is None else device
    eff_release = diff_obj["proposed_sha256"] if release is None else release
    eff_scanner = f"risk-score:{score_result.rule_set_version}" if scanner_version is None else scanner_version

    try:
        metadata = ReviewMetadata(
            device=eff_device,
            release=eff_release,
            baseline_sha256=diff_obj["baseline_sha256"],
            candidate_sha256=diff_obj["proposed_sha256"],
            schema_version=diff_obj["schema_version"],
            nonce=nonce,
            ceremony_class=ceremony_class,
            rule_set_sha256=score_result.rule_set_sha256,
            scanner_version=eff_scanner,
        )
        safety_score = SafetyScore(
            score=score_result.score,
            band=score_result.band,
            mechanical_ceiling=score_result.mechanical_ceiling,
            ai_deduction=score_result.ai_deduction,
            deductions=tuple(all_score_deductions),
            caps_applied=tuple(all_score_caps),
            if_wrong_summary=if_wrong_text,
            advisory_only=True,
            base_score=score_result.base_score,
            auto_refuse_floor=score_result.auto_refuse_floor,
            auto_refused=score_result.auto_refused,
            score_meaning=score_result.score_meaning,
        )
        doc = build_review_document(
            metadata=metadata,
            hunks=hunks,
            coverage=coverage_rows,
            safety_score=safety_score,
            display_completeness=disp_obj,
            ai_advisories=ai_advisories,
        )
        validated_doc = validate_review_document(doc)
        json_text = render_json(validated_doc)
        plain_text = render_plain(validated_doc)
        briefing_sha = compute_briefing_sha256(validated_doc)
    except ReviewDocumentError as exc:
        raise ReviewBriefingBridgeError(exc.code, exc.detail) from exc

    return ReviewBriefingBundle(
        document=validated_doc,
        briefing_sha256=briefing_sha,
        json_text=json_text,
        plain_text=plain_text,
        coverage_reconciliations=reconciliations,
        advisory_only=True,
        owner_consent_required=True,
    )
