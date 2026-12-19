"""Stage 8 R14 canonical review document and strictly non-computing renderers.

Implements the single canonical review document required by operator rulings
`B3 sub 4` (`X-safety-08`), `R14`, `B8`, `B8 sub 1`, `B8 sub 2`, `PR 62 review Q7`,
`map §9.7`/`§9.8`/`§9.12`, and `N6`/`E10` display completeness:

- **One canonical R14 review document (`ReviewDocument`):** produced once from
  pre-computed authoritative inputs (release/host metadata, deterministically
  ordered structural diff hunks with explicit §9.8 bare-deletion vs tombstone
  distinction, per-domain coverage summary highlighting retreats, pre-computed
  `0..95` safety score payload, display completeness status, and optional
  untrusted subtract-only AI advisory findings).
- **RFC 8785 JCS & `briefing_sha256` binding:** serialized with RFC 8785 JCS
  and bound via `briefing_sha256 = "sha256:" + sha256(jcs(document))` inside an
  outer `{briefing_sha256, document}` envelope so CLI `--plain`, CLI `--json`,
  future Textual TUI, and future Android native screens all render and bind to
  the exact same bytes.
- **Strictly non-computing ("dumb") renderers (`B3 sub 4`):** `render_json()`
  and `render_plain()` format validated document fields verbatim with zero
  score/cap/diff recomputation and zero truncation.
- **Terminal & fail-closed hardening:** `render_plain()` neutralizes every
  control character, ANSI/VT escape sequence, 8-bit C1 control, Unicode BiDi
  override/isolate, line separator, and non-ASCII character into visible ASCII
  escapes (escaping literal backslashes first so the encoding is unambiguous).
  Parsing and validation fail closed on malformed inputs, duplicate
  JSON keys, out-of-range scores (`<0` or `>95`), mismatched bands, scores
  above mechanical ceilings/caps, `advisory_only != True`, inconsistent
  `display_complete` / `auto_refused` / `retreat` flags, or `briefing_sha256`
  mismatches.

Standalone CLI entrypoint:
    python -m tendcf.review_document --input <path|-> --format plain|json [--verify-briefing-sha256 <sha256>]
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn

import rfc8785

__all__ = [
    "AI_VERDICTS",
    "BAND_MARKERS",
    "BAND_ORDER",
    "BAND_RANGES",
    "BASE_SCORE",
    "CEREMONY_CLASSES",
    "COVERAGE_STATES",
    "DEDUCTION_SOURCES",
    "DEFAULT_Q7_AI_DEDUCTION_NOTE",
    "DISPLAY_GAP_CODES",
    "DISPLAY_GAP_SCOPES",
    "EXIT_OK",
    "EXIT_USAGE_ERROR",
    "EXIT_VALIDATION_ERROR",
    "HUNK_OPERATIONS",
    "MAX_AI_DEDUCTION",
    "MAX_INPUT_BYTES",
    "MAX_JSON_NESTING_DEPTH",
    "MAX_SAFE_JSON_INT",
    "OPERATION_CALLOUTS",
    "REVIEW_DOCUMENT_FORMAT_VERSION",
    "SCORE_MAX",
    "SCORE_MIN",
    "SEVERITY_BADGES",
    "SEVERITY_IF_WRONG",
    "SEVERITY_ORDER",
    "SEVERITY_RANK",
    "SHA256_RE",
    "TIER_GUTTERS",
    "TIER_ORDER",
    "TIER_RANK",
    "AIAdvisoryFinding",
    "DisplayCompleteness",
    "DisplayGap",
    "DomainCoverage",
    "ReviewDocument",
    "ReviewDocumentError",
    "ReviewHunk",
    "ReviewMetadata",
    "SafetyScore",
    "ScoreCap",
    "ScoreDeduction",
    "band_for_score",
    "build_review_document",
    "canonical_document_bytes",
    "compute_briefing_sha256",
    "default_score_meaning",
    "is_coverage_retreat",
    "main",
    "parse_review_json_bytes",
    "render_json",
    "render_plain",
    "sanitize_plain_text",
    "to_envelope",
    "validate_review_document",
    "verify_briefing_sha256",
]

REVIEW_DOCUMENT_FORMAT_VERSION = 1

# B8 sub 1: base 95, never 100.
SCORE_MIN = 0
SCORE_MAX = 95
BASE_SCORE = 95
# Operator Ruling 2026-12-18 Q7 (Issue #1 comment 7841874343, parity with risk_score.py):
# aggregate 30-point cap across all AI reviewers combined.
MAX_AI_DEDUCTION = 30
MAX_SAFE_JSON_INT = (1 << 53) - 1

DEFAULT_Q7_AI_DEDUCTION_NOTE = (
    "aggregate-30 across all AI reviewers (Operator Ruling 2026-12-18 Q7)"
)

BAND_ORDER: tuple[str, ...] = ("danger", "caution", "notice", "plain")
BAND_RANGES: dict[str, tuple[int, int]] = {
    "danger": (0, 39),
    "caution": (40, 69),
    "notice": (70, 89),
    "plain": (90, 95),
}
BAND_MARKERS: dict[str, str] = {
    "danger": "[DANGER 0-39]",
    "caution": "[CAUTION 40-69]",
    "notice": "[NOTICE 70-89]",
    "plain": "[PLAIN 90-95]",
}

TIER_ORDER: tuple[str, ...] = ("danger", "caution", "notice", "plain")
TIER_RANK: dict[str, int] = {tier: idx for idx, tier in enumerate(TIER_ORDER)}
TIER_GUTTERS: dict[str, str] = {
    "danger": "[!!]",
    "caution": "[! ]",
    "notice": "[. ]",
    "plain": "[  ]",
}

SEVERITY_ORDER: tuple[str, ...] = (
    "lockout",
    "privilege",
    "management",
    "data-loss",
    "reversible",
    "notice",
)
SEVERITY_RANK: dict[str, int] = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
SEVERITY_BADGES: dict[str, str] = {
    "lockout": "[LOCKOUT]",
    "privilege": "[PRIVILEGE]",
    "management": "[MANAGEMENT]",
    "data-loss": "[DATA-LOSS]",
    "reversible": "[REVERSIBLE]",
    "notice": "[NOTICE]",
}
SEVERITY_IF_WRONG: dict[str, str] = {
    "lockout": "you could be locked out",
    "privilege": "something gains root or elevated privilege",
    "management": "tendcf stops managing this or weakens trust/coverage",
    "data-loss": "data is deleted",
    "reversible": "easily undone",
    "notice": "informational notice",
}

HUNK_OPERATIONS: frozenset[str] = frozenset(
    {
        "add",
        "modify",
        "bare_delete",
        "tombstone_remove",
        "tombstone_drop",
        "sweep_remove",
        "guard_remove",
    }
)
OPERATION_CALLOUTS: dict[str, str] = {
    "bare_delete": "STOPS BEING MANAGED (REMAINS): stops being managed; the thing REMAINS",
    "tombstone_remove": "TOMBSTONE REMOVAL: will be stopped and removed",
    "tombstone_drop": "TOMBSTONE DROPPED: stops enforcing absence (tombstone dropped)",
    "sweep_remove": "SWEEP REMOVAL: will be removed (skipped if repointed)",
    "guard_remove": "GUARD REMOVED: guard or writer declaration removed",
}

COVERAGE_STATES: frozenset[str] = frozenset(
    {
        "comprehensive",
        "not-yet-migrated",
        "deliberately-unmanaged",
        "undeclared",
    }
)
CEREMONY_CLASSES: frozenset[str] = frozenset({"ordinary", "privileged", "baseline"})
DEDUCTION_SOURCES: frozenset[str] = frozenset({"mechanical", "ai"})
_SOURCE_RANK: dict[str, int] = {"mechanical": 0, "ai": 1}

AI_VERDICTS: frozenset[str] = frozenset(
    {
        "proceed-to-owner-consent",
        "flag-hunks",
        "pause-rollout",
        "advisory",
    }
)

# Exact parity with `tools/v11_contract.py` DisplayCompleteness N6/E10 vocabulary.
DISPLAY_GAP_SCOPES: frozenset[str] = frozenset(
    {"hunks", "initial", "coverage", "readoption", "file", "tree"}
)
DISPLAY_GAP_CODES: frozenset[str] = frozenset(
    {
        "entry_cap_exceeded",
        "entry_non_renderable",
        "readoption_omitted",
        "readoption_truncated",
        "diff_lines_cap",
        "diff_bytes_cap",
        "diff_budget_exhausted",
        "content_binary",
        "content_oversized",
        "content_digest_only",
    }
)
DISPLAY_GAP_MAX_COUNT = 2**31

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_IDENT_FORBIDDEN_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u0080-\u009f\u2028\u2029]")

EXIT_OK = 0
EXIT_VALIDATION_ERROR = 1
EXIT_USAGE_ERROR = 2

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_JSON_NESTING_DEPTH = 64


class ReviewDocumentError(ValueError):
    """Fail-closed validation, integrity, or serialization error for R14 review documents."""

    def __init__(self, message: str, *, code: str = "review_document_invalid") -> None:
        safe_code = _safe_diag(code)
        safe_detail = _safe_diag(message)
        super().__init__(f"{safe_code}: {safe_detail}")
        self.code = safe_code
        self.detail = safe_detail


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def _validate_utf8_str(value: Any, *, label: str, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ReviewDocumentError(f"{label} must be a string", code="invalid_type")
    if not allow_empty and not value:
        raise ReviewDocumentError(f"{label} must be a non-empty string", code="invalid_value")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ReviewDocumentError(f"{label} contains invalid Unicode surrogates", code="invalid_unicode") from exc
    return value


def _validate_identifier_str(value: Any, *, label: str) -> str:
    s = _validate_utf8_str(value, label=label, allow_empty=False)
    if _IDENT_FORBIDDEN_CTRL_RE.search(s):
        raise ReviewDocumentError(
            f"{label} must not contain control or line-separator characters",
            code="invalid_identifier",
        )
    return s


def _safe_diag(value: Any) -> str:
    """Format untrusted diagnostic text as single-line printable ASCII."""
    if isinstance(value, str):
        try:
            return sanitize_plain_text(value)
        except ReviewDocumentError:
            return sanitize_plain_text(repr(value))
    return sanitize_plain_text(repr(value))


def _validate_sha256(value: Any, *, label: str) -> str:
    s = _validate_utf8_str(value, label=label, allow_empty=False)
    if not SHA256_RE.match(s):
        raise ReviewDocumentError(
            f"{label} must match '^sha256:[0-9a-f]{{64}}$', got '{s}'",
            code="invalid_sha256",
        )
    return s


def _validate_jcs_number(value: int | float, *, label: str) -> int | float:
    """Validate that an integer or float round-trips cleanly through RFC 8785 JCS and JSON decode."""
    if type(value) is int:
        if not (-MAX_SAFE_JSON_INT <= value <= MAX_SAFE_JSON_INT):
            raise ReviewDocumentError(
                f"{label} integer {value} outside RFC 8785 safe integer range "
                f"[-{MAX_SAFE_JSON_INT}, {MAX_SAFE_JSON_INT}]",
                code="invalid_number",
            )
        return value
    if not math.isfinite(value):
        raise ReviewDocumentError(f"{label} contains non-finite float {value!r}", code="invalid_number")
    try:
        encoded = bytes(rfc8785.dumps(value))
    except (TypeError, ValueError) as exc:
        raise ReviewDocumentError(
            f"{label} float {value!r} cannot be JCS-serialized: {exc}",
            code="invalid_number",
        ) from exc
    reparsed = json.loads(encoded.decode("utf-8"))
    if type(reparsed) is int and not (-MAX_SAFE_JSON_INT <= reparsed <= MAX_SAFE_JSON_INT):
        raise ReviewDocumentError(
            f"{label} float {value!r} serializes to RFC 8785 integer token outside safe range "
            f"[-{MAX_SAFE_JSON_INT}, {MAX_SAFE_JSON_INT}]",
            code="invalid_number",
        )
    return value


def _validate_json_value(value: Any, *, label: str, depth: int = 0) -> Any:
    """Validate that an arbitrary structured value is finite, strict-UTF-8, JCS-round-trippable JSON data."""
    if depth > MAX_JSON_NESTING_DEPTH:
        raise ReviewDocumentError(
            f"{label} exceeds maximum JSON nesting depth ({MAX_JSON_NESTING_DEPTH})",
            code="nesting_depth_exceeded",
        )
    if value is None or type(value) is bool:
        return value
    if type(value) is int or type(value) is float:
        return _validate_jcs_number(value, label=label)
    if isinstance(value, str):
        return _validate_utf8_str(value, label=label, allow_empty=True)
    if isinstance(value, (list, tuple)):
        return [_validate_json_value(item, label=f"{label}[{idx}]", depth=depth + 1) for idx, item in enumerate(value)]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            ks = _validate_utf8_str(k, label=f"{label}.<key>", allow_empty=True)
            out[ks] = _validate_json_value(v, label=f"{label}.{ks}", depth=depth + 1)
        return out
    raise ReviewDocumentError(
        f"{label} contains unsupported JSON type {type(value).__name__}",
        code="invalid_type",
    )


def _freeze_json_value(value: Any, *, label: str, depth: int = 0) -> Any:
    """Recursively validate, detach, and deeply freeze JSON data (tuples + MappingProxyType)."""
    if depth > MAX_JSON_NESTING_DEPTH:
        raise ReviewDocumentError(
            f"{label} exceeds maximum JSON nesting depth ({MAX_JSON_NESTING_DEPTH})",
            code="nesting_depth_exceeded",
        )
    if value is None or type(value) is bool:
        return value
    if type(value) is int or type(value) is float:
        return _validate_jcs_number(value, label=label)
    if isinstance(value, str):
        return _validate_utf8_str(value, label=label, allow_empty=True)
    if isinstance(value, (list, tuple)):
        return tuple(
            _freeze_json_value(item, label=f"{label}[{idx}]", depth=depth + 1)
            for idx, item in enumerate(value)
        )
    if isinstance(value, Mapping):
        frozen_dict: dict[str, Any] = {}
        for k, v in value.items():
            ks = _validate_utf8_str(k, label=f"{label}.<key>", allow_empty=True)
            frozen_dict[ks] = _freeze_json_value(v, label=f"{label}.{ks}", depth=depth + 1)
        return MappingProxyType(frozen_dict)
    raise ReviewDocumentError(
        f"{label} contains unsupported JSON type {type(value).__name__}",
        code="invalid_type",
    )


def _thaw_json_value(value: Any) -> Any:
    """Export deeply frozen JSON data as detached plain dict/list/primitive containers."""
    if value is None or type(value) is bool or type(value) is int or type(value) is float or isinstance(value, str):
        return value
    if isinstance(value, (tuple, list)):
        return [_thaw_json_value(item) for item in value]
    if isinstance(value, Mapping):
        return {k: _thaw_json_value(v) for k, v in value.items()}
    raise ReviewDocumentError(
        f"cannot export unsupported JSON type {type(value).__name__}",
        code="invalid_type",
    )


def _check_dict_keys(
    data: Any,
    *,
    required: frozenset[str],
    optional: frozenset[str] = frozenset(),
    label: str,
) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise ReviewDocumentError(f"{label} must be a JSON object", code="invalid_type")
    if not all(isinstance(k, str) for k in data.keys()):
        raise ReviewDocumentError(f"{label} keys must be strings", code="invalid_type")
    keys = set(data.keys())
    missing = required - keys
    if missing:
        raise ReviewDocumentError(
            f"{label} missing required key(s): {', '.join(sorted(missing))}",
            code="missing_required_field",
        )
    allowed = required | optional
    extra = keys - allowed
    if extra:
        raise ReviewDocumentError(
            f"{label} contains unexpected key(s): {', '.join(sorted(extra))}",
            code="unexpected_field",
        )
    return data


def band_for_score(score: int) -> str:
    """Return the ruled B8 sub 1 band for an integer score in 0..95."""
    if not _is_exact_int(score) or not (SCORE_MIN <= score <= SCORE_MAX):
        raise ReviewDocumentError(
            f"score must be an integer in [{SCORE_MIN}, {SCORE_MAX}], got {score!r}",
            code="score_out_of_range",
        )
    for band in BAND_ORDER:
        lo, hi = BAND_RANGES[band]
        if lo <= score <= hi:
            return band
    raise ReviewDocumentError(f"no band covers score {score!r}", code="score_out_of_range")


def default_score_meaning(score: int) -> str:
    """Return the ruled Q3 / X-safety-10 meaning string for a 0..95 safety score."""
    band_for_score(score)
    return (
        f"{score}/100: how much of this change passed tendcf's named checks, "
        "weighted by what goes wrong if it is wrong. It is not the chance this change is safe."
    )


def is_coverage_retreat(old_coverage: str, new_coverage: str) -> bool:
    """Return True iff a coverage transition leaves `comprehensive` or enters `deliberately-unmanaged` (§9.7)."""
    if not isinstance(old_coverage, str) or old_coverage not in COVERAGE_STATES:
        raise ReviewDocumentError(f"invalid old_coverage {old_coverage!r}", code="invalid_coverage")
    if not isinstance(new_coverage, str) or new_coverage not in COVERAGE_STATES:
        raise ReviewDocumentError(f"invalid new_coverage {new_coverage!r}", code="invalid_coverage")
    if old_coverage == "comprehensive" and new_coverage != "comprehensive":
        return True
    if old_coverage != "deliberately-unmanaged" and new_coverage == "deliberately-unmanaged":
        return True
    return False


def sanitize_plain_text(value: str) -> str:
    """Neutralize all control chars, ANSI/VT escapes, C1 controls, BiDi overrides, and non-ASCII for `--plain`.

    Literal backslashes (`\\`) are escaped as `\\\\` and every character outside printable
    ASCII (`0x20..0x7e`) is rendered as an explicit, visible ASCII escape (`\\xNN`,
    `\\uNNNN`, or `\\UNNNNNNNN`) so hostile strings can neither inject terminal escape
    sequences / fake lines / BiDi spoofing, vanish silently, nor collide with literal
    escape-like text (e.g. `café` vs literal `caf\\xe9`).
    """
    _validate_utf8_str(value, label="plain_text", allow_empty=True)
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ReviewDocumentError(f"duplicate JSON object key {k}", code="duplicate_json_key")
        obj[k] = v
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ReviewDocumentError(f"non-standard JSON constant {token!r} is forbidden", code="invalid_json")


def _strict_loads_bytes(raw: bytes, *, label: str = "review_document") -> Any:
    if not isinstance(raw, (bytes, bytearray)):
        raise ReviewDocumentError(f"{label} must be bytes", code="invalid_type")
    if len(raw) == 0:
        raise ReviewDocumentError(f"{label} input is empty", code="empty_input")
    if len(raw) > MAX_INPUT_BYTES:
        raise ReviewDocumentError(
            f"{label} exceeds maximum input size ({MAX_INPUT_BYTES} bytes)",
            code="input_too_large",
        )
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReviewDocumentError(f"{label} is not valid UTF-8: {exc}", code="invalid_utf8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except ReviewDocumentError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ReviewDocumentError(f"{label} is not valid JSON: {exc}", code="invalid_json") from exc
    _validate_json_value(parsed, label=label)
    return parsed


@dataclass(frozen=True)
class ReviewMetadata:
    """Release, device, and digest metadata bound into the R14 review document."""

    device: str
    release: str
    baseline_sha256: str | None
    candidate_sha256: str
    schema_version: int
    nonce: str | None = None
    ceremony_class: str | None = None
    rule_set_sha256: str | None = None
    scanner_version: str | None = None

    def __post_init__(self) -> None:
        _validate_identifier_str(self.device, label="metadata.device")
        _validate_identifier_str(self.release, label="metadata.release")
        if self.baseline_sha256 is not None:
            _validate_sha256(self.baseline_sha256, label="metadata.baseline_sha256")
        _validate_sha256(self.candidate_sha256, label="metadata.candidate_sha256")
        if not _is_exact_int(self.schema_version) or self.schema_version < 1:
            raise ReviewDocumentError(
                f"metadata.schema_version must be an integer >= 1, got {self.schema_version!r}",
                code="invalid_schema_version",
            )
        if self.nonce is not None:
            _validate_identifier_str(self.nonce, label="metadata.nonce")
        if self.ceremony_class is not None and (
            not isinstance(self.ceremony_class, str) or self.ceremony_class not in CEREMONY_CLASSES
        ):
            raise ReviewDocumentError(
                f"metadata.ceremony_class must be in {sorted(CEREMONY_CLASSES)}, "
                f"got {self.ceremony_class!r}",
                code="invalid_ceremony_class",
            )
        if self.rule_set_sha256 is not None:
            _validate_sha256(self.rule_set_sha256, label="metadata.rule_set_sha256")
        if self.scanner_version is not None:
            _validate_identifier_str(self.scanner_version, label="metadata.scanner_version")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "baseline_sha256": self.baseline_sha256,
            "candidate_sha256": self.candidate_sha256,
            "device": self.device,
            "release": self.release,
            "schema_version": self.schema_version,
        }
        if self.ceremony_class is not None:
            out["ceremony_class"] = self.ceremony_class
        if self.nonce is not None:
            out["nonce"] = self.nonce
        if self.rule_set_sha256 is not None:
            out["rule_set_sha256"] = self.rule_set_sha256
        if self.scanner_version is not None:
            out["scanner_version"] = self.scanner_version
        return out

    @classmethod
    def from_dict(cls, data: Any) -> ReviewMetadata:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset({"device", "release", "baseline_sha256", "candidate_sha256", "schema_version"}),
            optional=frozenset({"nonce", "ceremony_class", "rule_set_sha256", "scanner_version"}),
            label="metadata",
        )
        return cls(
            device=m["device"],
            release=m["release"],
            baseline_sha256=m["baseline_sha256"],
            candidate_sha256=m["candidate_sha256"],
            schema_version=m["schema_version"],
            nonce=m.get("nonce"),
            ceremony_class=m.get("ceremony_class"),
            rule_set_sha256=m.get("rule_set_sha256"),
            scanner_version=m.get("scanner_version"),
        )


def _has_symlink_dev_path(value: Any) -> bool:
    """Return True if a displayed symlink value carries a `target.dev_path` (Map G-4)."""
    if not isinstance(value, Mapping):
        return False
    target = value.get("target")
    return isinstance(target, Mapping) and "dev_path" in target


# Depth of hunk.old_value / hunk.new_value inside the outer {briefing_sha256, document} envelope:
# envelope(0) -> document(1) -> hunks(2) -> hunks[i](3) -> old_value|new_value(4).
_ENVELOPE_HUNK_VALUE_DEPTH = 4


@dataclass(frozen=True)
class ReviewHunk:
    """One authoritative structural diff hunk with pre-computed tier, severity, and §9.8 operation."""

    domain: str
    kind: str
    entry_id: str
    operation: str
    tier: str
    severity: str
    summary: str
    key_path: str = ""
    ceremony_class: str | None = None
    rule_ids: tuple[str, ...] = ()
    old_value: Any = None
    new_value: Any = None
    diff_lines: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        dom = _validate_identifier_str(self.domain, label="hunk.domain")
        if "/" in dom:
            raise ReviewDocumentError("hunk.domain must not contain '/'", code="invalid_identifier")
        kind = _validate_identifier_str(self.kind, label="hunk.kind")
        if "/" in kind:
            raise ReviewDocumentError("hunk.kind must not contain '/'", code="invalid_identifier")
        eid = _validate_utf8_str(self.entry_id, label="hunk.entry_id", allow_empty=False)
        if "\x00" in eid:
            raise ReviewDocumentError("hunk.entry_id must not contain NUL bytes", code="invalid_value")
        expected_kp = f"{self.domain}/{self.kind}/{self.entry_id}"
        if not isinstance(self.key_path, str):
            raise ReviewDocumentError("hunk.key_path must be a string", code="invalid_type")
        if self.key_path == "":
            object.__setattr__(self, "key_path", expected_kp)
        else:
            kp = _validate_utf8_str(self.key_path, label="hunk.key_path", allow_empty=False)
            if kp != expected_kp:
                raise ReviewDocumentError(
                    f"hunk.key_path {kp!r} does not match canonical {expected_kp!r}",
                    code="key_path_mismatch",
                )
        if not isinstance(self.operation, str) or self.operation not in HUNK_OPERATIONS:
            raise ReviewDocumentError(
                f"hunk.operation must be in {sorted(HUNK_OPERATIONS)}, got {self.operation!r}",
                code="invalid_operation",
            )
        if not isinstance(self.tier, str) or self.tier not in TIER_RANK:
            raise ReviewDocumentError(
                f"hunk.tier must be in {list(TIER_ORDER)}, got {self.tier!r}",
                code="invalid_tier",
            )
        if not isinstance(self.severity, str) or self.severity not in SEVERITY_RANK:
            raise ReviewDocumentError(
                f"hunk.severity must be in {list(SEVERITY_ORDER)}, got {self.severity!r}",
                code="invalid_severity",
            )
        _validate_utf8_str(self.summary, label="hunk.summary", allow_empty=False)
        if self.ceremony_class is not None and (
            not isinstance(self.ceremony_class, str) or self.ceremony_class not in CEREMONY_CLASSES
        ):
            raise ReviewDocumentError(
                f"hunk.ceremony_class must be in {sorted(CEREMONY_CLASSES)}, "
                f"got {self.ceremony_class!r}",
                code="invalid_ceremony_class",
            )
        if not isinstance(self.rule_ids, tuple):
            raise ReviewDocumentError("hunk.rule_ids must be a tuple of strings", code="invalid_type")
        for r in self.rule_ids:
            _validate_identifier_str(r, label="hunk.rule_ids[]")
        if list(self.rule_ids) != sorted(set(self.rule_ids)):
            raise ReviewDocumentError("hunk.rule_ids must be sorted and unique", code="non_canonical_order")
        if self.old_value is not None:
            object.__setattr__(
                self,
                "old_value",
                _freeze_json_value(
                    self.old_value,
                    label="hunk.old_value",
                    depth=_ENVELOPE_HUNK_VALUE_DEPTH,
                ),
            )
        if self.new_value is not None:
            object.__setattr__(
                self,
                "new_value",
                _freeze_json_value(
                    self.new_value,
                    label="hunk.new_value",
                    depth=_ENVELOPE_HUNK_VALUE_DEPTH,
                ),
            )
        if self.operation == "add" and self.old_value is not None:
            raise ReviewDocumentError("add hunk must not carry old_value", code="operation_value_mismatch")
        if self.operation in ("bare_delete", "tombstone_drop", "sweep_remove", "guard_remove") and self.new_value is not None:
            raise ReviewDocumentError(
                f"{self.operation} hunk must not carry new_value",
                code="operation_value_mismatch",
            )
        if (
            self.operation == "tombstone_remove"
            and isinstance(self.new_value, Mapping)
            and "state" in self.new_value
            and self.new_value["state"] != "absent"
        ):
            raise ReviewDocumentError(
                "tombstone_remove hunk new_value.state must be 'absent'",
                code="operation_value_mismatch",
            )
        if not isinstance(self.diff_lines, tuple):
            raise ReviewDocumentError("hunk.diff_lines must be a tuple of strings", code="invalid_type")
        for idx, line in enumerate(self.diff_lines):
            _validate_utf8_str(line, label=f"hunk.diff_lines[{idx}]", allow_empty=True)
        if not isinstance(self.labels, tuple):
            raise ReviewDocumentError("hunk.labels must be a tuple of strings", code="invalid_type")
        for lbl in self.labels:
            _validate_utf8_str(lbl, label="hunk.labels[]", allow_empty=False)
        if list(self.labels) != sorted(set(self.labels)):
            raise ReviewDocumentError("hunk.labels must be sorted and unique", code="non_canonical_order")
        if self.kind == "symlink" and (
            _has_symlink_dev_path(self.old_value) or _has_symlink_dev_path(self.new_value)
        ):
            if "content not bound" not in self.labels:
                raise ReviewDocumentError(
                    "symlink hunk displaying target.dev_path must carry the 'content not bound' label (Map G-4)",
                    code="missing_dev_path_warning",
                )

    def sort_key(self) -> tuple[int, str, str, str]:
        return (SEVERITY_RANK[self.severity], self.domain, self.kind, self.entry_id)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "diff_lines": list(self.diff_lines),
            "domain": self.domain,
            "entry_id": self.entry_id,
            "key_path": self.key_path,
            "kind": self.kind,
            "labels": list(self.labels),
            "operation": self.operation,
            "rule_ids": list(self.rule_ids),
            "severity": self.severity,
            "summary": self.summary,
            "tier": self.tier,
        }
        if self.ceremony_class is not None:
            out["ceremony_class"] = self.ceremony_class
        if self.old_value is not None:
            out["old_value"] = _thaw_json_value(self.old_value)
        if self.new_value is not None:
            out["new_value"] = _thaw_json_value(self.new_value)
        return out

    @classmethod
    def from_dict(cls, data: Any, *, normalize: bool = True) -> ReviewHunk:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset({"domain", "kind", "entry_id", "operation", "tier", "severity", "summary"}),
            optional=frozenset(
                {"key_path", "ceremony_class", "rule_ids", "old_value", "new_value", "diff_lines", "labels"}
            ),
            label="hunk",
        )
        raw_rules = m.get("rule_ids", ())
        if not isinstance(raw_rules, (list, tuple)):
            raise ReviewDocumentError("hunk.rule_ids must be a list", code="invalid_type")
        for r in raw_rules:
            _validate_identifier_str(r, label="hunk.rule_ids[]")
        rule_ids = tuple(sorted(set(raw_rules))) if normalize else tuple(raw_rules)

        raw_diff = m.get("diff_lines", ())
        if not isinstance(raw_diff, (list, tuple)):
            raise ReviewDocumentError("hunk.diff_lines must be a list", code="invalid_type")
        diff_lines = tuple(raw_diff)

        raw_labels = m.get("labels", ())
        if not isinstance(raw_labels, (list, tuple)):
            raise ReviewDocumentError("hunk.labels must be a list", code="invalid_type")
        for lbl in raw_labels:
            _validate_utf8_str(lbl, label="hunk.labels[]", allow_empty=False)
        labels = tuple(sorted(set(raw_labels))) if normalize else tuple(raw_labels)

        if "key_path" in m:
            raw_kp = _validate_utf8_str(m["key_path"], label="hunk.key_path", allow_empty=False)
        else:
            raw_kp = ""

        return cls(
            domain=m["domain"],
            kind=m["kind"],
            entry_id=m["entry_id"],
            key_path=raw_kp,
            operation=m["operation"],
            tier=m["tier"],
            severity=m["severity"],
            summary=m["summary"],
            ceremony_class=m.get("ceremony_class"),
            rule_ids=rule_ids,
            old_value=m.get("old_value"),
            new_value=m.get("new_value"),
            diff_lines=diff_lines,
            labels=labels,
        )


@dataclass(frozen=True)
class DomainCoverage:
    """Per-domain coverage state and retreat status (`map §9.7`)."""

    domain: str
    old_coverage: str
    new_coverage: str
    retreat: bool

    def __post_init__(self) -> None:
        dom = _validate_identifier_str(self.domain, label="coverage.domain")
        if "/" in dom:
            raise ReviewDocumentError("coverage.domain must not contain '/'", code="invalid_identifier")
        if not isinstance(self.old_coverage, str) or self.old_coverage not in COVERAGE_STATES:
            raise ReviewDocumentError(
                f"coverage.old_coverage must be in {sorted(COVERAGE_STATES)}, "
                f"got {self.old_coverage!r}",
                code="invalid_coverage",
            )
        if not isinstance(self.new_coverage, str) or self.new_coverage not in COVERAGE_STATES:
            raise ReviewDocumentError(
                f"coverage.new_coverage must be in {sorted(COVERAGE_STATES)}, "
                f"got {self.new_coverage!r}",
                code="invalid_coverage",
            )
        if type(self.retreat) is not bool:
            raise ReviewDocumentError("coverage.retreat must be a boolean", code="invalid_type")
        expected_retreat = is_coverage_retreat(self.old_coverage, self.new_coverage)
        if self.retreat != expected_retreat:
            raise ReviewDocumentError(
                f"coverage.retreat={self.retreat!r} disagrees with transition "
                f"{self.old_coverage!r} -> {self.new_coverage!r} (expected {expected_retreat!r})",
                code="coverage_retreat_mismatch",
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "new_coverage": self.new_coverage,
            "old_coverage": self.old_coverage,
            "retreat": self.retreat,
        }

    @classmethod
    def from_dict(cls, data: Any) -> DomainCoverage:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset({"domain", "old_coverage", "new_coverage", "retreat"}),
            label="coverage",
        )
        return cls(
            domain=m["domain"],
            old_coverage=m["old_coverage"],
            new_coverage=m["new_coverage"],
            retreat=m["retreat"],
        )


@dataclass(frozen=True)
class ScoreDeduction:
    """One itemized point deduction contributing to the pre-computed safety score."""

    source: str
    rule_id: str
    points: int
    severity: str
    key_path: str
    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or self.source not in DEDUCTION_SOURCES:
            raise ReviewDocumentError(
                f"deduction.source must be in {sorted(DEDUCTION_SOURCES)}, got {self.source!r}",
                code="invalid_deduction_source",
            )
        _validate_identifier_str(self.rule_id, label="deduction.rule_id")
        max_pts = MAX_AI_DEDUCTION if self.source == "ai" else SCORE_MAX
        if not _is_exact_int(self.points) or not (0 <= self.points <= max_pts):
            raise ReviewDocumentError(
                f"deduction.points must be an integer in [0, {max_pts}] for source {self.source!r}, got {self.points!r}",
                code="invalid_deduction_points",
            )
        if not isinstance(self.severity, str) or self.severity not in SEVERITY_RANK:
            raise ReviewDocumentError(
                f"deduction.severity must be in {list(SEVERITY_ORDER)}, got {self.severity!r}",
                code="invalid_severity",
            )
        kp = _validate_utf8_str(self.key_path, label="deduction.key_path", allow_empty=False)
        if "\x00" in kp:
            raise ReviewDocumentError("deduction.key_path must not contain NUL bytes", code="invalid_value")
        _validate_utf8_str(self.reason, label="deduction.reason", allow_empty=False)

    def sort_key(self) -> tuple[int, int, str, str, str, int]:
        return (
            _SOURCE_RANK[self.source],
            -self.points,
            self.rule_id,
            self.key_path,
            self.reason,
            SEVERITY_RANK[self.severity],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_path": self.key_path,
            "points": self.points,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ScoreDeduction:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset({"source", "rule_id", "points", "severity", "key_path", "reason"}),
            label="deduction",
        )
        return cls(
            source=m["source"],
            rule_id=m["rule_id"],
            points=m["points"],
            severity=m["severity"],
            key_path=m["key_path"],
            reason=m["reason"],
        )


@dataclass(frozen=True)
class ScoreCap:
    """One hard mechanical/disagreement ceiling applied to the safety score (B8 sub 1)."""

    cap_id: str
    ceiling: int
    reason: str

    def __post_init__(self) -> None:
        _validate_identifier_str(self.cap_id, label="cap.cap_id")
        if not _is_exact_int(self.ceiling) or not (SCORE_MIN <= self.ceiling <= SCORE_MAX):
            raise ReviewDocumentError(
                f"cap.ceiling must be an integer in [{SCORE_MIN}, {SCORE_MAX}], got {self.ceiling!r}",
                code="invalid_cap_ceiling",
            )
        _validate_utf8_str(self.reason, label="cap.reason", allow_empty=False)

    def sort_key(self) -> tuple[int, str, str]:
        return (self.ceiling, self.cap_id, self.reason)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cap_id": self.cap_id,
            "ceiling": self.ceiling,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ScoreCap:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset({"cap_id", "ceiling", "reason"}),
            label="cap",
        )
        return cls(cap_id=m["cap_id"], ceiling=m["ceiling"], reason=m["reason"])


@dataclass(frozen=True)
class SafetyScore:
    """Pre-computed safety score payload (`B8`, `B8 sub 1`, `B8 sub 2`, `Q7`, `X-safety-05`)."""

    score: int
    band: str
    mechanical_ceiling: int
    ai_deduction: int
    deductions: tuple[ScoreDeduction, ...]
    caps_applied: tuple[ScoreCap, ...]
    if_wrong_summary: str
    advisory_only: bool = True
    base_score: int = BASE_SCORE
    auto_refuse_floor: int | None = None
    auto_refused: bool | None = None
    ai_deduction_cap_note: str = DEFAULT_Q7_AI_DEDUCTION_NOTE
    score_meaning: str = ""

    def __post_init__(self) -> None:
        if not _is_exact_int(self.base_score) or self.base_score != BASE_SCORE:
            raise ReviewDocumentError(
                f"safety_score.base_score must be {BASE_SCORE} (never 100, B8 sub 1), got {self.base_score!r}",
                code="invalid_base_score",
            )
        expected_band = band_for_score(self.score)
        if not isinstance(self.band, str) or self.band not in BAND_RANGES:
            raise ReviewDocumentError(
                f"safety_score.band must be in {list(BAND_ORDER)}, got {self.band!r}",
                code="invalid_band",
            )
        if self.band != expected_band:
            raise ReviewDocumentError(
                f"safety_score.band {self.band!r} does not match score {self.score} (expected {expected_band!r})",
                code="band_score_mismatch",
            )
        if not _is_exact_int(self.mechanical_ceiling) or not (SCORE_MIN <= self.mechanical_ceiling <= SCORE_MAX):
            raise ReviewDocumentError(
                f"safety_score.mechanical_ceiling must be an integer in [{SCORE_MIN}, {SCORE_MAX}], "
                f"got {self.mechanical_ceiling!r}",
                code="invalid_mechanical_ceiling",
            )
        if self.score > self.mechanical_ceiling:
            raise ReviewDocumentError(
                f"safety_score.score ({self.score}) cannot exceed mechanical_ceiling ({self.mechanical_ceiling})",
                code="score_exceeds_ceiling",
            )
        if not _is_exact_int(self.ai_deduction) or not (0 <= self.ai_deduction <= MAX_AI_DEDUCTION):
            raise ReviewDocumentError(
                f"safety_score.ai_deduction must be an integer in [0, {MAX_AI_DEDUCTION}], "
                f"got {self.ai_deduction!r}",
                code="invalid_ai_deduction",
            )
        if type(self.advisory_only) is not bool or self.advisory_only is not True:
            raise ReviewDocumentError(
                "safety_score.advisory_only MUST be True (score never authorizes, X-safety-05)",
                code="advisory_only_required",
            )
        if not isinstance(self.deductions, tuple) or not all(
            isinstance(d, ScoreDeduction) for d in self.deductions
        ):
            raise ReviewDocumentError("safety_score.deductions must be a tuple of ScoreDeduction", code="invalid_type")
        if list(self.deductions) != sorted(self.deductions, key=lambda d: d.sort_key()):
            raise ReviewDocumentError("safety_score.deductions must be canonically sorted", code="non_canonical_order")
        if not isinstance(self.caps_applied, tuple) or not all(isinstance(c, ScoreCap) for c in self.caps_applied):
            raise ReviewDocumentError("safety_score.caps_applied must be a tuple of ScoreCap", code="invalid_type")
        if list(self.caps_applied) != sorted(self.caps_applied, key=lambda c: c.sort_key()):
            raise ReviewDocumentError(
                "safety_score.caps_applied must be canonically sorted",
                code="non_canonical_order",
            )
        cap_ids = [c.cap_id for c in self.caps_applied]
        if len(cap_ids) != len(set(cap_ids)):
            raise ReviewDocumentError("duplicate cap_id in safety_score.caps_applied", code="duplicate_cap")
        for cap in self.caps_applied:
            if self.score > cap.ceiling:
                raise ReviewDocumentError(
                    f"safety_score.score ({self.score}) exceeds applied cap {cap.cap_id!r} ceiling ({cap.ceiling})",
                    code="score_exceeds_cap",
                )
        if self.auto_refuse_floor is not None:
            if not _is_exact_int(self.auto_refuse_floor) or not (SCORE_MIN <= self.auto_refuse_floor <= SCORE_MAX):
                raise ReviewDocumentError(
                    f"safety_score.auto_refuse_floor must be None or integer in [{SCORE_MIN}, {SCORE_MAX}], "
                    f"got {self.auto_refuse_floor!r}",
                    code="invalid_auto_refuse_floor",
                )
        if self.auto_refused is None:
            raise ReviewDocumentError(
                "safety_score.auto_refused is required (cannot synthesize refusal status without evidence)",
                code="missing_required_field",
            )
        if type(self.auto_refused) is not bool:
            raise ReviewDocumentError("safety_score.auto_refused must be a boolean", code="invalid_type")
        expected_auto_refused = self.auto_refuse_floor is not None and self.score < self.auto_refuse_floor
        if self.auto_refused != expected_auto_refused:
            raise ReviewDocumentError(
                f"safety_score.auto_refused={self.auto_refused!r} disagrees with "
                f"score={self.score} and auto_refuse_floor={self.auto_refuse_floor!r}",
                code="auto_refused_mismatch",
            )
        _validate_utf8_str(self.if_wrong_summary, label="safety_score.if_wrong_summary", allow_empty=False)
        _validate_utf8_str(self.ai_deduction_cap_note, label="safety_score.ai_deduction_cap_note", allow_empty=False)
        if not isinstance(self.score_meaning, str):
            raise ReviewDocumentError("safety_score.score_meaning must be a string", code="invalid_type")
        if self.score_meaning == "":
            object.__setattr__(self, "score_meaning", default_score_meaning(self.score))
        else:
            meaning = _validate_utf8_str(self.score_meaning, label="safety_score.score_meaning", allow_empty=False)
            if not meaning.startswith(f"{self.score}/100:"):
                raise ReviewDocumentError(
                    f"safety_score.score_meaning must start with '{self.score}/100:'",
                    code="score_meaning_mismatch",
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_only": self.advisory_only,
            "ai_deduction": self.ai_deduction,
            "ai_deduction_cap_note": self.ai_deduction_cap_note,
            "auto_refuse_floor": self.auto_refuse_floor,
            "auto_refused": self.auto_refused,
            "band": self.band,
            "base_score": self.base_score,
            "caps_applied": [c.to_dict() for c in self.caps_applied],
            "deductions": [d.to_dict() for d in self.deductions],
            "if_wrong_summary": self.if_wrong_summary,
            "mechanical_ceiling": self.mechanical_ceiling,
            "score": self.score,
            "score_meaning": self.score_meaning,
        }

    @classmethod
    def from_dict(cls, data: Any, *, normalize: bool = True) -> SafetyScore:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset(
                {
                    "score",
                    "band",
                    "mechanical_ceiling",
                    "ai_deduction",
                    "deductions",
                    "caps_applied",
                    "if_wrong_summary",
                    "advisory_only",
                    "auto_refused",
                }
            ),
            optional=frozenset(
                {
                    "base_score",
                    "auto_refuse_floor",
                    "ai_deduction_cap_note",
                    "score_meaning",
                }
            ),
            label="safety_score",
        )
        raw_deds = m["deductions"]
        if not isinstance(raw_deds, (list, tuple)):
            raise ReviewDocumentError("safety_score.deductions must be a list", code="invalid_type")
        deds_list = [ScoreDeduction.from_dict(d) for d in raw_deds]
        if normalize:
            deds_list.sort(key=lambda d: d.sort_key())

        raw_caps = m["caps_applied"]
        if not isinstance(raw_caps, (list, tuple)):
            raise ReviewDocumentError("safety_score.caps_applied must be a list", code="invalid_type")
        caps_list = [ScoreCap.from_dict(c) for c in raw_caps]
        if normalize:
            caps_list.sort(key=lambda c: c.sort_key())

        if "score_meaning" in m:
            raw_meaning = _validate_utf8_str(
                m["score_meaning"], label="safety_score.score_meaning", allow_empty=False
            )
        else:
            raw_meaning = ""

        return cls(
            score=m["score"],
            band=m["band"],
            mechanical_ceiling=m["mechanical_ceiling"],
            ai_deduction=m["ai_deduction"],
            deductions=tuple(deds_list),
            caps_applied=tuple(caps_list),
            if_wrong_summary=m["if_wrong_summary"],
            advisory_only=m["advisory_only"],
            base_score=m.get("base_score", BASE_SCORE),
            auto_refuse_floor=m.get("auto_refuse_floor"),
            auto_refused=m["auto_refused"],
            ai_deduction_cap_note=m.get("ai_deduction_cap_note", DEFAULT_Q7_AI_DEDUCTION_NOTE),
            score_meaning=raw_meaning,
        )


@dataclass(frozen=True)
class DisplayGap:
    """One N6/E10 display-completeness gap (parity with `tools/v11_contract.py`)."""

    code: str
    scope: str
    count: int

    def __post_init__(self) -> None:
        if not isinstance(self.code, str) or self.code not in DISPLAY_GAP_CODES:
            raise ReviewDocumentError(
                f"display_gap.code must be in {sorted(DISPLAY_GAP_CODES)}, got {self.code!r}",
                code="invalid_display_gap",
            )
        if not isinstance(self.scope, str) or self.scope not in DISPLAY_GAP_SCOPES:
            raise ReviewDocumentError(
                f"display_gap.scope must be in {sorted(DISPLAY_GAP_SCOPES)}, got {self.scope!r}",
                code="invalid_display_gap",
            )
        if not _is_exact_int(self.count) or not (1 <= self.count <= DISPLAY_GAP_MAX_COUNT):
            raise ReviewDocumentError(
                f"display_gap.count must be an integer in [1, {DISPLAY_GAP_MAX_COUNT}], got {self.count!r}",
                code="invalid_display_gap",
            )

    def sort_key(self) -> tuple[str, str]:
        return (self.code, self.scope)

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "count": self.count, "scope": self.scope}

    @classmethod
    def from_dict(cls, data: Any) -> DisplayGap:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(data, required=frozenset({"code", "scope", "count"}), label="display_gap")
        return cls(code=m["code"], scope=m["scope"], count=m["count"])


@dataclass(frozen=True)
class DisplayCompleteness:
    """Pre-computed N6/E10 display-completeness verdict (zero silent truncation)."""

    display_complete: bool
    reasons: tuple[DisplayGap, ...] = ()

    def __post_init__(self) -> None:
        if type(self.display_complete) is not bool:
            raise ReviewDocumentError("display_completeness.display_complete must be a boolean", code="invalid_type")
        if not isinstance(self.reasons, tuple) or not all(isinstance(r, DisplayGap) for r in self.reasons):
            raise ReviewDocumentError("display_completeness.reasons must be a tuple of DisplayGap", code="invalid_type")
        keys = [r.sort_key() for r in self.reasons]
        if keys != sorted(set(keys)):
            raise ReviewDocumentError(
                "display_completeness.reasons must be sorted and unique per (code, scope)",
                code="non_canonical_order",
            )
        if self.display_complete and self.reasons:
            raise ReviewDocumentError(
                "display_completeness.display_complete cannot be True when reasons is non-empty",
                code="display_completeness_mismatch",
            )
        if not self.display_complete and not self.reasons:
            raise ReviewDocumentError(
                "display_completeness.display_complete=False requires at least one gap reason",
                code="display_completeness_mismatch",
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "display_complete": self.display_complete,
            "reasons": [r.to_dict() for r in self.reasons],
        }

    @classmethod
    def from_dict(cls, data: Any, *, normalize: bool = True) -> DisplayCompleteness:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset({"display_complete", "reasons"}),
            label="display_completeness",
        )
        raw_reasons = m["reasons"]
        if not isinstance(raw_reasons, (list, tuple)):
            raise ReviewDocumentError("display_completeness.reasons must be a list", code="invalid_type")
        gaps = [DisplayGap.from_dict(g) for g in raw_reasons]
        if normalize:
            gaps.sort(key=lambda g: g.sort_key())
        return cls(display_complete=m["display_complete"], reasons=tuple(gaps))


@dataclass(frozen=True)
class AIAdvisoryFinding:
    """Optional pre-change AI advisory finding (DC-3 untrusted text, subtract-only, Q2/X-safety-05)."""

    model: str
    family: str
    verdict: str
    summary: str
    cited_key_paths: tuple[str, ...] = ()
    deduction_points: int = 0
    untrusted: bool = True
    subtract_only: bool = True
    cross_family_warning: bool = False

    def __post_init__(self) -> None:
        _validate_identifier_str(self.model, label="ai_advisory.model")
        _validate_identifier_str(self.family, label="ai_advisory.family")
        if not isinstance(self.verdict, str) or self.verdict not in AI_VERDICTS:
            raise ReviewDocumentError(
                f"ai_advisory.verdict must be in {sorted(AI_VERDICTS)}, got {self.verdict!r}",
                code="invalid_ai_verdict",
            )
        _validate_utf8_str(self.summary, label="ai_advisory.summary", allow_empty=False)
        if not isinstance(self.cited_key_paths, tuple):
            raise ReviewDocumentError("ai_advisory.cited_key_paths must be a tuple of strings", code="invalid_type")
        for kp in self.cited_key_paths:
            s = _validate_utf8_str(kp, label="ai_advisory.cited_key_paths[]", allow_empty=False)
            if "\x00" in s:
                raise ReviewDocumentError("ai_advisory.cited_key_paths must not contain NUL bytes", code="invalid_value")
        if list(self.cited_key_paths) != sorted(set(self.cited_key_paths)):
            raise ReviewDocumentError(
                "ai_advisory.cited_key_paths must be sorted and unique",
                code="non_canonical_order",
            )
        if not _is_exact_int(self.deduction_points) or not (0 <= self.deduction_points <= MAX_AI_DEDUCTION):
            raise ReviewDocumentError(
                f"ai_advisory.deduction_points must be an integer in [0, {MAX_AI_DEDUCTION}], "
                f"got {self.deduction_points!r}",
                code="invalid_ai_deduction",
            )
        if self.deduction_points > 0 and not self.cited_key_paths:
            raise ReviewDocumentError(
                "ai_advisory with deduction_points > 0 must cite at least one hunk key_path (Q2/Q3)",
                code="ai_missing_citation",
            )
        if type(self.untrusted) is not bool or self.untrusted is not True:
            raise ReviewDocumentError(
                "ai_advisory.untrusted MUST be True (DC-3 untrusted text, X-safety-05)",
                code="ai_untrusted_required",
            )
        if type(self.subtract_only) is not bool or self.subtract_only is not True:
            raise ReviewDocumentError(
                "ai_advisory.subtract_only MUST be True (AI review is subtract-only, B8)",
                code="ai_subtract_only_required",
            )
        if type(self.cross_family_warning) is not bool:
            raise ReviewDocumentError("ai_advisory.cross_family_warning must be a boolean", code="invalid_type")

    def sort_key(self) -> tuple[str, str, int, tuple[str, ...], str, str, bool]:
        return (
            self.family,
            self.model,
            -self.deduction_points,
            self.cited_key_paths,
            self.summary,
            self.verdict,
            self.cross_family_warning,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "cited_key_paths": list(self.cited_key_paths),
            "cross_family_warning": self.cross_family_warning,
            "deduction_points": self.deduction_points,
            "family": self.family,
            "model": self.model,
            "subtract_only": self.subtract_only,
            "summary": self.summary,
            "untrusted": self.untrusted,
            "verdict": self.verdict,
        }

    @classmethod
    def from_dict(cls, data: Any, *, normalize: bool = True) -> AIAdvisoryFinding:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset({"model", "family", "verdict", "summary"}),
            optional=frozenset(
                {"cited_key_paths", "deduction_points", "untrusted", "subtract_only", "cross_family_warning"}
            ),
            label="ai_advisory",
        )
        raw_cited = m.get("cited_key_paths", ())
        if not isinstance(raw_cited, (list, tuple)):
            raise ReviewDocumentError("ai_advisory.cited_key_paths must be a list", code="invalid_type")
        for kp in raw_cited:
            _validate_utf8_str(kp, label="ai_advisory.cited_key_paths[]", allow_empty=False)
        cited = tuple(sorted(set(raw_cited))) if normalize else tuple(raw_cited)
        return cls(
            model=m["model"],
            family=m["family"],
            verdict=m["verdict"],
            summary=m["summary"],
            cited_key_paths=cited,
            deduction_points=m.get("deduction_points", 0),
            untrusted=m.get("untrusted", True),
            subtract_only=m.get("subtract_only", True),
            cross_family_warning=m.get("cross_family_warning", False),
        )


@dataclass(frozen=True)
class ReviewDocument:
    """Single canonical Stage 8 R14 review document (`B3 sub 4`, `R14`, `B8`, `N6`/`E10`)."""

    metadata: ReviewMetadata
    hunks: tuple[ReviewHunk, ...]
    coverage: tuple[DomainCoverage, ...]
    safety_score: SafetyScore
    display_completeness: DisplayCompleteness
    ai_advisories: tuple[AIAdvisoryFinding, ...] = ()
    format_version: int = REVIEW_DOCUMENT_FORMAT_VERSION

    def __post_init__(self) -> None:
        if not _is_exact_int(self.format_version) or self.format_version != REVIEW_DOCUMENT_FORMAT_VERSION:
            raise ReviewDocumentError(
                f"format_version must be {REVIEW_DOCUMENT_FORMAT_VERSION}, got {self.format_version!r}",
                code="unsupported_format_version",
            )
        if not isinstance(self.metadata, ReviewMetadata):
            raise ReviewDocumentError("metadata must be a ReviewMetadata instance", code="invalid_type")
        if not isinstance(self.hunks, tuple) or not all(isinstance(h, ReviewHunk) for h in self.hunks):
            raise ReviewDocumentError("hunks must be a tuple of ReviewHunk", code="invalid_type")
        if list(self.hunks) != sorted(self.hunks, key=lambda h: h.sort_key()):
            raise ReviewDocumentError("hunks must be canonically ordered by (severity_rank, domain, kind, entry_id)", code="non_canonical_order")
        hunk_paths = [h.key_path for h in self.hunks]
        if len(hunk_paths) != len(set(hunk_paths)):
            raise ReviewDocumentError("duplicate hunk key_path in review document", code="duplicate_hunk")

        if not isinstance(self.coverage, tuple) or not all(isinstance(c, DomainCoverage) for c in self.coverage):
            raise ReviewDocumentError("coverage must be a tuple of DomainCoverage", code="invalid_type")
        cov_domains = [c.domain for c in self.coverage]
        if cov_domains != sorted(set(cov_domains)):
            raise ReviewDocumentError("coverage domains must be sorted and unique", code="non_canonical_order")

        if not isinstance(self.safety_score, SafetyScore):
            raise ReviewDocumentError("safety_score must be a SafetyScore instance", code="invalid_type")
        if not isinstance(self.display_completeness, DisplayCompleteness):
            raise ReviewDocumentError(
                "display_completeness must be a DisplayCompleteness instance",
                code="invalid_type",
            )
        if not isinstance(self.ai_advisories, tuple) or not all(
            isinstance(a, AIAdvisoryFinding) for a in self.ai_advisories
        ):
            raise ReviewDocumentError("ai_advisories must be a tuple of AIAdvisoryFinding", code="invalid_type")
        if list(self.ai_advisories) != sorted(self.ai_advisories, key=lambda a: a.sort_key()):
            raise ReviewDocumentError("ai_advisories must be canonically sorted", code="non_canonical_order")

        # Validate that every AI citation and AI deduction references an actual hunk or coverage domain.
        valid_paths = set(hunk_paths) | {f"{c.domain}/coverage" for c in self.coverage}
        for advisory in self.ai_advisories:
            for kp in advisory.cited_key_paths:
                if kp not in valid_paths:
                    raise ReviewDocumentError(
                        f"ai_advisory cites key_path {kp!r} not present in review document hunks/coverage",
                        code="ai_invalid_citation",
                    )
        for ded in self.safety_score.deductions:
            if ded.source == "ai" and ded.points > 0 and ded.key_path not in valid_paths:
                raise ReviewDocumentError(
                    f"AI score deduction cites key_path {ded.key_path!r} not present in review document hunks/coverage",
                    code="ai_invalid_citation",
                )
        if self.safety_score.ai_deduction > 0:
            has_cited_ai_deduction = any(
                ded.source == "ai" and ded.points > 0 for ded in self.safety_score.deductions
            )
            has_cited_ai_advisory = any(
                adv.deduction_points > 0 and bool(adv.cited_key_paths)
                for adv in self.ai_advisories
            )
            if not (has_cited_ai_deduction or has_cited_ai_advisory):
                raise ReviewDocumentError(
                    "safety_score.ai_deduction > 0 requires cited AI deduction or positive cited AI advisory evidence (B8 sub 1)",
                    code="ai_missing_citation",
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ai_advisories": [a.to_dict() for a in self.ai_advisories],
            "coverage": [c.to_dict() for c in self.coverage],
            "display_completeness": self.display_completeness.to_dict(),
            "format_version": self.format_version,
            "hunks": [h.to_dict() for h in self.hunks],
            "metadata": self.metadata.to_dict(),
            "safety_score": self.safety_score.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Any, *, strict_order: bool = False) -> ReviewDocument:
        if isinstance(data, cls):
            return data
        m = _check_dict_keys(
            data,
            required=frozenset({"metadata", "hunks", "coverage", "safety_score", "display_completeness"}),
            optional=frozenset({"format_version", "ai_advisories"}),
            label="review_document",
        )
        normalize = not strict_order
        raw_hunks = m["hunks"]
        if not isinstance(raw_hunks, (list, tuple)):
            raise ReviewDocumentError("review_document.hunks must be a list", code="invalid_type")
        hunks_list = [ReviewHunk.from_dict(h, normalize=normalize) for h in raw_hunks]
        if normalize:
            hunks_list.sort(key=lambda h: h.sort_key())

        raw_cov = m["coverage"]
        if not isinstance(raw_cov, (list, tuple)):
            raise ReviewDocumentError("review_document.coverage must be a list", code="invalid_type")
        cov_list = [DomainCoverage.from_dict(c) for c in raw_cov]
        if normalize:
            cov_list.sort(key=lambda c: c.domain)

        raw_ai = m.get("ai_advisories", ())
        if not isinstance(raw_ai, (list, tuple)):
            raise ReviewDocumentError("review_document.ai_advisories must be a list", code="invalid_type")
        ai_list = [AIAdvisoryFinding.from_dict(a, normalize=normalize) for a in raw_ai]
        if normalize:
            ai_list.sort(key=lambda a: a.sort_key())

        doc = cls(
            format_version=m.get("format_version", REVIEW_DOCUMENT_FORMAT_VERSION),
            metadata=ReviewMetadata.from_dict(m["metadata"]),
            hunks=tuple(hunks_list),
            coverage=tuple(cov_list),
            safety_score=SafetyScore.from_dict(m["safety_score"], normalize=normalize),
            display_completeness=DisplayCompleteness.from_dict(m["display_completeness"], normalize=normalize),
            ai_advisories=tuple(ai_list),
        )
        if strict_order and doc.to_dict() != dict(m):
            raise ReviewDocumentError(
                "review_document is not in canonical normalized form",
                code="non_canonical_document",
            )
        return doc


def build_review_document(
    *,
    metadata: ReviewMetadata | Mapping[str, Any],
    hunks: Sequence[ReviewHunk | Mapping[str, Any]],
    coverage: Sequence[DomainCoverage | Mapping[str, Any]],
    safety_score: SafetyScore | Mapping[str, Any],
    display_completeness: DisplayCompleteness | Mapping[str, Any],
    ai_advisories: Sequence[AIAdvisoryFinding | Mapping[str, Any]] = (),
    format_version: int = REVIEW_DOCUMENT_FORMAT_VERSION,
) -> ReviewDocument:
    """Build and validate a canonical `ReviewDocument` from pre-computed authoritative inputs.

    Normalizes list ordering deterministically across arbitrary input orderings while
    performing zero score, cap, or diff computation.
    """
    if display_completeness is None:
        raise ReviewDocumentError(
            "display_completeness is required (cannot default to COMPLETE without evidence)",
            code="missing_required_field",
        )
    meta_obj = ReviewMetadata.from_dict(metadata)
    hunk_objs = sorted(
        (ReviewHunk.from_dict(h, normalize=True) for h in hunks),
        key=lambda h: h.sort_key(),
    )
    cov_objs = sorted(
        (DomainCoverage.from_dict(c) for c in coverage),
        key=lambda c: c.domain,
    )
    score_obj = SafetyScore.from_dict(safety_score, normalize=True)
    disp_obj = DisplayCompleteness.from_dict(display_completeness, normalize=True)
    ai_objs = sorted(
        (AIAdvisoryFinding.from_dict(a, normalize=True) for a in ai_advisories),
        key=lambda a: a.sort_key(),
    )
    return ReviewDocument(
        format_version=format_version,
        metadata=meta_obj,
        hunks=tuple(hunk_objs),
        coverage=tuple(cov_objs),
        safety_score=score_obj,
        display_completeness=disp_obj,
        ai_advisories=tuple(ai_objs),
    )


def validate_review_document(doc: ReviewDocument | Mapping[str, Any]) -> ReviewDocument:
    """Validate and return a canonical `ReviewDocument` (fail closed on any contract violation)."""
    if isinstance(doc, ReviewDocument):
        return ReviewDocument.from_dict(doc.to_dict(), strict_order=True)
    return ReviewDocument.from_dict(doc, strict_order=False)


def canonical_document_bytes(doc: ReviewDocument) -> bytes:
    """Serialize the canonical R14 review document (without outer envelope) using RFC 8785 JCS."""
    validated = validate_review_document(doc)
    try:
        return bytes(rfc8785.dumps(validated.to_dict()))
    except (TypeError, ValueError) as exc:
        raise ReviewDocumentError(f"failed to JCS-serialize review document: {exc}", code="jcs_error") from exc


def compute_briefing_sha256(doc: ReviewDocument) -> str:
    """Compute `sha256:<64-hex>` over the exact RFC 8785 JCS bytes of `doc`."""
    digest = hashlib.sha256(canonical_document_bytes(doc)).hexdigest()
    return f"sha256:{digest}"


def _serialize_bounded_envelope(envelope: Mapping[str, Any]) -> bytes:
    """Validate envelope depth and byte bounds so emitted envelopes always parse back cleanly."""
    _validate_json_value(envelope, label="review_envelope", depth=0)
    try:
        encoded = bytes(rfc8785.dumps(envelope))
    except (TypeError, ValueError) as exc:
        raise ReviewDocumentError(
            f"failed to JCS-serialize review envelope: {exc}", code="jcs_error"
        ) from exc
    if len(encoded) > MAX_INPUT_BYTES:
        raise ReviewDocumentError(
            f"canonical review envelope exceeds maximum size ({MAX_INPUT_BYTES} bytes)",
            code="input_too_large",
        )
    return encoded


def to_envelope(doc: ReviewDocument) -> dict[str, Any]:
    """Wrap a validated `ReviewDocument` in `{briefing_sha256, document}` and verify round-trip bounds."""
    validated = validate_review_document(doc)
    envelope = {
        "briefing_sha256": compute_briefing_sha256(validated),
        "document": validated.to_dict(),
    }
    _serialize_bounded_envelope(envelope)
    return envelope


def parse_review_json_bytes(
    raw: bytes,
    *,
    expected_briefing_sha256: str | None = None,
) -> tuple[ReviewDocument, str]:
    """Strictly parse a canonical `{briefing_sha256, document}` envelope or bare `ReviewDocument` JSON.

    Always verifies `briefing_sha256` fail closed whenever present in an envelope or passed via
    `expected_briefing_sha256`.
    """
    parsed = _strict_loads_bytes(raw, label="review_document")
    if not isinstance(parsed, dict):
        raise ReviewDocumentError("top-level JSON must be an object", code="invalid_type")

    if "briefing_sha256" in parsed or "document" in parsed:
        env = _check_dict_keys(
            parsed,
            required=frozenset({"briefing_sha256", "document"}),
            label="review_envelope",
        )
        claimed_sha = _validate_sha256(env["briefing_sha256"], label="review_envelope.briefing_sha256")
        raw_doc = env["document"]
        if not isinstance(raw_doc, dict):
            raise ReviewDocumentError("review_envelope.document must be a JSON object", code="invalid_type")
        doc = ReviewDocument.from_dict(raw_doc, strict_order=True)
        computed_sha = compute_briefing_sha256(doc)
        if not hmac.compare_digest(claimed_sha, computed_sha):
            raise ReviewDocumentError(
                f"briefing_sha256 mismatch: envelope claims {claimed_sha}, computed {computed_sha}",
                code="briefing_sha256_mismatch",
            )
    else:
        doc = ReviewDocument.from_dict(parsed, strict_order=False)
        computed_sha = compute_briefing_sha256(doc)
        _serialize_bounded_envelope({"briefing_sha256": computed_sha, "document": doc.to_dict()})

    if expected_briefing_sha256 is not None:
        exp_sha = _validate_sha256(expected_briefing_sha256, label="expected_briefing_sha256")
        if not hmac.compare_digest(exp_sha, computed_sha):
            raise ReviewDocumentError(
                f"briefing_sha256 mismatch: expected {exp_sha}, computed {computed_sha}",
                code="briefing_sha256_mismatch",
            )
    return doc, computed_sha


def verify_briefing_sha256(
    doc_or_envelope: ReviewDocument | Mapping[str, Any] | bytes | str,
    expected_sha256: str,
) -> str:
    """Verify that `doc_or_envelope` matches `expected_sha256` (fail closed on mismatch)."""
    exp_sha = _validate_sha256(expected_sha256, label="expected_briefing_sha256")
    if isinstance(doc_or_envelope, ReviewDocument):
        actual = compute_briefing_sha256(doc_or_envelope)
    elif isinstance(doc_or_envelope, (bytes, bytearray)):
        _, actual = parse_review_json_bytes(bytes(doc_or_envelope), expected_briefing_sha256=exp_sha)
        return actual
    elif isinstance(doc_or_envelope, str):
        _, actual = parse_review_json_bytes(doc_or_envelope.encode("utf-8"), expected_briefing_sha256=exp_sha)
        return actual
    elif isinstance(doc_or_envelope, Mapping):
        raw = bytes(rfc8785.dumps(_validate_json_value(doc_or_envelope, label="review_input")))
        _, actual = parse_review_json_bytes(raw, expected_briefing_sha256=exp_sha)
        return actual
    else:
        raise ReviewDocumentError(
            f"unsupported input type for verify_briefing_sha256: {type(doc_or_envelope).__name__}",
            code="invalid_type",
        )
    if not hmac.compare_digest(actual, exp_sha):
        raise ReviewDocumentError(
            f"briefing_sha256 mismatch: expected {exp_sha}, computed {actual}",
            code="briefing_sha256_mismatch",
        )
    return actual


def render_json(doc: ReviewDocument) -> str:
    """Strictly non-computing `--json` renderer: emits RFC 8785 JCS `{briefing_sha256, document}`."""
    envelope = to_envelope(doc)
    return _serialize_bounded_envelope(envelope).decode("utf-8")


def _format_jcs_plain(value: Any) -> str:
    return sanitize_plain_text(bytes(rfc8785.dumps(_thaw_json_value(value))).decode("utf-8"))


def render_plain(doc: ReviewDocument) -> str:
    """Strictly non-computing `--plain` renderer: deterministic, ASCII-safe, zero truncation.

    Computes NO scores, caps, bands, or diffs; renders every validated field verbatim
    with complete control-character, ANSI escape, and Unicode BiDi neutralization.
    """
    validated = validate_review_document(doc)
    briefing_sha = compute_briefing_sha256(validated)
    meta = validated.metadata
    score = validated.safety_score
    disp = validated.display_completeness

    rule_line = "=" * 72
    lines: list[str] = [
        rule_line,
        "TENDCF R14 SAFETY REVIEW (PRE-CHANGE / ADVISORY ONLY)",
        rule_line,
        f"Device:           {sanitize_plain_text(meta.device)}",
        f"Release:          {sanitize_plain_text(meta.release)}",
        f"Schema version:   {meta.schema_version}",
    ]
    if meta.ceremony_class is not None:
        lines.append(f"Ceremony class:   {sanitize_plain_text(meta.ceremony_class)}")
    baseline_display = "none (first adoption)" if meta.baseline_sha256 is None else sanitize_plain_text(meta.baseline_sha256)
    lines.append(f"Baseline SHA256:  {baseline_display}")
    lines.append(f"Candidate SHA256: {sanitize_plain_text(meta.candidate_sha256)}")
    if meta.nonce is not None:
        lines.append(f"Nonce:            {sanitize_plain_text(meta.nonce)}")
    if meta.rule_set_sha256 is not None:
        lines.append(f"Rule-set SHA256:  {sanitize_plain_text(meta.rule_set_sha256)}")
    if meta.scanner_version is not None:
        lines.append(f"Scanner version:  {sanitize_plain_text(meta.scanner_version)}")

    if disp.display_complete:
        lines.append("Display status:   COMPLETE (zero truncation)")
    else:
        lines.append("Display status:   INCOMPLETE (display_complete=false)")
        lines.append("")
        lines.append("!!! [INCOMPLETE DISPLAY - N6/E10] WARNING: display_complete=false !!!")
        lines.append("!!! One or more sections were truncated or non-renderable:")
        for gap in disp.reasons:
            lines.append(
                f"  - scope={sanitize_plain_text(gap.scope)} "
                f"code={sanitize_plain_text(gap.code)} count={gap.count}"
            )

    lines.append("")
    lines.append("--- SAFETY SCORE (ADVISORY ONLY - NEVER AUTHORIZES) ---")
    lines.append(
        f"Score:              {score.score}/100 {BAND_MARKERS[score.band]} "
        f"(base {score.base_score}; never 100)"
    )
    lines.append(f"Mechanical ceiling: {score.mechanical_ceiling}/100")
    lines.append(
        f"AI deduction:       {score.ai_deduction} "
        f"(cap note: {sanitize_plain_text(score.ai_deduction_cap_note)})"
    )
    lines.append(f"Meaning:            {sanitize_plain_text(score.score_meaning)}")
    lines.append(f"If this is wrong:   {sanitize_plain_text(score.if_wrong_summary)}")
    if score.auto_refuse_floor is None:
        lines.append("Auto-refuse floor:  off (default)")
    elif score.auto_refused:
        lines.append(
            f"Auto-refuse floor:  {score.auto_refuse_floor}/100 -> [AUTO-REFUSED] "
            f"(score {score.score} < floor {score.auto_refuse_floor}; owner may re-request and accept)"
        )
    else:
        lines.append(
            f"Auto-refuse floor:  {score.auto_refuse_floor}/100 -> not triggered "
            f"(score {score.score} >= floor {score.auto_refuse_floor})"
        )

    lines.append(f"Caps applied ({len(score.caps_applied)}):")
    if not score.caps_applied:
        lines.append("  (none)")
    else:
        for cap in score.caps_applied:
            lines.append(
                f"  - ceiling={cap.ceiling} [{sanitize_plain_text(cap.cap_id)}]: "
                f"{sanitize_plain_text(cap.reason)}"
            )

    lines.append(f"Deductions ({len(score.deductions)}):")
    if not score.deductions:
        lines.append("  (none)")
    else:
        for ded in score.deductions:
            lines.append(
                f"  - [-{ded.points}] [{sanitize_plain_text(ded.source)}] "
                f"{SEVERITY_BADGES[ded.severity]} {sanitize_plain_text(ded.rule_id)} "
                f"@ {sanitize_plain_text(ded.key_path)}: {sanitize_plain_text(ded.reason)}"
            )

    lines.append("")
    lines.append(f"--- DOMAIN COVERAGE ({len(validated.coverage)}) ---")
    if not validated.coverage:
        lines.append("  (none)")
    else:
        for cov in validated.coverage:
            if cov.old_coverage == cov.new_coverage:
                status = f"{sanitize_plain_text(cov.old_coverage)} -> {sanitize_plain_text(cov.new_coverage)} (unchanged)"
            else:
                status = f"{sanitize_plain_text(cov.old_coverage)} -> {sanitize_plain_text(cov.new_coverage)}"
            retreat_tag = " [COVERAGE RETREAT]" if cov.retreat else ""
            lines.append(f"  - {sanitize_plain_text(cov.domain)}: {status}{retreat_tag}")

    lines.append("")
    lines.append(f"--- AUTHORITATIVE STRUCTURAL DIFF HUNKS ({len(validated.hunks)}) ---")
    if not validated.hunks:
        lines.append("  (none)")
    else:
        for idx, hunk in enumerate(validated.hunks, start=1):
            gutter = TIER_GUTTERS[hunk.tier]
            tier_word = hunk.tier.upper()
            sev_badge = SEVERITY_BADGES[hunk.severity]
            lines.append(
                f"[{idx}] {gutter} TIER: {tier_word} | {sev_badge} | {sanitize_plain_text(hunk.key_path)}"
            )
            callout = OPERATION_CALLOUTS.get(hunk.operation)
            if callout is not None:
                lines.append(f"    Operation: {hunk.operation} -> {callout}")
            else:
                lines.append(f"    Operation: {hunk.operation}")
            if hunk.ceremony_class is not None:
                lines.append(f"    Ceremony:  {sanitize_plain_text(hunk.ceremony_class)}")
            if hunk.rule_ids:
                rules_str = ", ".join(sanitize_plain_text(r) for r in hunk.rule_ids)
                lines.append(f"    Rules:     {rules_str}")
            if hunk.labels:
                labels_str = ", ".join(sanitize_plain_text(lbl) for lbl in hunk.labels)
                lines.append(f"    Labels:    {labels_str}")
            lines.append(f"    Summary:   {sanitize_plain_text(hunk.summary)}")
            if hunk.old_value is not None:
                lines.append(f"    Old:       {_format_jcs_plain(hunk.old_value)}")
            if hunk.new_value is not None:
                lines.append(f"    New:       {_format_jcs_plain(hunk.new_value)}")
            if hunk.diff_lines:
                lines.append("    Diff:")
                for dline in hunk.diff_lines:
                    lines.append(f"      {sanitize_plain_text(dline)}")
            if idx < len(validated.hunks):
                lines.append("")

    lines.append("")
    lines.append("--- AI ADVISORY FINDINGS (UNTRUSTED / SUBTRACT-ONLY SECOND OPINION) ---")
    if not validated.ai_advisories:
        lines.append("  (none)")
    else:
        lines.append(
            "Note: AI findings are DC-3 untrusted text. They are subtract-only and"
        )
        lines.append(
            "never authorize, never raise the score, and never lift caps or ceremony class."
        )
        for idx, adv in enumerate(validated.ai_advisories, start=1):
            warn = " [CROSS-FAMILY-WARNING]" if adv.cross_family_warning else ""
            lines.append(
                f"  [{idx}] Model: {sanitize_plain_text(adv.model)} "
                f"(family: {sanitize_plain_text(adv.family)}) | "
                f"Verdict: {sanitize_plain_text(adv.verdict)} | "
                f"Deduction: -{adv.deduction_points}{warn}"
            )
            if adv.cited_key_paths:
                cited = ", ".join(sanitize_plain_text(kp) for kp in adv.cited_key_paths)
                lines.append(f"      Cited hunks: {cited}")
            lines.append(f"      Untrusted advisory: {sanitize_plain_text(adv.summary)}")

    lines.append("")
    lines.append(rule_line)
    lines.append(f"Briefing SHA256: {briefing_sha}")
    lines.append(rule_line)
    return "\n".join(lines) + "\n"


def _read_bounded_input(input_arg: str) -> bytes:
    if input_arg == "-":
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    else:
        path = Path(input_arg)
        if not path.is_file():
            raise OSError(f"input path is not a regular file: {input_arg}")
        with path.open("rb") as fh:
            raw = fh.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ReviewDocumentError(
            f"input exceeds maximum size ({MAX_INPUT_BYTES} bytes)",
            code="input_too_large",
        )
    return raw


class _SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that routes all usage errors through the terminal-safe stderr writer."""

    def error(self, message: str) -> NoReturn:
        _write_stderr_safe("review_document: usage error: ", message)
        raise SystemExit(EXIT_USAGE_ERROR)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="python -m tendcf.review_document",
        description="Render and verify Stage 8 R14 canonical review documents (--format plain|json, or --plain / --json).",
    )
    parser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Path to R14 review document or envelope JSON file (or '-' for stdin).",
    )
    parser.add_argument(
        "--format",
        "-f",
        action="append",
        choices=("plain", "json"),
        default=None,
        help="Output format: 'plain' (ASCII-safe text, default) or 'json' (RFC 8785 JCS envelope).",
    )
    parser.add_argument(
        "--plain",
        action="store_true",
        help="Alias for --format plain.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Alias for --format json.",
    )
    parser.add_argument(
        "--verify-briefing-sha256",
        default=None,
        help="Expected briefing_sha256 ('sha256:<64-hex>'); fails closed on mismatch.",
    )
    parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Optional output file path (defaults to stdout).",
    )
    return parser


def _resolve_cli_format(args: argparse.Namespace) -> str:
    chosen: list[str] = []
    if args.format is not None:
        chosen.extend(args.format)
    if args.plain:
        chosen.append("plain")
    if args.json:
        chosen.append("json")
    unique = set(chosen)
    if len(unique) > 1:
        raise ValueError("conflicting format flags specified (choose one of --format plain|json, --plain, or --json)")
    return next(iter(unique)) if unique else "plain"


def _write_stderr_line(line: str) -> None:
    msg = f"{line}\n"
    buf = getattr(sys.stderr, "buffer", None)
    if buf is not None:
        buf.write(msg.encode("utf-8"))
        buf.flush()
    else:
        sys.stderr.write(msg)


def _write_stderr_safe(prefix: str, detail: str) -> None:
    _write_stderr_line(f"{prefix}{_safe_diag(detail)}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE_ERROR

    try:
        output_format = _resolve_cli_format(args)
    except ValueError as exc:
        _write_stderr_safe("review_document: usage error: ", str(exc))
        return EXIT_USAGE_ERROR

    try:
        raw = _read_bounded_input(args.input)
    except OSError as exc:
        _write_stderr_safe("review_document: IO error: ", str(exc))
        return EXIT_USAGE_ERROR
    except ReviewDocumentError as exc:
        _write_stderr_line(f"review_document: REFUSED: {exc}")
        return EXIT_VALIDATION_ERROR

    try:
        doc, _ = parse_review_json_bytes(
            raw,
            expected_briefing_sha256=args.verify_briefing_sha256,
        )
        rendered = render_json(doc) if output_format == "json" else render_plain(doc)
    except ReviewDocumentError as exc:
        _write_stderr_line(f"review_document: REFUSED: {exc}")
        return EXIT_VALIDATION_ERROR

    rendered_bytes = rendered.encode("utf-8")
    if args.output is not None:
        try:
            Path(args.output).write_bytes(rendered_bytes)
        except OSError as exc:
            _write_stderr_safe("review_document: IO error writing output: ", str(exc))
            return EXIT_USAGE_ERROR
    else:
        buf = getattr(sys.stdout, "buffer", None)
        if buf is not None:
            buf.write(rendered_bytes)
            buf.flush()
        else:
            sys.stdout.write(rendered)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
