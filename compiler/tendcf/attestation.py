"""Step 6d cryptographic attestation verifiers: Gate 5 ceremony markers, Job B' bootstrap, and Job B' AI review.

Implements:
- Gate 5 cryptographic ceremony marker verification (`schema/ceremony-marker.schema.json`):
  RFC 8032 strict Ed25519 signature over canonical RFC 8785 JCS bytes signed by an enrolled
  `ceremony_keys` key in protected-base `site-trust-root.json`, bound to `site_repo`,
  `head_commit`, `[issued_at, expires_at]`, and exact named privileged changes (`admits`).
- Job B' first-release bootstrap attestation verification (`schema/first-release-bootstrap.schema.json`):
  Ed25519 signature by an enrolled `attestation_keys` key binding the single resolved protected
  branch `tendcf` rev + tree to `site_repo`, `head_commit`, and `job_b_prime_run_id`
  (`docs/architecture/change-process.md` §6 'Which tendcf rev the gate tools come from').
- Job B' signed AI recipe review attestation verification (`schema/ai-review-attestation.schema.json`):
  Ed25519 signature by an enrolled `attestation_keys` key binding a live AI review verdict
  (`accept` | `reject`) to a verified D-b recipe tree digest, static scan status, and `run_id`.
"""

from __future__ import annotations

import datetime
import hmac
import json
import os
import posixpath
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785

from .ed25519_verify import Ed25519VerificationError, verify_signed_jcs_object
from .import_verdict import (
    AIReviewRecord,
    CeremonyOverrideRecord,
    ImportVerdictError,
    StaticScanResult,
    validate_allowed_reviewer_families,
)
from .lockfile import (
    SiteLock,
    _check_depth_and_nfc,
    _reject_duplicate_keys,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)
from .prechange_review import normalize_model_family
from .sitemodel import Schemas
from .trust_root import (
    DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    MAX_CLOCK_FUTURE_SKEW_SECONDS,
    MAX_TRUST_ROOT_DEPTH,
    Gate1PrivilegedChanges,
    SiteTrustRoot,
    TrustRootError,
    _parse_utc_timestamp,
    _validate_run_id,
    canonicalize_git_https_url,
)

MAX_ATTESTATION_BYTES = 256 * 1024
CEREMONY_MARKER_KIND = "gate5-ceremony-marker"
FIRST_RELEASE_BOOTSTRAP_KIND = "job-b-prime-first-release-bootstrap"
AI_REVIEW_ATTESTATION_KIND = "job-b-prime-ai-review"

_GIT_HASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_MARKER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}\Z")
_INPUT_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}\Z")


class AttestationError(TrustRootError):
    """Cryptographic Gate 5 ceremony marker or Job B' attestation verification failed closed."""


@dataclass(frozen=True)
class ChangedUrlAdmission:
    input: str
    url: str


@dataclass(frozen=True)
class NonDescendantAdmission:
    input: str
    rev: str
    tree: str


@dataclass(frozen=True)
class RecipeOverrideAdmission:
    tree: str
    static_scan_status: str  # "pass" | "fail"
    ai_status: str  # "accept" | "reject" | "unavailable"
    reason: str


@dataclass(frozen=True)
class CeremonyAdmits:
    added_inputs: tuple[str, ...] = ()
    changed_urls: tuple[ChangedUrlAdmission, ...] = ()
    non_descendant_pins: tuple[NonDescendantAdmission, ...] = ()
    trust_root_change_sha256: str | None = None
    without_ai_lowered_to: str | None = None
    recipe_overrides: tuple[RecipeOverrideAdmission, ...] = ()
    plugin_set_sha256: str | None = None
    break_glass_reason: str | None = None


@dataclass(frozen=True)
class CeremonyMarker:
    marker_id: str
    site_repo: str
    head_commit: str
    issued_at: str
    expires_at: str
    admits: CeremonyAdmits
    signer: str


@dataclass(frozen=True)
class FirstReleaseBootstrapRecord:
    site_repo: str
    head_commit: str
    job_b_prime_run_id: str
    tendcf_url: str
    tendcf_branch: str
    resolved_tendcf_rev: str
    resolved_tendcf_tree: str
    resolved_at: str
    signer: str


@dataclass(frozen=True)
class AIReviewAttestation:
    tree: str
    frontend: str
    static_scan_status: str
    ai_status: str
    reviewer: str
    summary: str
    run_id: str
    reviewed_at: str
    signer: str
    entry_relpath: str | None = None
    schema_version: int = 1
    reviewer_family: str = "unknown"


def _validate_git_hash(val: Any, *, label: str) -> str:
    if not isinstance(val, str) or not _GIT_HASH_RE.match(val):
        raise AttestationError(f"{label}: expected 40- or 64-char lowercase hex git hash, got {val!r}")
    return val


def _validate_max_age(max_age_seconds: int) -> int:
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < 0:
        raise AttestationError(f"max_age_seconds must be a non-negative integer, got {max_age_seconds!r}")
    return max_age_seconds


def _read_canonical_attestation_file(
    path: Path,
    *,
    schema_name: str,
    schemas: Schemas | None,
    label: str,
) -> tuple[dict[str, Any], bytes]:
    p = path.expanduser()
    dir_fd, parent_resolved = open_trusted_dir_fd(p.parent, label=f"{label} parent", nofollow=False)
    try:
        raw = read_regular_file_from_dir_fd(
            dir_fd,
            p.name,
            display_path=parent_resolved / p.name,
            max_bytes=MAX_ATTESTATION_BYTES,
            label=label,
        )
    finally:
        os.close(dir_fd)
    return _parse_canonical_attestation_bytes(raw, schema_name=schema_name, schemas=schemas, label=str(p)), raw


def _parse_canonical_attestation_bytes(
    raw: bytes,
    *,
    schema_name: str,
    schemas: Schemas | None,
    label: str,
) -> dict[str, Any]:
    if len(raw) > MAX_ATTESTATION_BYTES:
        raise AttestationError(f"{label}: size {len(raw)} exceeds maximum {MAX_ATTESTATION_BYTES} bytes")
    if raw.endswith((b"\n", b"\r")):
        raise AttestationError(f"{label}: canonical RFC 8785 attestation must not have a trailing newline")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AttestationError(f"{label}: invalid UTF-8: {exc}") from exc
    try:
        doc = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        raise AttestationError(f"{label}: invalid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise AttestationError(f"{label}: root must be a JSON object")

    _check_depth_and_nfc(doc, max_depth=MAX_TRUST_ROOT_DEPTH, path=Path(label))
    try:
        canon = rfc8785.dumps(doc)
    except Exception as exc:
        raise AttestationError(f"{label}: cannot serialize RFC 8785 JCS: {exc}") from exc
    if raw != canon:
        raise AttestationError(f"{label}: bytes are not canonical RFC 8785 (JCS) JSON")

    if schemas is not None:
        errs = schemas.errors(schema_name, doc)
        if errs:
            raise AttestationError(f"{label}: " + "; ".join(errs))
    return doc


def _parse_admits(raw_admits: Any, *, label: str) -> CeremonyAdmits:
    if not isinstance(raw_admits, dict) or not raw_admits:
        raise AttestationError(f"{label}: admits must be a non-empty JSON object")
    allowed = {
        "added_inputs",
        "changed_urls",
        "non_descendant_pins",
        "trust_root_change_sha256",
        "without_ai_lowered_to",
        "recipe_overrides",
        "plugin_set_sha256",
        "break_glass",
    }
    extra = sorted(set(raw_admits.keys()) - allowed)
    if extra:
        raise AttestationError(f"{label}: unexpected admits fields: {', '.join(extra)}")

    added_inputs: list[str] = []
    if "added_inputs" in raw_admits:
        arr = raw_admits["added_inputs"]
        if not isinstance(arr, list) or not arr or len(arr) > 64:
            raise AttestationError(f"{label}: admits.added_inputs must be a 1..64 array")
        seen: set[str] = set()
        for item in arr:
            if not isinstance(item, str) or not _INPUT_NAME_RE.match(item):
                raise AttestationError(f"{label}: invalid admits.added_inputs entry {item!r}")
            if item in seen:
                raise AttestationError(f"{label}: duplicate admits.added_inputs entry {item!r}")
            seen.add(item)
            added_inputs.append(item)

    changed_urls: list[ChangedUrlAdmission] = []
    if "changed_urls" in raw_admits:
        arr = raw_admits["changed_urls"]
        if not isinstance(arr, list) or not arr or len(arr) > 64:
            raise AttestationError(f"{label}: admits.changed_urls must be a 1..64 array")
        seen_in: set[str] = set()
        for entry in arr:
            if not isinstance(entry, dict) or set(entry.keys()) != {"input", "url"}:
                raise AttestationError(f"{label}: admits.changed_urls entry must have keys input, url")
            inp = entry["input"]
            url = entry["url"]
            if not isinstance(inp, str) or not _INPUT_NAME_RE.match(inp):
                raise AttestationError(f"{label}: invalid changed_urls input {inp!r}")
            if inp in seen_in:
                raise AttestationError(f"{label}: duplicate changed_urls entry for input {inp!r}")
            if not isinstance(url, str):
                raise AttestationError(f"{label}: invalid changed_urls url for {inp!r}")
            canonicalize_git_https_url(url)
            seen_in.add(inp)
            changed_urls.append(ChangedUrlAdmission(input=inp, url=url))

    non_desc: list[NonDescendantAdmission] = []
    if "non_descendant_pins" in raw_admits:
        arr = raw_admits["non_descendant_pins"]
        if not isinstance(arr, list) or not arr or len(arr) > 64:
            raise AttestationError(f"{label}: admits.non_descendant_pins must be a 1..64 array")
        seen_in = set()
        for entry in arr:
            if not isinstance(entry, dict) or set(entry.keys()) != {"input", "rev", "tree"}:
                raise AttestationError(
                    f"{label}: admits.non_descendant_pins entry must have keys input, rev, tree"
                )
            inp = entry["input"]
            if not isinstance(inp, str) or not _INPUT_NAME_RE.match(inp):
                raise AttestationError(f"{label}: invalid non_descendant_pins input {inp!r}")
            if inp in seen_in:
                raise AttestationError(f"{label}: duplicate non_descendant_pins entry for {inp!r}")
            rev = _validate_git_hash(entry["rev"], label=f"{label} non_descendant_pins[{inp}].rev")
            tree = _validate_git_hash(entry["tree"], label=f"{label} non_descendant_pins[{inp}].tree")
            seen_in.add(inp)
            non_desc.append(NonDescendantAdmission(input=inp, rev=rev, tree=tree))

    tr_sha: str | None = None
    if "trust_root_change_sha256" in raw_admits:
        v = raw_admits["trust_root_change_sha256"]
        if v != "absent" and (not isinstance(v, str) or not _SHA256_DIGEST_RE.match(v)):
            raise AttestationError(f"{label}: invalid admits.trust_root_change_sha256 {v!r}")
        tr_sha = v

    without_ai_to: str | None = None
    if "without_ai_lowered_to" in raw_admits:
        v = raw_admits["without_ai_lowered_to"]
        if v not in ("warn", "require-human-ack"):
            raise AttestationError(f"{label}: invalid admits.without_ai_lowered_to {v!r}")
        without_ai_to = v

    recipe_overrides: list[RecipeOverrideAdmission] = []
    if "recipe_overrides" in raw_admits:
        arr = raw_admits["recipe_overrides"]
        if not isinstance(arr, list) or not arr or len(arr) > 64:
            raise AttestationError(f"{label}: admits.recipe_overrides must be a 1..64 array")
        seen_trees: set[str] = set()
        for entry in arr:
            if not isinstance(entry, dict) or set(entry.keys()) != {
                "tree",
                "static_scan_status",
                "ai_status",
                "reason",
            }:
                raise AttestationError(
                    f"{label}: admits.recipe_overrides entry must have keys "
                    "tree, static_scan_status, ai_status, reason"
                )
            tree = _validate_git_hash(entry["tree"], label=f"{label} recipe_overrides.tree")
            if tree in seen_trees:
                raise AttestationError(f"{label}: duplicate recipe_overrides entry for tree {tree!r}")
            s_stat = entry["static_scan_status"]
            a_stat = entry["ai_status"]
            reason = entry["reason"]
            if s_stat not in ("pass", "fail"):
                raise AttestationError(f"{label}: invalid recipe_overrides.static_scan_status {s_stat!r}")
            if a_stat not in ("accept", "reject", "unavailable"):
                raise AttestationError(f"{label}: invalid recipe_overrides.ai_status {a_stat!r}")
            if (
                not isinstance(reason, str)
                or not reason.strip()
                or "\n" in reason
                or len(reason) > 500
            ):
                raise AttestationError(f"{label}: invalid recipe_overrides.reason")
            seen_trees.add(tree)
            recipe_overrides.append(
                RecipeOverrideAdmission(
                    tree=tree,
                    static_scan_status=s_stat,
                    ai_status=a_stat,
                    reason=reason,
                )
            )

    plugin_set_sha: str | None = None
    if "plugin_set_sha256" in raw_admits:
        v = raw_admits["plugin_set_sha256"]
        if not isinstance(v, str) or not _SHA256_DIGEST_RE.match(v):
            raise AttestationError(f"{label}: invalid admits.plugin_set_sha256 {v!r}")
        plugin_set_sha = v

    bg_reason: str | None = None
    if "break_glass" in raw_admits:
        bg = raw_admits["break_glass"]
        if not isinstance(bg, dict) or set(bg.keys()) != {"enabled", "reason"} or bg.get("enabled") is not True:
            raise AttestationError(f"{label}: invalid admits.break_glass")
        r = bg["reason"]
        if not isinstance(r, str) or not r.strip() or "\n" in r or len(r) > 500:
            raise AttestationError(f"{label}: invalid admits.break_glass.reason")
        bg_reason = r

    return CeremonyAdmits(
        added_inputs=tuple(added_inputs),
        changed_urls=tuple(changed_urls),
        non_descendant_pins=tuple(non_desc),
        trust_root_change_sha256=tr_sha,
        without_ai_lowered_to=without_ai_to,
        recipe_overrides=tuple(recipe_overrides),
        plugin_set_sha256=plugin_set_sha,
        break_glass_reason=bg_reason,
    )


def verify_ceremony_marker_bytes(
    raw: bytes,
    *,
    trust_root: SiteTrustRoot,
    expected_site_repo: str,
    expected_head_commit: str,
    schemas: Schemas | None = None,
    now: datetime.datetime | None = None,
    label: str = "ceremony marker",
) -> CeremonyMarker:
    """Verify an Ed25519-signed Gate 5 ceremony marker against protected-base `trust_root.ceremony_keys`."""
    doc = _parse_canonical_attestation_bytes(
        raw, schema_name="ceremony-marker.schema.json", schemas=schemas, label=label
    )
    allowed_top = {
        "schema_version",
        "attestation_kind",
        "marker_id",
        "site_repo",
        "head_commit",
        "issued_at",
        "expires_at",
        "admits",
        "signer",
        "sig_alg",
        "signature",
    }
    extra_top = sorted(set(doc.keys()) - allowed_top)
    if extra_top:
        raise AttestationError(f"{label}: unexpected top-level fields: {', '.join(extra_top)}")
    sv = doc.get("schema_version")
    if isinstance(sv, bool) or sv != 1:
        raise AttestationError(f"{label}: schema_version must be 1, got {sv!r}")

    try:
        verified_signer = verify_signed_jcs_object(
            doc,
            expected_kind=CEREMONY_MARKER_KIND,
            allowed_signers=trust_root.ceremony_keys,
            label=label,
        )
    except Ed25519VerificationError as exc:
        raise AttestationError(str(exc)) from exc

    marker_id = doc.get("marker_id")
    if not isinstance(marker_id, str) or not _MARKER_ID_RE.match(marker_id):
        raise AttestationError(f"{label}: invalid marker_id {marker_id!r}")

    site_repo = doc.get("site_repo")
    if not isinstance(site_repo, str):
        raise AttestationError(f"{label}: site_repo must be an HTTPS URL")
    got_repo = canonicalize_git_https_url(site_repo)
    exp_repo = canonicalize_git_https_url(expected_site_repo)
    if not hmac.compare_digest(got_repo.encode("utf-8"), exp_repo.encode("utf-8")):
        raise AttestationError(
            f"{label}: REFUSED: ceremony marker site_repo {site_repo!r} does not match "
            f"expected site_repo {expected_site_repo!r}"
        )

    head_commit = _validate_git_hash(doc.get("head_commit"), label=f"{label} head_commit")
    exp_head = _validate_git_hash(expected_head_commit, label="expected_head_commit")
    if not hmac.compare_digest(head_commit.encode("ascii"), exp_head.encode("ascii")):
        raise AttestationError(
            f"{label}: REFUSED: ceremony marker head_commit {head_commit!r} does not match "
            f"expected head_commit {exp_head!r} (markers are single-commit bound)"
        )

    issued_raw = doc.get("issued_at")
    expires_raw = doc.get("expires_at")
    issued_dt = _parse_utc_timestamp(issued_raw, label=f"{label} issued_at")
    expires_dt = _parse_utc_timestamp(expires_raw, label=f"{label} expires_at")
    if expires_dt <= issued_dt:
        raise AttestationError(
            f"{label}: expires_at {expires_raw!r} must be strictly after issued_at {issued_raw!r}"
        )
    cur_now = now if now is not None else datetime.datetime.now(datetime.timezone.utc)
    if (cur_now - issued_dt).total_seconds() < -MAX_CLOCK_FUTURE_SKEW_SECONDS:
        raise AttestationError(f"{label}: issued_at {issued_raw!r} is in the future")
    if cur_now > expires_dt:
        raise AttestationError(f"{label}: REFUSED: ceremony marker expired at {expires_raw!r}")

    admits = _parse_admits(doc.get("admits"), label=label)
    return CeremonyMarker(
        marker_id=marker_id,
        site_repo=site_repo,
        head_commit=head_commit,
        issued_at=str(issued_raw),
        expires_at=str(expires_raw),
        admits=admits,
        signer=verified_signer,
    )


def load_and_verify_ceremony_marker(
    path: Path,
    *,
    trust_root: SiteTrustRoot,
    expected_site_repo: str,
    expected_head_commit: str,
    schemas: Schemas | None = None,
    now: datetime.datetime | None = None,
) -> CeremonyMarker:
    _, raw = _read_canonical_attestation_file(
        path, schema_name="ceremony-marker.schema.json", schemas=schemas, label="ceremony marker"
    )
    return verify_ceremony_marker_bytes(
        raw,
        trust_root=trust_root,
        expected_site_repo=expected_site_repo,
        expected_head_commit=expected_head_commit,
        schemas=schemas,
        now=now,
        label=str(path),
    )


def verify_ceremony_marker_covers_gate1(
    marker: CeremonyMarker,
    priv: Gate1PrivilegedChanges,
    *,
    head_lock: SiteLock,
    head_trust_root_sha256: str | None,
    head_without_ai: str,
) -> None:
    """Verify that `marker.admits` explicitly covers EVERY privileged change detected by Gate 1."""
    uncovered: list[str] = []
    admits = marker.admits

    admitted_added = set(admits.added_inputs)
    for name in priv.added_inputs:
        if name not in admitted_added:
            uncovered.append(f"added_input:{name}")

    admitted_urls = {c.input: canonicalize_git_https_url(c.url) for c in admits.changed_urls}
    for name in priv.changed_urls:
        head_url = canonicalize_git_https_url(head_lock.inputs[name].url)
        if admitted_urls.get(name) != head_url:
            uncovered.append(f"changed_url:{name}={head_url}")

    admitted_nd = {n.input: (n.rev, n.tree) for n in admits.non_descendant_pins}
    for name in priv.non_descendant_pins:
        inp = head_lock.inputs[name]
        if admitted_nd.get(name) != (inp.rev, inp.tree):
            uncovered.append(f"non_descendant_pin:{name}@{inp.rev[:12]}")

    if priv.trust_root_changed:
        expected_tr = "absent" if head_trust_root_sha256 is None else f"sha256:{head_trust_root_sha256}"
        if admits.trust_root_change_sha256 != expected_tr:
            uncovered.append(f"trust_root_change:{expected_tr}")

    if priv.without_ai_lowered:
        if admits.without_ai_lowered_to != head_without_ai:
            uncovered.append(f"without_ai_lowered_to:{head_without_ai}")

    if uncovered:
        raise AttestationError(
            f"Gate 5 REFUSED: ceremony marker {marker.marker_id!r} does not cover all privileged "
            f"changes detected by Gate 1 (uncovered: {', '.join(uncovered)})"
        )


class CeremonyOverrideVerifier:
    """Authenticated Gate 5 callback for `import_verdict.verify_recipe_verdict` (`H6` / Step 6d / M1).

    Verifies that a `CeremonyOverrideRecord` in `import-verdicts.json` matches a
    cryptographically verified `CeremonyMarker` (`marker_id`, exact `tree`, exact
    `(static_scan_status, ai_status)` being overridden, AND exact signed `reason`
    so unsigned store edits cannot alter the explanation shown to reviewers).
    """

    def __init__(self, marker: CeremonyMarker) -> None:
        self.marker = marker
        self._by_tree: dict[str, RecipeOverrideAdmission] = {
            r.tree: r for r in marker.admits.recipe_overrides
        }

    def authenticated_reason(
        self,
        override: CeremonyOverrideRecord,
        tree: str,
        *,
        static_scan_status: str,
        ai_status: str,
    ) -> str | None:
        """Return the signed admission reason iff override matches marker id, tree, statuses, and reason."""
        if not hmac.compare_digest(
            override.marker_id.encode("ascii"), self.marker.marker_id.encode("ascii")
        ):
            return None
        if not hmac.compare_digest(override.bound_tree.encode("ascii"), tree.encode("ascii")):
            return None
        admission = self._by_tree.get(tree)
        if admission is None:
            return None
        if (
            admission.static_scan_status != static_scan_status
            or admission.ai_status != ai_status
        ):
            return None
        if not hmac.compare_digest(
            override.reason.encode("utf-8"), admission.reason.encode("utf-8")
        ):
            return None
        return admission.reason

    def verify_override(
        self,
        override: CeremonyOverrideRecord,
        tree: str,
        *,
        static_scan_status: str,
        ai_status: str,
    ) -> bool:
        return (
            self.authenticated_reason(
                override,
                tree,
                static_scan_status=static_scan_status,
                ai_status=ai_status,
            )
            is not None
        )

    def __call__(self, override: CeremonyOverrideRecord, tree: str) -> bool:
        if not hmac.compare_digest(
            override.marker_id.encode("ascii"), self.marker.marker_id.encode("ascii")
        ):
            return False
        if not hmac.compare_digest(override.bound_tree.encode("ascii"), tree.encode("ascii")):
            return False
        admission = self._by_tree.get(tree)
        if admission is None:
            return False
        return hmac.compare_digest(
            override.reason.encode("utf-8"), admission.reason.encode("utf-8")
        )


def verify_first_release_bootstrap_bytes(
    raw: bytes,
    *,
    trust_root: SiteTrustRoot,
    expected_site_repo: str,
    expected_head_commit: str,
    expected_run_id: str | None = None,
    expected_tendcf_rev: str | None = None,
    expected_tendcf_tree: str | None = None,
    schemas: Schemas | None = None,
    max_age_seconds: int = DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    now: datetime.datetime | None = None,
    label: str = "first-release bootstrap attestation",
) -> FirstReleaseBootstrapRecord:
    """Verify an Ed25519-signed Job B' first-release bootstrap record (`change-process.md` §6)."""
    _validate_max_age(max_age_seconds)
    doc = _parse_canonical_attestation_bytes(
        raw, schema_name="first-release-bootstrap.schema.json", schemas=schemas, label=label
    )
    allowed_top = {
        "schema_version",
        "attestation_kind",
        "site_repo",
        "head_commit",
        "job_b_prime_run_id",
        "tendcf_url",
        "tendcf_branch",
        "resolved_tendcf_rev",
        "resolved_tendcf_tree",
        "resolved_at",
        "signer",
        "sig_alg",
        "signature",
    }
    extra_top = sorted(set(doc.keys()) - allowed_top)
    if extra_top:
        raise AttestationError(f"{label}: unexpected top-level fields: {', '.join(extra_top)}")
    sv = doc.get("schema_version")
    if isinstance(sv, bool) or sv != 1:
        raise AttestationError(f"{label}: schema_version must be 1, got {sv!r}")

    try:
        verified_signer = verify_signed_jcs_object(
            doc,
            expected_kind=FIRST_RELEASE_BOOTSTRAP_KIND,
            allowed_signers=trust_root.attestation_keys,
            label=label,
        )
    except Ed25519VerificationError as exc:
        raise AttestationError(str(exc)) from exc

    site_repo = doc.get("site_repo")
    if not isinstance(site_repo, str):
        raise AttestationError(f"{label}: site_repo must be an HTTPS URL")
    if not hmac.compare_digest(
        canonicalize_git_https_url(site_repo).encode("utf-8"),
        canonicalize_git_https_url(expected_site_repo).encode("utf-8"),
    ):
        raise AttestationError(
            f"{label}: REFUSED: site_repo {site_repo!r} does not match expected {expected_site_repo!r}"
        )

    head_commit = _validate_git_hash(doc.get("head_commit"), label=f"{label} head_commit")
    exp_head = _validate_git_hash(expected_head_commit, label="expected_head_commit")
    if not hmac.compare_digest(head_commit.encode("ascii"), exp_head.encode("ascii")):
        raise AttestationError(
            f"{label}: REFUSED: head_commit {head_commit!r} does not match expected {exp_head!r}"
        )

    run_id = _validate_run_id(doc.get("job_b_prime_run_id"), label=f"{label} job_b_prime_run_id")
    if expected_run_id is not None:
        exp_run = _validate_run_id(expected_run_id, label="expected_run_id")
        if not hmac.compare_digest(run_id.encode("ascii"), exp_run.encode("ascii")):
            raise AttestationError(
                f"{label}: REFUSED: job_b_prime_run_id {run_id!r} does not match "
                f"expected_run_id {exp_run!r}"
            )

    tendcf_url = doc.get("tendcf_url")
    if not isinstance(tendcf_url, str):
        raise AttestationError(f"{label}: tendcf_url must be an HTTPS URL")
    if not hmac.compare_digest(
        canonicalize_git_https_url(tendcf_url).encode("utf-8"),
        canonicalize_git_https_url(trust_root.tendcf_url).encode("utf-8"),
    ):
        raise AttestationError(
            f"{label}: REFUSED: tendcf_url {tendcf_url!r} does not match protected-base "
            f"trust-root tendcf.url {trust_root.tendcf_url!r}"
        )

    tendcf_branch = doc.get("tendcf_branch")
    if not isinstance(tendcf_branch, str) or tendcf_branch not in trust_root.tendcf_branches:
        raise AttestationError(
            f"{label}: REFUSED: tendcf_branch {tendcf_branch!r} is not in protected-base "
            f"trust-root tendcf.branches {list(trust_root.tendcf_branches)!r}"
        )

    rev = _validate_git_hash(doc.get("resolved_tendcf_rev"), label=f"{label} resolved_tendcf_rev")
    tree = _validate_git_hash(doc.get("resolved_tendcf_tree"), label=f"{label} resolved_tendcf_tree")
    if expected_tendcf_rev is not None:
        exp_rev = _validate_git_hash(expected_tendcf_rev, label="expected_tendcf_rev")
        if not hmac.compare_digest(rev.encode("ascii"), exp_rev.encode("ascii")):
            raise AttestationError(
                f"{label}: REFUSED: resolved_tendcf_rev {rev!r} does not match expected {exp_rev!r}"
            )
    if expected_tendcf_tree is not None:
        exp_tree = _validate_git_hash(expected_tendcf_tree, label="expected_tendcf_tree")
        if not hmac.compare_digest(tree.encode("ascii"), exp_tree.encode("ascii")):
            raise AttestationError(
                f"{label}: REFUSED: resolved_tendcf_tree {tree!r} does not match expected {exp_tree!r}"
            )

    resolved_raw = doc.get("resolved_at")
    resolved_dt = _parse_utc_timestamp(resolved_raw, label=f"{label} resolved_at")
    cur_now = now if now is not None else datetime.datetime.now(datetime.timezone.utc)
    age_s = (cur_now - resolved_dt).total_seconds()
    if age_s < -MAX_CLOCK_FUTURE_SKEW_SECONDS:
        raise AttestationError(f"{label}: resolved_at {resolved_raw!r} is in the future")
    if age_s > max_age_seconds:
        raise AttestationError(
            f"{label}: resolved_at {resolved_raw!r} is stale (age {int(age_s)}s > max {max_age_seconds}s)"
        )

    return FirstReleaseBootstrapRecord(
        site_repo=site_repo,
        head_commit=head_commit,
        job_b_prime_run_id=run_id,
        tendcf_url=tendcf_url,
        tendcf_branch=tendcf_branch,
        resolved_tendcf_rev=rev,
        resolved_tendcf_tree=tree,
        resolved_at=str(resolved_raw),
        signer=verified_signer,
    )


def load_and_verify_first_release_bootstrap(
    path: Path,
    *,
    trust_root: SiteTrustRoot,
    expected_site_repo: str,
    expected_head_commit: str,
    expected_run_id: str | None = None,
    expected_tendcf_rev: str | None = None,
    expected_tendcf_tree: str | None = None,
    schemas: Schemas | None = None,
    max_age_seconds: int = DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    now: datetime.datetime | None = None,
) -> FirstReleaseBootstrapRecord:
    _, raw = _read_canonical_attestation_file(
        path,
        schema_name="first-release-bootstrap.schema.json",
        schemas=schemas,
        label="first-release bootstrap attestation",
    )
    return verify_first_release_bootstrap_bytes(
        raw,
        trust_root=trust_root,
        expected_site_repo=expected_site_repo,
        expected_head_commit=expected_head_commit,
        expected_run_id=expected_run_id,
        expected_tendcf_rev=expected_tendcf_rev,
        expected_tendcf_tree=expected_tendcf_tree,
        schemas=schemas,
        max_age_seconds=max_age_seconds,
        now=now,
        label=str(path),
    )


def _validate_entry_relpath(val: Any, *, label: str) -> str | None:
    if val is None:
        return None
    if (
        not isinstance(val, str)
        or not val
        or len(val) > 512
        or val.startswith("/")
        or "\\" in val
        or "\x00" in val
        or "\n" in val
        or "\r" in val
        or any(p in ("", ".", "..") for p in val.split("/"))
        or posixpath.normpath(val) != val
    ):
        raise AttestationError(f"{label}: invalid entry_relpath {val!r}")
    return val


def _validate_allowed_families_for_attestation(
    allowed_reviewer_families: Iterable[str] | None,
) -> frozenset[str] | None:
    try:
        return validate_allowed_reviewer_families(allowed_reviewer_families)
    except ImportVerdictError as exc:
        raise AttestationError(str(exc)) from exc


def verify_ai_review_attestation_bytes(
    raw: bytes,
    *,
    trust_root: SiteTrustRoot,
    expected_tree: str | None = None,
    expected_run_id: str | None = None,
    expected_entry_relpath: str | None = None,
    enforce_entry_relpath: bool = False,
    allowed_reviewer_families: Iterable[str] | None = None,
    schemas: Schemas | None = None,
    max_age_seconds: int = DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    now: datetime.datetime | None = None,
    label: str = "AI review attestation",
) -> AIReviewAttestation:
    """Verify an Ed25519-signed Job B' AI recipe review attestation (schema v1 or v2) against `trust_root.attestation_keys`."""
    _validate_max_age(max_age_seconds)
    allowed_fams = _validate_allowed_families_for_attestation(allowed_reviewer_families)
    doc = _parse_canonical_attestation_bytes(
        raw, schema_name="ai-review-attestation.schema.json", schemas=schemas, label=label
    )
    sv = doc.get("schema_version")
    if isinstance(sv, bool) or sv not in (1, 2):
        raise AttestationError(f"{label}: schema_version must be 1 or 2, got {sv!r}")
    allowed_top = {
        "schema_version",
        "attestation_kind",
        "tree",
        "frontend",
        "static_scan_status",
        "ai_status",
        "reviewer",
        "summary",
        "run_id",
        "reviewed_at",
        "signer",
        "sig_alg",
        "signature",
    }
    if sv == 2:
        allowed_top.add("entry_relpath")
        if "entry_relpath" not in doc:
            raise AttestationError(f"{label}: schema_version 2 requires entry_relpath field")
    elif "entry_relpath" in doc:
        raise AttestationError(f"{label}: unexpected top-level fields: entry_relpath")
    extra_top = sorted(set(doc.keys()) - allowed_top)
    if extra_top:
        raise AttestationError(f"{label}: unexpected top-level fields: {', '.join(extra_top)}")

    try:
        verified_signer = verify_signed_jcs_object(
            doc,
            expected_kind=AI_REVIEW_ATTESTATION_KIND,
            allowed_signers=trust_root.attestation_keys,
            label=label,
        )
    except Ed25519VerificationError as exc:
        raise AttestationError(str(exc)) from exc

    entry_relpath = _validate_entry_relpath(doc.get("entry_relpath"), label=f"{label} entry_relpath") if sv == 2 else None
    if enforce_entry_relpath or expected_entry_relpath is not None:
        exp_ep = _validate_entry_relpath(expected_entry_relpath, label="expected_entry_relpath")
        if sv == 1:
            if exp_ep is not None:
                raise AttestationError(
                    f"{label}: REFUSED: schema_version 1 AI attestation cannot bind non-default entrypoint {exp_ep!r} (schema_version 2 required)"
                )
        elif entry_relpath != exp_ep:
            raise AttestationError(
                f"{label}: REFUSED: AI attestation entry_relpath {entry_relpath!r} does not match expected {exp_ep!r}"
            )

    tree = _validate_git_hash(doc.get("tree"), label=f"{label} tree")
    if expected_tree is not None:
        exp_t = _validate_git_hash(expected_tree, label="expected_tree")
        if not hmac.compare_digest(tree.encode("ascii"), exp_t.encode("ascii")):
            raise AttestationError(
                f"{label}: REFUSED: AI attestation tree {tree!r} does not match verified "
                f"recipe tree {exp_t!r}"
            )

    frontend = doc.get("frontend")
    if frontend != "nix":
        raise AttestationError(f"{label}: unsupported frontend {frontend!r} (only 'nix' allowed)")

    static_status = doc.get("static_scan_status")
    if static_status not in ("pass", "fail"):
        raise AttestationError(f"{label}: invalid static_scan_status {static_status!r}")

    ai_status = doc.get("ai_status")
    if ai_status not in ("accept", "reject"):
        raise AttestationError(
            f"{label}: invalid ai_status {ai_status!r} (signed Job B' verdicts must be accept or reject)"
        )

    reviewer = doc.get("reviewer")
    if not isinstance(reviewer, str) or not reviewer.strip() or "\n" in reviewer or len(reviewer) > 128:
        raise AttestationError(f"{label}: invalid reviewer {reviewer!r}")
    reviewer_family = normalize_model_family(reviewer)
    if allowed_fams is not None and (reviewer_family == "unknown" or reviewer_family not in allowed_fams):
        raise AttestationError(
            f"{label}: REFUSED: AI attestation reviewer {reviewer!r} (family={reviewer_family!r}) "
            f"is not in CI-fixed allowed_reviewer_families {sorted(allowed_fams)!r} (E7)"
        )

    summary = doc.get("summary")
    if not isinstance(summary, str) or not summary.strip() or "\n" in summary or len(summary) > 500:
        raise AttestationError(f"{label}: invalid summary")

    run_id = _validate_run_id(doc.get("run_id"), label=f"{label} run_id")
    if expected_run_id is not None:
        exp_run = _validate_run_id(expected_run_id, label="expected_run_id")
        if not hmac.compare_digest(run_id.encode("ascii"), exp_run.encode("ascii")):
            raise AttestationError(
                f"{label}: REFUSED: AI attestation run_id {run_id!r} does not match "
                f"expected_run_id {exp_run!r}"
            )

    reviewed_raw = doc.get("reviewed_at")
    reviewed_dt = _parse_utc_timestamp(reviewed_raw, label=f"{label} reviewed_at")
    cur_now = now if now is not None else datetime.datetime.now(datetime.timezone.utc)
    age_s = (cur_now - reviewed_dt).total_seconds()
    if age_s < -MAX_CLOCK_FUTURE_SKEW_SECONDS:
        raise AttestationError(f"{label}: reviewed_at {reviewed_raw!r} is in the future")
    if age_s > max_age_seconds:
        raise AttestationError(
            f"{label}: reviewed_at {reviewed_raw!r} is stale (age {int(age_s)}s > max {max_age_seconds}s)"
        )

    return AIReviewAttestation(
        tree=tree,
        frontend=frontend,
        static_scan_status=static_status,
        ai_status=ai_status,
        reviewer=reviewer,
        summary=summary,
        run_id=run_id,
        reviewed_at=str(reviewed_raw),
        signer=verified_signer,
        entry_relpath=entry_relpath,
        schema_version=sv,
        reviewer_family=reviewer_family,
    )


def load_and_verify_ai_review_attestation(
    path: Path,
    *,
    trust_root: SiteTrustRoot,
    expected_tree: str | None = None,
    expected_run_id: str | None = None,
    expected_entry_relpath: str | None = None,
    enforce_entry_relpath: bool = False,
    allowed_reviewer_families: Iterable[str] | None = None,
    schemas: Schemas | None = None,
    max_age_seconds: int = DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    now: datetime.datetime | None = None,
) -> AIReviewAttestation:
    _, raw = _read_canonical_attestation_file(
        path,
        schema_name="ai-review-attestation.schema.json",
        schemas=schemas,
        label="AI review attestation",
    )
    return verify_ai_review_attestation_bytes(
        raw,
        trust_root=trust_root,
        expected_tree=expected_tree,
        expected_run_id=expected_run_id,
        expected_entry_relpath=expected_entry_relpath,
        enforce_entry_relpath=enforce_entry_relpath,
        allowed_reviewer_families=allowed_reviewer_families,
        schemas=schemas,
        max_age_seconds=max_age_seconds,
        now=now,
        label=str(path),
    )


def make_attested_ai_reviewer(
    attestation_path: Path,
    *,
    trust_root: SiteTrustRoot,
    expected_run_id: str,
    expected_entry_relpath: str | None = None,
    enforce_entry_relpath: bool = False,
    entry_relpath_resolver: Callable[[StaticScanResult], str | None] | None = None,
    allowed_reviewer_families: Iterable[str] | None = None,
    schemas: Schemas | None = None,
    max_age_seconds: int = DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    now: datetime.datetime | None = None,
) -> Callable[[StaticScanResult], AIReviewRecord]:
    """Build a `live_ai_reviewer` callback backed by a verified Job B' Ed25519 AI attestation."""
    # Pre-read file once to avoid TOCTOU; full tree/static/entrypoint binding runs against `live_scan`.
    allowed_fams = _validate_allowed_families_for_attestation(allowed_reviewer_families)
    _, raw = _read_canonical_attestation_file(
        attestation_path,
        schema_name="ai-review-attestation.schema.json",
        schemas=schemas,
        label="AI review attestation",
    )
    exp_run = _validate_run_id(expected_run_id, label="expected_run_id")

    def _review(live_scan: StaticScanResult) -> AIReviewRecord:
        eff_expected_ep = expected_entry_relpath
        eff_enforce_ep = enforce_entry_relpath
        if entry_relpath_resolver is not None:
            eff_expected_ep = entry_relpath_resolver(live_scan)
            eff_enforce_ep = True
        try:
            att = verify_ai_review_attestation_bytes(
                raw,
                trust_root=trust_root,
                expected_tree=live_scan.tree,
                expected_run_id=exp_run,
                expected_entry_relpath=eff_expected_ep,
                enforce_entry_relpath=eff_enforce_ep,
                allowed_reviewer_families=allowed_fams,
                schemas=schemas,
                max_age_seconds=max_age_seconds,
                now=now,
                label=str(attestation_path),
            )
        except TrustRootError as exc:
            raise ImportVerdictError(str(exc)) from exc
        if att.static_scan_status != live_scan.status:
            raise ImportVerdictError(
                f"REFUSED: AI review attestation static_scan_status {att.static_scan_status!r} "
                f"disagrees with live static scan status {live_scan.status!r} for tree {live_scan.tree}"
            )
        return AIReviewRecord(
            status=att.ai_status,
            reviewer=att.reviewer,
            summary=att.summary,
            without_ai_mode=None,
            human_ack=False,
        )

    return _review
