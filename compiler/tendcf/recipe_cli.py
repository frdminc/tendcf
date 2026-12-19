"""`tendcf recipe` subcommands for D-b executable Nix/Guile recipe scanning and verdicts.

Implements Step 6c decision D-b (`docs/architecture/change-process.md` §2 rule 7,
§6 gate 2; `docs/architecture/plugin-layout.md` §4 "Frontend inputs are code"):
  - `tendcf recipe scan <RECIPE_DIR>`: single-pass dir-fd Git tree digest and
    fail-closed transitive Nix static scan (refuses `guile`/`guix` fail-closed).
  - `tendcf recipe record <RECIPE_DIR> --verdicts FILE`: flock-serialized
    read-modify-write into canonical RFC 8785 `import-verdicts.json`, honoring
    the site's trusted `external_import.without_ai` floor (callers may only
    tighten it) and failing closed (exit 1, `rescan_required=true`) if prior
    no-AI verdicts remain pending when AI is present. Never self-mints
    unauthenticated ceremony overrides.
  - `tendcf recipe verify <RECIPE_DIR> --verdicts FILE`: live dir-fd re-digest
    and static re-scan checked against the advisory verdict store; under
    `--strict-release` (Job B'), refuses advisory stored AI approvals without
    a live AI review.
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .ai_reviewer import (
    DEFAULT_AI_TIMEOUT,
    AIReviewConfig,
    AIReviewerError,
    make_https_ai_reviewer,
)
from .attestation import (
    AttestationError,
    CeremonyOverrideVerifier,
    load_and_verify_ceremony_marker,
    make_attested_ai_reviewer,
)
from .import_verdict import (
    AIReviewRecord,
    CeremonyOverrideRecord,
    ImportVerdictError,
    StaticScanResult,
    find_verdicts_needing_ai_rescan,
    load_import_verdicts,
    record_recipe_verdict,
    scan_recipe_tree_dir,
    update_import_verdicts_atomic,
    validate_allowed_reviewer_families,
    validate_recipe_frontend,
    verify_recipe_verdict,
)
from .lockfile import LockfileError
from .plugins import in_tree_tendcf_for_file
from .sitemodel import Schemas
from .trust_root import (
    DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    DEFAULT_TRUST_ROOT,
    SiteTrustRoot,
    TrustRootError,
    WITHOUT_AI_VALUES,
    find_and_load_site_trust_root,
    load_site_trust_root,
    resolve_effective_without_ai,
)
from .workspace import WorkspaceError, resolve_workspace


def _resolve_schemas(explicit_tendcf: str | None) -> Schemas | None:
    if explicit_tendcf:
        root = Path(explicit_tendcf).expanduser().resolve(strict=False)
    else:
        env = os.environ.get("TENDCF_DIR")
        root = (
            Path(env).expanduser().resolve(strict=False)
            if env
            else in_tree_tendcf_for_file(Path(__file__))
        )
    if root is None:
        return None
    schema_dir = root / "schema"
    return Schemas(schema_dir) if schema_dir.is_dir() else None


def resolve_policy_trust_root(
    *,
    trust_root_path: str | None,
    site_dir: str | None,
    default_trust_root: bool,
    schemas: Schemas | None,
) -> SiteTrustRoot:
    """Resolve site policy trust root without silently dropping an active site's floor (`A6`)."""
    provided = sum(
        [trust_root_path is not None, site_dir is not None, bool(default_trust_root)]
    )
    if provided > 1:
        raise TrustRootError(
            "pass at most one of --trust-root FILE, --site DIR, or --default-trust-root"
        )
    if trust_root_path is not None:
        return load_site_trust_root(Path(trust_root_path).expanduser(), schemas=schemas)
    if site_dir is not None:
        return find_and_load_site_trust_root(Path(site_dir).expanduser(), schemas=schemas)
    if default_trust_root:
        return DEFAULT_TRUST_ROOT

    # Neither selector nor --default-trust-root passed: resolve the active workspace site
    # ($TENDCF_SITE / XDG active-site) so a configured site's floor is NEVER silently dropped!
    try:
        ws = resolve_workspace()
    except WorkspaceError as exc:
        raise TrustRootError(
            "no site trust-root specified and no active workspace configured "
            f"({exc}); pass --site DIR, --trust-root FILE, or explicit --default-trust-root"
        ) from exc
    return find_and_load_site_trust_root(ws.private_dir, schemas=schemas)


def resolve_release_or_policy_trust_root(
    args: argparse.Namespace,
    *,
    schemas: Schemas | None,
) -> SiteTrustRoot:
    """Resolve authoritative trust root (`H1`): protected-base required for strict/signed checks.

    Whenever `--strict-release`, `--ceremony-marker`, or `--ai-attestation` is requested,
    the caller MUST supply an explicit protected-base `--base-trust-root FILE` (or
    `--base-trust-root-absent`) sourced outside the PR under test; `--site`, `--trust-root`,
    `--default-trust-root`, and active-workspace auto-discovery are REFUSED so a proposed
    key enrollment inside the PR checkout can never authenticate its own signatures
    (`docs/architecture/plugin-layout.md` §4).
    """
    base_tr_path = getattr(args, "base_trust_root", None)
    base_tr_absent = bool(getattr(args, "base_trust_root_absent", False))
    if base_tr_path is not None and base_tr_absent:
        raise TrustRootError("pass at most one of --base-trust-root FILE or --base-trust-root-absent")

    has_base_flag = base_tr_path is not None or base_tr_absent
    local_flags = any(
        [
            getattr(args, "trust_root", None) is not None,
            getattr(args, "site", None) is not None,
            bool(getattr(args, "default_trust_root", False)),
        ]
    )
    if has_base_flag and local_flags:
        raise TrustRootError(
            "--base-trust-root / --base-trust-root-absent cannot be combined with "
            "--trust-root, --site, or --default-trust-root"
        )

    needs_protected_base = bool(
        getattr(args, "strict_release", False)
        or getattr(args, "ceremony_marker", None) is not None
        or getattr(args, "ai_attestation", None) is not None
    )
    if needs_protected_base:
        if not has_base_flag:
            raise TrustRootError(
                "REFUSED: --strict-release, --ceremony-marker, and --ai-attestation require "
                "explicit protected-base --base-trust-root FILE (or --base-trust-root-absent); "
                "--site, --trust-root, and active-workspace auto-discovery are forbidden so a "
                "proposed PR cannot authenticate its own keys (plugin-layout.md §4)"
            )
        if base_tr_path is not None:
            return load_site_trust_root(Path(base_tr_path).expanduser(), schemas=schemas)
        return DEFAULT_TRUST_ROOT

    if has_base_flag:
        if base_tr_path is not None:
            return load_site_trust_root(Path(base_tr_path).expanduser(), schemas=schemas)
        return DEFAULT_TRUST_ROOT

    return resolve_policy_trust_root(
        trust_root_path=getattr(args, "trust_root", None),
        site_dir=getattr(args, "site", None),
        default_trust_root=bool(getattr(args, "default_trust_root", False)),
        schemas=schemas,
    )


def add_step6d_verifier_args(parser: argparse.ArgumentParser) -> None:
    """Attach shared Step 6d Gate 5 ceremony-marker and Job B' live AI reviewer CLI flags."""
    parser.add_argument(
        "--base-trust-root",
        dest="base_trust_root",
        help=(
            "protected-base site-trust-root.json sourced outside the PR under test "
            "(required for --strict-release, --ceremony-marker, and --ai-attestation)"
        ),
    )
    parser.add_argument(
        "--base-trust-root-absent",
        dest="base_trust_root_absent",
        action="store_true",
        help=(
            "explicitly declare site-trust-root.json is absent on the protected base "
            "(uses built-in default with empty ceremony_keys/attestation_keys)"
        ),
    )
    parser.add_argument(
        "--ceremony-marker",
        dest="ceremony_marker",
        help=(
            "Ed25519-signed Gate 5 ceremony-marker.json verified against protected-base "
            "ceremony_keys (requires --site-repo and --head-commit)"
        ),
    )
    parser.add_argument(
        "--site-repo",
        dest="site_repo",
        help="canonical HTTPS URL of site-private (required with --ceremony-marker)",
    )
    parser.add_argument(
        "--head-commit",
        dest="head_commit",
        help="PR head Git commit hash (required with --ceremony-marker)",
    )
    parser.add_argument(
        "--ai-attestation",
        dest="ai_attestation",
        help=(
            "Ed25519-signed Job B' ai-review-attestation.json verified against protected-base "
            "attestation_keys (requires --expected-run-id; mutually exclusive with --ai-endpoint)"
        ),
    )
    parser.add_argument(
        "--expected-run-id",
        dest="expected_run_id",
        help="exact ASCII Job B' run_id required to bind --ai-attestation",
    )
    parser.add_argument(
        "--ai-attestation-max-age",
        dest="ai_attestation_max_age",
        type=int,
        default=None,
        help="maximum age in seconds for --ai-attestation reviewed_at (default 3600)",
    )
    parser.add_argument(
        "--ai-endpoint",
        dest="ai_endpoint",
        help="Job B' live HTTPS OpenAI-compatible chat-completions endpoint (requires --ai-model)",
    )
    parser.add_argument(
        "--ai-model",
        dest="ai_model",
        help="AI reviewer model identifier (required with --ai-endpoint)",
    )
    parser.add_argument(
        "--ai-token-file",
        dest="ai_token_file",
        help="owner-only (0600/0400) regular file holding bearer token for --ai-endpoint",
    )
    parser.add_argument(
        "--ai-timeout",
        dest="ai_timeout",
        type=float,
        default=None,
        help=f"timeout in seconds for --ai-endpoint (default {int(DEFAULT_AI_TIMEOUT)})",
    )
    parser.add_argument(
        "--allowed-reviewer-family",
        dest="allowed_reviewer_families",
        action="append",
        default=None,
        help=(
            "CI-fixed canonical AI reviewer model family allowed in --strict-release mode "
            "(repeatable, e.g. openai, anthropic, google, xai; E7)"
        ),
    )


def resolve_allowed_reviewer_families_arg(args: argparse.Namespace) -> frozenset[str] | None:
    """Validate optional ``--allowed-reviewer-family`` CLI args (requires ``--strict-release``)."""
    raw_fams = getattr(args, "allowed_reviewer_families", None)
    if raw_fams is None:
        return None
    strict_release = bool(getattr(args, "strict_release", False))
    if not strict_release:
        raise TrustRootError(
            "--allowed-reviewer-family requires --strict-release so CI-fixed reviewer "
            "family allowlists are never silently ignored in advisory mode"
        )
    try:
        return validate_allowed_reviewer_families(raw_fams, label="--allowed-reviewer-family")
    except ImportVerdictError as exc:
        raise TrustRootError(str(exc)) from exc


def build_step6d_verifiers(
    args: argparse.Namespace,
    *,
    trust_root: SiteTrustRoot,
    schemas: Schemas | None,
    expected_entry_relpath: str | None = None,
    enforce_entry_relpath: bool = False,
    entry_relpath_resolver: Callable[[StaticScanResult], str | None] | None = None,
) -> tuple[Callable[[StaticScanResult], AIReviewRecord] | None, CeremonyOverrideVerifier | None]:
    """Construct verified Step 6d `(live_ai_reviewer, ceremony_verifier)` callbacks from CLI args (`R2 H1`).

    Refuses inconsistent or orphan AI/attestation flags so signed evidence is never silently ignored.
    """
    ai_att = getattr(args, "ai_attestation", None)
    ai_ep = getattr(args, "ai_endpoint", None)
    exp_run = getattr(args, "expected_run_id", None)
    max_age_raw = getattr(args, "ai_attestation_max_age", None)
    model = getattr(args, "ai_model", None)
    tok_raw = getattr(args, "ai_token_file", None)
    timeout_raw = getattr(args, "ai_timeout", None)
    cm_path = getattr(args, "ceremony_marker", None)
    site_repo = getattr(args, "site_repo", None)
    head_commit = getattr(args, "head_commit", None)
    strict_release = bool(getattr(args, "strict_release", False))
    allowed_families = resolve_allowed_reviewer_families_arg(args)

    if ai_att is not None and ai_ep is not None:
        raise TrustRootError("pass at most one of --ai-attestation FILE or --ai-endpoint URL")

    if (ai_att is not None or ai_ep is not None) and not strict_release:
        raise TrustRootError(
            "REFUSED: --ai-attestation and --ai-endpoint require --strict-release so live AI "
            "verification evidence is never silently ignored in advisory mode"
        )
    if (ai_att is not None or ai_ep is not None) and allowed_families is None:
        raise TrustRootError(
            "--strict-release with --ai-attestation or --ai-endpoint requires "
            "--allowed-reviewer-family (CI-fixed canonical model family allowlist; E7)"
        )
    if ai_att is None and (exp_run is not None or max_age_raw is not None):
        raise TrustRootError(
            "REFUSED: --expected-run-id and --ai-attestation-max-age require --ai-attestation FILE"
        )
    if ai_ep is None and (model is not None or tok_raw is not None or timeout_raw is not None):
        raise AIReviewerError(
            "REFUSED: --ai-model, --ai-token-file, and --ai-timeout require --ai-endpoint URL"
        )
    if cm_path is None and (site_repo is not None or head_commit is not None):
        raise TrustRootError(
            "REFUSED: --site-repo and --head-commit require --ceremony-marker FILE"
        )

    live_ai: Callable[[StaticScanResult], AIReviewRecord] | None = None
    if ai_att is not None:
        if not exp_run:
            raise TrustRootError(
                "--ai-attestation requires --expected-run-id to bind the Job B' run"
            )
        max_age = (
            int(max_age_raw)
            if max_age_raw is not None
            else DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS
        )
        live_ai = make_attested_ai_reviewer(
            Path(ai_att).expanduser(),
            trust_root=trust_root,
            expected_run_id=exp_run,
            expected_entry_relpath=expected_entry_relpath,
            enforce_entry_relpath=enforce_entry_relpath,
            entry_relpath_resolver=entry_relpath_resolver,
            allowed_reviewer_families=allowed_families,
            schemas=schemas,
            max_age_seconds=max_age,
        )
    elif ai_ep is not None:
        if not model:
            raise AIReviewerError("--ai-endpoint requires --ai-model")
        base_https_reviewer = make_https_ai_reviewer(
            AIReviewConfig(
                endpoint_url=ai_ep,
                model=model,
                token_file=Path(tok_raw).expanduser() if tok_raw is not None else None,
                timeout=float(timeout_raw) if timeout_raw is not None else DEFAULT_AI_TIMEOUT,
            )
        )
        if entry_relpath_resolver is not None:
            def _guarded_https_reviewer(live_scan: StaticScanResult) -> AIReviewRecord:
                # H2: Verify site.lock tree pin and entrypoint BEFORE transmitting recipe bytes!
                entry_relpath_resolver(live_scan)
                return base_https_reviewer(live_scan)

            live_ai = _guarded_https_reviewer
        else:
            live_ai = base_https_reviewer

    ceremony_verifier: CeremonyOverrideVerifier | None = None
    if cm_path is not None:
        if not site_repo or not head_commit:
            raise TrustRootError("--ceremony-marker requires --site-repo URL and --head-commit SHA")
        marker = load_and_verify_ceremony_marker(
            Path(cm_path).expanduser(),
            trust_root=trust_root,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            schemas=schemas,
        )
        ceremony_verifier = CeremonyOverrideVerifier(marker)

    return live_ai, ceremony_verifier


def cmd_recipe_scan(args: argparse.Namespace) -> int:
    try:
        validate_recipe_frontend(args.frontend)
        res = scan_recipe_tree_dir(
            Path(args.recipe_dir).expanduser(),
            frontend=args.frontend,
            hash_alg=args.hash_alg,
            entry_relpath=args.entry,
        )
    except (ImportVerdictError, LockfileError, OSError) as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump(
            {
                "ok": res.ok,
                "frontend": res.frontend,
                "tree": res.tree,
                "hash_alg": res.hash_alg,
                "scanner_version": res.scanner_version,
                "scanned_nix_files": list(res.scanned_nix_files),
                "findings": [f.to_dict() for f in res.findings],
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
    else:
        status = "PASS" if res.ok else "FAIL"
        print(
            f"recipe scan [{status}] frontend={res.frontend} tree={res.tree} "
            f"({len(res.scanned_nix_files)} file(s) scanned, {len(res.findings)} finding(s))"
        )
        for finding in res.findings:
            print(
                f"  FAIL {finding.file}:{finding.line} [{finding.rule}] {finding.detail}",
                file=sys.stderr,
            )
    return 0 if res.ok else 1


def cmd_recipe_record(args: argparse.Namespace) -> int:
    try:
        validate_recipe_frontend(args.frontend)
        schemas = _resolve_schemas(args.tendcf)
        trust_root = resolve_release_or_policy_trust_root(args, schemas=schemas)
        effective_without_ai = resolve_effective_without_ai(
            site_policy=trust_root.without_ai, cli_override=args.without_ai
        )
        verdicts_path = Path(args.verdicts).expanduser()
        recipe_path = Path(args.recipe_dir).expanduser()

        verified_override: CeremonyOverrideRecord | None = None
        if args.ceremony_marker is not None:
            if not args.site_repo or not args.head_commit:
                raise TrustRootError(
                    "--ceremony-marker requires --site-repo URL and --head-commit SHA"
                )
            marker = load_and_verify_ceremony_marker(
                Path(args.ceremony_marker).expanduser(),
                trust_root=trust_root,
                expected_site_repo=args.site_repo,
                expected_head_commit=args.head_commit,
                schemas=schemas,
            )
            pre_scan = scan_recipe_tree_dir(
                recipe_path,
                frontend=args.frontend,
                hash_alg=args.hash_alg,
                entry_relpath=args.entry,
            )
            matching = [r for r in marker.admits.recipe_overrides if r.tree == pre_scan.tree]
            if not matching:
                raise AttestationError(
                    f"Gate 5 REFUSED: ceremony marker {marker.marker_id!r} does not admit a "
                    f"recipe_override for scanned tree {pre_scan.tree}"
                )
            adm = matching[0]
            if adm.static_scan_status != pre_scan.status or adm.ai_status != args.ai_status:
                raise AttestationError(
                    f"Gate 5 REFUSED: ceremony marker {marker.marker_id!r} admits "
                    f"(static={adm.static_scan_status}, ai={adm.ai_status}) for tree "
                    f"{pre_scan.tree}, not (static={pre_scan.status}, ai={args.ai_status})"
                )
            verified_override = CeremonyOverrideRecord(
                marker_id=marker.marker_id,
                bound_tree=pre_scan.tree,
                reason=adm.reason,
            )

        def _mutate(current_store: Any) -> tuple[Any, Any]:
            new_store, verdict, warnings = record_recipe_verdict(
                recipe_path,
                current_store,
                frontend=args.frontend,
                hash_alg=args.hash_alg,
                entry_relpath=args.entry,
                ai_status=args.ai_status,
                ai_reviewer=args.ai_reviewer,
                ai_summary=args.ai_summary,
                without_ai=effective_without_ai,
                human_ack=bool(args.human_ack),
                ceremony_override=verified_override,
                input_name=args.input_name,
                namespace=args.namespace,
            )
            return new_store, (verdict, warnings)

        new_store, (verdict, warnings) = update_import_verdicts_atomic(
            verdicts_path, _mutate, schemas=schemas
        )
    except (ImportVerdictError, TrustRootError, LockfileError, OSError) as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    for w in warnings:
        print(f"tendcf: {w}", file=sys.stderr)

    # M3: When AI is present, do not report complete success while older no-AI entries remain pending!
    pending_trees: list[str] = []
    if args.ai_status in ("accept", "reject"):
        pending_trees = [v.tree for v in find_verdicts_needing_ai_rescan(new_store)]

    complete = len(pending_trees) == 0
    payload: dict[str, Any] = {
        "ok": complete,
        "recorded": True,
        "rescan_required": not complete,
        "rescan_pending_trees": pending_trees,
        "effective_without_ai": effective_without_ai,
        "verdicts_file": str(verdicts_path),
        "verdict": verdict.to_dict(),
        "warnings": list(warnings),
    }
    if args.json:
        json.dump(payload, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(
            f"recorded verdict for tree={verdict.tree} "
            f"(static={verdict.static_scan_status}, ai={verdict.ai_review.status}) -> {verdicts_path}"
        )
        if pending_trees:
            print(
                "tendcf: INCOMPLETE: prior verdicts still lack AI review and must be rescanned "
                f"now that AI is present: {', '.join(pending_trees)}",
                file=sys.stderr,
            )
    return 0 if complete else 1


def cmd_recipe_verify(args: argparse.Namespace) -> int:
    if bool(getattr(args, "human_ack", False)):
        print(
            "tendcf: REFUSED: --human-ack is permanently forbidden at release entry "
            "(tendcf recipe verify); hand-review bypasses cannot authorize verification (E8)",
            file=sys.stderr,
        )
        return 1
    try:
        validate_recipe_frontend(args.frontend)
        schemas = _resolve_schemas(args.tendcf)
        trust_root = resolve_release_or_policy_trust_root(args, schemas=schemas)
        effective_without_ai = resolve_effective_without_ai(
            site_policy=trust_root.without_ai, cli_override=args.without_ai
        )
        verdicts_path = Path(args.verdicts).expanduser()
        store = load_import_verdicts(verdicts_path, schemas=schemas, allow_missing=False)
        norm_entry = posixpath.normpath(args.entry) if args.entry is not None else None
        allowed_families = resolve_allowed_reviewer_families_arg(args)
        live_ai, ceremony_verifier = build_step6d_verifiers(
            args,
            trust_root=trust_root,
            schemas=schemas,
            expected_entry_relpath=norm_entry,
            enforce_entry_relpath=True,
        )
        check = verify_recipe_verdict(
            Path(args.recipe_dir).expanduser(),
            store,
            frontend=args.frontend,
            hash_alg=args.hash_alg,
            entry_relpath=args.entry,
            without_ai=effective_without_ai,
            strict_release=bool(args.strict_release),
            live_ai_reviewer=live_ai,
            ceremony_verifier=ceremony_verifier,
            allowed_reviewer_families=allowed_families,
        )
    except (ImportVerdictError, TrustRootError, LockfileError, OSError) as exc:
        print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
        return 1

    for w in check.warnings:
        print(f"tendcf: {w}", file=sys.stderr)

    if args.json:
        json.dump(
            {
                "ok": check.accepted,
                "tree": check.tree,
                "frontend": check.frontend,
                "advisory_ai_verdict": check.advisory_ai_verdict,
                "overridden": check.overridden,
                "needs_ai_rescan": check.needs_ai_rescan,
                "effective_without_ai": effective_without_ai,
                "static_scan": check.live_scan.to_dict(),
                "ai_review": check.effective_ai_review.to_dict(),
                "warnings": list(check.warnings),
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
    else:
        suffix = " [ADVISORY-AI]" if check.advisory_ai_verdict else ""
        print(
            f"OK recipe tree={check.tree} frontend={check.frontend} "
            f"static={check.live_scan.status} ai={check.effective_ai_review.status}{suffix}"
        )
    return 0


def register_recipe_subparser(subparsers: argparse._SubParsersAction) -> None:
    rec = subparsers.add_parser(
        "recipe",
        help="D-b static scan, record, and verify verdicts for external executable recipes",
    )
    rsub = rec.add_subparsers(dest="recipe_command", required=True)

    sc = rsub.add_parser(
        "scan",
        help="compute dir-fd Git tree digest and run fail-closed transitive static scan on a recipe directory",
    )
    sc.add_argument("recipe_dir", help="complete -I recipe directory to digest and scan")
    sc.add_argument("--entry", help="optional relative entrypoint path inside recipe_dir to scan regardless of suffix")
    sc.add_argument("--frontend", default="nix", help="recipe frontend (only 'nix' allowed; 'guile'/'guix' refused)")
    sc.add_argument("--hash-alg", dest="hash_alg", choices=["sha1", "sha256"], default="sha1")
    sc.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    sc.set_defaults(func=cmd_recipe_scan)

    rr = rsub.add_parser(
        "record",
        help="scan recipe directory and flock-atomically record an advisory D-b verdict in import-verdicts.json",
    )
    rr.add_argument("recipe_dir", help="complete -I recipe directory to digest and scan")
    rr.add_argument("--verdicts", required=True, help="canonical import-verdicts.json path")
    rr.add_argument("--entry", help="optional relative entrypoint path inside recipe_dir to scan regardless of suffix")
    rr.add_argument("--frontend", default="nix", help="recipe frontend (only 'nix' allowed)")
    rr.add_argument("--hash-alg", dest="hash_alg", choices=["sha1", "sha256"], default="sha1")
    rr.add_argument(
        "--ai-status",
        dest="ai_status",
        required=True,
        choices=["accept", "reject", "unavailable"],
        help="AI review outcome",
    )
    rr.add_argument("--ai-reviewer", dest="ai_reviewer", help="AI reviewer identifier (required for accept/reject)")
    rr.add_argument("--ai-summary", dest="ai_summary", required=True, help="one-line AI review or no-AI summary")
    rr.add_argument("--trust-root", dest="trust_root", help="site-trust-root.json supplying external_import.without_ai floor")
    rr.add_argument("--site", help="site-private directory holding optional site-trust-root.json")
    rr.add_argument(
        "--default-trust-root",
        dest="default_trust_root",
        action="store_true",
        help="explicitly use built-in default trust root when no site or workspace is configured",
    )
    rr.add_argument(
        "--without-ai",
        dest="without_ai",
        choices=list(WITHOUT_AI_VALUES),
        default=None,
        help="optional tightening override for external_import.without_ai (cannot weaken site policy)",
    )
    rr.add_argument(
        "--human-ack",
        dest="human_ack",
        action="store_true",
        help="record explicit operator hand-review acknowledgement when no AI is reachable",
    )
    rr.add_argument("--input-name", dest="input_name", help="optional site.lock input slug provenance")
    rr.add_argument("--namespace", help="optional foreign namespace provenance")
    rr.add_argument(
        "--base-trust-root",
        dest="base_trust_root",
        help="protected-base site-trust-root.json (required when recording with --ceremony-marker)",
    )
    rr.add_argument(
        "--base-trust-root-absent",
        dest="base_trust_root_absent",
        action="store_true",
        help="declare site-trust-root.json is absent on the protected base",
    )
    rr.add_argument(
        "--ceremony-marker",
        dest="ceremony_marker",
        help=(
            "Ed25519-signed Gate 5 ceremony-marker.json verified against protected-base "
            "ceremony_keys to record an authenticated ceremony_override (requires --site-repo and --head-commit)"
        ),
    )
    rr.add_argument("--site-repo", dest="site_repo", help="canonical HTTPS URL of site-private")
    rr.add_argument("--head-commit", dest="head_commit", help="PR head Git commit hash")
    rr.add_argument("--tendcf", help="tendcf checkout holding schema/ (default: $TENDCF_DIR or in-tree)")
    rr.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    rr.set_defaults(func=cmd_recipe_record)

    rv = rsub.add_parser(
        "verify",
        help="re-digest and re-scan recipe directory live and verify against import-verdicts.json",
    )
    rv.add_argument("recipe_dir", help="complete -I recipe directory to verify")
    rv.add_argument("--verdicts", required=True, help="canonical import-verdicts.json path")
    rv.add_argument("--entry", help="optional relative entrypoint path inside recipe_dir to scan regardless of suffix")
    rv.add_argument("--frontend", default="nix", help="recipe frontend (only 'nix' allowed)")
    rv.add_argument("--hash-alg", dest="hash_alg", choices=["sha1", "sha256"], default=None)
    rv.add_argument("--trust-root", dest="trust_root", help="site-trust-root.json supplying external_import.without_ai floor")
    rv.add_argument("--site", help="site-private directory holding optional site-trust-root.json")
    rv.add_argument(
        "--default-trust-root",
        dest="default_trust_root",
        action="store_true",
        help="explicitly use built-in default trust root when no site or workspace is configured",
    )
    rv.add_argument(
        "--without-ai",
        dest="without_ai",
        choices=list(WITHOUT_AI_VALUES),
        default=None,
        help="optional tightening override for external_import.without_ai (cannot weaken site policy)",
    )
    rv.add_argument(
        "--strict-release",
        dest="strict_release",
        action="store_true",
        help="enforce Job B' strict mode (never trusts advisory stored AI verdicts without live AI review)",
    )
    rv.add_argument(
        "--human-ack",
        dest="human_ack",
        action="store_true",
        default=False,
        help=argparse.SUPPRESS,
    )
    add_step6d_verifier_args(rv)
    rv.add_argument("--tendcf", help="tendcf checkout holding schema/ (default: $TENDCF_DIR or in-tree)")
    rv.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    rv.set_defaults(func=cmd_recipe_verify)
