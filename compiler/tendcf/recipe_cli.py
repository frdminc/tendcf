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
import sys
from pathlib import Path
from typing import Any

from .import_verdict import (
    ImportVerdictError,
    find_verdicts_needing_ai_rescan,
    load_import_verdicts,
    record_recipe_verdict,
    scan_recipe_tree_dir,
    update_import_verdicts_atomic,
    validate_recipe_frontend,
    verify_recipe_verdict,
)
from .lockfile import LockfileError
from .plugins import in_tree_tendcf_for_file
from .sitemodel import Schemas
from .trust_root import (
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
        trust_root = resolve_policy_trust_root(
            trust_root_path=args.trust_root,
            site_dir=args.site,
            default_trust_root=bool(args.default_trust_root),
            schemas=schemas,
        )
        effective_without_ai = resolve_effective_without_ai(
            site_policy=trust_root.without_ai, cli_override=args.without_ai
        )
        verdicts_path = Path(args.verdicts).expanduser()
        recipe_path = Path(args.recipe_dir).expanduser()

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
                ceremony_override=None,  # H6: never self-mint unauthenticated overrides via CLI!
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
    try:
        validate_recipe_frontend(args.frontend)
        schemas = _resolve_schemas(args.tendcf)
        trust_root = resolve_policy_trust_root(
            trust_root_path=args.trust_root,
            site_dir=args.site,
            default_trust_root=bool(args.default_trust_root),
            schemas=schemas,
        )
        effective_without_ai = resolve_effective_without_ai(
            site_policy=trust_root.without_ai, cli_override=args.without_ai
        )
        verdicts_path = Path(args.verdicts).expanduser()
        store = load_import_verdicts(verdicts_path, schemas=schemas, allow_missing=False)
        check = verify_recipe_verdict(
            Path(args.recipe_dir).expanduser(),
            store,
            frontend=args.frontend,
            hash_alg=args.hash_alg,
            entry_relpath=args.entry,
            without_ai=effective_without_ai,
            strict_release=bool(args.strict_release),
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
    rv.add_argument("--tendcf", help="tendcf checkout holding schema/ (default: $TENDCF_DIR or in-tree)")
    rv.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    rv.set_defaults(func=cmd_recipe_verify)
