"""`tendcf recipe` subcommands for D-b executable Nix/Guile recipe scanning and verdicts.

Implements Step 6c decision D-b (`docs/architecture/change-process.md` §2 rule 7,
§6 gate 2; `docs/architecture/plugin-layout.md` §4 "Frontend inputs are code"):
  - `tendcf recipe scan <RECIPE_DIR>`: single-pass dir-fd Git tree digest and
    deterministic Nix static scan (refuses `guile`/`guix` fail-closed).
  - `tendcf recipe record <RECIPE_DIR> --verdicts FILE`: scans `<RECIPE_DIR>`,
    enforces D-b `without_ai` and negative-result rules, atomically writes
    canonical RFC 8785 `import-verdicts.json`, and flags prior `unavailable`
    entries for AI rescan whenever AI is present.
  - `tendcf recipe verify <RECIPE_DIR> --verdicts FILE`: live dir-fd re-digest
    and static re-scan checked against the advisory verdict store under local
    or strict Job B' (`--strict-release`) rules.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .import_verdict import (
    CeremonyOverrideRecord,
    ImportVerdictError,
    load_import_verdicts,
    record_recipe_verdict,
    save_import_verdicts,
    scan_recipe_tree_dir,
    validate_recipe_frontend,
    verify_recipe_verdict,
)
from .lockfile import LockfileError
from .plugins import in_tree_tendcf_for_file
from .sitemodel import Schemas
from .trust_root import DEFAULT_WITHOUT_AI, TrustRootError, WITHOUT_AI_VALUES


def _resolve_schemas(explicit_tendcf: str | None) -> Schemas | None:
    if explicit_tendcf:
        root = Path(explicit_tendcf).expanduser().resolve(strict=False)
    else:
        env = os.environ.get("TENDCF_DIR")
        root = Path(env).expanduser().resolve(strict=False) if env else in_tree_tendcf_for_file(Path(__file__))
    if root is None:
        return None
    schema_dir = root / "schema"
    return Schemas(schema_dir) if schema_dir.is_dir() else None


def cmd_recipe_scan(args: argparse.Namespace) -> int:
    try:
        validate_recipe_frontend(args.frontend)
        res = scan_recipe_tree_dir(
            Path(args.recipe_dir).expanduser(),
            frontend=args.frontend,
            hash_alg=args.hash_alg,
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
            f"({len(res.scanned_nix_files)} .nix file(s), {len(res.findings)} finding(s))"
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
        verdicts_path = Path(args.verdicts).expanduser()
        store = load_import_verdicts(verdicts_path, schemas=schemas, allow_missing=True)

        override: CeremonyOverrideRecord | None = None
        if args.ceremony_override:
            if not args.ceremony_reason or not args.ceremony_reason.strip():
                raise ImportVerdictError(
                    "--ceremony-reason is required when --ceremony-override is passed"
                )
            # Scan once to bind override strictly to the live tree digest (or caller can verify match).
            pre_scan = scan_recipe_tree_dir(
                Path(args.recipe_dir).expanduser(),
                frontend=args.frontend,
                hash_alg=args.hash_alg,
            )
            override = CeremonyOverrideRecord(
                marker_id=args.ceremony_override,
                bound_tree=pre_scan.tree,
                reason=args.ceremony_reason.strip(),
            )

        new_store, verdict, warnings = record_recipe_verdict(
            Path(args.recipe_dir).expanduser(),
            store,
            frontend=args.frontend,
            hash_alg=args.hash_alg,
            ai_status=args.ai_status,
            ai_reviewer=args.ai_reviewer,
            ai_summary=args.ai_summary,
            without_ai=args.without_ai,
            human_ack=bool(args.human_ack),
            ceremony_override=override,
            input_name=args.input_name,
            namespace=args.namespace,
        )
        save_import_verdicts(verdicts_path, new_store, schemas=schemas)
    except (ImportVerdictError, TrustRootError, LockfileError, OSError) as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    for w in warnings:
        print(f"tendcf: {w}", file=sys.stderr)

    payload: dict[str, Any] = {
        "ok": True,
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
    return 0


def cmd_recipe_verify(args: argparse.Namespace) -> int:
    try:
        validate_recipe_frontend(args.frontend)
        schemas = _resolve_schemas(args.tendcf)
        verdicts_path = Path(args.verdicts).expanduser()
        store = load_import_verdicts(verdicts_path, schemas=schemas, allow_missing=False)
        check = verify_recipe_verdict(
            Path(args.recipe_dir).expanduser(),
            store,
            frontend=args.frontend,
            hash_alg=args.hash_alg,
            without_ai=args.without_ai,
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
                "overridden": check.overridden,
                "needs_ai_rescan": check.needs_ai_rescan,
                "static_scan": check.live_scan.to_dict(),
                "ai_review": check.verdict.ai_review.to_dict(),
                "warnings": list(check.warnings),
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
    else:
        suffix = " [CEREMONY-OVERRIDE]" if check.overridden else ""
        print(
            f"OK recipe tree={check.tree} frontend={check.frontend} "
            f"static={check.live_scan.status} ai={check.verdict.ai_review.status}{suffix}"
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
        help="compute dir-fd Git tree digest and run deterministic static scan on a recipe directory",
    )
    sc.add_argument("recipe_dir", help="complete -I recipe directory to digest and scan")
    sc.add_argument("--frontend", default="nix", help="recipe frontend (only 'nix' allowed; 'guile'/'guix' refused)")
    sc.add_argument("--hash-alg", dest="hash_alg", choices=["sha1", "sha256"], default="sha1")
    sc.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    sc.set_defaults(func=cmd_recipe_scan)

    rr = rsub.add_parser(
        "record",
        help="scan recipe directory and atomically record an advisory D-b verdict in import-verdicts.json",
    )
    rr.add_argument("recipe_dir", help="complete -I recipe directory to digest and scan")
    rr.add_argument("--verdicts", required=True, help="canonical import-verdicts.json path")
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
    rr.add_argument(
        "--without-ai",
        dest="without_ai",
        choices=list(WITHOUT_AI_VALUES),
        default=DEFAULT_WITHOUT_AI,
        help="external_import.without_ai policy when --ai-status=unavailable",
    )
    rr.add_argument(
        "--human-ack",
        dest="human_ack",
        action="store_true",
        help="record explicit operator hand-review acknowledgement when no AI is reachable",
    )
    rr.add_argument("--ceremony-override", dest="ceremony_override", help="bound gate-5 ceremony marker id")
    rr.add_argument("--ceremony-reason", dest="ceremony_reason", help="reason recorded with ceremony override")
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
    rv.add_argument("--frontend", default="nix", help="recipe frontend (only 'nix' allowed)")
    rv.add_argument("--hash-alg", dest="hash_alg", choices=["sha1", "sha256"], default=None)
    rv.add_argument(
        "--without-ai",
        dest="without_ai",
        choices=list(WITHOUT_AI_VALUES),
        default=DEFAULT_WITHOUT_AI,
        help="external_import.without_ai policy (ignored when --strict-release is set)",
    )
    rv.add_argument(
        "--strict-release",
        dest="strict_release",
        action="store_true",
        help="enforce Job B' strict mode (unavailable AI refused without bound ceremony override)",
    )
    rv.add_argument("--tendcf", help="tendcf checkout holding schema/ (default: $TENDCF_DIR or in-tree)")
    rv.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    rv.set_defaults(func=cmd_recipe_verify)
