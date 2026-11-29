"""`tendcf attest` subcommands for Step 6d cryptographic verification.

Standalone fail-closed verification CLIs for Gate 5 ceremony markers, signed Gate 1
branch-protection attestations, Job B' first-release bootstrap attestations, and
Job B' signed AI recipe review attestations against a protected-base `site-trust-root.json`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .attestation import (
    AttestationError,
    load_and_verify_ai_review_attestation,
    load_and_verify_ceremony_marker,
    load_and_verify_first_release_bootstrap,
)
from .lockfile import (
    LockfileError,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)
from .plugins import in_tree_tendcf_for_file
from .sitemodel import Schemas
from .trust_root import (
    DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    MAX_BRANCH_PROTECTION_RESPONSE_BYTES,
    TrustRootError,
    load_site_trust_root,
    verify_signed_branch_protection_attestation,
)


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


def cmd_attest_verify_ceremony(args: argparse.Namespace) -> int:
    try:
        schemas = _resolve_schemas(args.tendcf)
        tr = load_site_trust_root(Path(args.trust_root).expanduser(), schemas=schemas)
        marker = load_and_verify_ceremony_marker(
            Path(args.file).expanduser(),
            trust_root=tr,
            expected_site_repo=args.site_repo,
            expected_head_commit=args.head_commit,
            schemas=schemas,
        )
    except (AttestationError, TrustRootError, LockfileError, OSError) as exc:
        print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
        return 1

    payload: dict[str, Any] = {
        "ok": True,
        "marker_id": marker.marker_id,
        "site_repo": marker.site_repo,
        "head_commit": marker.head_commit,
        "issued_at": marker.issued_at,
        "expires_at": marker.expires_at,
        "signer": marker.signer,
        "admits": {
            "added_inputs": list(marker.admits.added_inputs),
            "changed_urls": [{"input": c.input, "url": c.url} for c in marker.admits.changed_urls],
            "non_descendant_pins": [
                {"input": n.input, "rev": n.rev, "tree": n.tree}
                for n in marker.admits.non_descendant_pins
            ],
            "trust_root_change_sha256": marker.admits.trust_root_change_sha256,
            "without_ai_lowered_to": marker.admits.without_ai_lowered_to,
            "recipe_overrides": [
                {
                    "tree": r.tree,
                    "static_scan_status": r.static_scan_status,
                    "ai_status": r.ai_status,
                    "reason": r.reason,
                }
                for r in marker.admits.recipe_overrides
            ],
            "plugin_set_sha256": marker.admits.plugin_set_sha256,
            "break_glass_reason": marker.admits.break_glass_reason,
        },
    }
    if args.json:
        json.dump(payload, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(
            f"VERIFIED ceremony-marker id={marker.marker_id} head={marker.head_commit[:12]} "
            f"signer={marker.signer[:20]}..."
        )
    return 0


def cmd_attest_verify_branch_protection(args: argparse.Namespace) -> int:
    try:
        schemas = _resolve_schemas(args.tendcf)
        tr = load_site_trust_root(Path(args.trust_root).expanduser(), schemas=schemas)
        p = Path(args.file).expanduser()
        dir_fd, parent_resolved = open_trusted_dir_fd(
            p.parent, label="branch protection attestation parent", nofollow=False
        )
        try:
            raw = read_regular_file_from_dir_fd(
                dir_fd,
                p.name,
                display_path=parent_resolved / p.name,
                max_bytes=MAX_BRANCH_PROTECTION_RESPONSE_BYTES,
                label="branch protection attestation",
            )
        finally:
            os.close(dir_fd)
        max_age = (
            int(args.max_age)
            if args.max_age is not None
            else DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS
        )
        results, signer = verify_signed_branch_protection_attestation(
            raw,
            trust_root=tr,
            expected_run_id=args.expected_run_id,
            schemas=schemas,
            max_age_seconds=max_age,
            label=str(p),
        )
    except (AttestationError, TrustRootError, LockfileError, OSError) as exc:
        print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
        return 1

    payload = {
        "ok": True,
        "signer": signer,
        "branches": {
            br: {
                "repo": chk.repo,
                "branch": chk.branch,
                "checked_at": chk.checked_at,
                "run_id": chk.run_id,
                "ok": chk.ok,
            }
            for br, chk in sorted(results.items())
        },
    }
    if args.json:
        json.dump(payload, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(
            f"VERIFIED branch-protection-attestation branches={','.join(sorted(results))} "
            f"signer={signer[:20]}..."
        )
    return 0


def cmd_attest_verify_bootstrap(args: argparse.Namespace) -> int:
    try:
        schemas = _resolve_schemas(args.tendcf)
        tr = load_site_trust_root(Path(args.trust_root).expanduser(), schemas=schemas)
        max_age = (
            int(args.max_age)
            if args.max_age is not None
            else DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS
        )
        rec = load_and_verify_first_release_bootstrap(
            Path(args.file).expanduser(),
            trust_root=tr,
            expected_site_repo=args.site_repo,
            expected_head_commit=args.head_commit,
            expected_run_id=args.expected_run_id,
            expected_tendcf_rev=args.expected_rev,
            expected_tendcf_tree=args.expected_tree,
            schemas=schemas,
            max_age_seconds=max_age,
        )
    except (AttestationError, TrustRootError, LockfileError, OSError) as exc:
        print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
        return 1

    payload = {
        "ok": True,
        "site_repo": rec.site_repo,
        "head_commit": rec.head_commit,
        "job_b_prime_run_id": rec.job_b_prime_run_id,
        "tendcf_url": rec.tendcf_url,
        "tendcf_branch": rec.tendcf_branch,
        "resolved_tendcf_rev": rec.resolved_tendcf_rev,
        "resolved_tendcf_tree": rec.resolved_tendcf_tree,
        "resolved_at": rec.resolved_at,
        "signer": rec.signer,
    }
    if args.json:
        json.dump(payload, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(
            f"VERIFIED first-release-bootstrap rev={rec.resolved_tendcf_rev[:12]} "
            f"branch={rec.tendcf_branch} run_id={rec.job_b_prime_run_id}"
        )
    return 0


def cmd_attest_verify_ai_review(args: argparse.Namespace) -> int:
    try:
        schemas = _resolve_schemas(args.tendcf)
        tr = load_site_trust_root(Path(args.trust_root).expanduser(), schemas=schemas)
        max_age = (
            int(args.max_age)
            if args.max_age is not None
            else DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS
        )
        att = load_and_verify_ai_review_attestation(
            Path(args.file).expanduser(),
            trust_root=tr,
            expected_tree=args.expected_tree,
            expected_run_id=args.expected_run_id,
            schemas=schemas,
            max_age_seconds=max_age,
        )
    except (AttestationError, TrustRootError, LockfileError, OSError) as exc:
        print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
        return 1

    payload = {
        "ok": True,
        "tree": att.tree,
        "frontend": att.frontend,
        "static_scan_status": att.static_scan_status,
        "ai_status": att.ai_status,
        "reviewer": att.reviewer,
        "summary": att.summary,
        "run_id": att.run_id,
        "reviewed_at": att.reviewed_at,
        "signer": att.signer,
    }
    if args.json:
        json.dump(payload, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(
            f"VERIFIED ai-review-attestation tree={att.tree[:12]} "
            f"static={att.static_scan_status} ai={att.ai_status} run_id={att.run_id}"
        )
    return 0


def register_attest_subparser(subparsers: argparse._SubParsersAction) -> None:
    att = subparsers.add_parser(
        "attest",
        help="verify Ed25519-signed Step 6d Gate 5 ceremony markers and Job B' attestations",
    )
    asub = att.add_subparsers(dest="attest_command", required=True)

    cm = asub.add_parser(
        "verify-ceremony",
        help="verify an Ed25519-signed Gate 5 ceremony marker against protected-base ceremony_keys",
    )
    cm.add_argument("file", help="canonical ceremony-marker.json path")
    cm.add_argument("--trust-root", dest="trust_root", required=True, help="protected-base site-trust-root.json")
    cm.add_argument("--site-repo", dest="site_repo", required=True, help="expected site-private HTTPS URL")
    cm.add_argument("--head-commit", dest="head_commit", required=True, help="expected PR head commit hash")
    cm.add_argument("--tendcf", help="tendcf checkout holding schema/")
    cm.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    cm.set_defaults(func=cmd_attest_verify_ceremony)

    bp = asub.add_parser(
        "verify-branch-protection",
        help="verify an Ed25519-signed Gate 1 branch-protection attestation against attestation_keys",
    )
    bp.add_argument("file", help="canonical branch-protection-attestation.json path")
    bp.add_argument("--trust-root", dest="trust_root", required=True, help="protected-base site-trust-root.json")
    bp.add_argument("--expected-run-id", dest="expected_run_id", help="expected exact ASCII verification run_id")
    bp.add_argument("--max-age", dest="max_age", type=int, default=None, help="maximum age in seconds")
    bp.add_argument("--tendcf", help="tendcf checkout holding schema/")
    bp.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    bp.set_defaults(func=cmd_attest_verify_branch_protection)

    fb = asub.add_parser(
        "verify-bootstrap",
        help="verify an Ed25519-signed Job B' first-release bootstrap attestation against attestation_keys",
    )
    fb.add_argument("file", help="canonical first-release-bootstrap.json path")
    fb.add_argument("--trust-root", dest="trust_root", required=True, help="protected-base site-trust-root.json")
    fb.add_argument("--site-repo", dest="site_repo", required=True, help="expected site-private HTTPS URL")
    fb.add_argument("--head-commit", dest="head_commit", required=True, help="expected PR head commit hash")
    fb.add_argument("--expected-run-id", dest="expected_run_id", help="expected exact ASCII Job B' run_id")
    fb.add_argument("--expected-rev", dest="expected_rev", help="expected resolved tendcf commit hash")
    fb.add_argument("--expected-tree", dest="expected_tree", help="expected resolved tendcf tree hash")
    fb.add_argument("--max-age", dest="max_age", type=int, default=None, help="maximum age in seconds")
    fb.add_argument("--tendcf", help="tendcf checkout holding schema/")
    fb.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    fb.set_defaults(func=cmd_attest_verify_bootstrap)

    ai = asub.add_parser(
        "verify-ai-review",
        help="verify an Ed25519-signed Job B' AI recipe review attestation against attestation_keys",
    )
    ai.add_argument("file", help="canonical ai-review-attestation.json path")
    ai.add_argument("--trust-root", dest="trust_root", required=True, help="protected-base site-trust-root.json")
    ai.add_argument("--expected-tree", dest="expected_tree", help="expected verified recipe tree hash")
    ai.add_argument("--expected-run-id", dest="expected_run_id", help="expected exact ASCII Job B' run_id")
    ai.add_argument("--max-age", dest="max_age", type=int, default=None, help="maximum age in seconds")
    ai.add_argument("--tendcf", help="tendcf checkout holding schema/")
    ai.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    ai.set_defaults(func=cmd_attest_verify_ai_review)
