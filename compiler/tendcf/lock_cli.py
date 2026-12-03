"""`tendcf lock` subcommands for `site.lock` verification, caching, opt-in fetch, and Gate 1.

Implements Step 6b & Step 6c (`docs/architecture/change-process.md` §2, §6):
  - `tendcf lock verify`: strictly offline verification of canonical `site.lock`
    and every pinned foreign input tree in the offline cache.
  - `tendcf lock cache-input`: strictly offline local-git import into the
    content-addressed offline input cache.
  - `tendcf lock fetch`: opt-in online HTTPS-only fetch (no redirects, fsck,
    process-group timeout + pack-size cap) with Gate 1 Rule 3 `rev` ancestry
    and `tree` verification before promoting into the offline cache.
  - `tendcf lock gate1`: Gate 1 verification distinguishing full Gate 1 pass
    (protected-base PR comparison + all declared branches protected + fetched
    provenance & descent) from partial offline inspection (`--allow-partial`).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .attestation import (
    AttestationError,
    CeremonyMarker,
    FirstReleaseBootstrapRecord,
    load_and_verify_ceremony_marker,
    load_and_verify_first_release_bootstrap,
    verify_ceremony_marker_covers_gate1,
)
from .input_cache import (
    InputCacheError,
    assert_isolated_input_cache_path,
    cache_input_from_local_git_repo,
    default_input_cache_dir,
    read_verified_cached_foreign_input,
)
from .lockfile import (
    LockfileError,
    SiteLock,
    _reject_duplicate_keys,
    find_and_load_site_lock,
    load_site_lock,
    open_trusted_child_dir_fd,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)
from .plugins import PluginError, in_tree_tendcf_for_file
from .sitemodel import SCHEMA_FOR, Schemas, SiteModelError, load_document_bytes
from .trust_root import (
    DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    DEFAULT_TRUST_ROOT,
    DEFAULT_WITHOUT_AI,
    MAX_BRANCH_PROTECTION_RESPONSE_BYTES,
    SiteTrustRoot,
    TrustRootError,
    fetch_all_github_branch_protections,
    find_and_load_site_trust_root,
    is_signed_branch_protection_envelope,
    load_site_trust_root,
    verify_branch_protection_envelope,
    verify_gate1_pr_invariants,
    verify_gate1_tendcf_pin,
    verify_signed_branch_protection_attestation,
)
from .workspace import WorkspaceError, WorkspaceResolution, resolve_workspace


def _resolve_tendcf_root(explicit: str | None) -> Path | None:
    if explicit:
        return Path(explicit).expanduser().resolve(strict=False)
    env = os.environ.get("TENDCF_DIR")
    if env:
        return Path(env).expanduser().resolve(strict=False)
    return in_tree_tendcf_for_file(Path(__file__))


@contextlib.contextmanager
def _open_lock_and_cache(
    args: argparse.Namespace,
) -> Iterator[tuple[SiteLock, Path, Path | None, Schemas | None, Path | None, int | None]]:
    """Resolve `site.lock` and keep `site_root_fd` pinned across cache verification or staging."""
    has_site_dir = args.site is not None
    has_ws_flags = (
        args.ops_root is not None
        or args.site_name is not None
        or bool(args.workspace)
        or (not has_site_dir and args.site_lock is None and "TENDCF_SITE" in os.environ)
    )
    if has_site_dir and (args.ops_root is not None or args.site_name is not None or args.workspace):
        raise WorkspaceError("--site cannot be combined with --site-name, --ops-root, or --workspace")

    tendcf = _resolve_tendcf_root(args.tendcf)
    schemas = Schemas(tendcf / "schema") if tendcf is not None else None

    workspace: WorkspaceResolution | None = None
    site_root_fd: int | None = None
    site_root_resolved: Path | None = None
    try:
        if has_ws_flags:
            workspace = resolve_workspace(ops_root=args.ops_root, site_name=args.site_name)
            ops_fd, _ = open_trusted_dir_fd(
                workspace.ops_root, label="ops workspace root", nofollow=False
            )
            try:
                site_root_fd = open_trusted_child_dir_fd(
                    ops_fd,
                    f"tendcf-private-{workspace.site_slug}",
                    display_path=workspace.private_dir,
                    label="primary site directory",
                    nofollow=True,
                )
            finally:
                os.close(ops_fd)
            site_root_resolved = workspace.private_dir
        elif has_site_dir:
            site_root_fd, site_root_resolved = open_trusted_dir_fd(
                Path(args.site).expanduser(), label="site directory", nofollow=False
            )

        if args.site_lock is not None:
            lock_p = Path(args.site_lock).expanduser()
            if site_root_fd is None:
                site_root_fd, site_root_resolved = open_trusted_dir_fd(
                    lock_p.parent, label="site lockfile parent directory", nofollow=False
                )
                site_lock = load_site_lock(
                    lock_p,
                    schemas=schemas,
                    site_root=site_root_resolved,
                    site_root_fd=site_root_fd,
                    enforce_exact_name=False,
                )
            else:
                site_lock = load_site_lock(lock_p, schemas=schemas)
        elif site_root_fd is not None and site_root_resolved is not None:
            site_lock = find_and_load_site_lock(
                site_root_resolved, schemas=schemas, site_root_fd=site_root_fd
            )
            if site_lock is None:
                raise LockfileError(
                    f"no site.lock found in {site_root_resolved} "
                    "(create site.lock or pass --site-lock)"
                )
        else:
            raise LockfileError(
                "specify --site, --site-lock, or a workspace (--site-name / --workspace / TENDCF_SITE)"
            )

        if args.input_cache is not None and (
            not args.input_cache.strip() or "\x00" in args.input_cache
        ):
            raise InputCacheError("--input-cache must not be empty or contain NUL bytes")
        input_cache = (
            Path(args.input_cache).expanduser()
            if args.input_cache is not None
            else default_input_cache_dir(workspace.cache_dir if workspace is not None else None)
        )
        lock_parent_root = (
            site_root_resolved
            if site_root_resolved is not None
            else site_lock.path.parent.resolve(strict=False)
        )
        resolved_cache = assert_isolated_input_cache_path(
            input_cache, site_root=lock_parent_root, site_root_fd=site_root_fd
        )
        yield site_lock, resolved_cache, tendcf, schemas, lock_parent_root, site_root_fd
    finally:
        if site_root_fd is not None:
            os.close(site_root_fd)


def _format_verified_recipe_paths(
    services_path: Path | str | None,
    user_scope_path: Path | str | None,
) -> str:
    """Format present foreign recipe paths cleanly for human output (never rendering 'None')."""
    parts: list[str] = []
    if services_path is not None:
        parts.append(str(services_path))
    if user_scope_path is not None:
        parts.append(str(user_scope_path))
    return ", ".join(parts) if parts else "(none)"


def cmd_lock_verify(args: argparse.Namespace) -> int:
    try:
        with _open_lock_and_cache(args) as (site_lock, input_cache, tendcf, schemas, _, _):
            verified_rows: list[dict[str, Any]] = []
            errors: list[str] = []

            for ns in site_lock.declared_namespaces():
                locked = site_lock.foreign_by_namespace[ns]
                try:
                    verified = read_verified_cached_foreign_input(
                        input_cache, locked, nofollow_cache_root=True
                    )
                    if verified.services_path is not None and verified.services_bytes is not None:
                        doc = load_document_bytes(
                            verified.services_path, verified.services_bytes, tendcf_root=tendcf
                        )
                        if schemas is not None:
                            schema_errs = schemas.errors(SCHEMA_FOR["services"], doc.data)
                            if schema_errs:
                                raise InputCacheError(
                                    f"pinned input {ns!r} ({verified.services_path}): "
                                    + "; ".join(schema_errs)
                                )
                    if verified.user_scope_path is not None and verified.user_scope_bytes is not None:
                        us_doc = load_document_bytes(
                            verified.user_scope_path, verified.user_scope_bytes, tendcf_root=tendcf
                        )
                        if schemas is not None:
                            us_errs = schemas.errors("user-scope.schema.json", us_doc.data)
                            if us_errs:
                                raise InputCacheError(
                                    f"pinned input {ns!r} ({verified.user_scope_path}): "
                                    + "; ".join(us_errs)
                                )
                except (
                    LockfileError,
                    SiteModelError,
                    PluginError,
                    OSError,
                    UnicodeDecodeError,
                    RecursionError,
                ) as exc:
                    errors.append(str(exc))
                    continue

                row_entry: dict[str, Any] = {
                    "namespace": verified.namespace,
                    "input_name": verified.input_name,
                    "rev": verified.rev,
                    "tree": verified.tree,
                    "services_path": str(verified.services_path) if verified.services_path is not None else None,
                    "ignored_private_files": list(verified.ignored_private_files),
                }
                if verified.user_scope_path is not None:
                    row_entry["user_scope_path"] = str(verified.user_scope_path)
                verified_rows.append(row_entry)
    except (WorkspaceError, LockfileError, SiteModelError, OSError) as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    ok = not errors
    if args.json:
        json.dump(
            {
                "ok": ok,
                "site_lock": str(site_lock.path),
                "site_lock_sha256": site_lock.sha256,
                "input_cache": str(input_cache),
                "verified": verified_rows,
                "errors": errors,
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
    else:
        print(f"site.lock: {site_lock.path} (sha256:{site_lock.sha256})")
        print(f"input_cache: {input_cache}")
        for row in verified_rows:
            recipe_summary = _format_verified_recipe_paths(
                row.get("services_path"), row.get("user_scope_path")
            )
            print(
                f"  OK {row['namespace']} ({row['input_name']}) "
                f"rev={row['rev'][:12]} tree={row['tree'][:12]} -> {recipe_summary}"
            )
        for err in errors:
            print(f"  FAIL: {err}", file=sys.stderr)

    return 0 if ok else 1


def cmd_lock_cache_input(args: argparse.Namespace) -> int:
    if not args.repo or not args.repo.strip() or "\x00" in args.repo:
        print("tendcf: ERROR: --repo must not be empty or contain NUL bytes", file=sys.stderr)
        return 2

    try:
        with _open_lock_and_cache(args) as (
            site_lock,
            input_cache,
            _,
            _,
            lock_parent_root,
            site_root_fd,
        ):
            ns = args.namespace
            if ns == "tendcf":
                print(
                    "tendcf: REFUSED: namespace 'tendcf' is reserved for the core tendcf input",
                    file=sys.stderr,
                )
                return 1
            locked = site_lock.get_foreign_input(ns)
            if locked is None:
                declared = ", ".join(site_lock.declared_namespaces()) or "(none)"
                print(
                    f"tendcf: REFUSED: namespace {ns!r} is not declared as a foreign input in "
                    f"{site_lock.path} (declared foreign namespaces: {declared})",
                    file=sys.stderr,
                )
                return 1

            verified = cache_input_from_local_git_repo(
                Path(args.repo),
                locked,
                input_cache,
                verify_ref=bool(args.verify_ref),
                site_root=lock_parent_root,
                site_root_fd=site_root_fd,
            )
    except (WorkspaceError, InputCacheError, LockfileError, SiteModelError, OSError) as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    cached_dir = input_cache / verified.tree
    if args.json:
        payload: dict[str, Any] = {
            "ok": True,
            "site_lock": str(site_lock.path),
            "site_lock_sha256": site_lock.sha256,
            "namespace": verified.namespace,
            "input_name": verified.input_name,
            "rev": verified.rev,
            "tree": verified.tree,
            "cached_dir": str(cached_dir),
            "services_path": str(verified.services_path) if verified.services_path is not None else None,
            "verify_ref": bool(args.verify_ref),
            "ignored_private_files": list(verified.ignored_private_files),
        }
        if verified.user_scope_path is not None:
            payload["user_scope_path"] = str(verified.user_scope_path)
        json.dump(payload, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        recipe_summary = _format_verified_recipe_paths(
            verified.services_path, verified.user_scope_path
        )
        print(
            f"cached foreign input {verified.namespace!r} ({verified.input_name}) "
            f"rev={verified.rev[:12]} tree={verified.tree} -> {cached_dir} ({recipe_summary})"
        )
    return 0


def cmd_lock_fetch(args: argparse.Namespace) -> int:
    """Opt-in online HTTPS-only fetch + Gate 1 provenance check -> offline input cache."""
    from .lock_fetch import DEFAULT_FETCH_TIMEOUT, LockFetchError, fetch_locked_input_from_remote

    if args.input_name is not None and args.namespace is not None:
        print("tendcf: ERROR: pass at most one of --input or --namespace", file=sys.stderr)
        return 2
    if args.trust_root is not None and args.default_trust_root:
        print("tendcf: ERROR: pass at most one of --trust-root or --default-trust-root", file=sys.stderr)
        return 2

    try:
        with _open_lock_and_cache(args) as (
            site_lock,
            input_cache,
            _,
            schemas,
            lock_parent_root,
            site_root_fd,
        ):
            if args.trust_root is not None:
                trust_root = load_site_trust_root(Path(args.trust_root).expanduser(), schemas=schemas)
            elif args.default_trust_root:
                trust_root = DEFAULT_TRUST_ROOT
            elif lock_parent_root is not None:
                trust_root = find_and_load_site_trust_root(
                    lock_parent_root, schemas=schemas, site_root_fd=site_root_fd
                )
            else:
                trust_root = DEFAULT_TRUST_ROOT

            if args.input_name is not None:
                if args.input_name not in site_lock.inputs:
                    print(
                        f"tendcf: REFUSED: input {args.input_name!r} is not declared in {site_lock.path}",
                        file=sys.stderr,
                    )
                    return 1
                targets = [site_lock.inputs[args.input_name]]
            elif args.namespace is not None:
                locked = site_lock.get_foreign_input(args.namespace)
                if locked is None:
                    print(
                        f"tendcf: REFUSED: namespace {args.namespace!r} is not declared in {site_lock.path}",
                        file=sys.stderr,
                    )
                    return 1
                targets = [locked]
            else:
                targets = [site_lock.inputs[k] for k in sorted(site_lock.inputs.keys())]

            timeout = float(args.timeout) if args.timeout is not None else DEFAULT_FETCH_TIMEOUT
            rows: list[dict[str, Any]] = []
            for locked in targets:
                res = fetch_locked_input_from_remote(
                    locked,
                    input_cache,
                    trust_root=trust_root,
                    site_root=lock_parent_root,
                    site_root_fd=site_root_fd,
                    timeout=timeout,
                )
                rows.append(
                    {
                        "input_name": res.input_name,
                        "namespace": res.namespace,
                        "url": res.url,
                        "ref": res.ref,
                        "ref_tip_commit": res.ref_tip_commit,
                        "rev": res.rev,
                        "tree": res.tree,
                        "cached_dir": str(input_cache / res.tree) if res.verified_cache is not None else None,
                    }
                )
    except (WorkspaceError, TrustRootError, LockFetchError, InputCacheError, LockfileError, OSError) as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump(
            {
                "ok": True,
                "site_lock": str(site_lock.path),
                "site_lock_sha256": site_lock.sha256,
                "input_cache": str(input_cache),
                "fetched": rows,
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
    else:
        for row in rows:
            dest = f" -> {row['cached_dir']}" if row["cached_dir"] else " (verified)"
            print(
                f"fetched {row['input_name']} rev={row['rev'][:12]} tree={row['tree'][:12]}{dest}"
            )
    return 0


def cmd_lock_gate1(args: argparse.Namespace) -> int:
    """Gate 1 verification: protected-base PR invariants, full-allowlist branch protection, and remote fetch."""
    from .lock_fetch import DEFAULT_FETCH_TIMEOUT, LockFetchError, fetch_locked_input_from_remote

    has_pr_flags = any(
        [
            args.base_site_lock is not None,
            args.base_trust_root is not None,
            bool(args.base_trust_root_absent),
            args.head_trust_root is not None,
            bool(args.head_trust_root_absent),
        ]
    )

    try:
        with _open_lock_and_cache(args) as (
            head_lock,
            input_cache,
            _,
            schemas,
            lock_parent_root,
            site_root_fd,
        ):
            incomplete_checks: list[str] = []

            # 1. Explicit protected-base trust root & PR comparison evidence (H1: NEVER auto-discover
            #    protected base beside an untrusted PR head lock or alias head to base!).
            base_trust_root_opt: SiteTrustRoot | None
            head_trust_root_opt: SiteTrustRoot | None
            base_lock: SiteLock | None = None

            if has_pr_flags:
                if args.base_site_lock is None:
                    raise TrustRootError(
                        "Gate 1 PR mode requires --base-site-lock from the protected base"
                    )
                if (args.base_trust_root is None) == (not args.base_trust_root_absent):
                    raise TrustRootError(
                        "Gate 1 PR mode requires exactly one of --base-trust-root FILE or --base-trust-root-absent"
                    )
                if (args.head_trust_root is None) == (not args.head_trust_root_absent):
                    raise TrustRootError(
                        "Gate 1 PR mode requires exactly one of --head-trust-root FILE or --head-trust-root-absent"
                    )
                base_trust_root_opt = (
                    load_site_trust_root(Path(args.base_trust_root).expanduser(), schemas=schemas)
                    if args.base_trust_root is not None
                    else None
                )
                head_trust_root_opt = (
                    load_site_trust_root(Path(args.head_trust_root).expanduser(), schemas=schemas)
                    if args.head_trust_root is not None
                    else None
                )
                base_lock = load_site_lock(
                    Path(args.base_site_lock).expanduser(),
                    schemas=schemas,
                    enforce_exact_name=False,
                )
                effective_base_tr = (
                    base_trust_root_opt if base_trust_root_opt is not None else DEFAULT_TRUST_ROOT
                )
            else:
                if args.trust_root is not None and args.default_trust_root:
                    raise TrustRootError(
                        "pass at most one of --trust-root FILE or --default-trust-root"
                    )
                if args.trust_root is not None:
                    effective_base_tr = load_site_trust_root(
                        Path(args.trust_root).expanduser(), schemas=schemas
                    )
                elif args.default_trust_root:
                    effective_base_tr = DEFAULT_TRUST_ROOT
                else:
                    raise TrustRootError(
                        "Gate 1 requires explicit trust-root provenance: pass PR flags "
                        "(--base-site-lock + --base-trust-root/--base-trust-root-absent + "
                        "--head-trust-root/--head-trust-root-absent) or single-revision "
                        "(--trust-root FILE / --default-trust-root with --allow-partial)"
                    )
                base_trust_root_opt = effective_base_tr
                head_trust_root_opt = effective_base_tr
                incomplete_checks.append("pr_base_comparison")

            # 1b. Previous release lockfile or authenticated Job B' first-release bootstrap (A2, A4, Step 6d).
            release_lock: SiteLock | None = None
            bootstrap_rec: FirstReleaseBootstrapRecord | None = None
            release_baseline = "missing"
            baseline_flags = sum(
                1
                for flag in (
                    args.previous_release_lock is not None,
                    bool(args.base_is_previous_release),
                    bool(args.first_release),
                    args.first_release_bootstrap is not None,
                )
                if flag
            )
            if baseline_flags > 1:
                raise TrustRootError(
                    "pass at most one of --previous-release-lock FILE, "
                    "--base-is-previous-release, --first-release, or --first-release-bootstrap FILE"
                )
            max_age = (
                int(args.branch_protection_max_age)
                if args.branch_protection_max_age is not None
                else DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS
            )
            if args.previous_release_lock is not None:
                release_lock = load_site_lock(
                    Path(args.previous_release_lock).expanduser(),
                    schemas=schemas,
                    enforce_exact_name=False,
                )
                release_baseline = "previous_release_lock"
            elif args.base_is_previous_release:
                if base_lock is None:
                    raise TrustRootError("--base-is-previous-release requires --base-site-lock")
                release_lock = base_lock
                release_baseline = "base_is_previous_release"
            elif args.first_release:
                if base_lock is None:
                    raise TrustRootError("--first-release requires --base-site-lock")
                release_baseline = "first_release_unauthenticated"
            elif args.first_release_bootstrap is not None:
                if base_lock is None:
                    raise TrustRootError("--first-release-bootstrap requires --base-site-lock")
                if not args.site_repo or not args.head_commit:
                    raise TrustRootError(
                        "--first-release-bootstrap requires --site-repo URL and --head-commit SHA"
                    )
                bootstrap_rec = load_and_verify_first_release_bootstrap(
                    Path(args.first_release_bootstrap).expanduser(),
                    trust_root=effective_base_tr,
                    expected_site_repo=args.site_repo,
                    expected_head_commit=args.head_commit,
                    expected_run_id=args.expected_run_id,
                    expected_tendcf_rev=head_lock.inputs["tendcf"].rev,
                    expected_tendcf_tree=head_lock.inputs["tendcf"].tree,
                    schemas=schemas,
                    max_age_seconds=max_age,
                )
                release_baseline = "first_release_authenticated"
                if args.expected_run_id is None:
                    incomplete_checks.append("first_release_bootstrap_run_binding")

            # 2. Branch protection covering ALL declared branches in effective_base_tr (H3, A1, A2, Step 6d).
            bp_payload: dict[str, dict[str, Any]] | None = None
            bp_source = "absent"
            bp_signer: str | None = None
            if args.branch_protection_file is not None and args.check_branch_protection:
                raise TrustRootError(
                    "pass at most one of --branch-protection-file or --check-branch-protection"
                )
            if args.branch_protection_file is not None:
                bp_path = Path(args.branch_protection_file).expanduser()
                bp_fd, bp_parent = open_trusted_dir_fd(
                    bp_path.parent, label="branch protection snapshot parent", nofollow=False
                )
                try:
                    raw_bp = read_regular_file_from_dir_fd(
                        bp_fd,
                        bp_path.name,
                        display_path=bp_parent / bp_path.name,
                        max_bytes=MAX_BRANCH_PROTECTION_RESPONSE_BYTES,
                        label="branch protection snapshot",
                    )
                finally:
                    os.close(bp_fd)
                envelope = json.loads(raw_bp.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
                if isinstance(envelope, dict) and is_signed_branch_protection_envelope(envelope):
                    bp_results, bp_signer = verify_signed_branch_protection_attestation(
                        raw_bp,
                        trust_root=effective_base_tr,
                        expected_run_id=args.expected_run_id,
                        schemas=schemas,
                        max_age_seconds=max_age,
                        label=str(bp_path),
                    )
                    bp_source = "signed_attestation"
                    if args.expected_run_id is None:
                        incomplete_checks.append("branch_protection_run_binding")
                else:
                    bp_results = verify_branch_protection_envelope(
                        envelope,
                        trust_root=effective_base_tr,
                        expected_run_id=args.expected_run_id,
                        max_age_seconds=max_age,
                    )
                    bp_source = "offline_snapshot_unauthenticated"
                    # A2: An unsigned offline JSON file lacks cryptographic producer provenance
                    # even when run_id correlates with --expected-run-id.
                    incomplete_checks.append("branch_protection_provenance")
                    if args.expected_run_id is None:
                        incomplete_checks.append("branch_protection_run_binding")
                bp_payload = {
                    br: {
                        "repo": chk.repo,
                        "branch": chk.branch,
                        "required_review": chk.required_review,
                        "no_force_push": chk.no_force_push,
                        "no_deletion": chk.no_deletion,
                        "no_admin_bypass": chk.no_admin_bypass,
                        "checked_at": chk.checked_at,
                        "run_id": chk.run_id,
                    }
                    for br, chk in sorted(bp_results.items())
                }
            elif args.check_branch_protection:
                bp_results = fetch_all_github_branch_protections(effective_base_tr)
                bp_source = "online_api"
                bp_payload = {
                    br: {
                        "repo": chk.repo,
                        "branch": chk.branch,
                        "required_review": chk.required_review,
                        "no_force_push": chk.no_force_push,
                        "no_deletion": chk.no_deletion,
                        "no_admin_bypass": chk.no_admin_bypass,
                        "checked_at": chk.checked_at,
                        "run_id": chk.run_id,
                    }
                    for br, chk in sorted(bp_results.items())
                }
            else:
                incomplete_checks.append("branch_protection")

            # 3. Remote fetch provenance + previous-release descent proof (H2, H4, A2, A5).
            fetched_rows: list[dict[str, Any]] = []
            descent_verified: dict[str, bool] = {}
            if args.fetch:
                timeout = float(args.timeout) if args.timeout is not None else DEFAULT_FETCH_TIMEOUT
                for name in sorted(head_lock.inputs.keys()):
                    prev_rev = (
                        release_lock.inputs[name].rev
                        if (release_lock is not None and name in release_lock.inputs)
                        else None
                    )
                    res = fetch_locked_input_from_remote(
                        head_lock.inputs[name],
                        input_cache,
                        trust_root=effective_base_tr,
                        previous_rev=prev_rev,
                        site_root=lock_parent_root,
                        site_root_fd=site_root_fd,
                        timeout=timeout,
                    )
                    if res.is_descendant_of_previous is not None:
                        descent_verified[name] = res.is_descendant_of_previous
                    fetched_rows.append(
                        {
                            "input_name": res.input_name,
                            "namespace": res.namespace,
                            "rev": res.rev,
                            "tree": res.tree,
                            "ref_tip_commit": res.ref_tip_commit,
                            "is_descendant_of_previous": res.is_descendant_of_previous,
                        }
                    )
            else:
                incomplete_checks.append("remote_fetch_provenance")

            # 4. Evaluate PR invariants or single-revision tendcf pin allowlist (+ optional Gate 5 marker).
            verified_marker: CeremonyMarker | None = None
            if base_lock is not None:
                is_first_release = bool(args.first_release or bootstrap_rec is not None)
                matched_branch, priv = verify_gate1_pr_invariants(
                    base_trust_root=base_trust_root_opt,
                    head_trust_root=head_trust_root_opt,
                    base_lock=base_lock,
                    head_lock=head_lock,
                    release_lock=release_lock,
                    first_release=is_first_release,
                    descent_verified=descent_verified,
                )
                if bootstrap_rec is not None and bootstrap_rec.tendcf_branch != matched_branch:
                    raise AttestationError(
                        f"Gate 1 REFUSED: first-release bootstrap tendcf_branch "
                        f"{bootstrap_rec.tendcf_branch!r} does not match head site.lock tendcf "
                        f"branch {matched_branch!r}"
                    )
                if args.first_release:
                    incomplete_checks.append("first_release_bootstrap_attestation")
                elif release_lock is None and bootstrap_rec is None:
                    incomplete_checks.append("previous_release_lock")
                if priv.unresolved_descent_pins:
                    incomplete_checks.append("previous_pin_descent")

                if args.ceremony_marker is not None:
                    if not args.site_repo or not args.head_commit:
                        raise TrustRootError(
                            "--ceremony-marker requires --site-repo URL and --head-commit SHA"
                        )
                    verified_marker = load_and_verify_ceremony_marker(
                        Path(args.ceremony_marker).expanduser(),
                        trust_root=effective_base_tr,
                        expected_site_repo=args.site_repo,
                        expected_head_commit=args.head_commit,
                        schemas=schemas,
                    )
                    if priv.requires_ceremony_marker is True:
                        head_tr_sha = (
                            head_trust_root_opt.sha256 if head_trust_root_opt is not None else None
                        )
                        head_wai = (
                            head_trust_root_opt.without_ai
                            if head_trust_root_opt is not None
                            else DEFAULT_WITHOUT_AI
                        )
                        verify_ceremony_marker_covers_gate1(
                            verified_marker,
                            priv,
                            head_lock=head_lock,
                            head_trust_root_sha256=head_tr_sha,
                            head_without_ai=head_wai,
                        )
                elif args.require_ceremony_marker and priv.requires_ceremony_marker is True:
                    raise AttestationError(
                        "Gate 5 REFUSED: privileged changes detected and --require-ceremony-marker "
                        "was set, but no --ceremony-marker FILE was provided"
                    )

                priv_payload: dict[str, Any] | None = {
                    "trust_root_changed": priv.trust_root_changed,
                    "without_ai_lowered": priv.without_ai_lowered,
                    "tendcf_pin_changed": priv.tendcf_pin_changed,
                    "added_inputs": list(priv.added_inputs),
                    "removed_inputs": list(priv.removed_inputs),
                    "changed_urls": list(priv.changed_urls),
                    "changed_revs": list(priv.changed_revs),
                    "non_descendant_pins": list(priv.non_descendant_pins),
                    "unresolved_descent_pins": list(priv.unresolved_descent_pins),
                    "requires_ceremony_marker": (
                        "unresolved"
                        if priv.requires_ceremony_marker is None
                        else priv.requires_ceremony_marker
                    ),
                    "ceremony_marker_verified": verified_marker is not None,
                    "ceremony_marker_id": verified_marker.marker_id if verified_marker else None,
                }
            else:
                if args.ceremony_marker is not None or args.require_ceremony_marker:
                    raise TrustRootError(
                        "--ceremony-marker and --require-ceremony-marker require PR mode (--base-site-lock)"
                    )
                matched_branch = verify_gate1_tendcf_pin(
                    head_lock.inputs["tendcf"], effective_base_tr
                )
                priv_payload = None
    except (
        WorkspaceError,
        TrustRootError,
        LockFetchError,
        InputCacheError,
        LockfileError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        OSError,
    ) as exc:
        print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
        return 1

    gate1_complete = len(incomplete_checks) == 0
    status = "passed" if gate1_complete else "partial"
    if not gate1_complete and not args.allow_partial:
        missing_s = ", ".join(incomplete_checks)
        print(
            f"tendcf: REFUSED: Gate 1 incomplete (missing mandatory evidence: {missing_s}); "
            "provide all mandatory Gate 1 checks or pass --allow-partial for partial offline inspection",
            file=sys.stderr,
        )
        return 1

    out_obj: dict[str, Any] = {
        "ok": True,
        "status": status,
        "gate1_complete": gate1_complete,
        "incomplete_checks": incomplete_checks,
        "site_lock": str(head_lock.path),
        "site_lock_sha256": head_lock.sha256,
        "tendcf_url": effective_base_tr.tendcf_url,
        "declared_tendcf_branches": list(effective_base_tr.tendcf_branches),
        "matched_tendcf_branch": matched_branch,
        "without_ai": effective_base_tr.without_ai,
        "release_baseline": release_baseline,
        "branch_protection_source": bp_source,
        "branch_protection_signer": bp_signer,
        "first_release_bootstrap_signer": bootstrap_rec.signer if bootstrap_rec else None,
        "privileged_changes": priv_payload,
        "branch_protection": bp_payload,
        "fetched": fetched_rows,
    }
    if args.json:
        json.dump(out_obj, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        tag = "PASSED" if gate1_complete else f"PARTIAL (incomplete: {', '.join(incomplete_checks)})"
        print(
            f"Gate 1 {tag}: tendcf={effective_base_tr.tendcf_url} branch={matched_branch}"
        )
    return 0


def _add_lock_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--site", help="site directory holding site.lock")
    parser.add_argument("--ops-root", dest="ops_root", help="ops workspace root")
    parser.add_argument("--site-name", dest="site_name", help="site slug in ops workspace")
    parser.add_argument(
        "--workspace",
        action="store_true",
        help="resolve site from ops workspace via $TENDCF_SITE or XDG active-site",
    )
    parser.add_argument("--site-lock", dest="site_lock", help="explicit canonical site.lock path")
    parser.add_argument(
        "--input-cache",
        dest="input_cache",
        help="offline content-addressed input cache directory (default: $XDG_CACHE_HOME/tendcf/inputs)",
    )
    parser.add_argument("--tendcf", help="tendcf checkout holding schema/ (default: $TENDCF_DIR or in-tree)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")


def register_lock_subparser(subparsers: argparse._SubParsersAction) -> None:
    lock_p = subparsers.add_parser(
        "lock",
        help="verify canonical site.lock, run Gate 1 trust-root checks, and manage the input cache",
    )
    lock_sub = lock_p.add_subparsers(dest="lock_command", required=True)

    ver = lock_sub.add_parser(
        "verify",
        help="verify canonical site.lock and every pinned foreign input tree in the offline cache",
    )
    _add_lock_common_args(ver)
    ver.set_defaults(func=cmd_lock_verify)

    ci = lock_sub.add_parser(
        "cache-input",
        help="import a pinned foreign input tree from a local git repository into the offline cache",
    )
    ci.add_argument("--namespace", required=True, help="foreign input namespace declared in site.lock")
    ci.add_argument("--repo", required=True, help="local git repository or bare mirror path (offline; no network fetch)")
    ci.add_argument(
        "--verify-ref",
        dest="verify_ref",
        action="store_true",
        help="also verify pinned rev is an ancestor of locked ref in --repo (change-process.md §2 rule 3)",
    )
    _add_lock_common_args(ci)
    ci.set_defaults(func=cmd_lock_cache_input)

    fe = lock_sub.add_parser(
        "fetch",
        help="opt-in online HTTPS-only fetch with Gate 1 provenance & trust-root checks into offline cache",
    )
    fe.add_argument("--input", dest="input_name", help="fetch a single named input from site.lock")
    fe.add_argument("--namespace", help="fetch a single foreign namespace from site.lock")
    fe.add_argument("--trust-root", dest="trust_root", help="explicit canonical site-trust-root.json path")
    fe.add_argument(
        "--default-trust-root",
        dest="default_trust_root",
        action="store_true",
        help="explicitly use built-in default trust root (frdminc/tendcf master)",
    )
    fe.add_argument("--timeout", type=float, default=None, help="per-input fetch timeout in seconds (default 120)")
    _add_lock_common_args(fe)
    fe.set_defaults(func=cmd_lock_fetch)

    g1 = lock_sub.add_parser(
        "gate1",
        help="run Gate 1 trust-root allowlist, PR base-vs-head invariants, full-allowlist branch protection, and fetch",
    )
    g1.add_argument("--trust-root", dest="trust_root", help="explicit canonical site-trust-root.json for non-PR inspection")
    g1.add_argument(
        "--default-trust-root",
        dest="default_trust_root",
        action="store_true",
        help="explicitly use built-in default trust root for non-PR inspection",
    )
    g1.add_argument(
        "--base-trust-root",
        dest="base_trust_root",
        help="protected-base site-trust-root.json (required in PR mode unless --base-trust-root-absent)",
    )
    g1.add_argument(
        "--base-trust-root-absent",
        dest="base_trust_root_absent",
        action="store_true",
        help="declare that site-trust-root.json was absent on the protected base (uses built-in default)",
    )
    g1.add_argument(
        "--head-trust-root",
        dest="head_trust_root",
        help="PR head site-trust-root.json (required in PR mode unless --head-trust-root-absent)",
    )
    g1.add_argument(
        "--head-trust-root-absent",
        dest="head_trust_root_absent",
        action="store_true",
        help="declare that site-trust-root.json is absent on the PR head",
    )
    g1.add_argument("--base-site-lock", dest="base_site_lock", help="protected-base site.lock (required in PR mode)")
    g1.add_argument(
        "--previous-release-lock",
        dest="previous_release_lock",
        help="previous release's verified site.lock for Gate 1/5 descent check",
    )
    g1.add_argument(
        "--base-is-previous-release",
        dest="base_is_previous_release",
        action="store_true",
        help="explicitly attest that --base-site-lock equals the previous release's site.lock",
    )
    g1.add_argument(
        "--first-release",
        dest="first_release",
        action="store_true",
        help=(
            "declare unauthenticated first-release bootstrap (marks "
            "first_release_bootstrap_attestation incomplete; use --first-release-bootstrap FILE "
            "for a Job B'-signed first-release pass)"
        ),
    )
    g1.add_argument(
        "--first-release-bootstrap",
        dest="first_release_bootstrap",
        help=(
            "Ed25519-signed Job B' first-release-bootstrap.json attestation verified against "
            "protected-base attestation_keys (requires --site-repo and --head-commit)"
        ),
    )
    g1.add_argument(
        "--ceremony-marker",
        dest="ceremony_marker",
        help=(
            "Ed25519-signed Gate 5 ceremony-marker.json verified against protected-base "
            "ceremony_keys covering detected privileged changes (requires --site-repo and --head-commit)"
        ),
    )
    g1.add_argument(
        "--require-ceremony-marker",
        dest="require_ceremony_marker",
        action="store_true",
        help="fail closed (exit 1) if privileged changes are detected without a covering --ceremony-marker",
    )
    g1.add_argument("--site-repo", dest="site_repo", help="canonical HTTPS URL of site-private (for attestation binding)")
    g1.add_argument("--head-commit", dest="head_commit", help="PR head Git commit hash (for attestation binding)")
    g1.add_argument(
        "--branch-protection-file",
        dest="branch_protection_file",
        help=(
            "offline branch-protection JSON: Ed25519-signed branch-protection-attestation.json "
            "verified against attestation_keys (full pass with --expected-run-id), or unsigned "
            "snapshot (partial only; requires --allow-partial)"
        ),
    )
    g1.add_argument(
        "--expected-run-id",
        dest="expected_run_id",
        help=(
            "exact ASCII run_id that --branch-protection-file must match "
            "(establishes run correlation only; offline snapshots still require --allow-partial)"
        ),
    )
    g1.add_argument(
        "--branch-protection-max-age",
        dest="branch_protection_max_age",
        type=int,
        default=None,
        help="maximum age in seconds for --branch-protection-file checked_at (default 3600)",
    )
    g1.add_argument(
        "--check-branch-protection",
        dest="check_branch_protection",
        action="store_true",
        help="opt-in online GitHub API query verifying all declared trust-root branches",
    )
    g1.add_argument(
        "--fetch",
        action="store_true",
        help="fetch every pinned input over HTTPS to prove Gate 1 Rule 3 rev ancestry, tree match, and descent",
    )
    g1.add_argument(
        "--allow-partial",
        dest="allow_partial",
        action="store_true",
        help="permit partial offline inspection (emits status='partial', gate1_complete=false instead of failing)",
    )
    g1.add_argument("--timeout", type=float, default=None, help="per-input fetch timeout in seconds when --fetch is set")
    _add_lock_common_args(g1)
    g1.set_defaults(func=cmd_lock_gate1)
