"""`tendcf lock` subcommands for offline `site.lock` input cache staging and verification.

Implements Step 6b (`docs/architecture/change-process.md` §2, §6):
  - `tendcf lock verify`: validates canonical `site.lock`, verifies every
    declared foreign input tree in the offline input cache against its pinned
    Git `tree` hash (single-pass dir-fd verification), and validates each
    foreign `services.yml` against `services.schema.json`.
  - `tendcf lock cache-input`: imports a pinned foreign input from a local git
    repository or bare mirror (zero network access), verifying `rev^{commit}`,
    `rev^{tree} == locked.tree`, optional Gate-1 `ref` ancestry (`--verify-ref`),
    raw Git tree/blob extraction via `ls-tree` + `cat-file --batch`, and pure-Python
    Git tree re-verification via pinned `dir_fd`s before atomic promotion into
    `$XDG_CACHE_HOME/tendcf/inputs/<tree>/` (or `--input-cache`).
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
    find_and_load_site_lock,
    load_site_lock,
    open_trusted_child_dir_fd,
    open_trusted_dir_fd,
)
from .plugins import PluginError, in_tree_tendcf_for_file
from .sitemodel import SCHEMA_FOR, Schemas, SiteModelError, load_document_bytes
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

                verified_rows.append(
                    {
                        "namespace": verified.namespace,
                        "input_name": verified.input_name,
                        "rev": verified.rev,
                        "tree": verified.tree,
                        "services_path": str(verified.services_path),
                        "ignored_private_files": list(verified.ignored_private_files),
                    }
                )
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
            print(
                f"  OK {row['namespace']} ({row['input_name']}) "
                f"rev={row['rev'][:12]} tree={row['tree'][:12]} -> {row['services_path']}"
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
        json.dump(
            {
                "ok": True,
                "site_lock": str(site_lock.path),
                "site_lock_sha256": site_lock.sha256,
                "namespace": verified.namespace,
                "input_name": verified.input_name,
                "rev": verified.rev,
                "tree": verified.tree,
                "cached_dir": str(cached_dir),
                "services_path": str(verified.services_path),
                "verify_ref": bool(args.verify_ref),
                "ignored_private_files": list(verified.ignored_private_files),
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
    else:
        print(
            f"cached foreign input {verified.namespace!r} ({verified.input_name}) "
            f"rev={verified.rev[:12]} tree={verified.tree} -> {cached_dir}"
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
        help="verify canonical site.lock and manage the offline content-addressed foreign input cache",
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
