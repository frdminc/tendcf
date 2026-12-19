"""`tendcf` compiler command line (D46 Step 4).

    tendcf compile --host mac --platform macos --supervisor launchd \
        --host-key ed25519:… --device-trust trust.json \
        (--site DIR | --site-name SLUG [--ops-root DIR] | --workspace [--ops-root DIR]) \
        [--override-input NS=PATH ...] [--allow-tainted] [--check-releasable] \
        [--tendcf DIR] [--project] [-o OUT]

Renders exactly what one host would receive (the Bcfg2 `buildfile` lineage,
replaced outright by `tendcf compile` with no alias per D46 §6) without
touching the host. Output is the canonical goal file; `--project` instead
prints the `host_specific.json` tendcf's reference projector (`tools/projector.py`)
derives from it, which is the only shape `cf-agent` reads.

When `--check-releasable` is active, `--override-input`, `--tendcf`, and
`$TENDCF_DIR` overrides are all refused (D46 §4 Activation step 7 / F9): a
release build runs strictly from the verified in-tree tendcf checkout.

    tendcf workspace [--ops-root DIR] [--site-name SLUG] [--config PATH] \
        [--override-input NS=PATH ...] [--check-releasable] [--json]
    tendcf workspace --list [--ops-root DIR] [--json]

Resolves or lists the multi-site local ops workspace (`~/tendcf-ops`,
`tendcf-{private,public}-<site>`, issue #98) with deterministic, fail-closed
slug pairing and dev-only override taint tracking. `--check-releasable` also
refuses ambient `$TENDCF_DIR` overrides for parity with `tendcf compile`.

    tendcf eval-nix site.nix [--recipe-dir DIR]

Evaluates a Nix expression to Site Model JSON via the in-tree Nix frontend
plugin (`plugins/frontends/nix/eval.py`, named `nix2cf`) under the tested D-b
restricted evaluation limits (`restrict-eval true`, no IFD, empty
`allowed-uris`, no unsafe native code, isolated Nix env, `-I <RECIPE_DIR>`).

Exit codes mirror tendcf's tooling: 0 clean, 1 compile/release refused, 2 cannot read.
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .compile import SUPERVISORS, CompileError, HostSpec, compile_host
from .user_scope import PinnedOutputDir, UserScopeError, parse_user_home_flags
from .import_verdict import (
    ImportVerdictError,
    load_import_verdicts,
    validate_recipe_frontend,
    verified_immutable_recipe_snapshot,
)
from .input_cache import (
    InputCacheError,
    assert_isolated_input_cache_path,
    default_input_cache_dir,
)
from .lock_cli import register_lock_subparser
from .attest_cli import register_attest_subparser
from .darwin_target_cli import register_darwin_target_subparser
from .release_job_a import OpaqueArgumentParser, register_release_job_a_subparser, register_release_subparser
from .recipe_cli import (
    add_step6d_verifier_args,
    build_step6d_verifiers,
    register_recipe_subparser,
    resolve_allowed_reviewer_families_arg,
    resolve_release_or_policy_trust_root,
)
from .trust_root import (
    TrustRootError,
    WITHOUT_AI_VALUES,
    resolve_effective_without_ai,
)
from .lockfile import (
    LockfileError,
    SiteLock,
    find_and_load_site_lock,
    list_dir_fd_names,
    load_site_lock,
    open_trusted_child_dir_fd,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)
from .plugin_cli import register_plugin_subparser
from .plugin_env import PluginEnvError, default_plugin_env_dir
from .plugin_manifest import (
    KEYRING_FILE_EXTS,
    MAX_KEY_DIGEST_FILE_BYTES,
    MAX_TOML_BYTES,
    PluginManifestError,
    SitePluginsConfig,
    load_site_plugins_config,
    parse_site_plugins_toml,
)
from .plugins import (
    STATIC_PLUGIN_TABLE,
    PluginError,
    exec_verified_source_module,
    get_active_plugin_snapshot,
    in_tree_tendcf_for_file,
    load_configured_plugin,
    load_plugin,
    plugin_env_import_context,
)
from .sitemodel import SITE_FILES, Schemas, SiteModel, SiteModelError, validate_site_model
from .workspace import (
    WorkspaceError,
    WorkspaceResolution,
    format_overrides_summary,
    list_sites,
    parse_override_inputs,
    refuse_release_if_tainted,
    resolve_site_input_dir,
    resolve_workspace,
    state_dir,
)


def _in_tree_tendcf() -> Path | None:
    """The enclosing tendcf checkout: this file is `<root>/compiler/tendcf/cli.py`."""
    return in_tree_tendcf_for_file(__file__)


def _tendcf_dir(arg: str | None) -> Path | None:
    """`--tendcf`, else `$TENDCF_DIR`, else the enclosing tendcf checkout."""
    if arg is not None:
        return Path(arg).expanduser()
    raw = os.environ.get("TENDCF_DIR")
    return Path(raw).expanduser() if raw else _in_tree_tendcf()


def _resolve_dev_plugin_root(tendcf: Path | None) -> Path | None:
    """In dev mode, honor an explicit checkout that carries `plugins/`; else fall back to in-tree."""
    if tendcf is not None:
        plugins_entry = tendcf / "plugins"
        if plugins_entry.exists() or plugins_entry.is_symlink():
            return tendcf
    in_tree = _in_tree_tendcf()
    if in_tree is not None:
        return in_tree
    return tendcf


def load_projector(tendcf: Path) -> Any:
    """Import tendcf's reference projector (`tools/projector.py`) with full containment checks.

    Verifies `tendcf`, `tendcf/tools`, and `tendcf/tools/projector.py` are all
    real non-symlink entries staying strictly inside `tendcf/tools/`, then
    loads source directly via `O_NOFOLLOW` (no `__pycache__` trust, no leaf TOCTOU).
    """
    try:
        st_root = os.lstat(tendcf)
    except OSError as exc:
        raise SiteModelError(f"cannot inspect tendcf checkout {tendcf}: {exc}") from exc
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        raise SiteModelError(
            f"tendcf checkout must be a real non-symlink directory: {tendcf}"
        )
    try:
        resolved_root = tendcf.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SiteModelError(f"cannot resolve tendcf checkout {tendcf}: {exc}") from exc

    tools_dir = resolved_root / "tools"
    try:
        st_tools = os.lstat(tools_dir)
    except OSError as exc:
        raise SiteModelError(f"cannot inspect tools directory {tools_dir}: {exc}") from exc
    if stat.S_ISLNK(st_tools.st_mode) or not stat.S_ISDIR(st_tools.st_mode):
        raise SiteModelError(
            f"tools directory must be a real non-symlink directory: {tools_dir}"
        )
    try:
        resolved_tools = tools_dir.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SiteModelError(f"cannot resolve tools directory {tools_dir}: {exc}") from exc
    if resolved_tools.parent != resolved_root or resolved_tools.name != "tools":
        raise SiteModelError(
            f"tools directory {tools_dir} resolves outside {resolved_root}: {resolved_tools}"
        )

    path = resolved_tools / "projector.py"
    try:
        st_proj = os.lstat(path)
    except OSError as exc:
        raise SiteModelError(f"cannot read projector at {path}: {exc}") from exc
    if stat.S_ISLNK(st_proj.st_mode) or not stat.S_ISREG(st_proj.st_mode):
        raise SiteModelError(f"projector must be a regular non-symlink file: {path}")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SiteModelError(f"cannot resolve projector at {path}: {exc}") from exc
    if resolved.parent != resolved_tools:
        raise SiteModelError(
            f"projector {path} resolves outside {resolved_tools}: {resolved}"
        )

    try:
        return exec_verified_source_module("tendcf_projector", resolved)
    except PluginError as exc:
        raise SiteModelError(str(exc)) from exc


def _snapshot_pinned_keyring_root(
    plugins_dir_fd: int,
    keyring_rel: str,
    *,
    display_root: Path,
    snap_root: Path,
) -> None:
    """Materialize a pinned non-symlink keyring snapshot from `plugins_dir_fd` into `snap_root`.

    Traverses each path component of `keyring_rel` strictly relative to `plugins_dir_fd`
    with `O_DIRECTORY | O_NOFOLLOW` so directory replacement cannot swap trust evidence
    between manifest discovery, plugin-set digesting, and WoT activation.
    """
    parts = keyring_rel.split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise PluginManifestError(f"unsafe keyring_dir component in {keyring_rel!r}")

    opened_fds: list[int] = []
    cur_fd = plugins_dir_fd
    cur_display = display_root
    try:
        for part in parts:
            cur_display = cur_display / part
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                return
            except OSError as exc:
                raise PluginManifestError(f"cannot inspect keyring directory {cur_display}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise PluginManifestError(
                    f"keyring directory component must be a real non-symlink directory: {cur_display}"
                )
            next_fd = open_trusted_child_dir_fd(
                cur_fd,
                part,
                display_path=cur_display,
                label="keyring directory",
                nofollow=True,
            )
            opened_fds.append(next_fd)
            cur_fd = next_fd

        kr_snap = snap_root / Path(*parts)
        kr_snap.mkdir(parents=True, mode=0o700, exist_ok=True)
        seen_folded: dict[str, str] = {}
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        for name in sorted(
            list_dir_fd_names(cur_fd, label="keyring directory", display_dir=cur_display)
        ):
            if name.startswith("."):
                continue
            entry_display = cur_display / name
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except OSError as exc:
                raise PluginManifestError(f"cannot inspect keyring file {entry_display}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise PluginManifestError(
                    f"symlink forbidden inside site-private keyring: {entry_display}"
                )
            if not stat.S_ISREG(st.st_mode):
                continue
            if Path(name).suffix.lower() not in KEYRING_FILE_EXTS:
                continue
            folded = name.casefold()
            if folded in seen_folded:
                raise PluginManifestError(
                    f"case-colliding keyring filenames refused in {cur_display}: "
                    f"{seen_folded[folded]!r} and {name!r}"
                )
            seen_folded[folded] = name
            raw = read_regular_file_from_dir_fd(
                cur_fd,
                name,
                display_path=entry_display,
                label=f"keyring file {name}",
                max_bytes=MAX_KEY_DIGEST_FILE_BYTES,
            )
            dest = kr_snap / name
            try:
                out_fd = os.open(dest, create_flags, 0o600)
            except FileExistsError as exc:
                raise PluginManifestError(
                    f"keyring filename collision when snapshotting {entry_display}: {name!r}"
                ) from exc
            try:
                fh = os.fdopen(out_fd, "wb")
            except BaseException:
                os.close(out_fd)
                dest.unlink(missing_ok=True)
                raise
            try:
                with fh:
                    fh.write(raw)
                    os.fchmod(fh.fileno(), 0o600)
            except BaseException:
                dest.unlink(missing_ok=True)
                raise
    except LockfileError as exc:
        raise PluginManifestError(str(exc)) from exc
    finally:
        for fd in reversed(opened_fds):
            os.close(fd)


def _load_site_model_anchored(
    frontend_obj: Any,
    *,
    frontend_name: str,
    paths: dict[str, Path],
    explicit_attrs: set[str],
    model_dir_fd: int | None,
    allow_doc_shortcut: bool = False,
) -> SiteModel:
    """Load private Site Model inputs anchored to `model_dir_fd` per default input.

    - Explicitly supplied `--services`/`--roles`/`--launchd-writers` flags keep
      caller-selected pathname semantics.
    - Every default (site/workspace) input is read directly from `model_dir_fd`
      with `O_NOFOLLOW | O_NONBLOCK` and `max_bytes=None` (preserving private
      size semantics), eliminating pathname TOCTOU across default YAML,
      configured built-in YAML, legacy YAML checkouts lacking
      `load_document_bytes`, and path-only custom/out-of-tree frontends.
    - The per-document `load_document_bytes` shortcut is restricted strictly to
      the known built-in YAML frontend (`allow_doc_shortcut=True`); every other
      frontend executes its full `load_site_model()` against a private `0700`
      snapshot, with both `Document.path` and `Document.sources` translated back
      to their logical paths.
    """
    pinned_bytes: dict[str, bytes] = {}
    if model_dir_fd is not None:
        for attr, default_name in SITE_FILES.items():
            if attr not in explicit_attrs:
                pinned_bytes[attr] = read_regular_file_from_dir_fd(
                    model_dir_fd,
                    default_name,
                    display_path=paths[attr],
                    label=f"Site Model {default_name}",
                    max_bytes=None,
                )

    if (
        allow_doc_shortcut
        and pinned_bytes
        and hasattr(frontend_obj, "load_document_bytes")
        and hasattr(frontend_obj, "load_document")
    ):
        docs = {}
        for attr in SITE_FILES:
            if attr in pinned_bytes:
                docs[attr] = frontend_obj.load_document_bytes(paths[attr], pinned_bytes[attr])
            else:
                docs[attr] = frontend_obj.load_document(paths[attr])
        return SiteModel(
            services=docs["services"],
            roles=docs["roles"],
            launchd_writers=docs["launchd_writers"],
        )

    if not hasattr(frontend_obj, "load_site_model"):
        raise PluginError(
            f"frontend plugin {frontend_name!r} does not expose load_site_model(services, roles, launchd_writers)"
        )

    if pinned_bytes:
        with tempfile.TemporaryDirectory(prefix="tendcf-pinned-model-") as tmp_dir:
            os.chmod(tmp_dir, 0o700)
            tmp_root = Path(tmp_dir)
            call_paths: dict[str, Path] = {}
            snap_to_logical: dict[Path, Path] = {}
            for attr, default_name in SITE_FILES.items():
                if attr in pinned_bytes:
                    snap_file = tmp_root / default_name
                    snap_file.write_bytes(pinned_bytes[attr])
                    call_paths[attr] = snap_file
                    snap_to_logical[snap_file] = paths[attr]
                    snap_to_logical[snap_file.resolve(strict=False)] = paths[attr]
                else:
                    call_paths[attr] = paths[attr]
            model: SiteModel = frontend_obj.load_site_model(
                call_paths["services"], call_paths["roles"], call_paths["launchd_writers"]
            )
        for attr in SITE_FILES:
            doc = getattr(model, attr, None)
            if doc is None:
                continue
            if attr in pinned_bytes and hasattr(doc, "path"):
                doc.path = paths[attr]
            if hasattr(doc, "sources") and isinstance(doc.sources, dict):
                new_sources = {}
                for k, (src_path, src_line) in doc.sources.items():
                    mapped = snap_to_logical.get(src_path) or snap_to_logical.get(
                        src_path.resolve(strict=False)
                    )
                    new_sources[k] = (mapped if mapped is not None else src_path, src_line)
                doc.sources = new_sources
        return model

    return frontend_obj.load_site_model(
        paths["services"], paths["roles"], paths["launchd_writers"]
    )


def cmd_compile(args: argparse.Namespace) -> int:
    for flag, val in (
        ("--site", args.site),
        ("--services", args.services),
        ("--roles", args.roles),
        ("--launchd-writers", args.launchd_writers),
        ("--user-scope", args.user_scope),
        ("--emit-artifacts", args.emit_artifacts),
        ("--tendcf", args.tendcf),
        ("--output", args.output),
        ("--device-trust", args.device_trust),
        ("--frontend", args.frontend),
        ("--plugins-config", args.plugins_config),
        ("--plugin-env", args.plugin_env),
        ("--site-lock", args.site_lock),
    ):
        if val is not None and not str(val).strip():
            print(f"tendcf: ERROR: {flag} must not be empty", file=sys.stderr)
            return 2

    try:
        host_users = parse_user_home_flags(args.user_home)
    except UserScopeError as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    has_site_dir = args.site is not None
    has_explicit_files = (
        any(getattr(args, attr) is not None for attr in SITE_FILES)
        or args.user_scope is not None
    )
    has_workspace_flags = (
        args.site_name is not None or args.ops_root is not None or args.workspace
    )
    if has_site_dir and has_workspace_flags:
        print(
            "tendcf: ERROR: --site cannot be combined with --site-name, --ops-root, or --workspace",
            file=sys.stderr,
        )
        return 2
    if has_explicit_files and has_workspace_flags:
        print(
            "tendcf: ERROR: explicit --services/--roles/--launchd-writers cannot be combined "
            "with --site-name, --ops-root, or --workspace",
            file=sys.stderr,
        )
        return 2

    try:
        overrides = parse_override_inputs(args.override_input)
    except WorkspaceError as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    # Release-mode guards (D46 §4 Activation step 7 / F9 + issue #98 taint gate):
    # refuse dev overrides AND any --tendcf / $TENDCF_DIR override.
    plugin_root: Path | None = None
    if args.check_releasable:
        if overrides:
            try:
                refuse_release_if_tainted(overrides)
            except WorkspaceError as exc:
                print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
                return 1
        if args.tendcf is not None:
            print(
                "tendcf: REFUSED: --check-releasable forbids --tendcf override; "
                "release builds must use the verified in-tree tendcf checkout",
                file=sys.stderr,
            )
            return 1
        if "TENDCF_DIR" in os.environ:
            print(
                "tendcf: REFUSED: --check-releasable forbids TENDCF_DIR environment override; "
                "release builds must use the verified in-tree tendcf checkout",
                file=sys.stderr,
            )
            return 1
        tendcf = _in_tree_tendcf()
        if tendcf is None:
            print(
                "tendcf: REFUSED: --check-releasable requires running from a verified "
                "in-tree tendcf checkout (none found)",
                file=sys.stderr,
            )
            return 1
        plugin_root = tendcf
    else:
        tendcf = _tendcf_dir(args.tendcf)
        plugin_root = _resolve_dev_plugin_root(tendcf)

    if (args.output is not None or args.emit_artifacts is not None) and overrides and not args.allow_tainted:
        art_target = args.output or args.emit_artifacts
        print(
            f"tendcf: REFUSED: refusing to write artifact {art_target!r} while dev-only "
            f"--override-input is active ({format_overrides_summary(overrides)}); pass "
            "--allow-tainted for dev-only local preview output (never for release signing)",
            file=sys.stderr,
        )
        return 1

    workspace: WorkspaceResolution | None = None
    site: Path | None = Path(args.site) if args.site is not None else None
    use_workspace = (
        not has_site_dir
        and not has_explicit_files
        and (has_workspace_flags or "TENDCF_SITE" in os.environ)
    )
    site_root_fd: int | None = None
    model_dir_fd: int | None = None
    explicit_us_dir_fd: int | None = None
    site_root_resolved: Path | None = None
    try:
        if use_workspace:
            try:
                workspace = resolve_workspace(
                    ops_root=args.ops_root,
                    site_name=args.site_name,
                    overrides=overrides,
                )
                ops_fd, _ = open_trusted_dir_fd(
                    workspace.ops_root, label="ops root directory", nofollow=False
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
                site = resolve_site_input_dir(workspace.private_dir)
                root_st = os.fstat(site_root_fd)
                cur_st = os.stat(workspace.private_dir)
                if (cur_st.st_dev, cur_st.st_ino) != (root_st.st_dev, root_st.st_ino):
                    raise LockfileError(
                        f"site-private directory {workspace.private_dir} was replaced during workspace resolution"
                    )
                if site == workspace.private_dir / "site":
                    model_dir_fd = open_trusted_child_dir_fd(
                        site_root_fd,
                        "site",
                        display_path=site,
                        label="site subdirectory",
                        nofollow=True,
                    )
                else:
                    model_dir_fd = site_root_fd
            except (WorkspaceError, LockfileError, OSError) as exc:
                print(f"tendcf: ERROR: {exc}", file=sys.stderr)
                return 2
            print(
                f"tendcf: workspace: site={workspace.site_slug} source={workspace.selection_source} "
                f"private={workspace.private_dir} public={workspace.public_dir or 'none'}",
                file=sys.stderr,
            )
        elif has_site_dir and site is not None:
            try:
                site_root_fd, site_root_resolved = open_trusted_dir_fd(
                    site, label="site directory", nofollow=False
                )
                model_dir_fd = site_root_fd
            except (LockfileError, OSError) as exc:
                print(f"tendcf: ERROR: {exc}", file=sys.stderr)
                return 2

        if overrides:
            print(
                f"tendcf: WARNING: dev-only --override-input active ({format_overrides_summary(overrides)}): "
                "build will be marked TAINTED (not releasable)",
                file=sys.stderr,
            )

        paths = {}
        explicit_attrs: set[str] = set()
        for attr, default_name in SITE_FILES.items():
            override = getattr(args, attr)
            if override is not None:
                paths[attr] = Path(override)
                explicit_attrs.add(attr)
            elif site is not None:
                paths[attr] = site / default_name
            else:
                print(
                    f"tendcf: ERROR: --{attr.replace('_', '-')} or --site is required "
                    "(or select a workspace site with --site-name / --workspace / TENDCF_SITE)",
                    file=sys.stderr,
                )
                return 2

        # Resolve optional site-private plugins.toml anchored to `site_root_fd` (and nested
        # `model_dir_fd` when distinct, root-first precedence), and snapshot its relative
        # keyring from that exact same directory descriptor so manifest, digest, and WoT
        # verification can never diverge on directory replacement.
        # L9: under --check-releasable, refuse --plugins-config outside the resolved site/workspace private directory.
        plugins_cfg: SitePluginsConfig | None = None
        plugins_site_root: Path | None = None
        plugins_dir_fd: int | None = None
        trust_snap_dir: tempfile.TemporaryDirectory[str] | None = None
        pinned_trust_root: Path | None = None
        try:
            if args.plugins_config is not None:
                cfg_p = Path(args.plugins_config).expanduser()
                if args.check_releasable:
                    if site_root_fd is None or site_root_resolved is None:
                        print(
                            "tendcf: REFUSED: --check-releasable forbids --plugins-config outside the resolved "
                            "site-private directory",
                            file=sys.stderr,
                        )
                        return 1
                    try:
                        parent_st = os.stat(cfg_p.parent)
                        root_st = os.fstat(site_root_fd)
                    except OSError:
                        parent_st = None
                        root_st = None
                    if (
                        parent_st is None
                        or root_st is None
                        or (parent_st.st_dev, parent_st.st_ino) != (root_st.st_dev, root_st.st_ino)
                    ):
                        print(
                            "tendcf: REFUSED: --check-releasable forbids --plugins-config outside the resolved "
                            "site-private directory",
                            file=sys.stderr,
                        )
                        return 1
                    raw_plugins = read_regular_file_from_dir_fd(
                        site_root_fd,
                        cfg_p.name,
                        display_path=site_root_resolved / cfg_p.name,
                        label="plugins.toml",
                        max_bytes=MAX_TOML_BYTES,
                    )
                    plugins_cfg = parse_site_plugins_toml(
                        raw_plugins, source_label=str(site_root_resolved / cfg_p.name)
                    )
                    plugins_site_root = site_root_resolved
                    plugins_dir_fd = site_root_fd
                else:
                    plugins_cfg = load_site_plugins_config(cfg_p, allow_missing=False)
                    plugins_site_root = (
                        workspace.private_dir
                        if workspace is not None
                        else cfg_p.parent.resolve(strict=False)
                    )
                    if site_root_fd is not None and site_root_resolved is not None:
                        try:
                            cfg_parent_st = os.stat(cfg_p.parent)
                            root_st = os.fstat(site_root_fd)
                            if (cfg_parent_st.st_dev, cfg_parent_st.st_ino) == (
                                root_st.st_dev,
                                root_st.st_ino,
                            ):
                                plugins_dir_fd = site_root_fd
                                plugins_site_root = site_root_resolved
                        except OSError:
                            pass
            elif site_root_fd is not None and site_root_resolved is not None:
                manifest_candidates: list[tuple[int, Path]] = [(site_root_fd, site_root_resolved)]
                if model_dir_fd is not None and model_dir_fd != site_root_fd and site is not None:
                    manifest_candidates.append((model_dir_fd, site))
                for cand_fd, cand_path in manifest_candidates:
                    try:
                        os.lstat("plugins.toml", dir_fd=cand_fd)
                    except FileNotFoundError:
                        continue
                    raw_plugins = read_regular_file_from_dir_fd(
                        cand_fd,
                        "plugins.toml",
                        display_path=cand_path / "plugins.toml",
                        label="plugins.toml",
                        max_bytes=MAX_TOML_BYTES,
                    )
                    plugins_cfg = parse_site_plugins_toml(
                        raw_plugins, source_label=str(cand_path / "plugins.toml")
                    )
                    plugins_site_root = cand_path
                    plugins_dir_fd = cand_fd
                    break
            if plugins_cfg is not None and plugins_dir_fd is not None and plugins_site_root is not None:
                trust_snap_dir = tempfile.TemporaryDirectory(prefix="tendcf-pinned-trust-")
                os.chmod(trust_snap_dir.name, 0o700)
                pinned_trust_root = Path(trust_snap_dir.name).resolve(strict=True)
                _snapshot_pinned_keyring_root(
                    plugins_dir_fd,
                    plugins_cfg.trust.keyring_dir,
                    display_root=plugins_site_root,
                    snap_root=pinned_trust_root,
                )
        except (PluginManifestError, LockfileError, OSError) as exc:
            if trust_snap_dir is not None:
                trust_snap_dir.cleanup()
            print(f"tendcf: ERROR: {exc}", file=sys.stderr)
            return 2

        effective_trust_site_root = (
            pinned_trust_root if pinned_trust_root is not None else plugins_site_root
        )
        try:
            frontend_name = args.frontend or "yaml"
            resolved_plugin_env: Path | None = None
            try:
                if args.plugin_env is not None:
                    resolved_plugin_env = Path(args.plugin_env).expanduser()
                elif plugins_cfg is not None and plugins_site_root is not None:
                    env_state_dir = workspace.state_dir if workspace is not None else state_dir()
                    env_slug = workspace.site_slug if workspace is not None else plugins_site_root.name
                    resolved_plugin_env = default_plugin_env_dir(
                        env_state_dir,
                        env_slug,
                        plugins_cfg.plugin_set_digest(site_root=effective_trust_site_root),
                    )
            except (PluginManifestError, OSError) as exc:
                print(f"tendcf: ERROR: {exc}", file=sys.stderr)
                return 2

            if frontend_name not in STATIC_PLUGIN_TABLE["frontend"] and plugins_cfg is None:
                print(
                    f"tendcf: REFUSED: frontend plugin {frontend_name!r} is not a built-in in-tree plugin "
                    "and no site-private plugins.toml was provided (pass --plugins-config or use a workspace with plugins.toml)",
                    file=sys.stderr,
                )
                return 1

            try:
                yaml_plugin = load_plugin("frontend", "yaml", tendcf_root=plugin_root)
                trust_doc = yaml_plugin.load_document(Path(args.device_trust))
                if plugins_cfg is not None or frontend_name != "yaml":
                    frontend_obj = load_configured_plugin(
                        "frontend",
                        frontend_name,
                        config=plugins_cfg,
                        plugin_env=resolved_plugin_env,
                        tendcf_root=plugin_root,
                        site_root=plugins_site_root,
                        site_root_fd=plugins_dir_fd,
                        keyring_site_root=effective_trust_site_root,
                        check_releasable=args.check_releasable,
                    )
                    pin_rec = plugins_cfg.get_plugin("frontend", frontend_name) if plugins_cfg is not None else None
                    if pin_rec is not None and pin_rec.source == "out-of-tree" and resolved_plugin_env is not None:
                        snap = get_active_plugin_snapshot(resolved_plugin_env.resolve(strict=True), "frontend", frontend_name)
                        if snap is None:
                            raise PluginError(
                                f"internal error: verified runtime snapshot missing for frontend plugin {frontend_name!r}"
                            )
                        with plugin_env_import_context(
                            snap.snapshot_dir,
                            tendcf_root=plugin_root,
                            allowed_snapshot_pkgs=snap.allowed_top_pkgs,
                            snapshot=snap,
                        ):
                            if not hasattr(frontend_obj, "load_site_model") and callable(frontend_obj):
                                frontend_obj = frontend_obj()
                            model = _load_site_model_anchored(
                                frontend_obj,
                                frontend_name=frontend_name,
                                paths=paths,
                                explicit_attrs=explicit_attrs,
                                model_dir_fd=model_dir_fd,
                                allow_doc_shortcut=False,
                            )
                    else:
                        if not hasattr(frontend_obj, "load_site_model") and callable(frontend_obj):
                            frontend_obj = frontend_obj()
                        model = _load_site_model_anchored(
                            frontend_obj,
                            frontend_name=frontend_name,
                            paths=paths,
                            explicit_attrs=explicit_attrs,
                            model_dir_fd=model_dir_fd,
                            allow_doc_shortcut=(frontend_obj is yaml_plugin and frontend_name == "yaml"),
                        )
                else:
                    model = _load_site_model_anchored(
                        yaml_plugin,
                        frontend_name="yaml",
                        paths=paths,
                        explicit_attrs=explicit_attrs,
                        model_dir_fd=model_dir_fd,
                        allow_doc_shortcut=True,
                    )

                # Load optional user-scope.yml (explicit --user-scope pinned by parent dir_fd, or anchored in model_dir_fd).
                if args.user_scope is not None:
                    us_path = Path(args.user_scope).expanduser()
                    if not us_path.name or us_path.name in (".", ".."):
                        raise LockfileError(f"invalid --user-scope path: {us_path}")
                    explicit_us_dir_fd, us_parent_resolved = open_trusted_dir_fd(
                        us_path.parent, label="--user-scope parent directory", nofollow=False
                    )
                    us_display = us_parent_resolved / us_path.name
                    raw_us = read_regular_file_from_dir_fd(
                        explicit_us_dir_fd,
                        us_path.name,
                        display_path=us_display,
                        label="Site Model --user-scope",
                        max_bytes=None,
                    )
                    model.user_scope = yaml_plugin.load_document_bytes(us_display, raw_us)
                    model.user_scope_root = us_parent_resolved
                    model.user_scope_dir_fd = explicit_us_dir_fd
                elif model_dir_fd is not None and site is not None:
                    dir_entries = os.listdir(model_dir_fd)
                    us_exact = "user-scope.yml" in dir_entries
                    if not us_exact:
                        for dent in dir_entries:
                            if dent.lower() == "user-scope.yml":
                                raise LockfileError(
                                    f"user-scope file under {site} has wrong casing: found {dent!r}, expected exact 'user-scope.yml'"
                                )
                    else:
                        us_display = site / "user-scope.yml"
                        raw_us = read_regular_file_from_dir_fd(
                            model_dir_fd,
                            "user-scope.yml",
                            display_path=us_display,
                            label="Site Model user-scope.yml",
                            max_bytes=None,
                        )
                        model.user_scope = yaml_plugin.load_document_bytes(us_display, raw_us)
                        model.user_scope_root = site
                        model.user_scope_dir_fd = model_dir_fd
            except (SiteModelError, PluginError, PluginEnvError, PluginManifestError, LockfileError, OSError) as exc:
                print(f"tendcf: ERROR: {exc}", file=sys.stderr)
                return 2
        finally:
            if trust_snap_dir is not None:
                trust_snap_dir.cleanup()

        schemas: Schemas | None = None
        if tendcf is not None:
            try:
                schemas = Schemas(tendcf / "schema")
            except SiteModelError as exc:
                print(f"tendcf: ERROR: {exc}", file=sys.stderr)
                return 2
            problems = validate_site_model(model, schemas)
            if problems:
                for p in problems:
                    print(f"tendcf: FAIL: {p}", file=sys.stderr)
                print(f"tendcf: {len(problems)} Site Model schema finding(s); not compiled", file=sys.stderr)
                return 1

        # Load and validate site.lock pinned to the SAME `site_root_fd` acquired at
        # workspace/--site selection (no pathname re-resolution between model and lock).
        site_lock: SiteLock | None = None
        try:
            if args.site_lock is not None:
                lock_p = Path(args.site_lock).expanduser()
                if args.check_releasable:
                    if site_root_fd is None or site_root_resolved is None:
                        print(
                            "tendcf: REFUSED: --check-releasable forbids --site-lock outside the resolved "
                            "site-private directory",
                            file=sys.stderr,
                        )
                        return 1
                    try:
                        parent_st = os.stat(lock_p.parent)
                        root_st = os.fstat(site_root_fd)
                    except OSError:
                        parent_st = None
                        root_st = None
                    if (
                        parent_st is None
                        or root_st is None
                        or (parent_st.st_dev, parent_st.st_ino) != (root_st.st_dev, root_st.st_ino)
                    ):
                        print(
                            "tendcf: REFUSED: --check-releasable forbids --site-lock outside the resolved "
                            "site-private directory",
                            file=sys.stderr,
                        )
                        return 1
                    site_lock = load_site_lock(
                        lock_p,
                        schemas=schemas,
                        site_root=site_root_resolved,
                        site_root_fd=site_root_fd,
                    )
                else:
                    site_lock = load_site_lock(lock_p, schemas=schemas)
            elif site_root_fd is not None and site_root_resolved is not None:
                site_lock = find_and_load_site_lock(
                    site_root_resolved, schemas=schemas, site_root_fd=site_root_fd
                )
        except (LockfileError, OSError) as exc:
            print(f"tendcf: ERROR: {exc}", file=sys.stderr)
            return 2

        override_namespaces = {ov.namespace for ov in overrides}
        needs_pinned_cache = (
            site_lock is not None
            and any(ns not in override_namespaces for ns in site_lock.foreign_by_namespace)
        )
        resolved_input_cache: Path | None = None
        if args.input_cache is not None or needs_pinned_cache:
            if args.input_cache is not None and (not args.input_cache.strip() or "\x00" in args.input_cache):
                print("tendcf: ERROR: --input-cache must not be empty or contain NUL bytes", file=sys.stderr)
                return 2
            raw_cache = (
                Path(args.input_cache).expanduser()
                if args.input_cache is not None
                else default_input_cache_dir(workspace.cache_dir if workspace is not None else None)
            )
            try:
                resolved_input_cache = assert_isolated_input_cache_path(
                    raw_cache, site_root=site_root_resolved, site_root_fd=site_root_fd
                )
            except InputCacheError as exc:
                print(f"tendcf: ERROR: {exc}", file=sys.stderr)
                return 2
        host = HostSpec(
            name=args.host,
            platform=args.platform,
            supervisor=args.supervisor,
            key=args.host_key,
            device_trust=trust_doc.data,
            users=host_users,
        )
        try:
            result = compile_host(
                model,
                host,
                schemas,
                overrides=overrides,
                tendcf_root=plugin_root,
                site_lock=site_lock,
                input_cache=resolved_input_cache,
                nofollow_input_cache=bool(args.check_releasable),
            )
        except CompileError as exc:
            for f in exc.findings:
                print(f"tendcf: REFUSED: {f}", file=sys.stderr)
            print(f"tendcf: {len(exc.findings)} finding(s); no goal file written", file=sys.stderr)
            return 1
    finally:
        if explicit_us_dir_fd is not None:
            os.close(explicit_us_dir_fd)
        if model_dir_fd is not None and model_dir_fd != site_root_fd:
            os.close(model_dir_fd)
        if site_root_fd is not None:
            os.close(site_root_fd)
    for d in result.diagnostics:
        print(f"tendcf: note: {d}", file=sys.stderr)

    out = result.canonical
    if args.project:
        if tendcf is None:
            print(
                "tendcf: ERROR: --project needs a tendcf checkout to find tools/projector.py "
                "(not inside one: pass --tendcf or set TENDCF_DIR)",
                file=sys.stderr,
            )
            return 2
        try:
            projector = load_projector(tendcf)
        except SiteModelError as exc:
            print(f"tendcf: ERROR: {exc}", file=sys.stderr)
            return 2
        try:
            goal_obj = json.loads(result.canonical)
            if result.blobs or result.trees:
                dry_run_root = "/var/db/tendcf"
                staged_blobs = {
                    f"sha256:{rel.rsplit('sha256-', 1)[1]}": f"{dry_run_root}/blobs/{rel.rsplit('/', 1)[1]}"
                    for rel in sorted(result.blobs.keys())
                }
                staged_trees = {
                    f"sha256:{rel.rsplit('sha256-', 1)[1].removesuffix('.tar')}": (
                        f"{dry_run_root}/generations/{rel.rsplit('/', 1)[1].removesuffix('.tar')}"
                    )
                    for rel in sorted(result.trees.keys())
                }
                out = projector.project(
                    goal_obj,
                    staged_root=dry_run_root,
                    staged_blobs=staged_blobs,
                    staged_trees=staged_trees,
                )
            else:
                out = projector.project(goal_obj)
        except projector.ProjectionRefused as exc:
            print(f"tendcf: REFUSED by tendcf projector: {exc}", file=sys.stderr)
            return 1

    if args.emit_artifacts is not None:
        emit_root = Path(args.emit_artifacts)
        try:
            with PinnedOutputDir(emit_root) as pinned_emit:
                for rel_art, art_bytes in (
                    *sorted(result.blobs.items()),
                    *sorted(result.trees.items()),
                ):
                    pinned_emit.write_rel(rel_art, art_bytes, mode=0o644)
                pinned_emit.verify_root_unchanged()
        except OSError as exc:
            print(f"tendcf: ERROR: cannot write --emit-artifacts to {emit_root}: {exc}", file=sys.stderr)
            return 2

    if args.output is not None:
        Path(args.output).write_bytes(out)
    else:
        sys.stdout.buffer.write(out)
    return 0


def cmd_workspace(args: argparse.Namespace) -> int:
    if args.list:
        if (
            args.site_name is not None
            or args.config is not None
            or args.check_releasable
            or args.override_input
        ):
            print(
                "tendcf: ERROR: --list cannot be combined with --site-name, --config, "
                "--override-input, or --check-releasable",
                file=sys.stderr,
            )
            return 2
        try:
            inventory = list_sites(ops_root=args.ops_root)
        except WorkspaceError as exc:
            print(f"tendcf: ERROR: {exc}", file=sys.stderr)
            return 2
        if args.json:
            json.dump(inventory.to_dict(), sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
        else:
            print(f"ops_root: {inventory.ops_root} ({inventory.ops_root_source})")
            print(f"tendcf_dir: {inventory.tendcf_dir or 'none'}")
            print(f"state_dir: {inventory.state_dir}")
            print(f"cache_dir: {inventory.cache_dir}")
            if inventory.sites:
                print("sites:")
                for entry in inventory.sites:
                    print(
                        f"  {entry.slug} [{entry.role}] "
                        f"private={entry.private_dir or 'none'} "
                        f"public={entry.public_dir or 'none'}"
                    )
            else:
                print("sites: (none)")
            for warn in inventory.warnings:
                print(f"warning: {warn}")
        return 0

    if args.config is not None and not args.config.strip():
        print("tendcf: ERROR: --config must not be empty", file=sys.stderr)
        return 2
    if args.config is not None and args.site_name is not None:
        print("tendcf: ERROR: --config cannot be combined with --site-name", file=sys.stderr)
        return 2

    try:
        overrides = parse_override_inputs(args.override_input)
        ws = resolve_workspace(
            ops_root=args.ops_root,
            site_name=args.site_name,
            config_path=args.config,
            overrides=overrides,
        )
    except WorkspaceError as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    if ws.tainted:
        print(
            f"tendcf: WARNING: dev-only local override active ({format_overrides_summary(ws.overrides)}); "
            "release signing/publishing is BLOCKED",
            file=sys.stderr,
        )

    if args.json:
        json.dump(ws.to_dict(), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(f"ops_root: {ws.ops_root} ({ws.ops_root_source})")
        print(f"site_slug: {ws.site_slug}")
        print(f"selection_source: {ws.selection_source}")
        print(f"private_dir: {ws.private_dir}")
        print(f"public_dir: {ws.public_dir or 'none'}")
        print(f"tendcf_dir: {ws.tendcf_dir or 'none'}")
        if ws.overrides:
            print("overrides:")
            for ov in ws.overrides:
                print(f"  {ov.namespace}={ov.path}")
        else:
            print("overrides: none")
        print(f"release_blocked: {'true' if ws.release_blocked else 'false'}")
        print(f"state_dir: {ws.state_dir}")
        print(f"cache_dir: {ws.cache_dir}")

    if args.check_releasable:
        if "TENDCF_DIR" in os.environ:
            print(
                "tendcf: REFUSED: --check-releasable forbids TENDCF_DIR environment override; "
                "release builds must use the verified in-tree tendcf checkout",
                file=sys.stderr,
            )
            return 1
        try:
            ws.assert_releasable()
        except WorkspaceError as exc:
            print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
            return 1
    return 0


def cmd_eval_nix(args: argparse.Namespace) -> int:
    if bool(getattr(args, "human_ack", False)):
        print(
            "tendcf: REFUSED: --human-ack is permanently forbidden at release entry "
            "(tendcf eval-nix); hand-review bypasses cannot authorize evaluation (E8)",
            file=sys.stderr,
        )
        return 1
    if not args.file.strip() or "\x00" in args.file:
        print("tendcf: ERROR: Nix recipe file path must not be empty or contain NUL bytes", file=sys.stderr)
        return 2
    if args.recipe_dir is not None and (not args.recipe_dir.strip() or "\x00" in args.recipe_dir):
        print("tendcf: ERROR: --recipe-dir must not be empty or contain NUL bytes", file=sys.stderr)
        return 2
    try:
        validate_recipe_frontend(args.frontend)
    except ImportVerdictError as exc:
        print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
        return 1

    # H10: Under --strict-release, reject developer $TENDCF_DIR override BEFORE importing
    # schemas or plugin code, and pin strictly to the verified in-tree checkout!
    if args.strict_release:
        if os.environ.get("TENDCF_DIR"):
            print(
                "tendcf: REFUSED: --strict-release forbids ambient $TENDCF_DIR override "
                "(release evaluation must use only the verified in-tree tendcf checkout)",
                file=sys.stderr,
            )
            return 1
        tendcf_root = in_tree_tendcf_for_file(Path(__file__))
        if tendcf_root is None or not (tendcf_root / "schema").is_dir():
            print(
                "tendcf: REFUSED: --strict-release requires a verified in-tree tendcf checkout with schema/",
                file=sys.stderr,
            )
            return 1
    else:
        try:
            tendcf_root = _resolve_dev_plugin_root(_tendcf_dir(None))
        except PluginError as exc:
            print(f"tendcf: ERROR: {exc}", file=sys.stderr)
            return 2

    has_step6d_flags = any(
        [
            getattr(args, "base_trust_root", None) is not None,
            bool(getattr(args, "base_trust_root_absent", False)),
            getattr(args, "ceremony_marker", None) is not None,
            getattr(args, "site_repo", None) is not None,
            getattr(args, "head_commit", None) is not None,
            getattr(args, "ai_attestation", None) is not None,
            getattr(args, "expected_run_id", None) is not None,
            getattr(args, "ai_attestation_max_age", None) is not None,
            getattr(args, "ai_endpoint", None) is not None,
            getattr(args, "ai_model", None) is not None,
            getattr(args, "ai_token_file", None) is not None,
            getattr(args, "ai_timeout", None) is not None,
            getattr(args, "allowed_reviewer_families", None) is not None,
        ]
    )
    has_site_binding_flags = any(
        [
            getattr(args, "site_lock", None) is not None,
            getattr(args, "recipe_entrypoints", None) is not None,
            getattr(args, "input_name", None) is not None,
        ]
    )
    need_verdict = bool(
        args.require_verdict
        or args.strict_release
        or args.verdicts is not None
        or has_step6d_flags
        or has_site_binding_flags
    )
    if need_verdict:
        if args.verdicts is None:
            print(
                "tendcf: REFUSED: --require-verdict, --strict-release, Step 6d attestation/AI "
                "verification flags, and site-pin binding flags (--site-lock, --recipe-entrypoints, "
                "--input-name) require --verdicts FILE (decision D-b; refusing to silently ignore "
                "signed/strict/site-pin verification flags)",
                file=sys.stderr,
            )
            return 1
        raw_file = Path(args.file).expanduser()
        if ".." in raw_file.parts:
            print("tendcf: REFUSED: Nix recipe path must not contain '..' traversal segments", file=sys.stderr)
            return 1
        target_dir = Path(args.recipe_dir).expanduser() if args.recipe_dir is not None else raw_file.parent
        if ".." in target_dir.parts:
            print("tendcf: REFUSED: --recipe-dir must not contain '..' traversal segments", file=sys.stderr)
            return 1
        try:
            st_dir = os.lstat(target_dir)
            if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
                raise ImportVerdictError(f"recipe directory must be a real non-symlink directory: {target_dir}")
            resolved_dir = target_dir.resolve(strict=True)
            resolved_file = raw_file.resolve(strict=True)
            if not resolved_file.is_relative_to(resolved_dir) or resolved_file == resolved_dir:
                raise ImportVerdictError(
                    f"Nix recipe {raw_file} resolves outside allowed directory {resolved_dir}"
                )
            entry_rel = resolved_file.relative_to(resolved_dir).as_posix()

            # Resolve protected-base / policy trust root FIRST so `--base-trust-root` vs `--site` diagnostics are never masked (H1)!
            schemas = Schemas(tendcf_root / "schema") if (tendcf_root / "schema").is_dir() else None
            trust_root = resolve_release_or_policy_trust_root(args, schemas=schemas)
            effective_without_ai = resolve_effective_without_ai(
                site_policy=trust_root.without_ai, cli_override=args.without_ai
            )

            # H1/H2/H6/M2/M3: Candidate lock & entrypoint binding via canonical `load_site_lock`
            # (bounded, O_NOFOLLOW, RFC 8785, full pin schema validation). Strict release ALWAYS
            # requires an authoritative candidate site.lock AND auto-resolves sibling `recipe-entrypoints.json`!
            site_arg = getattr(args, "site", None)
            site_lock_arg = getattr(args, "site_lock", None)
            ep_file_arg = getattr(args, "recipe_entrypoints", None)
            input_name_arg = getattr(args, "input_name", None)
            if input_name_arg is not None:
                if (
                    not isinstance(input_name_arg, str)
                    or not re.match(r"^[a-z][a-z0-9_-]{0,63}\Z", input_name_arg)
                    or input_name_arg == "tendcf"
                ):
                    raise ImportVerdictError(
                        f"invalid --input-name {input_name_arg!r} (must be a non-empty foreign input identifier "
                        "matching ^[a-z][a-z0-9_-]{0,63}$ and not 'tendcf', M3)"
                    )
            ep_map: dict[str, str] = {}
            foreign_lock_trees: dict[str, str] | None = None

            lock_file: Path | None = (
                Path(site_lock_arg).expanduser()
                if site_lock_arg is not None
                else (Path(site_arg).expanduser() / "site.lock" if site_arg else None)
            )
            ep_file: Path | None = (
                Path(ep_file_arg).expanduser()
                if ep_file_arg is not None
                else (
                    lock_file.parent / "recipe-entrypoints.json"
                    if lock_file is not None
                    else (Path(site_arg).expanduser() / "recipe-entrypoints.json" if site_arg else None)
                )
            )

            if bool(args.strict_release) and lock_file is None:
                raise ImportVerdictError(
                    "strict-release eval-nix requires --site-lock FILE to prove the evaluated recipe tree "
                    "and entrypoint are pinned by the candidate site (H1)"
                )
            if (input_name_arg is not None or ep_file_arg is not None) and lock_file is None:
                raise ImportVerdictError(
                    "--input-name and --recipe-entrypoints require --site-lock FILE (or --site containing site.lock)"
                )

            def _reject_ep_const(token: str) -> Any:
                raise ImportVerdictError(f"recipe-entrypoints.json contains forbidden JSON constant {token!r}")

            def _parse_ep_bytes(ep_bytes: bytes) -> None:
                raw_ep = json.loads(ep_bytes.decode("utf-8"), parse_constant=_reject_ep_const)
                if not isinstance(raw_ep, dict):
                    raise ImportVerdictError("recipe-entrypoints.json must be a JSON object")
                for ek, ev in raw_ep.items():
                    if not isinstance(ek, str) or not ek or not isinstance(ev, str) or not ev:
                        raise ImportVerdictError(f"invalid recipe-entrypoints.json entry ({ek!r}: {ev!r})")
                    if (
                        len(ev) > 512
                        or ev.startswith("/")
                        or "\\" in ev
                        or "\x00" in ev
                        or "\n" in ev
                        or "\r" in ev
                        or any(p in ("", ".", "..") for p in ev.split("/"))
                        or posixpath.normpath(ev) != ev
                    ):
                        raise ImportVerdictError(f"unsafe entrypoint path in recipe-entrypoints.json: {ev!r}")
                    ep_map[ek] = ev

            # M3 + M4 (R13/R14): Open candidate directory ONCE for unambiguous sibling spellings
            # (never lexically cancelling `..` across symlinks); for any other spelling, anchor the
            # requested parent while `cand_dir_fd` is still open and compare `(st_dev, st_ino)`
            # directory identity so parent traversals read the requested map and same-directory
            # aliases reuse `cand_dir_fd` (refusing mid-open directory swaps)!
            def _raw_parent_components(dir_path: Path) -> tuple[str, ...]:
                raw_parts = dir_path.parts if dir_path.is_absolute() else Path(os.getcwd()).parts + dir_path.parts
                return tuple(part for part in raw_parts if part != ".")

            def _load_ep_from_dir_fd(
                dir_fd: int,
                dir_resolved: Path,
                names: set[str],
                leaf_name: str,
                *,
                required: bool,
            ) -> None:
                if leaf_name in names:
                    ep_bytes = read_regular_file_from_dir_fd(
                        dir_fd,
                        leaf_name,
                        display_path=dir_resolved / leaf_name,
                        label="recipe-entrypoints.json",
                        max_bytes=256 * 1024,
                    )
                    _parse_ep_bytes(ep_bytes)
                    return
                case_alias = next((n for n in sorted(names) if n.lower() == leaf_name.lower()), None)
                if case_alias is not None:
                    raise ImportVerdictError(
                        f"recipe-entrypoints file under {dir_resolved} has wrong casing: "
                        f"found {case_alias!r}, expected exact {leaf_name!r} (M4)"
                    )
                if required:
                    raise ImportVerdictError(f"recipe-entrypoints.json not found at {dir_resolved / leaf_name}")

            if lock_file is not None:
                lock_parent_parts = _raw_parent_components(lock_file.parent)
                ep_parent_parts = (
                    _raw_parent_components(ep_file.parent)
                    if (ep_file_arg is not None and ep_file is not None)
                    else lock_parent_parts
                )
                unambiguous_sibling = ep_file_arg is None or ep_parent_parts == lock_parent_parts
                cand_dir_fd, cand_dir_resolved = open_trusted_dir_fd(
                    lock_file.parent, label="candidate site directory"
                )
                try:
                    cand_names = set(
                        list_dir_fd_names(
                            cand_dir_fd, label="candidate site directory", display_dir=cand_dir_resolved
                        )
                    )
                    if lock_file.name in cand_names:
                        validated_lock = load_site_lock(
                            lock_file,
                            schemas=schemas,
                            site_root=cand_dir_resolved,
                            site_root_fd=cand_dir_fd,
                            enforce_exact_name=(site_lock_arg is None),
                        )
                        foreign_lock_trees = {
                            k: inp.tree for k, inp in validated_lock.inputs.items() if k != "tendcf"
                        }
                    elif (
                        site_lock_arg is not None
                        or input_name_arg is not None
                        or ep_file_arg is not None
                        or bool(args.strict_release)
                    ):
                        raise ImportVerdictError(f"site.lock not found at {lock_file}")

                    if unambiguous_sibling:
                        ep_leaf = (
                            ep_file.name
                            if (ep_file_arg is not None and ep_file is not None)
                            else "recipe-entrypoints.json"
                        )
                        _load_ep_from_dir_fd(
                            cand_dir_fd,
                            cand_dir_resolved,
                            cand_names,
                            ep_leaf,
                            required=(ep_file_arg is not None),
                        )
                    else:
                        assert ep_file is not None
                        ep_parent_fd, ep_parent_resolved = open_trusted_dir_fd(
                            ep_file.parent, label="recipe-entrypoints.json parent"
                        )
                        try:
                            cand_stat = os.fstat(cand_dir_fd)
                            ep_parent_stat = os.fstat(ep_parent_fd)
                            if os.path.samestat(cand_stat, ep_parent_stat):
                                _load_ep_from_dir_fd(
                                    cand_dir_fd,
                                    cand_dir_resolved,
                                    cand_names,
                                    ep_file.name,
                                    required=True,
                                )
                            else:
                                if ep_parent_resolved == cand_dir_resolved:
                                    raise ImportVerdictError(
                                        f"candidate directory {cand_dir_resolved} and recipe-entrypoints parent "
                                        f"{ep_file.parent} resolved to the same path with different directory "
                                        "identities (directory moved or replaced during open, M4)"
                                    )
                                # R15 M2: Recheck `lock_file.parent` against its pinned descriptor WHENEVER
                                # differing identities would accept an external map (catches movable symlinks
                                # swapped between opens through differently named aliases too)!
                                try:
                                    cur_lock_stat = os.stat(lock_file.parent)
                                except OSError as exc:
                                    raise ImportVerdictError(
                                        f"candidate directory {lock_file.parent} became unavailable during open: "
                                        f"{exc} (M4/R15 M2)"
                                    ) from exc
                                if not os.path.samestat(cur_lock_stat, cand_stat):
                                    raise ImportVerdictError(
                                        f"candidate directory {lock_file.parent} changed identity while opening "
                                        f"external recipe-entrypoints parent {ep_file.parent} (M4/R15 M2)"
                                    )
                                ep_names = set(
                                    list_dir_fd_names(
                                        ep_parent_fd,
                                        label="recipe-entrypoints.json parent",
                                        display_dir=ep_parent_resolved,
                                    )
                                )
                                _load_ep_from_dir_fd(
                                    ep_parent_fd,
                                    ep_parent_resolved,
                                    ep_names,
                                    ep_file.name,
                                    required=True,
                                )
                        finally:
                            os.close(ep_parent_fd)
                finally:
                    os.close(cand_dir_fd)

            if foreign_lock_trees is not None and ep_map:
                unknown = sorted(set(ep_map.keys()) - set(foreign_lock_trees.keys()))
                if unknown:
                    raise ImportVerdictError(
                        f"recipe-entrypoints.json declares unknown foreign input name(s) not in site.lock: {unknown}"
                    )

            enforce_lock_binding = bool(
                foreign_lock_trees is not None
                and (
                    bool(args.strict_release)
                    or site_lock_arg is not None
                    or input_name_arg is not None
                    or ep_file_arg is not None
                )
            )

            if input_name_arg is not None:
                assert foreign_lock_trees is not None
                if input_name_arg not in foreign_lock_trees:
                    raise ImportVerdictError(
                        f"unknown foreign input {input_name_arg!r} not declared in site.lock (H6)"
                    )
                expected_ep = ep_map.get(input_name_arg)
                if expected_ep is not None and entry_rel != expected_ep:
                    raise ImportVerdictError(
                        f"recipe entrypoint {entry_rel!r} does not match committed recipe-entrypoints.json "
                        f"for input {input_name_arg!r} ({expected_ep!r})"
                    )
                if expected_ep is None and not entry_rel.lower().endswith(".nix"):
                    raise ImportVerdictError(
                        f"non-.nix recipe entrypoint {entry_rel!r} for input {input_name_arg!r} must be "
                        "registered in committed recipe-entrypoints.json"
                    )

            def _resolve_lock_expected_entry(tree: str) -> str | None:
                assert foreign_lock_trees is not None
                if input_name_arg is not None:
                    locked_tree = foreign_lock_trees[input_name_arg]
                    if tree != locked_tree:
                        raise ImportVerdictError(
                            f"verified recipe tree {tree} does not match locked tree "
                            f"{locked_tree} for input {input_name_arg!r} in site.lock (H6)"
                        )
                    return ep_map.get(input_name_arg)
                matching_inputs = sorted(k for k, t in foreign_lock_trees.items() if t == tree)
                if not matching_inputs:
                    raise ImportVerdictError(
                        f"verified recipe tree {tree} is not pinned by any foreign input in site.lock (H1/H6)"
                    )
                for m_name in matching_inputs:
                    m_ep = ep_map.get(m_name)
                    if m_ep is not None and entry_rel != m_ep:
                        raise ImportVerdictError(
                            f"recipe entrypoint {entry_rel!r} does not match committed "
                            f"recipe-entrypoints.json for locked input {m_name!r} ({m_ep!r}, H2/H6)"
                        )
                    if m_ep is None and not entry_rel.lower().endswith(".nix"):
                        raise ImportVerdictError(
                            f"non-.nix recipe entrypoint {entry_rel!r} for locked input "
                            f"{m_name!r} must be registered in committed recipe-entrypoints.json (H2/H6)"
                        )
                distinct_eps = {ep_map.get(m_name) for m_name in matching_inputs}
                if len(distinct_eps) > 1:
                    raise ImportVerdictError(
                        f"ambiguous recipe-entrypoints.json mappings for locked inputs {matching_inputs} "
                        f"sharing tree {tree}; pass --input-name (H2)"
                    )
                return next(iter(distinct_eps))

            store = load_import_verdicts(Path(args.verdicts).expanduser(), schemas=schemas)
            allowed_families = resolve_allowed_reviewer_families_arg(args)
            live_ai, ceremony_verifier = build_step6d_verifiers(
                args,
                trust_root=trust_root,
                schemas=schemas,
                entry_relpath_resolver=(
                    (lambda scan: _resolve_lock_expected_entry(scan.tree))
                    if enforce_lock_binding
                    else None
                ),
            )
            nix_plugin = load_plugin("frontend", "nix", tendcf_root=tendcf_root)

            # H8 + H1 + H2 + H6 + E7/E8: Evaluate ONLY the verified private read-only snapshot
            # with pre/post re-verification AFTER proving exact (input, locked_tree, entrypoint) binding!
            with verified_immutable_recipe_snapshot(
                target_dir,
                entry_relpath=entry_rel,
                store=store,
                frontend=args.frontend,
                without_ai=effective_without_ai,
                strict_release=bool(args.strict_release),
                live_ai_reviewer=live_ai,
                ceremony_verifier=ceremony_verifier,
                allowed_reviewer_families=allowed_families,
            ) as (snap_root, snap_entry, verdict_res):
                if enforce_lock_binding:
                    _resolve_lock_expected_entry(verdict_res.tree)
                for warn in verdict_res.warnings:
                    print(f"tendcf: {warn}", file=sys.stderr)
                value = nix_plugin.eval_nix_file(snap_entry, recipe_dir=snap_root)
        except (ImportVerdictError, TrustRootError, LockfileError, PluginError, OSError) as exc:
            print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:
            if type(exc).__name__ == "NixEvalError":
                print(f"tendcf: ERROR: {exc}", file=sys.stderr)
                return 2
            raise
        json.dump(value, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0

    try:
        nix_plugin = load_plugin("frontend", "nix", tendcf_root=tendcf_root)
    except PluginError as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        value = nix_plugin.eval_nix_file(
            args.file,
            recipe_dir=args.recipe_dir,
        )
    except nix_plugin.NixEvalError as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2
    json.dump(value, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    """Run a site-named importer plugin (in-tree, contrib, or pinned out-of-tree)."""
    for flag, val in (
        ("--importer", args.importer),
        ("--source", args.source),
        ("--output-dir", args.output_dir),
        ("--site-dir", args.site_dir),
        ("--plugins-config", args.plugins_config),
        ("--plugin-env", args.plugin_env),
        ("--tendcf", args.tendcf),
    ):
        if val is not None and not str(val).strip():
            print(f"tendcf: ERROR: {flag} must not be empty", file=sys.stderr)
            return 2

    if args.check_releasable:
        if args.tendcf is not None:
            print(
                "tendcf: REFUSED: --check-releasable forbids --tendcf override",
                file=sys.stderr,
            )
            return 1
        if "TENDCF_DIR" in os.environ:
            print(
                "tendcf: REFUSED: --check-releasable forbids TENDCF_DIR environment override",
                file=sys.stderr,
            )
            return 1
        tendcf = _in_tree_tendcf()
        if tendcf is None:
            print(
                "tendcf: REFUSED: --check-releasable requires running from a verified in-tree tendcf checkout",
                file=sys.stderr,
            )
            return 1
        plugin_root = tendcf
    else:
        tendcf = _tendcf_dir(args.tendcf)
        plugin_root = _resolve_dev_plugin_root(tendcf)

    # Importers follow the exact same activation rule as frontends (D46 §4 step 4):
    # an importer runs ONLY if site-private plugins.toml explicitly names and pins it.
    # Note: `external_import.without_ai` governs external Nix/Guile recipe imports (§4 item 5,
    # Step 6), distinct from one-shot tool-migration importer plugins (§3).
    try:
        site_root: Path | None = None
        site_slug: str | None = None
        if args.plugins_config is not None:
            cfg_path = Path(args.plugins_config).expanduser()
            if args.check_releasable:
                print(
                    "tendcf: REFUSED: --check-releasable forbids --plugins-config override; "
                    "use --site-dir or --site-name/--workspace so plugins.toml comes from site-private",
                    file=sys.stderr,
                )
                return 1
            site_root = Path(args.site_dir).expanduser() if args.site_dir else cfg_path.parent
            site_slug = site_root.name
        elif args.site_dir is not None:
            site_root = Path(args.site_dir).expanduser().resolve(strict=True)
            cfg_path = site_root / "plugins.toml"
            site_slug = site_root.name
        elif args.site_name is not None or args.ops_root is not None or args.workspace or "TENDCF_SITE" in os.environ:
            ws = resolve_workspace(ops_root=args.ops_root, site_name=args.site_name)
            site_root = ws.private_dir
            cfg_path = ws.private_dir / "plugins.toml"
            site_slug = ws.site_slug
        else:
            print(
                "tendcf: REFUSED: importer execution requires site-private plugins.toml "
                "(--plugins-config, --site-dir, or --site-name/--workspace)",
                file=sys.stderr,
            )
            return 1
        plugins_cfg = load_site_plugins_config(cfg_path, allow_missing=False)
        resolved_plugin_env: Path | None = None
        if args.plugin_env is not None:
            resolved_plugin_env = Path(args.plugin_env).expanduser()
        elif site_slug is not None:
            resolved_plugin_env = default_plugin_env_dir(
                state_dir(), site_slug, plugins_cfg.plugin_set_digest(site_root=site_root)
            )
    except (PluginManifestError, WorkspaceError, OSError) as exc:
        print(f"tendcf: ERROR: {exc}", file=sys.stderr)
        return 2

    try:
        importer_obj = load_configured_plugin(
            "importer",
            args.importer,
            config=plugins_cfg,
            plugin_env=resolved_plugin_env,
            tendcf_root=plugin_root,
            site_root=site_root,
            check_releasable=args.check_releasable,
        )
        src_path = Path(args.source).expanduser()
        out_dir = Path(args.output_dir).expanduser()
        pin_rec = plugins_cfg.get_plugin("importer", args.importer)
        if pin_rec is not None and pin_rec.source == "out-of-tree" and resolved_plugin_env is not None:
            snap = get_active_plugin_snapshot(resolved_plugin_env.resolve(strict=True), "importer", args.importer)
            if snap is None:
                raise PluginError(
                    f"internal error: verified runtime snapshot missing for importer plugin {args.importer!r}"
                )
            with plugin_env_import_context(
                snap.snapshot_dir,
                tendcf_root=plugin_root,
                allowed_snapshot_pkgs=snap.allowed_top_pkgs,
                snapshot=snap,
            ):
                if hasattr(importer_obj, "import_site"):
                    result = importer_obj.import_site(src_path, out_dir)
                elif callable(importer_obj):
                    result = importer_obj(src_path, out_dir)
                else:
                    raise PluginError(
                        f"importer plugin {args.importer!r} is neither callable nor exposes import_site(source, output_dir)"
                    )
        else:
            if hasattr(importer_obj, "import_site"):
                result = importer_obj.import_site(src_path, out_dir)
            elif callable(importer_obj):
                result = importer_obj(src_path, out_dir)
            else:
                raise PluginError(
                    f"importer plugin {args.importer!r} is neither callable nor exposes import_site(source, output_dir)"
                )
    except (PluginError, PluginEnvError, PluginManifestError, OSError) as exc:
        print(f"tendcf: REFUSED: {exc}", file=sys.stderr)
        return 1

    if args.json:
        json.dump(
            {
                "importer": args.importer,
                "source": str(Path(args.source).expanduser()),
                "output_dir": str(Path(args.output_dir).expanduser()),
                "result": result,
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
            default=str,
        )
        sys.stdout.write("\n")
    else:
        print(f"imported via {args.importer!r} -> {args.output_dir}")
    return 0


def build_parser(*, opaque: bool = False) -> argparse.ArgumentParser:
    # `opaque` (Job A invocations only): argument errors print a fixed code, never the offending argument (L6).
    parser_class = OpaqueArgumentParser if opaque else argparse.ArgumentParser
    parser = parser_class(prog="tendcf", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"tendcf {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    c = sub.add_parser("compile", help="render what one host would receive")
    c.add_argument("--host", required=True, help="host name as used in the Site Model (hosts:, roles)")
    c.add_argument("--host-key", required=True, help="device public key, ed25519:<64 hex>")
    c.add_argument("--platform", required=True, choices=["macos", "linux"], help="no default; android is not offered until Termux is decided")
    c.add_argument(
        "--supervisor",
        required=True,
        choices=list(SUPERVISORS),
        help="what runs the host's units; no default. Written into device-trust.entries.supervisor",
    )
    c.add_argument(
        "--device-trust",
        required=True,
        help="JSON/YAML file holding the goal file's device-trust domain; its supervisor entry, if any, must match --supervisor",
    )
    c.add_argument(
        "--site",
        help="explicit directory holding services.yml, roles.yml, launchd-writers.yml (mutually exclusive with --site-name/--ops-root/--workspace)",
    )
    c.add_argument(
        "--ops-root",
        dest="ops_root",
        help="ops workspace root holding tendcf-{private,public}-<site> (default $TENDCF_OPS_ROOT or ~/tendcf-ops)",
    )
    c.add_argument(
        "--site-name",
        dest="site_name",
        help="site slug inside the ops workspace (precedence: --site-name > $TENDCF_SITE > XDG active-site)",
    )
    c.add_argument(
        "--workspace",
        action="store_true",
        help="resolve site from the ops workspace via $TENDCF_SITE or XDG active-site (fails closed if unset)",
    )
    c.add_argument(
        "--override-input",
        dest="override_input",
        action="append",
        metavar="NS=PATH",
        help="repeatable dev-only local checkout binding; substitutes foreign services.yml declared in site.lock, marks output TAINTED, blocks -o without --allow-tainted, and fails --check-releasable",
    )
    c.add_argument(
        "--site-lock",
        dest="site_lock",
        help="explicit canonical site.lock path (default: <site-private>/site.lock if present; must reside in site-private under --check-releasable)",
    )
    c.add_argument(
        "--input-cache",
        dest="input_cache",
        help="offline content-addressed foreign input cache directory (default: $XDG_CACHE_HOME/tendcf/inputs)",
    )
    c.add_argument(
        "--allow-tainted",
        dest="allow_tainted",
        action="store_true",
        help="explicitly allow writing -o/--output when --override-input is active (dev-only preview; never releasable)",
    )
    c.add_argument(
        "--check-releasable",
        dest="check_releasable",
        action="store_true",
        help="refuse with exit 1 if any dev-only --override-input, --tendcf, or $TENDCF_DIR override is active",
    )
    c.add_argument("--services")
    c.add_argument("--roles")
    c.add_argument("--launchd-writers", dest="launchd_writers")
    c.add_argument("--user-scope", dest="user_scope", help="explicit optional Schema v11 user-scope.yml path")
    c.add_argument(
        "--user-home",
        dest="user_home",
        action="append",
        metavar="[SLOT=]OWNER:GROUP:/ABS/HOME",
        help="repeatable host user inventory entry resolving user-scope home_path/user entries without $HOME or ~",
    )
    c.add_argument(
        "--emit-artifacts",
        dest="emit_artifacts",
        metavar="DIR",
        help="write packaged Schema v11 targets/blobs/* and targets/trees/*.tar into DIR alongside compiled goal file",
    )
    c.add_argument("--tendcf", help="tendcf checkout (schemas + projector); default $TENDCF_DIR, else the enclosing tendcf checkout (forbidden with --check-releasable)")
    c.add_argument("--frontend", default="yaml", help="frontend plugin name (default: 'yaml'; out-of-tree frontends must be pinned in site-private plugins.toml)")
    c.add_argument("--plugins-config", dest="plugins_config", help="explicit site-private plugins.toml (default: <site-private>/plugins.toml if present)")
    c.add_argument("--plugin-env", dest="plugin_env", help="isolated plugin environment directory for pinned out-of-tree plugins")
    c.add_argument("--project", action="store_true", help="print the projector's host_specific.json instead of the goal file")
    c.add_argument("-o", "--output")
    c.set_defaults(func=cmd_compile)

    w = sub.add_parser("workspace", help="resolve or list the multi-site local ops workspace (~/tendcf-ops)")
    w.add_argument(
        "--ops-root",
        dest="ops_root",
        help="ops workspace root (default $TENDCF_OPS_ROOT or ~/tendcf-ops)",
    )
    w.add_argument(
        "--site-name",
        dest="site_name",
        help="site slug (precedence: --site-name > $TENDCF_SITE > XDG active-site)",
    )
    w.add_argument(
        "--config",
        help="override active-site file path (default $XDG_CONFIG_HOME/tendcf/active-site or ~/.config/tendcf/active-site)",
    )
    w.add_argument(
        "--override-input",
        dest="override_input",
        action="append",
        metavar="NS=PATH",
        help="repeatable dev-only local checkout binding; marks workspace tainted and release_blocked=true",
    )
    w.add_argument(
        "--list",
        action="store_true",
        help="list discovered tendcf-{private,public}-<site> repos in ops root without selecting one",
    )
    w.add_argument(
        "--check-releasable",
        dest="check_releasable",
        action="store_true",
        help="exit 1 if any dev-only --override-input or $TENDCF_DIR override is active",
    )
    w.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    w.set_defaults(func=cmd_workspace)

    e = sub.add_parser("eval-nix", help="evaluate a Nix expression to Site Model JSON (restricted mode)")
    e.add_argument("file", help="Nix expression file to evaluate")
    e.add_argument(
        "--recipe-dir",
        dest="recipe_dir",
        help="allowed recipe directory passed to nix-instantiate -I (default: parent directory of FILE)",
    )
    e.add_argument(
        "--frontend",
        default="nix",
        help="executable recipe frontend (only 'nix' allowed; 'guile'/'guix' refused fail-closed)",
    )
    e.add_argument(
        "--verdicts",
        help="canonical import-verdicts.json store enforcing D-b digest-bound recipe verdict before evaluation",
    )
    e.add_argument(
        "--require-verdict",
        dest="require_verdict",
        action="store_true",
        help="require a verified D-b verdict bound to the complete -I recipe tree before launching nix-instantiate",
    )
    e.add_argument(
        "--strict-release",
        dest="strict_release",
        action="store_true",
        help="enforce Job B' strict verdict mode (pins in-tree checkout, refuses $TENDCF_DIR, refuses advisory stored AI verdicts)",
    )
    e.add_argument("--trust-root", dest="trust_root", help="site-trust-root.json supplying external_import.without_ai floor")
    e.add_argument("--site", help="site-private directory holding optional site-trust-root.json (non-strict mode)")
    e.add_argument(
        "--site-lock",
        dest="site_lock",
        help="candidate site.lock binding locked foreign tree hashes (usable alongside --base-trust-root in --strict-release)",
    )
    e.add_argument(
        "--recipe-entrypoints",
        dest="recipe_entrypoints",
        help="committed recipe-entrypoints.json mapping foreign input names to explicit entrypoints (usable alongside --base-trust-root)",
    )
    e.add_argument(
        "--input-name",
        dest="input_name",
        help="foreign input name in site.lock whose locked tree and committed recipe-entrypoints.json mapping must match FILE",
    )
    e.add_argument(
        "--default-trust-root",
        dest="default_trust_root",
        action="store_true",
        help="explicitly use built-in default trust root when no site or workspace is configured",
    )
    e.add_argument(
        "--without-ai",
        dest="without_ai",
        choices=list(WITHOUT_AI_VALUES),
        default=None,
        help="optional tightening override for external_import.without_ai (cannot weaken site policy)",
    )
    e.add_argument(
        "--human-ack",
        dest="human_ack",
        action="store_true",
        default=False,
        help=argparse.SUPPRESS,
    )
    add_step6d_verifier_args(e)
    e.set_defaults(func=cmd_eval_nix)

    imp = sub.add_parser("import", help="run a site-pinned importer plugin (in-tree, contrib, or out-of-tree)")
    imp.add_argument("--importer", required=True, help="importer plugin name (must be named in site-private plugins.toml)")
    imp.add_argument("--source", required=True, help="source configuration path to import")
    imp.add_argument("--output-dir", dest="output_dir", required=True, help="output directory for generated Site Model files")
    imp.add_argument("--site-dir", dest="site_dir", help="explicit site-private directory holding plugins.toml")
    imp.add_argument("--plugins-config", dest="plugins_config", help="explicit site-private plugins.toml path")
    imp.add_argument("--ops-root", dest="ops_root", help="ops workspace root")
    imp.add_argument("--site-name", dest="site_name", help="site slug in ops workspace")
    imp.add_argument("--workspace", action="store_true", help="resolve site-private from ops workspace")
    imp.add_argument("--plugin-env", dest="plugin_env", help="isolated plugin environment directory")
    imp.add_argument("--tendcf", help="tendcf checkout path (forbidden with --check-releasable)")
    imp.add_argument("--check-releasable", dest="check_releasable", action="store_true", help="enforce release-mode isolation checks")
    imp.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    imp.set_defaults(func=cmd_import)

    register_lock_subparser(sub)
    register_recipe_subparser(sub)
    register_attest_subparser(sub)
    register_darwin_target_subparser(sub)
    register_plugin_subparser(sub)
    register_release_subparser(sub)
    register_release_job_a_subparser(sub)
    return parser


def _is_job_a_invocation(argv: list[str]) -> bool:
    # Anywhere in argv, not only first: a misplaced unknown option BEFORE the command (`--<private> release-job-a`)
    # is otherwise reported by the ordinary root parser, which echoes it. A stray `release` value for another
    # command merely makes that command's usage errors opaque too, which is harmless.
    return "release-job-a" in argv or "release" in argv


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    args = build_parser(opaque=_is_job_a_invocation(raw)).parse_args(raw)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
