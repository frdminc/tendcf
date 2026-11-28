"""Plugin import table, verified realpath loader, and pinned out-of-tree loader (D46 Step 4 + #47).

Implements `docs/architecture/plugin-layout.md` §3–§4 (decision D-a + 2026-11-28 #47 rulings):

1. Every built-in in-tree plugin (frontends, supervisor renderers, importers) lives in
   `STATIC_PLUGIN_TABLE` — NEVER discovered through `importlib.metadata.entry_points()`.
   Supervisor renderers remain in-tree only; there is no public `tendcf.supervisors` group.
2. Before executing any in-tree (`plugins/`) or `contrib/` plugin module, `resolve_plugin_path()`
   / `resolve_contrib_plugin_path()` walks every path component refusing any symlink (`os.lstat`)
   or traversal segment, and `exec_verified_source_module()` opens the leaf with
   `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verifies `S_ISREG(fstat)`, and compiles/execs source
   bytes directly from the fd (bypassing `__pycache__/*.pyc` and leaf symlink TOCTOU).
3. Out-of-tree plugins (`tendcf.frontends` and `tendcf.importers`, unlocked by #47) load ONLY
   when explicitly pinned in site-private `plugins.toml` (`source = "out-of-tree"`), unexpired,
   not revoked (primary OR signing subkey) and still reachable from current trust anchors (M3),
   anchored byte-for-byte against SHA-256-verified pinned wheels with zero `__pycache__`/`.pyc`
   (H1), and imported with `dont_write_bytecode=True` + private `pycache_prefix` + full
   post-import verification of newly loaded modules (H1.3, L6).
"""

from __future__ import annotations

import atexit
import contextlib
import errno
import hashlib
import importlib
import importlib.machinery
import os
import shutil
import stat
import sys
import sysconfig
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import MappingProxyType, ModuleType
from typing import Any


class PluginError(Exception):
    """A plugin lookup, containment check, trust/pin check, or module load failed closed."""


@dataclass(frozen=True)
class PluginSpec:
    """One static in-tree plugin entry."""

    kind: str  # "frontend" | "supervisor" | "importer"
    name: str
    relpath: str  # POSIX relative path strictly under `plugins/`
    module_prefix: str
    description: str


VALID_PLUGIN_KINDS: frozenset[str] = frozenset({"frontend", "supervisor", "importer"})

# Authoritative static in-tree import table (never Python entry points).
STATIC_PLUGIN_TABLE: Mapping[str, Mapping[str, PluginSpec]] = MappingProxyType(
    {
        "frontend": MappingProxyType(
            {
                "yaml": PluginSpec(
                    kind="frontend",
                    name="yaml",
                    relpath="plugins/frontends/yaml/loader.py",
                    module_prefix="tendcf_plugin_frontend_yaml",
                    description="Built-in YAML/JSON Site Model frontend",
                ),
                "nix": PluginSpec(
                    kind="frontend",
                    name="nix",
                    relpath="plugins/frontends/nix/eval.py",
                    module_prefix="tendcf_plugin_frontend_nix",
                    description="Restricted Nix expression frontend (nix2cf)",
                ),
            }
        ),
        "supervisor": MappingProxyType(
            {
                "launchd": PluginSpec(
                    kind="supervisor",
                    name="launchd",
                    relpath="plugins/supervisors/launchd/renderer.py",
                    module_prefix="tendcf_plugin_supervisor_launchd",
                    description="macOS launchd unit renderer",
                ),
                "systemd": PluginSpec(
                    kind="supervisor",
                    name="systemd",
                    relpath="plugins/supervisors/systemd/renderer.py",
                    module_prefix="tendcf_plugin_supervisor_systemd",
                    description="Linux systemd unit renderer (stub until linux-targets step 6)",
                ),
                "runit": PluginSpec(
                    kind="supervisor",
                    name="runit",
                    relpath="plugins/supervisors/runit/renderer.py",
                    module_prefix="tendcf_plugin_supervisor_runit",
                    description="runit unit renderer (stub until linux-targets step 6)",
                ),
            }
        ),
        "importer": MappingProxyType({}),
    }
)

# Built-in plugin names reserved against impersonation by out-of-tree or contrib plugins.
RESERVED_PLUGIN_NAMES: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "frontend": frozenset({"yaml", "nix", "nix2cf", "guix"}),
        "supervisor": frozenset({"launchd", "systemd", "runit", "nixos"}),
        "importer": frozenset({"ansible", "salt"}),
    }
)

# Cache loaded modules keyed by (kind, name, canonical_realpath_str) so tests
# passing distinct synthetic roots never receive another tree's cached module.
_LOADED_MODULES: dict[tuple[str, str, str], ModuleType] = {}

# Track loaded out-of-tree plugin environments keyed by canonical resolved_env str:
# resolved_env -> (plugin_set_digest, set_of_loaded_module_names).
# Enables full sys.modules eviction whenever an isolated env is restaged in-process!
_LOADED_OOT_ENVS: dict[str, tuple[str, set[str]]] = {}

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _is_real_dir(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def _is_real_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def in_tree_tendcf_for_file(file_path: str | Path) -> Path | None:
    """Return the enclosing tendcf checkout root if `file_path` sits in `<root>/compiler/tendcf/<file>`.

    Accepts the root only when `tendcf/` and `compiler/` are real non-symlink
    directories with `compiler/pyproject.toml`, and `<root>` beside them holds
    real non-symlink `schema/goal-file.schema.json`, `tools/projector.py`, and
    `plugins/`. Any installed site-packages / pip --target layout returns `None`.
    """
    here = Path(file_path).resolve()
    if len(here.parents) < 3:
        return None
    pkg_dir, compiler_dir, root = here.parents[0], here.parents[1], here.parents[2]
    ok = (
        pkg_dir.name == "tendcf"
        and _is_real_dir(pkg_dir)
        and compiler_dir.name == "compiler"
        and _is_real_dir(compiler_dir)
        and _is_real_file(compiler_dir / "pyproject.toml")
        and _is_real_dir(root / "schema")
        and _is_real_file(root / "schema" / "goal-file.schema.json")
        and _is_real_dir(root / "tools")
        and _is_real_file(root / "tools" / "projector.py")
        and _is_real_dir(root / "plugins")
    )
    return root if ok else None


def in_tree_tendcf_root() -> Path | None:
    """Return the enclosing tendcf checkout root for this module."""
    return in_tree_tendcf_for_file(__file__)


def list_plugins(kind: str | None = None) -> tuple[PluginSpec, ...]:
    """List static in-tree plugin specs (all kinds, or one validated kind)."""
    if kind is None:
        out: list[PluginSpec] = []
        for k in sorted(STATIC_PLUGIN_TABLE):
            out.extend(STATIC_PLUGIN_TABLE[k].values())
        return tuple(out)
    if kind not in VALID_PLUGIN_KINDS:
        raise PluginError(f"unknown plugin kind {kind!r} (expected one of {sorted(VALID_PLUGIN_KINDS)})")
    return tuple(STATIC_PLUGIN_TABLE[kind].values())


def get_plugin_spec(kind: str, name: str) -> PluginSpec:
    """Look up a plugin strictly in `STATIC_PLUGIN_TABLE`; never consult entry points."""
    if kind not in VALID_PLUGIN_KINDS:
        raise PluginError(f"unknown plugin kind {kind!r} (expected one of {sorted(VALID_PLUGIN_KINDS)})")
    if not isinstance(name, str) or not name:
        raise PluginError(f"plugin name for kind {kind!r} must be a non-empty string")
    table = STATIC_PLUGIN_TABLE[kind]
    if name not in table:
        known = sorted(table)
        raise PluginError(f"unknown in-tree {kind} plugin {name!r} (available: {known})")
    return table[name]


def _verify_subdir_containment_path(resolved_root: Path, top_dir: str, relpath: str) -> Path:
    """Walk `relpath` strictly under `<resolved_root>/<top_dir>/`, refusing symlinks and escapes."""
    if not relpath or relpath.startswith("/") or "\x00" in relpath:
        raise PluginError(f"invalid {top_dir} plugin relative path: {relpath!r}")
    parts = relpath.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise PluginError(f"unsafe traversal component in {top_dir} plugin path: {relpath!r}")
    if parts[0] != top_dir or len(parts) < 2 or not parts[-1].endswith(".py"):
        raise PluginError(f"{top_dir} plugin path must be a .py file under '{top_dir}/': {relpath!r}")

    base_dir = resolved_root / top_dir
    try:
        st_base = os.lstat(base_dir)
    except OSError as exc:
        raise PluginError(f"{top_dir} directory missing under {resolved_root}: {exc}") from exc
    if stat.S_ISLNK(st_base.st_mode) or not stat.S_ISDIR(st_base.st_mode):
        raise PluginError(f"{top_dir} directory must be a real non-symlink directory: {base_dir}")

    try:
        resolved_base = base_dir.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PluginError(f"cannot resolve {top_dir} directory {base_dir}: {exc}") from exc
    if resolved_base.parent != resolved_root or resolved_base.name != top_dir:
        raise PluginError(
            f"{top_dir} directory {base_dir} resolves outside verified tendcf root {resolved_root}: {resolved_base}"
        )

    cur = resolved_base
    for idx, part in enumerate(parts[1:]):
        is_leaf = idx == len(parts[1:]) - 1
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError as exc:
            raise PluginError(f"{top_dir} plugin path missing ({relpath}): {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise PluginError(
                f"{top_dir} plugin path component is a symlink (refused; must be real in-tree file): {cur}"
            )
        if is_leaf:
            if not stat.S_ISREG(st.st_mode):
                raise PluginError(f"{top_dir} plugin is not a regular file: {cur}")
        else:
            if not stat.S_ISDIR(st.st_mode):
                raise PluginError(f"{top_dir} plugin directory component is not a directory: {cur}")

    try:
        resolved_file = cur.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PluginError(f"cannot resolve {top_dir} plugin {cur}: {exc}") from exc

    if not resolved_file.is_relative_to(resolved_base) or resolved_file == resolved_base:
        raise PluginError(
            f"{top_dir} plugin {cur} resolves outside {resolved_base}: {resolved_file}"
        )
    return resolved_file


def _resolve_verified_root(tendcf_root: Path | None, *, label: str) -> Path:
    root = tendcf_root if tendcf_root is not None else in_tree_tendcf_root()
    if root is None:
        raise PluginError(f"cannot locate verified in-tree tendcf checkout to load {label}")
    try:
        st_root = os.lstat(root)
    except OSError as exc:
        raise PluginError(f"cannot inspect tendcf root {root}: {exc}") from exc
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        raise PluginError(f"tendcf root must be a real non-symlink directory: {root}")
    try:
        return root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PluginError(f"cannot resolve tendcf root {root}: {exc}") from exc


def resolve_plugin_path(
    kind: str,
    name: str,
    *,
    tendcf_root: Path | None = None,
) -> tuple[PluginSpec, Path]:
    """Resolve and verify an in-tree plugin's canonical file path BEFORE execution."""
    spec = get_plugin_spec(kind, name)
    resolved_root = _resolve_verified_root(tendcf_root, label=f"{kind} plugin {name!r}")
    resolved_file = _verify_subdir_containment_path(resolved_root, "plugins", spec.relpath)
    return spec, resolved_file


def resolve_contrib_plugin_path(
    kind: str,
    name: str,
    relpath: str,
    *,
    tendcf_root: Path | None = None,
) -> Path:
    """Resolve and verify a site-named in-tree `contrib/` plugin's canonical path BEFORE execution."""
    if kind not in ("frontend", "importer"):
        raise PluginError(
            f"contrib plugin kind {kind!r} is forbidden (supervisor renderers are in-tree plugins/ only)"
        )
    if name in RESERVED_PLUGIN_NAMES.get(kind, frozenset()):
        raise PluginError(f"contrib {kind} plugin name {name!r} is reserved for built-in plugins")
    resolved_root = _resolve_verified_root(tendcf_root, label=f"contrib {kind} plugin {name!r}")
    return _verify_subdir_containment_path(resolved_root, "contrib", relpath)


def exec_verified_source_module(module_name: str, resolved_file: Path) -> ModuleType:
    """Open `resolved_file` with `O_NOFOLLOW`, verify `S_ISREG`, and exec source directly."""
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(resolved_file, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise PluginError(
                f"in-tree module is a symlink (refused on open): {resolved_file}"
            ) from exc
        raise PluginError(f"cannot open verified module {resolved_file}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PluginError(f"verified module is not a regular file: {resolved_file}")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

    with fh:
        try:
            raw = fh.read()
        except OSError as exc:
            raise PluginError(f"cannot read verified module {resolved_file}: {exc}") from exc

    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PluginError(f"verified module {resolved_file} is not valid UTF-8: {exc}") from exc

    try:
        code = compile(source, str(resolved_file), "exec")
    except SyntaxError as exc:
        raise PluginError(f"syntax error in verified module {resolved_file}: {exc}") from exc

    module = ModuleType(module_name)
    module.__file__ = str(resolved_file)
    module.__package__ = ""
    module.__spec__ = importlib.machinery.ModuleSpec(
        module_name, loader=None, origin=str(resolved_file)
    )
    sys.modules[module_name] = module
    try:
        exec(code, module.__dict__)  # noqa: S102 - verified in-tree source file
    except (KeyboardInterrupt, SystemExit):
        sys.modules.pop(module_name, None)
        raise
    except PluginError:
        sys.modules.pop(module_name, None)
        raise
    except Exception as exc:
        sys.modules.pop(module_name, None)
        raise PluginError(f"failed to execute verified module {resolved_file}: {exc}") from exc

    return module


def load_plugin(
    kind: str,
    name: str,
    *,
    tendcf_root: Path | None = None,
) -> Any:
    """Verify realpath containment under `<tendcf_root>/plugins/` and load an in-tree plugin."""
    spec, resolved_file = resolve_plugin_path(kind, name, tendcf_root=tendcf_root)
    cache_key = (spec.kind, spec.name, str(resolved_file))
    cached = _LOADED_MODULES.get(cache_key)
    if cached is not None:
        return cached

    path_tag = hashlib.sha256(str(resolved_file).encode("utf-8")).hexdigest()[:12]
    module_name = f"{spec.module_prefix}_{path_tag}"
    module = exec_verified_source_module(module_name, resolved_file)

    mod_kind = getattr(module, "PLUGIN_KIND", None)
    mod_name = getattr(module, "PLUGIN_NAME", None)
    if mod_kind != spec.kind or mod_name != spec.name:
        sys.modules.pop(module_name, None)
        raise PluginError(
            f"in-tree plugin {resolved_file} declared PLUGIN_KIND={mod_kind!r}, "
            f"PLUGIN_NAME={mod_name!r}; expected ({spec.kind!r}, {spec.name!r})"
        )

    _LOADED_MODULES[cache_key] = module
    return module


def load_contrib_plugin(
    kind: str,
    name: str,
    relpath: str,
    *,
    tendcf_root: Path | None = None,
) -> Any:
    """Verify realpath containment under `<tendcf_root>/contrib/` and load a named contrib plugin."""
    resolved_file = resolve_contrib_plugin_path(kind, name, relpath, tendcf_root=tendcf_root)
    cache_key = (f"contrib:{kind}", name, str(resolved_file))
    cached = _LOADED_MODULES.get(cache_key)
    if cached is not None:
        return cached

    path_tag = hashlib.sha256(str(resolved_file).encode("utf-8")).hexdigest()[:12]
    module_name = f"tendcf_contrib_{kind}_{name.replace('-', '_')}_{path_tag}"
    module = exec_verified_source_module(module_name, resolved_file)

    mod_kind = getattr(module, "PLUGIN_KIND", None)
    mod_name = getattr(module, "PLUGIN_NAME", None)
    if mod_kind != kind or mod_name != name:
        sys.modules.pop(module_name, None)
        raise PluginError(
            f"contrib plugin {resolved_file} declared PLUGIN_KIND={mod_kind!r}, "
            f"PLUGIN_NAME={mod_name!r}; expected ({kind!r}, {name!r})"
        )

    _LOADED_MODULES[cache_key] = module
    return module


# Verified base compiler packages permitted to be imported by out-of-tree plugins
# alongside Python stdlib and the selected plugin's own signed wheel closure (H1).
ALLOWED_BASE_COMPILER_TOP_PKGS: frozenset[str] = frozenset(
    {
        "tendcf",
        "yaml",
        "_yaml",
        "jsonschema",
        "jsonschema_specifications",
        "referencing",
        "rpds",
        "attrs",
        "attr",
        "rfc8785",
    }
)


@dataclass
class _OOTRuntimeSnapshot:
    resolved_env: Path
    kind: str
    name: str
    digest: str
    snapshot_dir: Path
    allowed_top_pkgs: frozenset[str]
    loaded_modules: set[str]


# Active per-plugin private 0700 runtime snapshots materialized strictly from in-memory
# SHA-256-verified wheel bytes (H1, H2, H4). Keyed by (str(resolved_env), kind, name).
_ACTIVE_OOT_SNAPSHOTS: dict[tuple[str, str, str], _OOTRuntimeSnapshot] = {}


def _cleanup_all_oot_snapshots() -> None:
    for snap in list(_ACTIVE_OOT_SNAPSHOTS.values()):
        shutil.rmtree(snap.snapshot_dir, ignore_errors=True)
    _ACTIVE_OOT_SNAPSHOTS.clear()


atexit.register(_cleanup_all_oot_snapshots)


def get_active_plugin_snapshot(resolved_env: Path, kind: str, name: str) -> _OOTRuntimeSnapshot | None:
    """Return the active private verified runtime snapshot for `(resolved_env, kind, name)`."""
    return _ACTIVE_OOT_SNAPSHOTS.get((str(resolved_env.resolve(strict=False)), kind, name))


def _site_packages_roots() -> tuple[Path, ...]:
    """Return canonical purelib/platlib site-packages paths to strip from plugin `sys.path` (H1)."""
    roots: list[Path] = []
    for key in ("purelib", "platlib"):
        val = sysconfig.get_path(key)
        if val:
            rp = Path(val).resolve(strict=False)
            if rp not in roots:
                roots.append(rp)
    return tuple(roots)


def _is_site_packages_path(rp: Path, site_roots: tuple[Path, ...]) -> bool:
    if any(rp == sr or rp.is_relative_to(sr) for sr in site_roots):
        return True
    return any(part in ("site-packages", "dist-packages") for part in rp.parts)


def _allowed_stdlib_and_compiler_roots(tendcf_root: Path | None) -> tuple[Path, ...]:
    """Return allowed stdlib + `tendcf` source roots (explicitly EXCLUDING site-packages/purelib/platlib)."""
    roots: list[Path] = [Path(os.__file__).resolve().parent]
    for key in ("stdlib", "platstdlib"):
        val = sysconfig.get_path(key)
        if val:
            rp = Path(val).resolve(strict=False)
            if rp not in roots:
                roots.append(rp)
    if tendcf_root is not None:
        tc = (tendcf_root / "compiler").resolve(strict=False)
        if tc not in roots:
            roots.append(tc)
    here_compiler = Path(__file__).resolve().parent.parent
    if here_compiler not in roots:
        roots.append(here_compiler)
    return tuple(roots)


def _is_allowed_system_module_file(mod_file: Path, tendcf_root: Path | None, *, module_name: str = "") -> bool:
    """True for Python stdlib, `tendcf`, or explicitly allowlisted base compiler dependencies ONLY (H1)."""
    site_roots = _site_packages_roots()
    top = module_name.split(".", 1)[0] if module_name else ""
    if not _is_site_packages_path(mod_file, site_roots):
        for root in _allowed_stdlib_and_compiler_roots(tendcf_root):
            if mod_file == root or mod_file.is_relative_to(root):
                return True
        # CPython stdlib zip / lib-dynload under base_prefix (excluding site-packages).
        base_pref = Path(sys.base_prefix).resolve(strict=False)
        if mod_file.is_relative_to(base_pref):
            return True
        return False
    # Inside site-packages: ONLY verified base compiler runtime packages are allowed!
    return top in ALLOWED_BASE_COMPILER_TOP_PKGS


def _discover_snapshot_top_pkgs(snapshot_dir: Path) -> frozenset[str]:
    """Infer top-level module/package stems present directly inside `snapshot_dir`."""
    stems: set[str] = set()
    try:
        for ent in os.scandir(snapshot_dir):
            name = ent.name
            if name.startswith(".") or name.endswith(".dist-info") or name.endswith(".data"):
                continue
            stem = name.split(".", 1)[0]
            if stem:
                stems.add(stem)
    except OSError:
        pass
    return frozenset(stems)


def _filter_sys_path_for_plugin_env(
    saved_path: list[str],
    resolved_env: Path,
    tendcf_root: Path | None,
) -> tuple[list[str], list[str]]:
    """Build strict `(plugin_sys_path, site_packages_paths)` excluding CWD, ambient PYTHONPATH, and site-packages (H1)."""
    site_roots = _site_packages_roots()
    allowed_roots = _allowed_stdlib_and_compiler_roots(tendcf_root)
    base_pref = Path(sys.base_prefix).resolve(strict=False)

    filtered: list[str] = [str(resolved_env)]
    seen: set[str] = {str(resolved_env)}
    site_paths: list[str] = []
    seen_site: set[str] = set()

    # Always include tendcf's own compiler dir so `import tendcf...` works without site-packages.
    here_compiler = str(Path(__file__).resolve().parent.parent)
    if here_compiler not in seen:
        seen.add(here_compiler)
        filtered.append(here_compiler)
    if tendcf_root is not None:
        tc_str = str((tendcf_root / "compiler").resolve(strict=False))
        if tc_str not in seen:
            seen.add(tc_str)
            filtered.append(tc_str)

    for entry in saved_path:
        if not entry or entry == ".":
            continue
        try:
            rp = Path(entry).resolve(strict=False)
        except OSError:
            continue
        if _is_site_packages_path(rp, site_roots):
            if entry not in seen_site:
                seen_site.add(entry)
                site_paths.append(entry)
            continue
        if any(rp == ar or rp.is_relative_to(ar) for ar in allowed_roots) or rp.is_relative_to(base_pref):
            if entry not in seen:
                seen.add(entry)
                filtered.append(entry)
    return filtered, site_paths


class _StrictPluginImportBlocker:
    """`sys.meta_path` guard refusing any top-level import outside stdlib, verified base compiler deps, and the selected plugin closure (H1, H4)."""

    def __init__(self, allowed_top_pkgs: frozenset[str]) -> None:
        self._allowed = allowed_top_pkgs

    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None = None,
        target: ModuleType | None = None,
    ) -> Any:
        top = fullname.split(".", 1)[0]
        if top in self._allowed:
            return None
        raise ModuleNotFoundError(
            f"import of {fullname!r} blocked by tendcf isolated plugin import policy "
            "(not in selected plugin's signed wheel closure, stdlib, or verified base compiler deps)",
            name=fullname,
        )


class _RestrictedBaseDepsFinder:
    """`sys.meta_path` fallback resolving ONLY `ALLOWED_BASE_COMPILER_TOP_PKGS` from interpreter site-packages without exposing site-packages on `sys.path` (H1)."""

    def __init__(self, site_paths: list[str], allowed_base_pkgs: frozenset[str]) -> None:
        self._site_paths = tuple(site_paths)
        self._allowed_base = allowed_base_pkgs

    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None = None,
        target: ModuleType | None = None,
    ) -> Any:
        top = fullname.split(".", 1)[0]
        if top not in self._allowed_base or not self._site_paths:
            return None
        search_path = list(path) if path is not None else list(self._site_paths)
        return importlib.machinery.PathFinder.find_spec(fullname, search_path, target)


@contextlib.contextmanager
def plugin_env_import_context(
    resolved_env: Path,
    *,
    tendcf_root: Path | None = None,
    allowed_snapshot_pkgs: frozenset[str] | None = None,
) -> Iterator[None]:
    """Scope `sys.path`, `sys.meta_path`, `sys.modules`, `sys.dont_write_bytecode`, and private `sys.pycache_prefix` (H1, H2, H4).

    Enforces:
    - `sys.path` excludes CWD, ambient `PYTHONPATH`, and `site-packages`/`purelib`/`platlib`.
    - `sys.meta_path` blocks any import outside stdlib, builtins, verified base compiler deps,
      and the selected plugin's signed wheel closure (covers both init and lazy invocation!).
    - Pre-loaded ambient/sibling modules in `sys.modules` outside the allowed set are hidden
      for the duration of the context so optional/lazy imports cannot leak unrelated tools or
      sibling plugins into the selected plugin.
    """
    saved_path = list(sys.path)
    saved_meta_path = list(sys.meta_path)
    saved_dont_write = sys.dont_write_bytecode
    saved_pycache_prefix = sys.pycache_prefix

    resolved_target = resolved_env.resolve(strict=False)
    snap_pkgs = (
        allowed_snapshot_pkgs
        if allowed_snapshot_pkgs is not None
        else _discover_snapshot_top_pkgs(resolved_target)
    )
    allowed_top = (
        frozenset(sys.stdlib_module_names)
        | frozenset(sys.builtin_module_names)
        | ALLOWED_BASE_COMPILER_TOP_PKGS
        | snap_pkgs
    )
    filtered_path, site_paths = _filter_sys_path_for_plugin_env(saved_path, resolved_target, tendcf_root)

    # Temporarily hide any pre-loaded ambient or sibling module in sys.modules not permitted for this plugin.
    hidden_modules: dict[str, Any] = {}
    for m_name, m_obj in list(sys.modules.items()):
        top = m_name.split(".", 1)[0]
        if top in sys.stdlib_module_names or top in sys.builtin_module_names or top in ALLOWED_BASE_COMPILER_TOP_PKGS:
            continue
        if top in snap_pkgs and _module_is_under_dir(m_obj, resolved_target):
            continue
        hidden_modules[m_name] = sys.modules.pop(m_name)

    blocker = _StrictPluginImportBlocker(allowed_top)
    base_finder = _RestrictedBaseDepsFinder(site_paths, ALLOWED_BASE_COMPILER_TOP_PKGS)

    with tempfile.TemporaryDirectory(prefix="tendcf-pycache.") as pycache_td:
        os.chmod(pycache_td, 0o700)
        sys.dont_write_bytecode = True
        sys.pycache_prefix = pycache_td
        sys.path[:] = filtered_path
        sys.meta_path[:] = [blocker, *saved_meta_path, base_finder]
        importlib.invalidate_caches()
        try:
            yield
        finally:
            sys.path[:] = saved_path
            sys.meta_path[:] = saved_meta_path
            sys.dont_write_bytecode = saved_dont_write
            sys.pycache_prefix = saved_pycache_prefix
            for m_name, m_obj in hidden_modules.items():
                if m_name not in sys.modules:
                    sys.modules[m_name] = m_obj
            importlib.invalidate_caches()


def _module_is_under_dir(mod: Any, target_dir: Path) -> bool:
    """True if a loaded module's `__file__` or any `__path__` entry resolves inside `target_dir`."""
    mod_file = getattr(mod, "__file__", None)
    if isinstance(mod_file, str):
        try:
            if Path(mod_file).resolve(strict=False).is_relative_to(target_dir):
                return True
        except OSError:
            pass
    mod_path = getattr(mod, "__path__", None)
    if mod_path is not None:
        try:
            for entry in list(mod_path):
                if isinstance(entry, str) and Path(entry).resolve(strict=False).is_relative_to(target_dir):
                    return True
        except (TypeError, OSError):
            pass
    return False


def _evict_oot_env_modules(resolved_dir: Path, tracked_names: set[str] | None = None) -> None:
    """Evict all cached `sys.modules` entries belonging to `resolved_dir` (plugin AND dependency modules)."""
    to_evict: set[str] = set(tracked_names or ())
    for m_name, m_obj in list(sys.modules.items()):
        if _module_is_under_dir(m_obj, resolved_dir):
            to_evict.add(m_name)
    for m_name in to_evict:
        sys.modules.pop(m_name, None)


def load_out_of_tree_plugin(
    kind: str,
    name: str,
    *,
    config: Any,  # SitePluginsConfig
    plugin_env: Path,
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    check_releasable: bool = False,
    now: datetime | None = None,
) -> Any:
    """Load an explicitly pinned out-of-tree `frontend` or `importer` plugin from a private verified snapshot.

    Enforces (H1, H2, H4, M3, M4):
    - Supervisor renderers are never loadable out-of-tree; built-in names are reserved.
    - Exact pin must exist in `plugins.toml` (`source = "out-of-tree"`), unexpired (`expires_at > now`).
    - Primary AND signing subkey fingerprints must not be revoked; when `site_root` is provided,
      verifies signer is STILL reachable in the current Web of Trust.
    - Isolated `plugin_env` passes full byte-for-byte pinned-wheel anchoring, wheel tag & Requires-Python
      checks, host dependency-closure validation, zero `__pycache__`/`.pyc`, receipt digest, and
      non-deduplicating `*.dist-info` checks.
    - Materializes ONLY the selected plugin wheel and its own signed `pin.dependencies` from
      SHA-256-verified in-memory bytes into a private 0700 snapshot directory (zero TOCTOU against
      concurrent restage and zero exposure of sibling plugins!).
    - Imports inside strict `plugin_env_import_context` (no site-packages/CWD/PYTHONPATH, strict
      `sys.meta_path` allowlist, ambient `sys.modules` hidden, `dont_write_bytecode=True`).
    """
    from .plugin_env import (
        PluginEnvError,
        load_verified_plugin_closure,
        materialize_verified_closure_snapshot,
    )
    from .plugin_manifest import (
        PluginManifestError,
        normalize_dist_name,
        parse_rfc3339_utc,
        utc_now,
    )
    from .plugin_wot import PluginTrustError, evaluate_revocation_policy, verify_signer_reachable_in_wot

    if kind not in ("frontend", "importer"):
        raise PluginError(
            f"out-of-tree plugin kind {kind!r} is forbidden (supervisor renderers are in-tree only)"
        )
    if name in RESERVED_PLUGIN_NAMES.get(kind, frozenset()):
        raise PluginError(
            f"out-of-tree {kind} plugin name {name!r} is reserved for built-in tendcf plugins"
        )

    pin = config.get_plugin(kind, name)
    if pin is None or pin.source != "out-of-tree":
        raise PluginError(
            f"out-of-tree {kind} plugin {name!r} is not pinned in site-private plugins.toml"
        )

    current_time = now if now is not None else utc_now()
    try:
        expires_dt = parse_rfc3339_utc(pin.expires_at, label="pin.expires_at")
    except PluginManifestError as exc:
        raise PluginError(str(exc)) from exc
    if current_time >= expires_dt:
        raise PluginError(
            f"out-of-tree {kind} plugin {name!r} pin expired at {pin.expires_at} "
            "(anti-freeze protection; refresh with `tendcf plugin update`)"
        )

    try:
        for fpr in sorted({pin.signer_fingerprint, pin.signing_subkey_fingerprint or pin.signer_fingerprint}):
            evaluate_revocation_policy(
                fpr,
                config.trust,
                historical=False,
                as_of=current_time,
            )
        if site_root is not None:
            verify_signer_reachable_in_wot(
                pin.signer_fingerprint,
                signing_subkey_fingerprint=pin.signing_subkey_fingerprint,
                site_root=site_root,
                policy=config.trust,
                historical=False,
            )
    except PluginTrustError as exc:
        raise PluginError(str(exc)) from exc

    try:
        ep, closure_wheels = load_verified_plugin_closure(
            plugin_env,
            kind=kind,
            name=name,
            config=config,
            tendcf_root=tendcf_root,
            site_root=site_root,
            check_releasable=check_releasable,
        )
    except (PluginEnvError, PluginManifestError, OSError) as exc:
        raise PluginError(str(exc)) from exc

    if normalize_dist_name(ep.distribution) != normalize_dist_name(pin.distribution) or ep.version != pin.version:
        raise PluginError(
            f"out-of-tree plugin {name!r} mismatch: env has {ep.distribution}=={ep.version}, "
            f"plugins.toml pins {pin.distribution}=={pin.version}"
        )
    if ep.value != pin.entry_point:
        raise PluginError(
            f"out-of-tree plugin {name!r} entry_point mismatch: env has {ep.value!r}, "
            f"plugins.toml pins {pin.entry_point!r}"
        )

    mod_name, _, attr_path = ep.value.partition(":")
    resolved_env = plugin_env.resolve(strict=True)
    expected_digest = config.plugin_set_digest(site_root=site_root)
    snap_key = (str(resolved_env), kind, name)

    top_pkg = mod_name.split(".", 1)[0]
    if top_pkg in ("tendcf", "nix2cf"):
        raise PluginError(f"out-of-tree plugin entry point {ep.value!r} attempts to shadow {top_pkg!r}")

    # Evict any cached modules from OTHER active plugin snapshots so sibling plugins never share state (H4).
    for other_key, other_snap in list(_ACTIVE_OOT_SNAPSHOTS.items()):
        if other_key != snap_key:
            _evict_oot_env_modules(other_snap.snapshot_dir, other_snap.loaded_modules)
            shutil.rmtree(other_snap.snapshot_dir, ignore_errors=True)
            _ACTIVE_OOT_SNAPSHOTS.pop(other_key, None)

    # Reuse existing private snapshot ONLY if the exact digest matches and directory is intact;
    # otherwise evict all old modules, tear down the old snapshot, and materialize a fresh 0700 snapshot
    # strictly from the SHA-256-verified in-memory `closure_wheels` (zero TOCTOU, H2/H4!).
    snap = _ACTIVE_OOT_SNAPSHOTS.get(snap_key)
    if snap is None or snap.digest != expected_digest or not snap.snapshot_dir.is_dir():
        if snap is not None:
            _evict_oot_env_modules(snap.snapshot_dir, snap.loaded_modules)
            shutil.rmtree(snap.snapshot_dir, ignore_errors=True)
            _ACTIVE_OOT_SNAPSHOTS.pop(snap_key, None)
        snap_dir = Path(tempfile.mkdtemp(prefix="tendcf-plugin-snap.")).resolve(strict=True)
        os.chmod(snap_dir, 0o700)
        try:
            allowed_pkgs = materialize_verified_closure_snapshot(closure_wheels, snap_dir)
        except BaseException:
            shutil.rmtree(snap_dir, ignore_errors=True)
            raise
        snap = _OOTRuntimeSnapshot(
            resolved_env=resolved_env,
            kind=kind,
            name=name,
            digest=expected_digest,
            snapshot_dir=snap_dir,
            allowed_top_pkgs=allowed_pkgs,
            loaded_modules=set(),
        )
        _ACTIVE_OOT_SNAPSHOTS[snap_key] = snap

    # Evict any prior cached copy of this plugin package loaded outside `snap.snapshot_dir`.
    prior_mod = sys.modules.get(mod_name)
    if prior_mod is not None and not _module_is_under_dir(prior_mod, snap.snapshot_dir):
        for k in [m for m in list(sys.modules) if m == top_pkg or m.startswith(top_pkg + ".")]:
            sys.modules.pop(k, None)

    before_modules = set(sys.modules)
    with plugin_env_import_context(
        snap.snapshot_dir,
        tendcf_root=tendcf_root,
        allowed_snapshot_pkgs=snap.allowed_top_pkgs,
    ):
        try:
            mod = importlib.import_module(mod_name)
        except Exception as exc:
            for leaked in set(sys.modules) - before_modules:
                sys.modules.pop(leaked, None)
            raise PluginError(f"failed to import out-of-tree plugin module {mod_name!r}: {exc}") from exc

    mod_file = getattr(mod, "__file__", None)
    if not isinstance(mod_file, str):
        for leaked in set(sys.modules) - before_modules:
            sys.modules.pop(leaked, None)
        raise PluginError(f"out-of-tree plugin module {mod_name!r} has no __file__ (refused)")
    resolved_mod_file = Path(mod_file).resolve(strict=True)
    if resolved_mod_file.suffix.lower() in (".pyc", ".pyo") or "__pycache__" in resolved_mod_file.parts:
        for leaked in set(sys.modules) - before_modules:
            sys.modules.pop(leaked, None)
        raise PluginError(
            f"out-of-tree plugin module {mod_name!r} resolved to bytecode {resolved_mod_file} (refused)"
        )
    if not resolved_mod_file.is_relative_to(snap.snapshot_dir):
        for leaked in set(sys.modules) - before_modules:
            sys.modules.pop(leaked, None)
        raise PluginError(
            f"out-of-tree plugin module {mod_name!r} loaded from {resolved_mod_file}, "
            f"outside private verified snapshot {snap.snapshot_dir} (ambient shadowing refused)"
        )

    # Verify every newly imported module came strictly from `snap.snapshot_dir`, stdlib, or verified base compiler deps (H1, H2, H4).
    newly_loaded = sorted(set(sys.modules) - before_modules)
    for new_name in newly_loaded:
        new_mod = sys.modules.get(new_name)
        new_file = getattr(new_mod, "__file__", None)
        if not isinstance(new_file, str):
            if _module_is_under_dir(new_mod, snap.snapshot_dir):
                snap.loaded_modules.add(new_name)
            continue
        p = Path(new_file).resolve(strict=False)
        if p.is_relative_to(snap.snapshot_dir):
            if p.suffix.lower() in (".pyc", ".pyo") or "__pycache__" in p.parts:
                for leaked in newly_loaded:
                    sys.modules.pop(leaked, None)
                raise PluginError(
                    f"out-of-tree plugin import loaded unexpected bytecode inside plugin snapshot: {p}"
                )
            snap.loaded_modules.add(new_name)
        elif not _is_allowed_system_module_file(p, tendcf_root, module_name=new_name):
            for leaked in newly_loaded:
                sys.modules.pop(leaked, None)
            raise PluginError(
                f"out-of-tree plugin {name!r} imported unexpected external module {new_name!r} from {p} "
                f"(outside private verified snapshot {snap.snapshot_dir})"
            )

    snap.loaded_modules.add(mod_name)
    for m_name, m_obj in list(sys.modules.items()):
        if _module_is_under_dir(m_obj, snap.snapshot_dir):
            snap.loaded_modules.add(m_name)

    obj: Any = mod
    for part in attr_path.split("."):
        if not hasattr(obj, part):
            raise PluginError(
                f"out-of-tree plugin {name!r}: entry point {ep.value!r} missing attribute {part!r}"
            )
        obj = getattr(obj, part)
    return obj


def load_configured_plugin(
    kind: str,
    name: str,
    *,
    config: Any | None = None,
    plugin_env: Path | None = None,
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    check_releasable: bool = False,
    now: datetime | None = None,
) -> Any:
    """Resolve and load a `frontend` or `importer` plugin respecting `plugins.toml` activation rules."""
    if kind == "supervisor":
        return load_plugin("supervisor", name, tendcf_root=tendcf_root)

    if config is None:
        return load_plugin(kind, name, tendcf_root=tendcf_root)

    pin = config.get_plugin(kind, name)
    if pin is None:
        raise PluginError(
            f"{kind} plugin {name!r} is not named in site-private plugins.toml "
            "(D46 activation rule: only explicitly named plugins may load)"
        )
    if pin.source == "in-tree":
        return load_plugin(kind, name, tendcf_root=tendcf_root)
    if pin.source == "contrib":
        assert pin.relpath is not None
        return load_contrib_plugin(kind, name, pin.relpath, tendcf_root=tendcf_root)
    if plugin_env is None:
        raise PluginError(
            f"out-of-tree {kind} plugin {name!r} requires an isolated --plugin-env directory"
        )
    return load_out_of_tree_plugin(
        kind,
        name,
        config=config,
        plugin_env=plugin_env,
        tendcf_root=tendcf_root,
        site_root=site_root,
        check_releasable=check_releasable,
        now=now,
    )


def clear_plugin_cache() -> None:
    """Clear the loaded-plugin cache and tear down private OOT snapshots (for isolated tests)."""
    for mod in list(_LOADED_MODULES.values()):
        mod_name = getattr(mod, "__name__", None)
        if isinstance(mod_name, str):
            sys.modules.pop(mod_name, None)
    _LOADED_MODULES.clear()
    for snap in list(_ACTIVE_OOT_SNAPSHOTS.values()):
        _evict_oot_env_modules(snap.snapshot_dir, snap.loaded_modules)
        shutil.rmtree(snap.snapshot_dir, ignore_errors=True)
    _ACTIVE_OOT_SNAPSHOTS.clear()
    _LOADED_OOT_ENVS.clear()
