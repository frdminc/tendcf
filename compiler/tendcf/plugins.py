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
from dataclasses import dataclass, field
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
    private_modules: dict[str, ModuleType] = field(default_factory=dict)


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


def _verified_interpreter_site_roots() -> tuple[Path, ...]:
    """Return ONLY the active interpreter's own canonical purelib/platlib under sys.prefix/sys.base_prefix (R2 A).

    Never admits arbitrary `PYTHONPATH` directories that merely happen to be named `site-packages`.
    """
    prefixes = (Path(sys.prefix).resolve(strict=False), Path(sys.base_prefix).resolve(strict=False))
    roots: list[Path] = []
    for key in ("purelib", "platlib"):
        val = sysconfig.get_path(key)
        if not val:
            continue
        rp = Path(val).resolve(strict=False)
        if any(rp == p or rp.is_relative_to(p) for p in prefixes):
            if rp not in roots:
                roots.append(rp)
    return tuple(roots)


def _is_any_site_packages_path(rp: Path, site_roots: tuple[Path, ...]) -> bool:
    if any(rp == sr or rp.is_relative_to(sr) for sr in site_roots):
        return True
    return any(part in ("site-packages", "dist-packages") for part in rp.parts)


def _allowed_tendcf_compiler_roots(tendcf_root: Path | None) -> tuple[Path, ...]:
    roots: list[Path] = [Path(__file__).resolve().parent.parent]
    if tendcf_root is not None:
        tc = (tendcf_root / "compiler").resolve(strict=False)
        if tc not in roots:
            roots.append(tc)
    return tuple(roots)


def _allowed_stdlib_roots() -> tuple[Path, ...]:
    """Return canonical Python stdlib, platstdlib, lib-dynload, and stdlib zip archive locations ONLY (R3 #1).

    Never admits arbitrary descendants of `sys.base_prefix` (such as `prefix/share` or tool dirs)
    and strictly excludes all `site-packages` / `dist-packages` directories.
    """
    site_roots = _verified_interpreter_site_roots()
    candidates: list[Path] = [Path(os.__file__).resolve().parent]
    for key in ("stdlib", "platstdlib"):
        val = sysconfig.get_path(key)
        if val:
            rp = Path(val).resolve(strict=False)
            candidates.append(rp)
            candidates.append(rp / "lib-dynload")
    destshared = sysconfig.get_config_var("DESTSHARED")
    if isinstance(destshared, str) and destshared:
        candidates.append(Path(destshared).resolve(strict=False))
    # Standard Python stdlib zip archive (e.g. `<lib>/python314.zip`), strictly when present directly beside stdlib.
    vi = sys.version_info
    stdlib_val = sysconfig.get_path("stdlib")
    if stdlib_val:
        zip_cand = Path(stdlib_val).resolve(strict=False).parent / f"python{vi.major}{vi.minor}.zip"
        if zip_cand.is_file():
            candidates.append(zip_cand)

    roots: list[Path] = []
    for rp in candidates:
        if not _is_any_site_packages_path(rp, site_roots) and rp not in roots:
            roots.append(rp)
    return tuple(roots)


def _is_verified_origin_for_module(
    mod_file: Path,
    *,
    module_name: str,
    tendcf_root: Path | None,
    snapshot_dir: Path,
    snap_pkgs: frozenset[str],
) -> bool:
    """Strict origin-binding predicate per module top-level package (R2 A, R3 #1)."""
    top = module_name.split(".", 1)[0] if module_name else ""
    site_roots = _verified_interpreter_site_roots()

    # 1. If the plugin's own signed wheel closure provides `top`, it MUST come strictly from `snapshot_dir`.
    if top in snap_pkgs:
        return mod_file.is_relative_to(snapshot_dir)

    # 2. `tendcf` MUST come strictly from the verified compiler source root.
    if top == "tendcf":
        return any(mod_file == r or mod_file.is_relative_to(r) for r in _allowed_tendcf_compiler_roots(tendcf_root))

    # 3. Verified base compiler runtime deps MUST come strictly from the active interpreter's own site-packages.
    if top in ALLOWED_BASE_COMPILER_TOP_PKGS:
        return any(mod_file == sr or mod_file.is_relative_to(sr) for sr in site_roots)

    # 4. Python stdlib MUST come strictly from verified stdlib/platstdlib/lib-dynload/stdlib-zip roots (never arbitrary base_prefix dirs!).
    if top in sys.stdlib_module_names or top in sys.builtin_module_names:
        if _is_any_site_packages_path(mod_file, site_roots):
            return False
        return any(mod_file == r or mod_file.is_relative_to(r) for r in _allowed_stdlib_roots())

    return False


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


def _build_isolated_paths(
    saved_path: list[str],
    snapshot_dir: Path,
    tendcf_root: Path | None,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Build strict `(plugin_sys_path, tendcf_dirs, stdlib_dirs, verified_base_site_dirs)` (R2 A, R3 #1).

    Derives stdlib locations strictly from `_allowed_stdlib_roots()` — NEVER inherits arbitrary
    directories from `saved_path` or `sys.base_prefix` (such as `prefix/share` or `PYTHONPATH`).
    """
    del saved_path  # Never inherit ambient host sys.path entries!
    verified_site_roots = _verified_interpreter_site_roots()
    tendcf_roots = _allowed_tendcf_compiler_roots(tendcf_root)
    stdlib_roots = _allowed_stdlib_roots()

    tendcf_dirs = [str(r) for r in tendcf_roots]
    verified_base_site_dirs = [str(r) for r in verified_site_roots if r.is_dir()]

    stdlib_dirs: list[str] = []
    seen_stdlib: set[str] = set()
    for sr in stdlib_roots:
        s = str(sr)
        if s not in seen_stdlib and (sr.is_dir() or sr.is_file()):
            seen_stdlib.add(s)
            stdlib_dirs.append(s)

    # Public sys.path inside the context contains ONLY snapshot_dir + tendcf_dirs + stdlib_dirs (ZERO site-packages!).
    plugin_sys_path: list[str] = [str(snapshot_dir)]
    for d in (*tendcf_dirs, *stdlib_dirs):
        if d not in plugin_sys_path:
            plugin_sys_path.append(d)
    return plugin_sys_path, tendcf_dirs, stdlib_dirs, verified_base_site_dirs


class _IsolatedOriginFinder:
    """Authoritative `sys.meta_path` finder binding each allowed top-level package strictly to its verified origin (R2 A, R3 #1)."""

    def __init__(
        self,
        *,
        snapshot_dir: Path,
        snap_pkgs: frozenset[str],
        tendcf_dirs: list[str],
        stdlib_dirs: list[str],
        verified_base_site_dirs: list[str],
    ) -> None:
        self._snapshot_dir = snapshot_dir
        self._snap_pkgs = snap_pkgs
        self._tendcf_dirs = tuple(tendcf_dirs)
        self._stdlib_dirs = tuple(stdlib_dirs)
        self._base_site_dirs = tuple(verified_base_site_dirs)

    def _allowed_dirs_for_top(self, top: str) -> tuple[tuple[str, ...], tuple[Path, ...]]:
        if top in self._snap_pkgs:
            return (str(self._snapshot_dir),), (self._snapshot_dir,)
        if top == "tendcf":
            return self._tendcf_dirs, tuple(Path(d).resolve(strict=False) for d in self._tendcf_dirs)
        if top in ALLOWED_BASE_COMPILER_TOP_PKGS:
            return self._base_site_dirs, tuple(Path(d).resolve(strict=False) for d in self._base_site_dirs)
        if top in sys.stdlib_module_names or top in sys.builtin_module_names:
            return self._stdlib_dirs, tuple(Path(d).resolve(strict=False) for d in self._stdlib_dirs)
        raise ModuleNotFoundError(
            f"import of {top!r} blocked by tendcf isolated plugin import policy "
            "(not in selected plugin's signed wheel closure, stdlib, or verified base compiler deps)",
            name=top,
        )

    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None = None,
        target: ModuleType | None = None,
    ) -> Any:
        top = fullname.split(".", 1)[0]
        allowed_strs, allowed_roots = self._allowed_dirs_for_top(top)
        if path is not None:
            # Restrict submodule search paths strictly to subdirectories of allowed_roots!
            search_path = [
                p for p in path
                if isinstance(p, str)
                and any(
                    Path(p).resolve(strict=False) == ar or Path(p).resolve(strict=False).is_relative_to(ar)
                    for ar in allowed_roots
                )
            ]
        else:
            search_path = list(allowed_strs)
        if not search_path:
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, search_path, target)
        if spec is None:
            return None
        origin = getattr(spec, "origin", None)
        if isinstance(origin, str) and origin not in ("built-in", "frozen", "namespace"):
            rp = Path(origin).resolve(strict=False)
            if not any(rp == ar or rp.is_relative_to(ar) for ar in allowed_roots):
                raise ModuleNotFoundError(
                    f"import of {fullname!r} resolved to unverified origin {rp}",
                    name=fullname,
                )
        return spec


@contextlib.contextmanager
def plugin_env_import_context(
    resolved_env: Path,
    *,
    tendcf_root: Path | None = None,
    allowed_snapshot_pkgs: frozenset[str] | None = None,
    snapshot: _OOTRuntimeSnapshot | None = None,
) -> Iterator[None]:
    """Scope `sys.path`, `sys.meta_path`, `sys.modules`, `sys.dont_write_bytecode`, and private `sys.pycache_prefix` (R2 A/B/F, R3 #1/#5).

    Allocates fallible resources (`TemporaryDirectory` + `chmod`) BEFORE mutating any global
    import state, and wraps the very first mutation inside an exception-safe restoration guard.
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
    plugin_sys_path, tendcf_dirs, stdlib_dirs, verified_base_site_dirs = _build_isolated_paths(
        saved_path, resolved_target, tendcf_root
    )
    origin_finder = _IsolatedOriginFinder(
        snapshot_dir=resolved_target,
        snap_pkgs=snap_pkgs,
        tendcf_dirs=tendcf_dirs,
        stdlib_dirs=stdlib_dirs,
        verified_base_site_dirs=verified_base_site_dirs,
    )

    # R3 #5 / 4729020873: Allocate TemporaryDirectory and chmod BEFORE mutating global sys.modules/sys.path!
    with tempfile.TemporaryDirectory(prefix="tendcf-pycache.") as pycache_td:
        os.chmod(pycache_td, 0o700)
        saved_host_modules: dict[str, Any] = {}
        try:
            # Save & displace ANY host module that is either (a) shadowed by `snap_pkgs`, (b) outside
            # stdlib/base-compiler-deps, or (c) an allowlisted name whose cached `__file__` is from an
            # unverified origin (R2 A, F).
            for m_name, m_obj in list(sys.modules.items()):
                top = m_name.split(".", 1)[0]
                if top in snap_pkgs:
                    if not _module_is_under_dir(m_obj, resolved_target):
                        saved_host_modules[m_name] = sys.modules.pop(m_name)
                    continue
                if top in sys.builtin_module_names:
                    continue
                mod_file = getattr(m_obj, "__file__", None)
                if top in sys.stdlib_module_names or top in ALLOWED_BASE_COMPILER_TOP_PKGS:
                    if isinstance(mod_file, str):
                        rp = Path(mod_file).resolve(strict=False)
                        if _is_verified_origin_for_module(
                            rp,
                            module_name=m_name,
                            tendcf_root=tendcf_root,
                            snapshot_dir=resolved_target,
                            snap_pkgs=snap_pkgs,
                        ):
                            continue
                        saved_host_modules[m_name] = sys.modules.pop(m_name)
                        continue
                    if top in sys.stdlib_module_names:
                        continue
                    saved_host_modules[m_name] = sys.modules.pop(m_name)
                    continue
                saved_host_modules[m_name] = sys.modules.pop(m_name)

            # Mount this snapshot's private module bindings into sys.modules for the active call.
            if snapshot is not None:
                for pm_name, pm_obj in snapshot.private_modules.items():
                    sys.modules[pm_name] = pm_obj

            sys.dont_write_bytecode = True
            sys.pycache_prefix = pycache_td
            sys.path[:] = plugin_sys_path
            sys.meta_path[:] = [
                importlib.machinery.BuiltinImporter,
                importlib.machinery.FrozenImporter,
                origin_finder,
            ]
            importlib.invalidate_caches()
            yield
        finally:
            try:
                # R4 B: Pass 1 classifies every binding while parent packages are still intact in sys.modules
                # (so PEP 420 nested _NamespacePath recalculation never raises KeyError for a popped parent).
                to_unmount: list[tuple[str, bool]] = []
                for m_name, m_obj in list(sys.modules.items()):
                    top = m_name.split(".", 1)[0]
                    under_snap = _module_is_under_dir(m_obj, resolved_target)
                    if top in snap_pkgs or under_snap:
                        to_unmount.append((m_name, under_snap))
                # Pass 2 removes classified bindings after inspection is complete.
                for m_name, under_snap in to_unmount:
                    popped = sys.modules.pop(m_name, None)
                    if snapshot is not None and popped is not None and under_snap:
                        snapshot.private_modules[m_name] = popped
                        snapshot.loaded_modules.add(m_name)
            finally:
                # Separate unconditional restoration guard so host modules, sys.path, sys.meta_path, and
                # bytecode settings are ALWAYS restored even if cleanup hits an unexpected exception (R4 B).
                for m_name, m_obj in saved_host_modules.items():
                    sys.modules[m_name] = m_obj
                sys.path[:] = saved_path
                sys.meta_path[:] = saved_meta_path
                sys.dont_write_bytecode = saved_dont_write
                sys.pycache_prefix = saved_pycache_prefix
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
        except (TypeError, KeyError, OSError):
            pass
    return False


def _evict_oot_env_modules(resolved_dir: Path, tracked_names: set[str] | None = None) -> None:
    """Evict cached `sys.modules` entries ONLY when their current bound object belongs to `resolved_dir` (R3 #4, 4729020871)."""
    to_check: set[str] = set(tracked_names or ())
    for m_name, m_obj in list(sys.modules.items()):
        if _module_is_under_dir(m_obj, resolved_dir):
            to_check.add(m_name)
    for m_name in to_check:
        mod = sys.modules.get(m_name)
        if mod is not None and _module_is_under_dir(mod, resolved_dir):
            sys.modules.pop(m_name, None)


def load_out_of_tree_plugin(
    kind: str,
    name: str,
    *,
    config: Any,  # SitePluginsConfig
    plugin_env: Path,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    keyring_site_root: Path | None = None,
    tendcf_root: Path | None = None,
    check_releasable: bool = False,
    now: datetime | None = None,
) -> Any:
    """Load an explicitly pinned out-of-tree `frontend` or `importer` plugin from a private verified snapshot.

    Enforces (R1 H1/H2/H4/M3/M4 + R2 A/B/D/F):
    - Supervisor renderers are never loadable out-of-tree; built-in names are reserved.
    - `site_root` is REQUIRED so live OpenPGP Web-of-Trust reachability & keyring verification
      can NEVER be skipped on activation (R2 D).
    - Exact pin must exist in `plugins.toml` (`source = "out-of-tree"`), unexpired (`expires_at > now`),
      and neither primary nor signing subkey revoked.
    - Isolated `plugin_env` passes full byte-for-byte pinned-wheel anchoring, wheel tag & Requires-Python
      checks, host dependency-closure validation, zero `__pycache__`/`.pyc`, receipt digest, and
      non-deduplicating `*.dist-info` checks.
    - Materializes ONLY the selected plugin wheel and its own signed `pin.dependencies` from
      SHA-256-verified in-memory bytes into a private 0700 snapshot directory (zero TOCTOU against
      concurrent restage and zero exposure of sibling plugins!).
    - Imports the module AND resolves the full `module:attr` chain strictly INSIDE
      `plugin_env_import_context` (origin-bound `sys.meta_path`, zero site-packages/CWD/PYTHONPATH,
      private per-snapshot module cache, unconditional host `sys.modules` restoration on exit).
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
    if site_root is None:
        raise PluginError(
            f"out-of-tree {kind} plugin {name!r} activation requires site_root for live OpenPGP Web-of-Trust verification"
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

    effective_keyring_root = keyring_site_root if keyring_site_root is not None else site_root
    try:
        for fpr in sorted({pin.signer_fingerprint, pin.signing_subkey_fingerprint or pin.signer_fingerprint}):
            evaluate_revocation_policy(
                fpr,
                config.trust,
                historical=False,
                as_of=current_time,
            )
        verify_signer_reachable_in_wot(
            pin.signer_fingerprint,
            signing_subkey_fingerprint=pin.signing_subkey_fingerprint,
            site_root=effective_keyring_root,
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
            site_root_fd=site_root_fd,
            keyring_site_root=effective_keyring_root,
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
    expected_digest = config.plugin_set_digest(site_root=effective_keyring_root)
    snap_key = (str(resolved_env), kind, name)

    top_pkg = mod_name.split(".", 1)[0]
    if top_pkg in ("tendcf", "nix2cf"):
        raise PluginError(f"out-of-tree plugin entry point {ep.value!r} attempts to shadow {top_pkg!r}")

    for other_key, other_snap in list(_ACTIVE_OOT_SNAPSHOTS.items()):
        if other_key != snap_key:
            _evict_oot_env_modules(other_snap.snapshot_dir, other_snap.loaded_modules)
            other_snap.private_modules.clear()
            other_snap.loaded_modules.clear()
            shutil.rmtree(other_snap.snapshot_dir, ignore_errors=True)
            _ACTIVE_OOT_SNAPSHOTS.pop(other_key, None)

    snap = _ACTIVE_OOT_SNAPSHOTS.get(snap_key)
    if snap is None or snap.digest != expected_digest or not snap.snapshot_dir.is_dir():
        if snap is not None:
            _evict_oot_env_modules(snap.snapshot_dir, snap.loaded_modules)
            snap.private_modules.clear()
            snap.loaded_modules.clear()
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
            private_modules={},
        )
        _ACTIVE_OOT_SNAPSHOTS[snap_key] = snap

    # R2 B: Import the module AND resolve the entire attribute chain strictly INSIDE the isolated context,
    # validating provenance of every module loaded during BOTH module init AND attribute lookup!
    with plugin_env_import_context(
        snap.snapshot_dir,
        tendcf_root=tendcf_root,
        allowed_snapshot_pkgs=snap.allowed_top_pkgs,
        snapshot=snap,
    ):
        before_in_ctx = set(sys.modules)
        try:
            mod = importlib.import_module(mod_name)
        except Exception as exc:
            for leaked in set(sys.modules) - before_in_ctx:
                sys.modules.pop(leaked, None)
            raise PluginError(f"failed to import out-of-tree plugin module {mod_name!r}: {exc}") from exc

        mod_file = getattr(mod, "__file__", None)
        if not isinstance(mod_file, str):
            for leaked in set(sys.modules) - before_in_ctx:
                sys.modules.pop(leaked, None)
            raise PluginError(f"out-of-tree plugin module {mod_name!r} has no __file__ (refused)")
        resolved_mod_file = Path(mod_file).resolve(strict=True)
        if resolved_mod_file.suffix.lower() in (".pyc", ".pyo") or "__pycache__" in resolved_mod_file.parts:
            for leaked in set(sys.modules) - before_in_ctx:
                sys.modules.pop(leaked, None)
            raise PluginError(
                f"out-of-tree plugin module {mod_name!r} resolved to bytecode {resolved_mod_file} (refused)"
            )
        if not resolved_mod_file.is_relative_to(snap.snapshot_dir):
            for leaked in set(sys.modules) - before_in_ctx:
                sys.modules.pop(leaked, None)
            raise PluginError(
                f"out-of-tree plugin module {mod_name!r} loaded from {resolved_mod_file}, "
                f"outside private verified snapshot {snap.snapshot_dir} (ambient shadowing refused)"
            )

        obj: Any = mod
        for part in attr_path.split("."):
            try:
                if not hasattr(obj, part):
                    raise PluginError(
                        f"out-of-tree plugin {name!r}: entry point {ep.value!r} missing attribute {part!r}"
                    )
                obj = getattr(obj, part)
            except PluginError:
                for leaked in set(sys.modules) - before_in_ctx:
                    sys.modules.pop(leaked, None)
                raise
            except Exception as exc:
                for leaked in set(sys.modules) - before_in_ctx:
                    sys.modules.pop(leaked, None)
                raise PluginError(
                    f"out-of-tree plugin {name!r}: failed resolving entry point {ep.value!r} attribute {part!r}: {exc}"
                ) from exc

        newly_loaded = sorted(set(sys.modules) - before_in_ctx)
        for new_name in newly_loaded:
            new_mod = sys.modules.get(new_name)
            new_file = getattr(new_mod, "__file__", None)
            if not isinstance(new_file, str):
                continue
            p = Path(new_file).resolve(strict=False)
            if p.is_relative_to(snap.snapshot_dir):
                if p.suffix.lower() in (".pyc", ".pyo") or "__pycache__" in p.parts:
                    for leaked in newly_loaded:
                        sys.modules.pop(leaked, None)
                    raise PluginError(
                        f"out-of-tree plugin import loaded unexpected bytecode inside plugin snapshot: {p}"
                    )
            elif not _is_verified_origin_for_module(
                p,
                module_name=new_name,
                tendcf_root=tendcf_root,
                snapshot_dir=snap.snapshot_dir,
                snap_pkgs=snap.allowed_top_pkgs,
            ):
                for leaked in newly_loaded:
                    sys.modules.pop(leaked, None)
                raise PluginError(
                    f"out-of-tree plugin {name!r} imported unexpected external module {new_name!r} from {p} "
                    f"(outside verified origin for {new_name!r})"
                )

    return obj


def load_configured_plugin(
    kind: str,
    name: str,
    *,
    config: Any | None = None,
    plugin_env: Path | None = None,
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    keyring_site_root: Path | None = None,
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
        site_root_fd=site_root_fd,
        keyring_site_root=keyring_site_root,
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
