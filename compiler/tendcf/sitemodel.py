"""Site Model data contract, schema validation, and lazy YAML frontend bridge.

`SiteModelError`, `Document`, `SiteModel`, and `SITE_FILES` live directly in
this module so exception and dataclass identity never split across plugin
reloads and importing `tendcf.cli` executes ZERO plugin code until a Site Model
is actually loaded (`load_document` / `load_site_model`).

YAML/JSON parsing (source-line tracking and duplicate-key refusal) lives in
the built-in YAML frontend plugin (`plugins/frontends/yaml/loader.py`), loaded
lazily through `tendcf.plugins.load_plugin("frontend", "yaml")`.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from .plugins import load_plugin


class SiteModelError(Exception):
    """An input could not be read, parsed, or validated."""


@dataclass
class Document:
    """A parsed input file plus the line of every mapping in it."""

    path: Path
    data: Any
    lines: dict[int, int] = field(default_factory=dict)
    sources: dict[int, tuple[Path, int | None]] = field(default_factory=dict)

    def line_of(self, mapping: Any) -> int | None:
        src = self.sources.get(id(mapping))
        if src is not None:
            return src[1]
        return self.lines.get(id(mapping))

    def where(self, mapping: Any) -> str:
        src = self.sources.get(id(mapping))
        if src is not None:
            src_path, src_line = src
            return f"{src_path}:{src_line}" if src_line else str(src_path)
        line = self.lines.get(id(mapping))
        return f"{self.path}:{line}" if line else str(self.path)


@dataclass
class SiteModel:
    services: Document
    roles: Document
    launchd_writers: Document
    user_scope: Document | None = None
    user_scope_root: Path | None = None
    user_scope_dir_fd: int | None = None


SITE_FILES: dict[str, str] = {
    "services": "services.yml",
    "roles": "roles.yml",
    "launchd_writers": "launchd-writers.yml",
}
OPTIONAL_SITE_FILES: dict[str, str] = {
    "user_scope": "user-scope.yml",
}
# Site Model file -> the tendcf schema that checks it.
SCHEMA_FOR: dict[str, str] = {
    "services": "services.schema.json",
    "roles": "roles.schema.json",
    "launchd_writers": "launchd-writers.schema.json",
}
USER_SCOPE_SCHEMA = "user-scope.schema.json"
GOAL_FILE_SCHEMA = "goal-file.schema.json"
SITE_LOCK_SCHEMA = "site-lock.schema.json"


def load_document(path: Path, *, tendcf_root: Path | None = None) -> Document:
    """Parse a `.yml`/`.yaml` or `.json` file via the in-tree YAML frontend plugin."""
    yaml_plugin = load_plugin("frontend", "yaml", tendcf_root=tendcf_root)
    return yaml_plugin.load_document(path)


def load_document_bytes(
    path: Path, raw_bytes: bytes, *, tendcf_root: Path | None = None
) -> Document:
    """Parse already-read bounded bytes via the in-tree YAML frontend plugin.

    Falls back to a private 0700 temp snapshot + `load_document()` when running
    against an older `--tendcf` checkout whose YAML plugin lacks `load_document_bytes`.
    """
    yaml_plugin = load_plugin("frontend", "yaml", tendcf_root=tendcf_root)
    if hasattr(yaml_plugin, "load_document_bytes"):
        return yaml_plugin.load_document_bytes(path, raw_bytes)
    suffix = path.suffix if path.suffix in (".yml", ".yaml", ".json") else ".yml"
    with tempfile.TemporaryDirectory(prefix="tendcf-legacy-doc-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        snap = Path(tmp_dir) / f"document{suffix}"
        snap.write_bytes(raw_bytes)
        try:
            doc: Document = yaml_plugin.load_document(snap)
        except (UnicodeDecodeError, RecursionError) as exc:
            raise SiteModelError(f"{path} could not be parsed: {exc}") from exc
    snap_keys = {snap, snap.resolve(strict=False)}
    doc.path = path
    if hasattr(doc, "sources") and isinstance(doc.sources, dict):
        doc.sources = {
            k: (path if (sp in snap_keys or sp.resolve(strict=False) in snap_keys) else sp, ln)
            for k, (sp, ln) in doc.sources.items()
        }
    return doc


def load_site_model(
    services: Path,
    roles: Path,
    launchd_writers: Path,
    *,
    tendcf_root: Path | None = None,
) -> SiteModel:
    """Load all three Site Model documents via the in-tree YAML frontend plugin."""
    yaml_plugin = load_plugin("frontend", "yaml", tendcf_root=tendcf_root)
    return yaml_plugin.load_site_model(services, roles, launchd_writers)


# L6 diagnostic opacity. A recipe (YAML or evaluated Nix) is untrusted: its
# values, mapping keys and file paths can carry private bytes (for example a
# `builtins.readFile ./private.txt` assigned to an integer field). Opaque
# findings therefore name only schema-derived facts: the schema pointer, the
# validator keyword and, for `type`, the schema's own expected type names.
_OPAQUE_MAX_FINDING = 240
_OPAQUE_MAX_TOKEN = 64
_OPAQUE_SAFE_TOKEN = re.compile(r"[^A-Za-z0-9._#$@-]")


def _opaque_token(raw: Any) -> str:
    """Bound and charset-restrict one schema-derived token (never instance data)."""
    return _OPAQUE_SAFE_TOKEN.sub("?", str(raw))[:_OPAQUE_MAX_TOKEN]


def _path_sort_key(err: Any) -> list[tuple[int, Any]]:
    """Type-safe ordering: YAML permits `int`/`bool` mapping keys beside `str` keys."""
    return [
        (0, p) if isinstance(p, int) and not isinstance(p, bool) else (1, str(p))
        for p in err.absolute_path
    ]


_STEP_AFTER_KEY = ("properties", "patternProperties", "prefixItems")
_STEP_IF_NOT_LAST = (
    "additionalProperties", "unevaluatedProperties", "items", "unevaluatedItems", "additionalItems",
)
_SKIP_WITH_KEY = ("allOf", "anyOf", "oneOf", "dependentSchemas")


def _declared_steps(schema_path: list[Any]) -> list[str | None]:
    """Align the schema path with the instance path, one entry per instance step.

    An entry is the schema-declared property name when that step descended
    through `properties` (the key is then schema text), else `None` (the step
    came from `additionalProperties`, `patternProperties`, `items`, ... and the
    instance key at that step is recipe data). Matching strictly per step stops
    a recipe key that merely equals some declared name elsewhere on the path
    (a bundle id `description`) from being shown.
    """
    steps: list[str | None] = []
    i, n = 0, len(schema_path)
    while i < n:
        el = schema_path[i]
        if el == "properties" and i + 1 < n:
            steps.append(str(schema_path[i + 1]))
            i += 2
        elif el in _STEP_AFTER_KEY and i + 1 < n:
            steps.append(None)
            i += 2
        elif el in _STEP_IF_NOT_LAST and i + 1 < n:
            steps.append(None)
            i += 1
        elif el in _SKIP_WITH_KEY and i + 1 < n:
            i += 2
        else:
            i += 1
    return steps


def opaque_schema_finding(err: Any, root: Any = None) -> str:
    """Render one jsonschema `ValidationError` without any instance-derived text.

    Never reads `err.instance` or `err.message` (which echo values). Instance
    mapping keys are shown only when that exact step descended through the
    schema's own `properties` (see `_declared_steps`); every other key becomes `*` (including YAML `int`/`bool`
    mapping keys, which are recipe data). A numeric step is shown only when it
    indexes an actual array in `root` (the instance that was validated); without
    `root` every non-declared step is `*`.
    """
    schema_path = list(err.absolute_schema_path)
    steps = _declared_steps(schema_path)
    pointer_parts = []
    node = root
    for idx, part in enumerate(err.absolute_path):
        declared = steps[idx] if idx < len(steps) else None
        if isinstance(part, str):
            pointer_parts.append(_opaque_token(part) if declared is not None and part == declared else "*")
        elif isinstance(part, int) and not isinstance(part, bool) and isinstance(node, list):
            pointer_parts.append(str(part))
        else:
            pointer_parts.append("*")
        try:
            node = node[part]
        except (TypeError, KeyError, IndexError):
            node = None
    pointer = "/" + "/".join(pointer_parts)
    schema_pointer = "/" + "/".join(_opaque_token(p) for p in schema_path)
    keyword = _opaque_token(err.validator)
    out = f"{pointer}: schema_violation ({keyword}) schema={schema_pointer}"
    if err.validator == "type":
        expected = err.validator_value
        names = expected if isinstance(expected, list) else [expected]
        out += " expected=" + ",".join(_opaque_token(n) for n in names[:4])
    elif err.validator == "required" and isinstance(err.instance, dict):
        # Names come from the schema's own `required` list; only membership of
        # the instance is consulted, never its content.
        missing = [n for n in err.validator_value if n not in err.instance]
        out += " missing=" + ",".join(_opaque_token(n) for n in missing[:4])
    return out[:_OPAQUE_MAX_FINDING]


def _opaque_label(section: str) -> str:
    """Logical Site Model section label; never the file or `--nix-entry` name."""
    return f"site-model#{section}"


class Schemas:
    """tendcf's `schema/` directory, loaded into one `$ref` registry.

    The registry is built the way `tools/schema_lint.py` builds its own,
    from each schema's `$id`, so a `$ref` across files resolves identically
    here and in the lint. Refuses symlinked `schema_dir` or symlinked/escaping
    `*.schema.json` files.
    """

    def __init__(self, schema_dir: Path) -> None:
        try:
            st_dir = os.lstat(schema_dir)
        except OSError as exc:
            raise SiteModelError(f"cannot inspect schema directory {schema_dir}: {exc}") from exc
        if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
            raise SiteModelError(f"schema directory must be a real non-symlink directory: {schema_dir}")
        try:
            resolved_dir = schema_dir.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise SiteModelError(f"cannot resolve schema directory {schema_dir}: {exc}") from exc

        self.schema_dir = resolved_dir
        self.schemas: dict[str, dict] = {}
        registry: Registry = Registry()
        paths = sorted(resolved_dir.glob("*.schema.json"))
        if not paths:
            raise SiteModelError(f"no *.schema.json under {schema_dir}")
        for path in paths:
            try:
                st_file = os.lstat(path)
            except OSError as exc:
                raise SiteModelError(f"cannot inspect schema {path}: {exc}") from exc
            if stat.S_ISLNK(st_file.st_mode) or not stat.S_ISREG(st_file.st_mode):
                raise SiteModelError(
                    f"schema file must be a real non-symlink regular file: {path}"
                )
            try:
                resolved_file = path.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise SiteModelError(f"cannot resolve schema {path}: {exc}") from exc
            if resolved_file.parent != resolved_dir:
                raise SiteModelError(
                    f"schema file {path} resolves outside {resolved_dir}: {resolved_file}"
                )
            try:
                schema = json.loads(resolved_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise SiteModelError(f"cannot read schema {path}: {exc}") from exc
            if "$id" not in schema:
                raise SiteModelError(f"{path} has no $id — relative $refs cannot resolve")
            self.schemas[path.name] = schema
            registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
        self.registry = registry

    def validator(self, name: str) -> Draft202012Validator:
        if name not in self.schemas:
            raise SiteModelError(f"tendcf has no schema named {name} under {self.schema_dir}")
        return Draft202012Validator(
            self.schemas[name], registry=self.registry, format_checker=FormatChecker()
        )

    def opaque_errors(self, name: str, instance: Any) -> list[str]:
        """Every validation error as a bounded, instance-free (`L6`) diagnostic."""
        validator = self.validator(name)
        return [
            opaque_schema_finding(err, instance)
            for err in sorted(validator.iter_errors(instance), key=_path_sort_key)
        ]

    def errors(self, name: str, instance: Any) -> list[str]:
        """Every validation error as `pointer: message`, best-first."""
        validator = self.validator(name)
        found = []
        for err in sorted(validator.iter_errors(instance), key=_path_sort_key):
            pointer = "/" + "/".join(str(p) for p in err.absolute_path)
            found.append(f"{pointer}: {err.message}")
        return found


def validate_site_model(model: SiteModel, schemas: Schemas, *, opaque: bool = False) -> list[str]:
    """Schema-validate every Site Model file; returns findings (empty = OK).

    `opaque=True` (release/CI paths, both frontends) emits `L6` findings that
    never echo recipe-derived values, keys or filesystem paths.
    """
    findings: list[str] = []
    checks = [(section, getattr(model, section), name) for section, name in SCHEMA_FOR.items()]
    if model.user_scope is not None:
        checks.append(("user_scope", model.user_scope, USER_SCOPE_SCHEMA))
    for section, doc, schema_name in checks:
        if opaque:
            label = _opaque_label(section)
            errs = schemas.opaque_errors(schema_name, doc.data)
        else:
            label = str(doc.path)
            errs = schemas.errors(schema_name, doc.data)
        for err in errs:
            findings.append(f"{label}: {err}")
    return findings
