# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned, derandomized `hypothesis` differential property suite: Nix importer vs YAML twins.

Validates `tendcf.nix_importer` (D49 / B7 / #259) against independently constructed
YAML Site Model equivalents loaded via the built-in YAML frontend plugin
(`plugins/frontends/yaml/loader.py`), schema-checked against `schema/`, and
compiled via `tendcf.compile.compile_host` into canonical RFC 8785 JCS goal files
(zero live `nix` binary required).

Properties verified:
1. Byte-for-byte determinism across arbitrary JSON object key permutations and
   order-insensitive list permutations (`StartCalendarInterval`, systemd `after`
   / `wants`, distinct-key `Environment` lists, unsupported `homebrew` lists),
   covering `to_json`, `to_canonical_json_bytes`, `to_yaml`, `nix_module`, and
   compiled RFC 8785 JCS output.
2. Differential parity against independently constructed YAML twins for:
   - macOS `launchd.user.agents` + `home.file` (user scope): full disk write ->
     YAML frontend load -> schema check -> `compile_host` RFC 8785 JCS parity,
     zero carried symlinks, `single_writer_disclosure`, and `nix_subset` check.
   - macOS `environment.etc` (host scope): full disk write -> YAML frontend load
     -> schema check -> `compile_host` RFC 8785 JCS parity.
   - Linux `systemd.services` + `environment.etc` (host scope): YAML frontend
     load -> schema check -> exact document/staged-file parity -> `select_services`
     and `conflict_check` parity -> identical fail-closed `compile_host` refusal
     on the unbuilt Step 6 `systemd` renderer (and identical JCS refusal/output
     on `nixos`).
3. Fail-closed negative invariants (zero sentinel leakage per L6):
   - Any injected E9 privileged home path (exact parity with
     `tools/v11_contract.py:HOME_PRIVILEGED_RELPATHS_FOLDED`, proper ancestors,
     case-folding variants, child suffixes, or `target` override) raises
     `PrivilegedPathError(code="privileged_home_path_refused")`.
   - Credential home paths, privileged `/etc` paths, `tendcf` validator state
     paths, and symlink entries fail closed (`refuse` or `not_carried`).
   - Any injected `launchd.daemons` entry fails closed to `not_carried`
     (`privileged_scope_refused` on darwin; `unsupported_family` on linux) and
     never enters `services_doc`, `launchd_writers_doc`, or `nix_module`, without
     perturbing co-resident valid `launchd.user.agents`.
   - Reserved `device-trust` / `supervision` identifiers in `domain`, `role`, or
     `user_scope_domain` always raise `NixImportError(code="reserved_privileged_name")`.
   - Synthetic secret tokens (constructed strictly via runtime string
     concatenation — zero raw literals) injected into env maps, argv/ExecStart,
     descriptions, working directories, systemd unit lists, file text
     (JSON/TOML/YAML/assignment), `users.users`, or attribute keys always fail
     closed (`secret_field_refused`) with zero sentinel leakage in exceptions,
     JSON, canonical JCS, YAML, `nix_module`, or subprocess stdout/stderr.
4. Subprocess CLI (`python -B -m tendcf.nix_importer` with
   `PYTHONDONTWRITEBYTECODE=1`) agrees with in-process import and compiles to the
   same RFC 8785 JCS goal file as the direct YAML twin.

All tests are derandomized (`derandomize=True`, `database=None`, `deadline=None`).
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st
import pytest
import rfc8785
import yaml

from tendcf.compile import (
    CompileError,
    HostSpec,
    compile_host,
    conflict_check,
    select_services,
)
from tendcf.nix_importer import (
    HOME_PRIVILEGED_RELPATHS_FOLDED,
    HOST_PRIVILEGED_ETC_RELPATHS_FOLDED,
    IMPORTER_CREDENTIAL_HOME_RELPATHS_FOLDED,
    NOT_CARRIED_REASONS,
    RESERVED_PRIVILEGED_DOMAINS,
    SINGLE_WRITER_DISCLOSURE_TEXT,
    ImportOptions,
    NixImportError,
    PrivilegedPathError,
    SecretFieldRefusedError,
    UnsafePathError,
    import_nix_json,
    import_nix_snapshot,
    write_import_output,
)
from tendcf.nix_subset import validate_closure
from tendcf.sitemodel import (
    Document,
    Schemas,
    SiteModel,
    load_document,
    load_document_bytes,
    load_site_model,
    validate_site_model,
)
from tendcf.user_scope import HostUser

COMPILER_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = COMPILER_DIR.parent
EXAMPLE_TRUST_PATH = COMPILER_DIR / "examples" / "site" / "device-trust.json"

HOST_KEY = "ed25519:" + "a1" * 32
_SCHEMAS = Schemas(REPO_ROOT / "schema")
_BASE_TRUST = json.loads(EXAMPLE_TRUST_PATH.read_text(encoding="utf-8"))


def _load_v11_contract() -> Any:
    mod_name = "_tendcf_diff_prop_v11_contract"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    script = REPO_ROOT / "tools" / "v11_contract.py"
    spec = importlib.util.spec_from_file_location(mod_name, script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


V11_CONTRACT = _load_v11_contract()


# ---------------------------------------------------------------------------
# Helpers: trust fixtures, YAML twin loader, permutation, secret builders
# ---------------------------------------------------------------------------


def _device_trust_for(supervisor: str) -> dict[str, Any]:
    trust = json.loads(json.dumps(_BASE_TRUST))
    trust["entries"]["supervisor"] = {"host": {"name": supervisor, "state": "present"}}
    return trust


def _host_spec(
    *,
    name: str,
    platform: str,
    supervisor: str,
    user: str | None = None,
) -> HostSpec:
    users = {user: HostUser(owner=user, group="staff", home=f"/Users/{user}")} if user else {}
    return HostSpec(
        name=name,
        platform=platform,
        supervisor=supervisor,
        key=HOST_KEY,
        device_trust=_device_trust_for(supervisor),
        users=users,
    )


def _normalize_id(raw_name: str) -> str:
    candidate = re.sub(r"[^a-z0-9-]+", "-", raw_name.lower()).strip("-")
    return re.sub(r"-{2,}", "-", candidate)


def _dump_yaml_bytes(data: dict[str, Any], *, sort_keys: bool = False) -> bytes:
    return yaml.safe_dump(data, sort_keys=sort_keys, allow_unicode=True).encode("utf-8")


def _load_yaml_model_from_dicts(
    label: str,
    *,
    services_doc: dict[str, Any],
    roles_doc: dict[str, Any],
    launchd_writers_doc: dict[str, Any],
    user_scope_doc: dict[str, Any] | None,
    sort_keys: bool = False,
) -> SiteModel:
    """Round-trip documents through the compiler's built-in YAML frontend plugin."""
    services = load_document_bytes(
        Path(f"{label}/services.yml"), _dump_yaml_bytes(services_doc, sort_keys=sort_keys)
    )
    roles = load_document_bytes(
        Path(f"{label}/roles.yml"), _dump_yaml_bytes(roles_doc, sort_keys=sort_keys)
    )
    writers = load_document_bytes(
        Path(f"{label}/launchd-writers.yml"),
        _dump_yaml_bytes(launchd_writers_doc, sort_keys=sort_keys),
    )
    user_scope = (
        load_document_bytes(
            Path(f"{label}/user-scope.yml"), _dump_yaml_bytes(user_scope_doc, sort_keys=sort_keys)
        )
        if user_scope_doc is not None
        else None
    )
    return SiteModel(
        services=services,
        roles=roles,
        launchd_writers=writers,
        user_scope=user_scope,
    )


def _write_yaml_twin_dir(
    root: Path,
    *,
    services_doc: dict[str, Any],
    roles_doc: dict[str, Any],
    launchd_writers_doc: dict[str, Any],
    user_scope_doc: dict[str, Any] | None,
    staged_files: dict[str, str],
) -> SiteModel:
    """Write an independently built YAML twin to disk and reload via YAML frontend."""
    root.mkdir(parents=True, exist_ok=True)
    # Deliberately reverse top-level key order so YAML load tests canonicalization too.
    (root / "services.yml").write_bytes(_dump_yaml_bytes(services_doc, sort_keys=False))
    (root / "roles.yml").write_bytes(_dump_yaml_bytes(roles_doc, sort_keys=False))
    (root / "launchd-writers.yml").write_bytes(
        _dump_yaml_bytes(launchd_writers_doc, sort_keys=False)
    )
    user_scope: Document | None = None
    if user_scope_doc is not None:
        (root / "user-scope.yml").write_bytes(_dump_yaml_bytes(user_scope_doc, sort_keys=False))
        user_scope = load_document(root / "user-scope.yml")
    for rel_path, content in staged_files.items():
        dest = root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
    loaded = load_site_model(
        root / "services.yml", root / "roles.yml", root / "launchd-writers.yml"
    )
    return SiteModel(
        services=loaded.services,
        roles=loaded.roles,
        launchd_writers=loaded.launchd_writers,
        user_scope=user_scope,
    )


def _load_imported_dir(root: Path) -> SiteModel:
    """Load an `write_import_output(..., output_format='yaml')` dir via YAML frontend."""
    loaded = load_site_model(
        root / "services.yml", root / "roles.yml", root / "launchd-writers.yml"
    )
    us_path = root / "user-scope.yml"
    user_scope = load_document(us_path) if us_path.exists() else None
    return SiteModel(
        services=loaded.services,
        roles=loaded.roles,
        launchd_writers=loaded.launchd_writers,
        user_scope=user_scope,
    )


def _assert_valid_nix_subset(nix_text: str) -> None:
    closure = validate_closure(
        "site.nix",
        lambda rel: nix_text.encode("utf-8") if rel == "site.nix" else b"",
        lambda _rel: False,
    )
    assert set(closure) == {"site.nix"}


def _permute_snapshot(node: Any, rng: random.Random, *, path: tuple[str, ...] = ()) -> Any:
    """Recursively shuffle dict key order and order-insensitive list elements."""
    if isinstance(node, dict):
        keys = list(node.keys())
        rng.shuffle(keys)
        return {k: _permute_snapshot(node[k], rng, path=(*path, k)) for k in keys}
    if isinstance(node, list):
        items = [_permute_snapshot(item, rng, path=path) for item in node]
        leaf = path[-1] if path else ""
        # Permute only semantically order-insensitive lists (never argv / ProgramArguments).
        is_unordered_list = leaf in {
            "StartCalendarInterval",
            "after",
            "wants",
            "casks",
            "brews",
            "taps",
        } or (
            leaf == "Environment"
            and all(isinstance(x, str) and "=" in x for x in items)
            and len({x.split("=", 1)[0] for x in items}) == len(items)
        )
        if is_unordered_list and len(items) > 1:
            rng.shuffle(items)
        return items
    return node


def _build_synthetic_secret(kind: str, suffix: str) -> tuple[str, str]:
    """Return `(payload_value, sentinel)` constructed strictly via concatenation."""
    clean = re.sub(r"[^A-Za-z0-9]", "", suffix) or "Ab12"
    padded_alnum = (clean + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")[:24]
    if kind == "gh":
        tok = "gh" + "p_" + padded_alnum
        return tok, tok
    if kind == "sk":
        tok = "s" + "k-" + padded_alnum
        return tok, tok
    if kind == "slack":
        tok = "xo" + "xb-" + padded_alnum[:12] + "-" + "012345"
        return tok, tok
    if kind == "aws":
        body = (clean.upper() + "0123456789ABCDEF")[:16]
        tok = "AK" + "IA" + body
        return tok, tok
    if kind == "bearer":
        tok = "synth" + padded_alnum[:14]
        return "Bea" + "rer " + tok, tok
    if kind == "jwt":
        seg = "ey" + "J" + padded_alnum[:10]
        tok = seg + "." + seg + "." + "sig" + padded_alnum[:10]
        return tok, tok
    if kind == "url":
        pw = "synthpw" + clean[:10]
        return "https://alice:" + pw + "@db.example.invalid/app", pw
    if kind == "pem":
        marker = "BEGIN " + "SYNTHETIC PRIVATE KEY"
        return "-----" + marker + "-----\n" + padded_alnum + "\n", padded_alnum
    # Default: hex high-entropy value paired with `key = ...` assignments.
    hex_body = (
        "".join(f"{ord(ch):02x}" for ch in clean) + "0123456789abcdef0123456789abcdef"
    )[:32]
    return hex_body, hex_body


def _subproc_env() -> dict[str, str]:
    return {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


# ---------------------------------------------------------------------------
# Spec dataclasses & independent YAML twin builders
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LaunchdAgentSpec:
    raw_name: str
    svc_name: str
    enabled: bool
    label: str
    use_program_str: bool
    argv: tuple[str, ...]
    description: str | None
    working_dir: str | None
    run_at_load: bool | None
    keep_alive: bool | str | None  # bool | "structured" | None
    start_interval: int | None
    calendar_intervals: tuple[dict[str, int], ...]
    secretspec_env: tuple[str, ...]
    literal_env: tuple[tuple[str, str], ...]
    explicit_user: bool
    add_unsupported_stdout: bool


@dataclass(frozen=True)
class SystemdServiceSpec:
    raw_name: str
    svc_name: str
    unit_name: str
    enabled: bool
    exec_as_str: bool
    argv: tuple[str, ...]
    description: str | None
    working_dir: str | None
    restart: str | None
    runs_as: str | None
    after_units: tuple[str, ...]
    wants_units: tuple[str, ...]
    env_style: str  # "dict" | "list" | "single"
    secretspec_env: tuple[str, ...]
    literal_env: tuple[tuple[str, str], ...]
    top_env: tuple[str, ...]


@dataclass(frozen=True)
class FileSpec:
    key_rel: str
    dest_rel: str
    enabled: bool
    text: str
    mode_input: str | None
    executable: bool
    resolved_mode: str
    owner: str | None = None
    group: str | None = None


def _build_darwin_user_snapshot(
    agents: list[LaunchdAgentSpec],
    home_files: list[FileSpec],
    user: str,
    *,
    include_homebrew: bool = False,
) -> dict[str, Any]:
    snap: dict[str, Any] = {}
    if agents:
        agent_map: dict[str, Any] = {}
        for spec in agents:
            sc: dict[str, Any] = {"Label": spec.label}
            if spec.use_program_str:
                sc["Program"] = spec.argv[0]
            else:
                sc["ProgramArguments"] = list(spec.argv)
            if spec.run_at_load is not None:
                sc["RunAtLoad"] = spec.run_at_load
            if spec.keep_alive == "structured":
                sc["KeepAlive"] = {"SuccessfulExit": False}
            elif spec.keep_alive is not None:
                sc["KeepAlive"] = spec.keep_alive
            if spec.start_interval is not None:
                sc["StartInterval"] = spec.start_interval
            if spec.calendar_intervals:
                if len(spec.calendar_intervals) == 1:
                    sc["StartCalendarInterval"] = dict(spec.calendar_intervals[0])
                else:
                    sc["StartCalendarInterval"] = [dict(c) for c in spec.calendar_intervals]
            if spec.working_dir is not None:
                sc["WorkingDirectory"] = spec.working_dir
            if spec.explicit_user:
                sc["UserName"] = user
            env_dict = {k: k for k in spec.secretspec_env}
            for k, v in spec.literal_env:
                env_dict[k] = v
            if env_dict:
                sc["EnvironmentVariables"] = env_dict
            if spec.add_unsupported_stdout:
                sc["StandardOutPath"] = "/tmp/synthetic-agent.log"
            entry: dict[str, Any] = {"serviceConfig": sc}
            if not spec.enabled:
                entry["enable"] = False
            elif spec.description is not None:
                entry["description"] = spec.description
            agent_map[spec.raw_name] = entry
        snap["launchd"] = {"user": {"agents": agent_map}}
    if home_files:
        fmap: dict[str, Any] = {}
        for fs in home_files:
            entry = {"text": fs.text}
            if fs.dest_rel != fs.key_rel:
                entry["target"] = fs.dest_rel
            if not fs.enabled:
                entry["enable"] = False
            if fs.mode_input is not None:
                entry["mode"] = fs.mode_input
            if fs.executable:
                entry["executable"] = True
            fmap[fs.key_rel] = entry
        snap["home"] = {"file": fmap}
    if include_homebrew:
        snap["homebrew"] = {
            "casks": ["synthetic-zeta", "synthetic-alpha"],
            "brews": ["synthetic-tool-b", "synthetic-tool-a"],
        }
    return snap


def _build_yaml_twin_darwin_user(
    agents: list[LaunchdAgentSpec],
    home_files: list[FileSpec],
    *,
    host: str,
    user: str,
    domain: str,
    bundle: str,
    role: str,
    launchd_domain: str,
    user_scope_domain: str,
    user_scope_bundle: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any] | None, dict[str, str]]:
    """Independently construct the exact YAML twin Site Model for a darwin user spec."""
    services: list[dict[str, Any]] = []
    labels: list[str] = []
    for spec in sorted(agents, key=lambda s: s.svc_name):
        if not spec.enabled:
            continue
        ld: dict[str, Any] = {"label": spec.label, "domain": launchd_domain}
        if spec.run_at_load is not None:
            ld["run_at_load"] = spec.run_at_load
        if isinstance(spec.keep_alive, bool):
            ld["keep_alive"] = spec.keep_alive
        svc: dict[str, Any] = {
            "name": spec.svc_name,
            "domain": domain,
            "bundle": bundle,
            "platform": "macos",
            "hosts": [host],
            "runs_as": user,
            "command": [spec.argv[0]] if spec.use_program_str else list(spec.argv),
            "managed_by": "cfengine",
            "launchd": ld,
            "provides": [f"service:{spec.svc_name}"],
        }
        if spec.description is not None:
            svc["description"] = spec.description
        if spec.working_dir is not None:
            svc["working_dir"] = spec.working_dir
        if spec.secretspec_env:
            env_sorted = sorted(spec.secretspec_env)
            svc["env"] = {k: k for k in env_sorted}
            svc["requires"] = [f"secret:{k}" for k in env_sorted]
        notes: list[str] = []
        if spec.start_interval is not None:
            notes.append(f"start_interval={spec.start_interval}")
        if spec.calendar_intervals:
            cal_sorted = sorted(
                (dict(c) for c in spec.calendar_intervals),
                key=lambda d: (
                    d.get("Month", -1),
                    d.get("Day", -1),
                    d.get("Weekday", -1),
                    d.get("Hour", -1),
                    d.get("Minute", -1),
                ),
            )
            notes.append(
                "start_calendar_interval="
                + json.dumps(cal_sorted, sort_keys=True, separators=(",", ":"))
            )
        if notes:
            svc["platform_notes"] = "; ".join(notes)
        services.append(svc)
        labels.append(spec.label)

    services_doc: dict[str, Any] = {
        "contract_version": 4,
        "domains": {
            domain: {
                "description": "Imported darwin user-scope services (one-shot B7 import)",
                "comprehensive": False,
                "opt_out_reason": "not-yet-migrated",
            }
        },
        "bundles": {
            bundle: {
                "description": "Imported darwin services bundle",
                "domain": domain,
            }
        },
        "services": services,
    }
    role_entry: dict[str, Any] = {
        "description": "Imported darwin user-scope host role",
        "main": host,
    }
    if services:
        role_entry["provides"] = [f"service:{s['name']}" for s in services]
    roles_doc: dict[str, Any] = {"contract_version": 1, "roles": {role: role_entry}}

    if labels:
        writers = [
            {
                "label": lbl,
                "writer": "cfengine",
                "note": "Imported from nix-darwin pure-data snapshot (B7).",
            }
            for lbl in sorted(labels)
        ]
    else:
        writers = [
            {
                "label": "org.tendcf.execd",
                "writer": "tendcf-install",
                "note": "Placeholder launchd writer entry for non-launchd import.",
            }
        ]
    launchd_writers_doc: dict[str, Any] = {
        "contract_version": 2,
        "domain": {
            "description": "Launchd label namespace (one-shot B7 import)",
            "comprehensive": False,
            "opt_out_reason": "not-yet-migrated",
        },
        "writers": writers,
    }

    staged: dict[str, str] = {}
    us_files: list[dict[str, Any]] = []
    for fs in sorted((f for f in home_files if f.enabled), key=lambda f: (f.dest_rel, user)):
        rel_staged = f"files/home/{fs.dest_rel}"
        staged[rel_staged] = fs.text
        us_files.append(
            {
                "state": "present",
                "domain": user_scope_domain,
                "bundle": user_scope_bundle,
                "platforms": ["macos"],
                "hosts": [host],
                "home_path": fs.dest_rel,
                "user": user,
                "mode": fs.resolved_mode,
                "source": rel_staged,
                "conflict_policy": "refuse",
            }
        )
    user_scope_doc: dict[str, Any] | None = None
    if us_files:
        user_scope_doc = {
            "contract_version": 1,
            "domains": {
                user_scope_domain: {
                    "description": "Imported darwin pure-data managed files (one-shot B7 import)",
                    "comprehensive": False,
                    "opt_out_reason": "not-yet-migrated",
                }
            },
            "bundles": {
                user_scope_bundle: {
                    "description": "Imported pure-data managed files bundle",
                    "domain": user_scope_domain,
                }
            },
            "files": us_files,
        }
    return services_doc, roles_doc, launchd_writers_doc, user_scope_doc, staged


def _build_etc_snapshot(etc_files: list[FileSpec]) -> dict[str, Any]:
    fmap: dict[str, Any] = {}
    for fs in etc_files:
        entry: dict[str, Any] = {"text": fs.text}
        if fs.dest_rel != fs.key_rel:
            entry["target"] = fs.dest_rel
        if not fs.enabled:
            entry["enable"] = False
        if fs.mode_input is not None:
            entry["mode"] = fs.mode_input
        if fs.executable:
            entry["executable"] = True
        if fs.owner is not None:
            entry["user"] = fs.owner
        if fs.group is not None:
            entry["group"] = fs.group
        fmap[fs.key_rel] = entry
    return {"environment": {"etc": fmap}} if fmap else {}


def _build_yaml_twin_etc_host(
    services: list[SystemdServiceSpec],
    etc_files: list[FileSpec],
    *,
    platform: str,
    host: str,
    domain: str,
    bundle: str,
    role: str,
    user_scope_domain: str,
    user_scope_bundle: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any] | None, dict[str, str]]:
    """Independently construct the YAML twin for host-scope `systemd.services` + `environment.etc`."""
    tendcf_plat = "macos" if platform == "darwin" else "linux"
    default_group = "wheel" if platform == "darwin" else "root"

    enabled_names = {s.svc_name for s in services if s.enabled}
    svc_docs: list[dict[str, Any]] = []
    for spec in sorted(services, key=lambda s: s.svc_name):
        if not spec.enabled:
            continue
        after_sorted = sorted(set(spec.after_units))
        wants_sorted = sorted(set(spec.wants_units))
        notes = ["systemd_scope=system"]
        if spec.restart is not None:
            notes.append(f"restart={spec.restart}")
        if after_sorted:
            notes.append("after=" + ",".join(after_sorted))
        if wants_sorted:
            notes.append("wants=" + ",".join(wants_sorted))
        env_keys = sorted(set(spec.secretspec_env) | set(spec.top_env))
        depends_on: set[str] = set()
        requires: set[str] = {f"secret:{k}" for k in env_keys}
        for unit in sorted(set(after_sorted) | set(wants_sorted)):
            if unit.endswith(".service"):
                dep_id = _normalize_id(unit[: -len(".service")])
                if dep_id != spec.svc_name:
                    requires.add(f"service:{dep_id}")
                    if dep_id in enabled_names and unit in after_sorted:
                        depends_on.add(dep_id)
            elif unit.endswith(".target"):
                if "network" in unit.lower():
                    requires.add(f"network:{unit}")
                else:
                    requires.add(f"class:{unit}")
            else:
                requires.add(f"class:{unit}")
        svc: dict[str, Any] = {
            "name": spec.svc_name,
            "domain": domain,
            "bundle": bundle,
            "platform": "linux",
            "hosts": [host],
            "runs_as": spec.runs_as or "root",
            "command": list(spec.argv),
            "managed_by": "cfengine",
            "systemd": {"unit": spec.unit_name},
            "provides": [f"service:{spec.svc_name}"],
            "platform_notes": "; ".join(notes),
        }
        if spec.description is not None:
            svc["description"] = spec.description
        if spec.working_dir is not None:
            svc["working_dir"] = spec.working_dir
        if env_keys:
            svc["env"] = {k: k for k in env_keys}
        if depends_on:
            svc["depends_on"] = sorted(depends_on)
        if requires:
            svc["requires"] = sorted(requires)
        svc_docs.append(svc)

    services_doc: dict[str, Any] = {
        "contract_version": 4,
        "domains": {
            domain: {
                "description": f"Imported {platform} host-scope services (one-shot B7 import)",
                "comprehensive": False,
                "opt_out_reason": "not-yet-migrated",
            }
        },
        "bundles": {
            bundle: {
                "description": f"Imported {platform} services bundle",
                "domain": domain,
            }
        },
        "services": svc_docs,
    }
    role_entry: dict[str, Any] = {
        "description": f"Imported {platform} host-scope host role",
        "main": host,
    }
    if svc_docs:
        role_entry["provides"] = [f"service:{s['name']}" for s in svc_docs]
    roles_doc: dict[str, Any] = {"contract_version": 1, "roles": {role: role_entry}}
    launchd_writers_doc: dict[str, Any] = {
        "contract_version": 2,
        "domain": {
            "description": "Launchd label namespace (one-shot B7 import)",
            "comprehensive": False,
            "opt_out_reason": "not-yet-migrated",
        },
        "writers": [
            {
                "label": "org.tendcf.execd",
                "writer": "tendcf-install",
                "note": "Placeholder launchd writer entry for non-launchd import.",
            }
        ],
    }

    staged: dict[str, str] = {}
    us_files: list[dict[str, Any]] = []
    for fs in sorted((f for f in etc_files if f.enabled), key=lambda f: f"/etc/{f.dest_rel}"):
        rel_staged = f"files/etc/{fs.dest_rel}"
        staged[rel_staged] = fs.text
        us_files.append(
            {
                "state": "present",
                "domain": user_scope_domain,
                "bundle": user_scope_bundle,
                "platforms": [tendcf_plat],
                "hosts": [host],
                "path": f"/etc/{fs.dest_rel}",
                "owner": fs.owner or "root",
                "group": fs.group or default_group,
                "mode": fs.resolved_mode,
                "source": rel_staged,
                "conflict_policy": "refuse",
            }
        )
    user_scope_doc: dict[str, Any] | None = None
    if us_files:
        user_scope_doc = {
            "contract_version": 1,
            "domains": {
                user_scope_domain: {
                    "description": f"Imported {platform} pure-data managed files (one-shot B7 import)",
                    "comprehensive": False,
                    "opt_out_reason": "not-yet-migrated",
                }
            },
            "bundles": {
                user_scope_bundle: {
                    "description": "Imported pure-data managed files bundle",
                    "domain": user_scope_domain,
                }
            },
            "files": us_files,
        }
    return services_doc, roles_doc, launchd_writers_doc, user_scope_doc, staged


def _build_linux_host_snapshot(
    services: list[SystemdServiceSpec],
    etc_files: list[FileSpec],
) -> dict[str, Any]:
    snap: dict[str, Any] = _build_etc_snapshot(etc_files)
    if services:
        smap: dict[str, Any] = {}
        for spec in services:
            sc: dict[str, Any] = {}
            if spec.exec_as_str:
                sc["ExecStart"] = " ".join(spec.argv)
            else:
                sc["ExecStart"] = list(spec.argv)
            if spec.working_dir is not None:
                sc["WorkingDirectory"] = spec.working_dir
            if spec.restart is not None:
                sc["Restart"] = spec.restart
            if spec.runs_as is not None:
                sc["User"] = spec.runs_as
            env_items = [(k, k) for k in spec.secretspec_env] + list(spec.literal_env)
            if env_items:
                if spec.env_style == "dict":
                    sc["Environment"] = dict(env_items)
                elif spec.env_style == "single" and len(env_items) == 1:
                    k, v = env_items[0]
                    sc["Environment"] = f"{k}={v}"
                else:
                    sc["Environment"] = [f"{k}={v}" for k, v in env_items]
            entry: dict[str, Any] = {"serviceConfig": sc}
            if not spec.enabled:
                entry["enable"] = False
            if spec.description is not None:
                entry["description"] = spec.description
            if spec.after_units:
                entry["after"] = list(spec.after_units)
            if spec.wants_units:
                entry["wants"] = list(spec.wants_units)
            if spec.top_env:
                entry["environment"] = {k: k for k in spec.top_env}
            smap[spec.raw_name] = entry
        snap["systemd"] = {"services": smap}
    return snap


# ---------------------------------------------------------------------------
# Hypothesis strategies (small, realistic, non-colliding, fast)
# ---------------------------------------------------------------------------

_SAFE_HOSTS = ("mac-dev.example.invalid", "node-01.example.invalid", "edge-a")
_SAFE_USERS = ("alice", "bob", "carol")
_SAFE_DOMAINS = ("imported-apps", "workstation-apps", "user-services")
_SAFE_BUNDLES = ("apps-bundle", "imported-services", "core-bundle")
_SAFE_ROLES = ("workstation", "primary-host", "imported-node")
_SAFE_US_DOMAINS = ("imported-files", "desktop-files")
_SAFE_US_BUNDLES = ("imported-files", "desktop-bundle")

_SECRETSPEC_KEYS = (
    "UPSTREAM_REF",
    "SYNC_ENDPOINT_KEY",
    "METRICS_INGEST_KEY",
    "WEBHOOK_SLOT_REF",
)
_BENIGN_LITERAL_ENV = (
    ("LOG_LEVEL", "info"),
    ("APP_MODE", "quiet"),
    ("CACHE_TTL", "120"),
    ("COLOR_MODE", "off"),
)
_SAFE_DESCRIPTIONS = (
    "Synthetic background worker",
    'Quoted "label" and ${literal_var}',
    "Periodic sync job (pure data)",
    "Metrics collector daemon",
)
_SAFE_WORKDIRS = ("/var/lib/synthetic", "/usr/local/share/app", "/Users/alice/work", "/")
_SAFE_EXES = (
    "/usr/local/bin/synth-worker",
    "/opt/local/bin/synth-sync",
    "/usr/bin/env-helper",
)
_SAFE_ARGS = ("--quiet", "--port", "9400", "--host", "node.example.invalid", "--mode=fast")
_UNIX_OWNERS = ("root", "daemon", "alice", "bob")
_UNIX_GROUPS = ("root", "wheel", "staff")
_SYSTEMD_RESTARTS = ("no", "on-success", "on-failure", "always")

_RAW_STEMS = st.from_regex(r"[a-z][a-z0-9]{1,8}(?:[_-][a-z0-9]{1,6})?", fullmatch=True)
_SAFE_REL_SUBDIRS = st.sampled_from(["synth-app", "demo-tool", "app-cfg", "notes-dir", "metrics"])
_SAFE_FILENAMES = st.sampled_from(["settings.toml", "app.conf", "worker.ini", "info.txt", "run.sh"])


@st.composite
def _launchd_agents_strategy(draw: Any) -> list[LaunchdAgentSpec]:
    raw_names = draw(
        st.lists(
            _RAW_STEMS,
            min_size=0,
            max_size=3,
            unique_by=_normalize_id,
        )
    )
    specs: list[LaunchdAgentSpec] = []
    for raw_name in raw_names:
        svc_name = _normalize_id(raw_name)
        enabled = draw(st.sampled_from([True, True, True, False]))
        label = f"com.example.synth.{svc_name}"
        exe = draw(st.sampled_from(_SAFE_EXES))
        use_program_str = draw(st.booleans())
        extra_args = [] if use_program_str else draw(st.lists(st.sampled_from(_SAFE_ARGS), max_size=3))
        argv = (exe, *extra_args)
        description = draw(st.one_of(st.none(), st.sampled_from(_SAFE_DESCRIPTIONS)))
        working_dir = draw(st.one_of(st.none(), st.sampled_from(_SAFE_WORKDIRS)))
        run_at_load = draw(st.one_of(st.none(), st.booleans()))
        keep_alive = draw(st.sampled_from([None, True, False, "structured"]))
        start_interval = draw(st.one_of(st.none(), st.integers(min_value=10, max_value=3600)))
        cal_count = draw(st.integers(min_value=0, max_value=2))
        cal_list: list[dict[str, int]] = []
        for _ in range(cal_count):
            entry: dict[str, int] = {"Minute": draw(st.integers(min_value=0, max_value=59))}
            if draw(st.booleans()):
                entry["Hour"] = draw(st.integers(min_value=0, max_value=23))
            if draw(st.booleans()):
                entry["Weekday"] = draw(st.integers(min_value=0, max_value=7))
            cal_list.append(entry)
        secretspec_env = tuple(
            draw(st.lists(st.sampled_from(_SECRETSPEC_KEYS), max_size=2, unique=True))
        )
        literal_env = tuple(
            draw(
                st.lists(
                    st.sampled_from(_BENIGN_LITERAL_ENV),
                    max_size=2,
                    unique_by=lambda kv: kv[0],
                )
            )
        )
        explicit_user = draw(st.booleans())
        add_unsupported_stdout = draw(st.booleans())
        specs.append(
            LaunchdAgentSpec(
                raw_name=raw_name,
                svc_name=svc_name,
                enabled=enabled,
                label=label,
                use_program_str=use_program_str,
                argv=argv,
                description=description,
                working_dir=working_dir,
                run_at_load=run_at_load,
                keep_alive=keep_alive,
                start_interval=start_interval,
                calendar_intervals=tuple(cal_list),
                secretspec_env=secretspec_env,
                literal_env=literal_env,
                explicit_user=explicit_user,
                add_unsupported_stdout=add_unsupported_stdout,
            )
        )
    return specs


@st.composite
def _systemd_services_strategy(draw: Any) -> list[SystemdServiceSpec]:
    raw_names = draw(
        st.lists(
            _RAW_STEMS,
            min_size=0,
            max_size=3,
            unique_by=_normalize_id,
        )
    )
    specs: list[SystemdServiceSpec] = []
    prior_enabled_units: list[str] = []
    for raw_name in raw_names:
        svc_name = _normalize_id(raw_name)
        unit_name = raw_name if raw_name.endswith(".service") else f"{raw_name}.service"
        enabled = draw(st.sampled_from([True, True, True, False]))
        exe = draw(st.sampled_from(_SAFE_EXES))
        extra_args = draw(st.lists(st.sampled_from(_SAFE_ARGS), max_size=3))
        argv = (exe, *extra_args)
        exec_as_str = draw(st.booleans())
        description = draw(st.one_of(st.none(), st.sampled_from(_SAFE_DESCRIPTIONS)))
        working_dir = draw(st.one_of(st.none(), st.sampled_from(_SAFE_WORKDIRS)))
        restart = draw(st.one_of(st.none(), st.sampled_from(_SYSTEMD_RESTARTS)))
        runs_as = draw(st.one_of(st.none(), st.sampled_from(_UNIX_OWNERS)))

        # Strictly backward edges to earlier enabled units so `depends_on` is always acyclic.
        dep_pool = [*prior_enabled_units, "network-online.target", "multi-user.target"]
        after_units = tuple(draw(st.lists(st.sampled_from(dep_pool), max_size=2)))
        wants_units = tuple(draw(st.lists(st.sampled_from(dep_pool), max_size=2)))

        env_style = draw(st.sampled_from(["dict", "list", "single"]))
        secretspec_env = tuple(
            draw(st.lists(st.sampled_from(_SECRETSPEC_KEYS), max_size=2, unique=True))
        )
        literal_env = tuple(
            draw(
                st.lists(
                    st.sampled_from(_BENIGN_LITERAL_ENV),
                    max_size=2,
                    unique_by=lambda kv: kv[0],
                )
            )
        )
        remaining_keys = [k for k in _SECRETSPEC_KEYS if k not in secretspec_env]
        top_env = (
            tuple(draw(st.lists(st.sampled_from(remaining_keys), max_size=1, unique=True)))
            if remaining_keys
            else ()
        )
        spec = SystemdServiceSpec(
            raw_name=raw_name,
            svc_name=svc_name,
            unit_name=unit_name,
            enabled=enabled,
            exec_as_str=exec_as_str,
            argv=argv,
            description=description,
            working_dir=working_dir,
            restart=restart,
            runs_as=runs_as,
            after_units=after_units,
            wants_units=wants_units,
            env_style=env_style,
            secretspec_env=secretspec_env,
            literal_env=literal_env,
            top_env=top_env,
        )
        specs.append(spec)
        if enabled:
            prior_enabled_units.append(f"{svc_name}.service")
    return specs


@st.composite
def _file_entries_strategy(draw: Any, *, is_home: bool) -> list[FileSpec]:
    count = draw(st.integers(min_value=0, max_value=3))
    used_keys: set[str] = set()
    used_dests: set[str] = set()
    specs: list[FileSpec] = []
    for idx in range(count):
        subdir = draw(_SAFE_REL_SUBDIRS)
        fname = draw(_SAFE_FILENAMES)
        base_prefix = ".config/" if is_home else "synthetic/"
        dest_rel = f"{base_prefix}{subdir}-{idx}/{fname}"
        use_target_alias = draw(st.booleans())
        key_rel = f"{base_prefix}alias-{idx}/{fname}" if use_target_alias else dest_rel
        assert key_rel.casefold() not in used_keys
        assert dest_rel.casefold() not in used_dests
        used_keys.add(key_rel.casefold())
        used_dests.add(dest_rel.casefold())
        enabled = draw(st.sampled_from([True, True, True, False]))
        mode_choice = draw(st.sampled_from([None, "0644", "640", "0755", "0600"]))
        executable = draw(st.booleans()) if mode_choice is None else False
        if mode_choice is None:
            resolved_mode = "0755" if executable else "0644"
        elif len(mode_choice) == 3:
            resolved_mode = "0" + mode_choice
        else:
            resolved_mode = mode_choice
        owner = None if is_home else draw(st.one_of(st.none(), st.sampled_from(_UNIX_OWNERS)))
        group = None if is_home else draw(st.one_of(st.none(), st.sampled_from(_UNIX_GROUPS)))
        val_tok = draw(st.from_regex(r"[a-z][a-z0-9-]{2,10}", fullmatch=True))
        text = f'[synthetic]\nlabel = "{val_tok}"\nindex = {idx}\n'
        specs.append(
            FileSpec(
                key_rel=key_rel,
                dest_rel=dest_rel,
                enabled=enabled,
                text=text,
                mode_input=mode_choice,
                executable=executable,
                resolved_mode=resolved_mode,
                owner=owner,
                group=group,
            )
        )
    return specs


@st.composite
def _darwin_user_case(draw: Any) -> dict[str, Any]:
    agents = draw(_launchd_agents_strategy())
    home_files = draw(_file_entries_strategy(is_home=True))
    return {
        "agents": agents,
        "home_files": home_files,
        "host": draw(st.sampled_from(_SAFE_HOSTS)),
        "user": draw(st.sampled_from(_SAFE_USERS)),
        "domain": draw(st.sampled_from(_SAFE_DOMAINS)),
        "bundle": draw(st.sampled_from(_SAFE_BUNDLES)),
        "role": draw(st.sampled_from(_SAFE_ROLES)),
        "launchd_domain": draw(st.sampled_from(["user-gui", "user-background"])),
        "user_scope_domain": draw(st.sampled_from(_SAFE_US_DOMAINS)),
        "user_scope_bundle": draw(st.sampled_from(_SAFE_US_BUNDLES)),
        "include_homebrew": draw(st.booleans()),
        "perm_seed": draw(st.integers(min_value=0, max_value=2**31 - 1)),
    }


@st.composite
def _linux_host_case(draw: Any) -> dict[str, Any]:
    services = draw(_systemd_services_strategy())
    etc_files = draw(_file_entries_strategy(is_home=False))
    return {
        "services": services,
        "etc_files": etc_files,
        "host": draw(st.sampled_from(_SAFE_HOSTS)),
        "user": draw(st.sampled_from(_SAFE_USERS)),
        "domain": draw(st.sampled_from(_SAFE_DOMAINS)),
        "bundle": draw(st.sampled_from(_SAFE_BUNDLES)),
        "role": draw(st.sampled_from(_SAFE_ROLES)),
        "user_scope_domain": draw(st.sampled_from(_SAFE_US_DOMAINS)),
        "user_scope_bundle": draw(st.sampled_from(_SAFE_US_BUNDLES)),
        "perm_seed": draw(st.integers(min_value=0, max_value=2**31 - 1)),
    }


# ---------------------------------------------------------------------------
# Architectural parity sanity checks
# ---------------------------------------------------------------------------


def test_e9_floor_matches_v11_contract_and_no_symlinks_in_importer() -> None:
    assert HOME_PRIVILEGED_RELPATHS_FOLDED == V11_CONTRACT.HOME_PRIVILEGED_RELPATHS_FOLDED
    assert RESERVED_PRIVILEGED_DOMAINS == frozenset({"device-trust", "supervision"})


# ---------------------------------------------------------------------------
# Property 1 & 2: Darwin `launchd.user.agents` + `home.file` differential parity
# ---------------------------------------------------------------------------


@settings(derandomize=True, database=None, deadline=None, max_examples=25)
@given(_darwin_user_case())
def test_darwin_user_permutation_determinism_and_jcs_yaml_twin_parity(
    case: dict[str, Any],
) -> None:
    opts = ImportOptions(
        platform="darwin",
        scope="user",
        host=case["host"],
        user=case["user"],
        domain=case["domain"],
        bundle=case["bundle"],
        role=case["role"],
        launchd_domain=case["launchd_domain"],
        user_scope_domain=case["user_scope_domain"],
        user_scope_bundle=case["user_scope_bundle"],
    )
    raw_snap = _build_darwin_user_snapshot(
        case["agents"],
        case["home_files"],
        case["user"],
        include_homebrew=case["include_homebrew"],
    )
    rng = random.Random(case["perm_seed"])
    perm_a = _permute_snapshot(raw_snap, rng)
    perm_b = _permute_snapshot(raw_snap, rng)

    res_a = import_nix_json(json.dumps(perm_a), options=opts)
    res_b = import_nix_json(json.dumps(perm_b), options=opts)

    # 1. Byte-for-byte determinism across arbitrary JSON key and unordered list permutations.
    assert res_a.to_json() == res_b.to_json()
    assert res_a.to_canonical_json_bytes() == res_b.to_canonical_json_bytes()
    assert res_a.nix_module == res_b.nix_module
    assert res_a.nix_module is not None
    _assert_valid_nix_subset(res_a.nix_module)

    # No symlinks are ever carried by the pure-data importer.
    if res_a.user_scope_doc is not None:
        assert "symlinks" not in res_a.user_scope_doc

    # Every not_carried entry has a typed reason and is canonically sorted.
    assert all(e.reason in NOT_CARRIED_REASONS for e in res_a.not_carried)
    assert list(res_a.not_carried) == sorted(
        res_a.not_carried, key=lambda e: (e.option_path, e.reason, e.detail)
    )

    # Single-writer disclosure emitted iff any launchd.user.agents or home.file is carried.
    has_carried_user_resource = bool(
        res_a.services_doc["services"] or any(k.startswith("files/home/") for k in res_a.staged_files)
    )
    assert (res_a.single_writer_disclosure == SINGLE_WRITER_DISCLOSURE_TEXT) is has_carried_user_resource

    # 2. Independently constructed YAML twin + full YAML frontend load + RFC 8785 JCS parity.
    twin_svc, twin_roles, twin_writers, twin_us, twin_staged = _build_yaml_twin_darwin_user(
        case["agents"],
        case["home_files"],
        host=case["host"],
        user=case["user"],
        domain=case["domain"],
        bundle=case["bundle"],
        role=case["role"],
        launchd_domain=case["launchd_domain"],
        user_scope_domain=case["user_scope_domain"],
        user_scope_bundle=case["user_scope_bundle"],
    )
    host = _host_spec(
        name=case["host"],
        platform="macos",
        supervisor="launchd",
        user=case["user"],
    )

    with tempfile.TemporaryDirectory(prefix="tendcf-diff-darwin-") as td:
        base = Path(td)
        nix_dir_a = base / "nix-a"
        yaml_dir = base / "yaml-twin"

        write_import_output(res_a, nix_dir_a, output_format="yaml", write_nix=True)
        nix_model_a = _load_imported_dir(nix_dir_a)
        yaml_model = _write_yaml_twin_dir(
            yaml_dir,
            services_doc=twin_svc,
            roles_doc=twin_roles,
            launchd_writers_doc=twin_writers,
            user_scope_doc=twin_us,
            staged_files=twin_staged,
        )

        # Clean validation through compiler's YAML model loader & schema registry.
        assert nix_model_a.services.data == yaml_model.services.data
        assert nix_model_a.roles.data == yaml_model.roles.data
        assert nix_model_a.launchd_writers.data == yaml_model.launchd_writers.data
        assert (nix_model_a.user_scope.data if nix_model_a.user_scope else None) == (
            yaml_model.user_scope.data if yaml_model.user_scope else None
        )
        assert res_a.staged_files == twin_staged
        assert validate_site_model(nix_model_a, _SCHEMAS) == []

        compiled_a = compile_host(nix_model_a, host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
        compiled_yaml = compile_host(yaml_model, host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)

        assert compiled_a.canonical == compiled_yaml.canonical
        assert compiled_a.goal_file == compiled_yaml.goal_file
        assert compiled_a.canonical == rfc8785.dumps(compiled_a.goal_file)
        assert compiled_a.blobs == compiled_yaml.blobs
        assert compiled_a.trees == compiled_yaml.trees


# ---------------------------------------------------------------------------
# Property 3: Darwin `environment.etc` (host scope) full JCS differential parity
# ---------------------------------------------------------------------------


@settings(derandomize=True, database=None, deadline=None, max_examples=25)
@given(
    _file_entries_strategy(is_home=False),
    st.sampled_from(_SAFE_HOSTS),
    st.sampled_from(_SAFE_USERS),
    st.sampled_from(_SAFE_US_DOMAINS),
    st.sampled_from(_SAFE_US_BUNDLES),
    st.integers(min_value=0, max_value=2**31 - 1),
)
def test_darwin_environment_etc_host_scope_jcs_yaml_twin_parity(
    etc_files: list[FileSpec],
    host_name: str,
    user: str,
    us_domain: str,
    us_bundle: str,
    perm_seed: int,
) -> None:
    opts = ImportOptions(
        platform="darwin",
        scope="host",
        host=host_name,
        user=user,
        user_scope_domain=us_domain,
        user_scope_bundle=us_bundle,
    )
    snap = _build_etc_snapshot(etc_files)
    rng = random.Random(perm_seed)
    res_a = import_nix_json(json.dumps(_permute_snapshot(snap, rng)), options=opts)
    res_b = import_nix_json(json.dumps(_permute_snapshot(snap, rng)), options=opts)

    assert res_a.to_canonical_json_bytes() == res_b.to_canonical_json_bytes()
    assert res_a.to_yaml() == res_b.to_yaml()
    has_carried_darwin_etc = any(k.startswith("files/etc/") for k in res_a.staged_files)
    assert res_a.single_writer_disclosure == (
        SINGLE_WRITER_DISCLOSURE_TEXT if has_carried_darwin_etc else None
    )
    if res_a.user_scope_doc is not None:
        assert "symlinks" not in res_a.user_scope_doc

    twin_svc, twin_roles, twin_writers, twin_us, twin_staged = _build_yaml_twin_etc_host(
        [],
        etc_files,
        platform="darwin",
        host=host_name,
        domain="imported-darwin-services",
        bundle="imported-services",
        role="imported-darwin",
        user_scope_domain=us_domain,
        user_scope_bundle=us_bundle,
    )
    host = _host_spec(name=host_name, platform="macos", supervisor="launchd", user=user)

    with tempfile.TemporaryDirectory(prefix="tendcf-diff-darwin-etc-") as td:
        base = Path(td)
        nix_dir = base / "nix"
        yaml_dir = base / "yaml"
        write_import_output(res_a, nix_dir, output_format="yaml", write_nix=True)
        nix_model = _load_imported_dir(nix_dir)
        yaml_model = _write_yaml_twin_dir(
            yaml_dir,
            services_doc=twin_svc,
            roles_doc=twin_roles,
            launchd_writers_doc=twin_writers,
            user_scope_doc=twin_us,
            staged_files=twin_staged,
        )

        assert nix_model.services.data == yaml_model.services.data
        assert nix_model.roles.data == yaml_model.roles.data
        assert nix_model.launchd_writers.data == yaml_model.launchd_writers.data
        assert (nix_model.user_scope.data if nix_model.user_scope else None) == (
            yaml_model.user_scope.data if yaml_model.user_scope else None
        )
        assert validate_site_model(nix_model, _SCHEMAS) == []
        compiled_nix = compile_host(nix_model, host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
        compiled_yaml = compile_host(yaml_model, host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
        assert compiled_nix.canonical == compiled_yaml.canonical
        assert compiled_nix.goal_file == compiled_yaml.goal_file
        assert compiled_nix.blobs == compiled_yaml.blobs
        assert compiled_nix.canonical == rfc8785.dumps(compiled_nix.goal_file)


# ---------------------------------------------------------------------------
# Property 4: Linux `systemd.services` + `environment.etc` differential parity
# ---------------------------------------------------------------------------


@settings(derandomize=True, database=None, deadline=None, max_examples=25)
@given(_linux_host_case())
def test_linux_systemd_and_etc_permutation_determinism_and_yaml_twin_parity(
    case: dict[str, Any],
) -> None:
    opts = ImportOptions(
        platform="linux",
        scope="host",
        host=case["host"],
        user=case["user"],
        domain=case["domain"],
        bundle=case["bundle"],
        role=case["role"],
        user_scope_domain=case["user_scope_domain"],
        user_scope_bundle=case["user_scope_bundle"],
    )
    raw_snap = _build_linux_host_snapshot(case["services"], case["etc_files"])
    rng = random.Random(case["perm_seed"])
    res_a = import_nix_json(json.dumps(_permute_snapshot(raw_snap, rng)), options=opts)
    res_b = import_nix_json(json.dumps(_permute_snapshot(raw_snap, rng)), options=opts)

    assert res_a.to_json() == res_b.to_json()
    assert res_a.to_canonical_json_bytes() == res_b.to_canonical_json_bytes()
    assert res_a.nix_module == res_b.nix_module
    assert res_a.nix_module is not None
    _assert_valid_nix_subset(res_a.nix_module)
    assert res_a.single_writer_disclosure is None
    if res_a.user_scope_doc is not None:
        assert "symlinks" not in res_a.user_scope_doc

    twin_svc, twin_roles, twin_writers, twin_us, twin_staged = _build_yaml_twin_etc_host(
        case["services"],
        case["etc_files"],
        platform="linux",
        host=case["host"],
        domain=case["domain"],
        bundle=case["bundle"],
        role=case["role"],
        user_scope_domain=case["user_scope_domain"],
        user_scope_bundle=case["user_scope_bundle"],
    )

    nix_model = _load_yaml_model_from_dicts(
        "nix-linux",
        services_doc=res_a.services_doc,
        roles_doc=res_a.roles_doc,
        launchd_writers_doc=res_a.launchd_writers_doc,
        user_scope_doc=res_a.user_scope_doc,
        sort_keys=True,
    )
    yaml_model = _load_yaml_model_from_dicts(
        "yaml-linux",
        services_doc=twin_svc,
        roles_doc=twin_roles,
        launchd_writers_doc=twin_writers,
        user_scope_doc=twin_us,
        sort_keys=False,
    )

    assert nix_model.services.data == yaml_model.services.data
    assert nix_model.roles.data == yaml_model.roles.data
    assert nix_model.launchd_writers.data == yaml_model.launchd_writers.data
    assert (nix_model.user_scope.data if nix_model.user_scope else None) == (
        yaml_model.user_scope.data if yaml_model.user_scope else None
    )
    assert res_a.staged_files == twin_staged
    assert validate_site_model(nix_model, _SCHEMAS) == []

    systemd_host = _host_spec(name=case["host"], platform="linux", supervisor="systemd")
    nix_sel, nix_diag, nix_errs = select_services(nix_model, systemd_host)
    yaml_sel, yaml_diag, yaml_errs = select_services(yaml_model, systemd_host)
    assert nix_errs == yaml_errs == []
    assert [s.record for s in nix_sel] == [s.record for s in yaml_sel]
    assert [d.replace("nix-linux/", "<model>/") for d in nix_diag] == [
        d.replace("yaml-linux/", "<model>/") for d in yaml_diag
    ]

    nix_cc_errs, nix_cc_diag = conflict_check(nix_model, systemd_host, nix_sel)
    yaml_cc_errs, yaml_cc_diag = conflict_check(yaml_model, systemd_host, yaml_sel)
    assert nix_cc_errs == yaml_cc_errs == []
    assert [
        d.replace("nix-linux/", "<model>/") for d in nix_cc_diag
    ] == [d.replace("yaml-linux/", "<model>/") for d in yaml_cc_diag]

    if nix_sel or nix_model.user_scope is not None:
        # Both imported and YAML twin must fail closed identically on unbuilt systemd / State 1 user_scope.
        with pytest.raises(CompileError) as exc_nix:
            compile_host(nix_model, systemd_host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
        with pytest.raises(CompileError) as exc_yaml:
            compile_host(yaml_model, systemd_host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
        assert len(exc_nix.value.findings) == len(exc_yaml.value.findings)
        # Normalize path prefixes (`nix-linux/...` vs `yaml-linux/...`) to compare exact refusal semantics.
        assert [
            f.replace("nix-linux/", "<model>/") for f in exc_nix.value.findings
        ] == [f.replace("yaml-linux/", "<model>/") for f in exc_yaml.value.findings]
    else:
        nixos_host = _host_spec(name=case["host"], platform="linux", supervisor="nixos")
        c_nix = compile_host(nix_model, nixos_host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
        c_yaml = compile_host(yaml_model, nixos_host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
        assert c_nix.canonical == c_yaml.canonical
        assert c_nix.canonical == rfc8785.dumps(c_nix.goal_file)


# ---------------------------------------------------------------------------
# Property 5: E9 privileged paths, credential files, /etc floors, symlinks
# ---------------------------------------------------------------------------


def _case_variant(text: str, mode: int) -> str:
    if mode == 1:
        return text.upper()
    if mode == 2:
        return "".join(ch.upper() if i % 2 == 0 else ch for i, ch in enumerate(text))
    return text


@settings(derandomize=True, database=None, deadline=None, max_examples=50)
@given(
    st.sampled_from(HOME_PRIVILEGED_RELPATHS_FOLDED),
    st.integers(min_value=0, max_value=2),
    st.sampled_from(["exact", "child", "ancestor", "target"]),
    st.sampled_from(["refuse", "not_carried"]),
    st.sampled_from(["darwin", "linux"]),
)
def test_e9_privileged_home_path_always_refused_fail_closed(
    base_rel: str,
    case_mode: int,
    shape: str,
    secret_policy: str,
    platform: str,
) -> None:
    if shape == "child":
        rel = f"{base_rel}/injected.conf"
    elif shape == "ancestor" and "/" in base_rel:
        rel = base_rel.rsplit("/", 1)[0]
    else:
        rel = base_rel
    rel = _case_variant(rel, case_mode)
    if shape == "target":
        file_map = {
            ".config/synthetic-benign/entry": {"target": rel, "text": "ok = true\n"}
        }
    else:
        file_map = {rel: {"text": "ok = true\n"}}

    snap = {
        "home": {"file": file_map},
        "launchd": {
            "user": {
                "agents": {
                    "ok-agent": {
                        "serviceConfig": {
                            "Label": "com.example.synth.ok-agent",
                            "ProgramArguments": ["/usr/local/bin/synth"],
                        }
                    }
                }
            }
        },
    }
    with pytest.raises(PrivilegedPathError) as exc:
        import_nix_snapshot(
            snap,
            options=ImportOptions(platform=platform, scope="user", secret_policy=secret_policy),
        )
    assert exc.value.code == "privileged_home_path_refused"


@settings(derandomize=True, database=None, deadline=None, max_examples=40)
@given(
    st.one_of(
        st.tuples(
            st.just("credential"),
            st.sampled_from(IMPORTER_CREDENTIAL_HOME_RELPATHS_FOLDED),
            st.sampled_from(["refuse", "not_carried"]),
        ),
        st.tuples(
            st.just("etc_priv"),
            st.sampled_from(HOST_PRIVILEGED_ETC_RELPATHS_FOLDED),
            st.sampled_from(["refuse", "not_carried"]),
        ),
        st.tuples(
            st.just("validator_etc"),
            st.sampled_from(["tendcf", "tendcf/state.json", "TENDCF/approved.json"]),
            st.sampled_from(["refuse", "not_carried"]),
        ),
        st.tuples(
            st.just("symlink"),
            st.sampled_from(
                [
                    "symlink_key",
                    "type_symlink",
                    "mode_symlink",
                    "local_source",
                    "nix_store_source",
                ]
            ),
            st.sampled_from(["refuse", "not_carried"]),
        ),
    ),
    st.from_regex(r"[a-z0-9]{6,12}", fullmatch=True),
)
def test_credential_privileged_etc_validator_and_symlink_injections_fail_closed(
    spec: tuple[str, str, str],
    rand_suffix: str,
) -> None:
    kind, target, policy = spec
    sentinel = "synth-cred-" + rand_suffix
    if kind == "credential":
        snap = {"home": {"file": {target: {"text": f"token = {sentinel}\n"}}}}
        if policy == "refuse":
            with pytest.raises(SecretFieldRefusedError) as exc:
                import_nix_snapshot(snap, platform="darwin", scope="user", secret_policy=policy)
            assert exc.value.code == "secret_field_refused"
            assert sentinel not in str(exc.value)
        else:
            res = import_nix_snapshot(snap, platform="darwin", scope="user", secret_policy=policy)
            assert res.staged_files == {}
            assert res.user_scope_doc is None
            assert any(e.reason == "secret_field_refused" for e in res.not_carried)
            assert sentinel not in res.to_json()
            assert sentinel not in res.to_yaml()
    elif kind == "etc_priv":
        rel = target if "/" in target else f"{target}/sub.conf" if target.endswith(".d") else target
        snap = {"environment": {"etc": {rel: {"text": "synthetic = true\n"}}}}
        res = import_nix_snapshot(snap, platform="linux", scope="host", secret_policy=policy)
        assert res.staged_files == {}
        assert res.user_scope_doc is None
        assert any(e.reason == "privileged_scope_refused" for e in res.not_carried)
    elif kind == "validator_etc":
        snap = {"environment": {"etc": {target: {"text": "{}\n"}}}}
        with pytest.raises(PrivilegedPathError) as exc:
            import_nix_snapshot(snap, platform="linux", scope="host", secret_policy=policy)
        assert exc.value.code == "validator_state_path_refused"
    else:
        entry_map = {
            "symlink_key": {"symlink": "/etc/hosts"},
            "type_symlink": {"type": "symlink", "text": "ignored"},
            "mode_symlink": {"mode": "symlink", "text": "ignored"},
            "local_source": {"source": "./local-file.conf"},
            "nix_store_source": {
                "source": "/nix/store/" + ("a" * 32) + "-cfg/app.conf",
            },
        }
        snap = {"home": {"file": {".config/synthetic-link/cfg": entry_map[target]}}}
        if target == "nix_store_source":
            res = import_nix_snapshot(snap, platform="darwin", scope="user", secret_policy=policy)
            assert res.staged_files == {}
            assert res.user_scope_doc is None
            assert any(e.reason == "impure_or_script_option" for e in res.not_carried)
        else:
            with pytest.raises(UnsafePathError) as exc:
                import_nix_snapshot(snap, platform="darwin", scope="user", secret_policy=policy)
            assert exc.value.code == "symlink_refused"


# ---------------------------------------------------------------------------
# Property 6: `launchd.daemons` always refused (`not_carried`), zero bleed
# ---------------------------------------------------------------------------


@settings(derandomize=True, database=None, deadline=None, max_examples=35)
@given(
    st.lists(_RAW_STEMS, min_size=1, max_size=3, unique_by=_normalize_id),
    _launchd_agents_strategy(),
    st.sampled_from(["user", "host"]),
    st.sampled_from(["darwin", "linux"]),
)
def test_launchd_daemons_always_fail_closed_to_not_carried(
    daemon_names: list[str],
    valid_agents: list[LaunchdAgentSpec],
    scope: str,
    platform: str,
) -> None:
    snap = _build_darwin_user_snapshot(valid_agents, [], "alice")
    daemons = {
        dname: {
            "serviceConfig": {
                "Label": f"com.example.daemon.{_normalize_id(dname)}",
                "ProgramArguments": ["/usr/local/bin/synth-daemon"],
                "RunAtLoad": True,
            }
        }
        for dname in daemon_names
    }
    snap.setdefault("launchd", {})["daemons"] = daemons

    res = import_nix_snapshot(snap, platform=platform, scope=scope, host="mac-dev", user="alice")
    expected_reason = "privileged_scope_refused" if platform == "darwin" else "unsupported_family"
    nc_map = {e.option_path: e.reason for e in res.not_carried}

    for dname in daemon_names:
        if platform == "darwin":
            assert nc_map[f"launchd.daemons.{dname}"] == expected_reason
        else:
            prefix = f"launchd.daemons.{dname}."
            daemon_hits = [r for p, r in nc_map.items() if p == f"launchd.daemons.{dname}" or p.startswith(prefix)]
            assert daemon_hits and all(r == expected_reason for r in daemon_hits)
        daemon_label = f"com.example.daemon.{_normalize_id(dname)}"
        assert all(w.get("label") != daemon_label for w in res.launchd_writers_doc["writers"])
        assert all(
            s.get("launchd", {}).get("label") != daemon_label
            for s in res.services_doc["services"]
        )
    assert res.nix_module is not None
    assert "launchd.daemons = {" not in res.nix_module

    if platform == "darwin":
        expected_agent_names = sorted(a.svc_name for a in valid_agents if a.enabled)
        assert [s["name"] for s in res.services_doc["services"]] == expected_agent_names
    else:
        assert res.services_doc["services"] == []


# ---------------------------------------------------------------------------
# Property 7: Reserved `device-trust` / `supervision` names always refused
# ---------------------------------------------------------------------------


@settings(derandomize=True, database=None, deadline=None, max_examples=30)
@given(
    st.sampled_from(sorted(RESERVED_PRIVILEGED_DOMAINS)),
    st.sampled_from(["domain", "role", "user_scope_domain"]),
    st.sampled_from(["darwin", "linux"]),
    st.sampled_from(["user", "host"]),
)
def test_reserved_privileged_identifiers_always_refused(
    reserved: str,
    slot: str,
    platform: str,
    scope: str,
) -> None:
    kwargs: dict[str, Any] = {"platform": platform, "scope": scope, "user": "alice", slot: reserved}
    with pytest.raises(NixImportError) as exc:
        import_nix_snapshot({}, **kwargs)
    assert exc.value.code == "reserved_privileged_name"


# ---------------------------------------------------------------------------
# Property 8: Synthetic secret injection (zero raw literals, zero L6 leakage)
# ---------------------------------------------------------------------------


@settings(derandomize=True, database=None, deadline=None, max_examples=50)
@given(
    st.sampled_from(["gh", "sk", "slack", "aws", "bearer", "jwt", "url", "pem", "hex"]),
    st.sampled_from(
        [
            "launchd_env_secret_key",
            "launchd_env_benign_key",
            "launchd_argv_flag",
            "launchd_argv_eq",
            "launchd_description",
            "launchd_workdir",
            "systemd_env_list",
            "systemd_execstart",
            "systemd_after_unit",
            "home_file_json",
            "home_file_toml",
            "home_file_yaml",
            "home_file_assign",
            "etc_file_json",
            "users_hashed_password",
            "programs_secret_attr_key",
        ]
    ),
    st.from_regex(r"[A-Za-z0-9]{4,12}", fullmatch=True),
)
def test_injected_synthetic_secrets_fail_closed_with_zero_leakage(
    tok_kind: str,
    carrier: str,
    suffix: str,
) -> None:
    secret_val, sentinel = _build_synthetic_secret(tok_kind, suffix)
    platform = "darwin"
    scope = "user"
    always_not_carried = False
    is_attr_key_redaction = False

    if carrier == "launchd_env_secret_key":
        snap = {
            "launchd": {
                "user": {
                    "agents": {
                        "worker": {
                            "serviceConfig": {
                                "Label": "com.example.synth.worker",
                                "ProgramArguments": ["/usr/local/bin/synth"],
                                "EnvironmentVariables": {"CLIENT_SECRET": secret_val},
                            }
                        }
                    }
                }
            }
        }
    elif carrier == "launchd_env_benign_key":
        if tok_kind == "hex":
            # Bare hex triggers high-entropy detection specifically on `*_KEY`.
            env_key = "SIGNING_KEY"
        else:
            env_key = "CUSTOM_ENDPOINT"
        snap = {
            "launchd": {
                "user": {
                    "agents": {
                        "worker": {
                            "serviceConfig": {
                                "Label": "com.example.synth.worker",
                                "ProgramArguments": ["/usr/local/bin/synth"],
                                "EnvironmentVariables": {env_key: secret_val},
                            }
                        }
                    }
                }
            }
        }
    elif carrier == "launchd_argv_flag":
        snap = {
            "launchd": {
                "user": {
                    "agents": {
                        "worker": {
                            "serviceConfig": {
                                "Label": "com.example.synth.worker",
                                "ProgramArguments": ["/usr/local/bin/synth", "--token", secret_val],
                            }
                        }
                    }
                }
            }
        }
    elif carrier == "launchd_argv_eq":
        tok_eq, sentinel = _build_synthetic_secret(
            "gh" if tok_kind == "pem" else tok_kind, suffix
        )
        snap = {
            "launchd": {
                "user": {
                    "agents": {
                        "worker": {
                            "serviceConfig": {
                                "Label": "com.example.synth.worker",
                                "ProgramArguments": ["/usr/local/bin/synth", "--api-key=" + tok_eq],
                            }
                        }
                    }
                }
            }
        }
    elif carrier == "launchd_description":
        desc_val, sentinel = _build_synthetic_secret(
            "gh" if tok_kind == "hex" else tok_kind, suffix
        )
        desc_val = desc_val.replace("\n", " ")
        snap = {
            "launchd": {
                "user": {
                    "agents": {
                        "worker": {
                            "description": "Job " + desc_val,
                            "serviceConfig": {
                                "Label": "com.example.synth.worker",
                                "ProgramArguments": ["/usr/local/bin/synth"],
                            },
                        }
                    }
                }
            }
        }
    elif carrier == "launchd_workdir":
        wd_tok, sentinel = _build_synthetic_secret(
            tok_kind if tok_kind in {"gh", "sk", "slack", "aws"} else "gh", suffix
        )
        snap = {
            "launchd": {
                "user": {
                    "agents": {
                        "worker": {
                            "serviceConfig": {
                                "Label": "com.example.synth.worker",
                                "ProgramArguments": ["/usr/local/bin/synth"],
                                "WorkingDirectory": "/tmp/" + wd_tok,
                            }
                        }
                    }
                }
            }
        }
    elif carrier == "systemd_env_list":
        platform = "linux"
        scope = "host"
        env_key = "SIGNING_KEY" if tok_kind == "hex" else "API_TOKEN"
        snap = {
            "systemd": {
                "services": {
                    "worker": {
                        "serviceConfig": {
                            "ExecStart": "/usr/local/bin/synth",
                            "Environment": [f"{env_key}={secret_val}"],
                        }
                    }
                }
            }
        }
    elif carrier == "systemd_execstart":
        platform = "linux"
        scope = "host"
        es_tok, sentinel = _build_synthetic_secret(
            tok_kind if tok_kind in {"gh", "sk", "slack", "aws", "hex"} else "gh", suffix
        )
        snap = {
            "systemd": {
                "services": {
                    "worker": {
                        "serviceConfig": {
                            "ExecStart": f"/usr/local/bin/synth --password {es_tok}",
                        }
                    }
                }
            }
        }
    elif carrier == "systemd_after_unit":
        platform = "linux"
        scope = "host"
        u_tok, sentinel = _build_synthetic_secret(
            tok_kind if tok_kind in {"gh", "sk", "slack", "aws"} else "gh", suffix
        )
        snap = {
            "systemd": {
                "services": {
                    "worker": {
                        "after": [f"{u_tok}.service"],
                        "serviceConfig": {"ExecStart": "/usr/local/bin/synth"},
                    }
                }
            }
        }
    elif carrier == "home_file_json":
        snap = {
            "home": {
                "file": {
                    ".config/synth-sec/creds.json": {
                        "text": json.dumps({"auth": {"password": secret_val}}),
                    }
                }
            }
        }
    elif carrier == "home_file_toml":
        f_tok, sentinel = _build_synthetic_secret(
            "gh" if tok_kind == "pem" else tok_kind, suffix
        )
        snap = {
            "home": {
                "file": {
                    ".config/synth-sec/creds.toml": {
                        "text": f'auth."api-token" = "{f_tok}"\n',
                    }
                }
            }
        }
    elif carrier == "home_file_yaml":
        f_tok, sentinel = _build_synthetic_secret(
            "gh" if tok_kind == "pem" else tok_kind, suffix
        )
        snap = {
            "home": {
                "file": {
                    ".config/synth-sec/creds.yml": {
                        "text": yaml.safe_dump({"client-secret": f_tok}),
                    }
                }
            }
        }
    elif carrier == "home_file_assign":
        f_tok, sentinel = _build_synthetic_secret(
            "gh" if tok_kind == "pem" else tok_kind, suffix
        )
        assign_key = "key" if tok_kind == "hex" else "password"
        snap = {
            "home": {
                "file": {
                    ".config/synth-sec/app.conf": {
                        "text": f"{assign_key} = {f_tok}\n",
                    }
                }
            }
        }
    elif carrier == "etc_file_json":
        platform = "linux"
        scope = "host"
        snap = {
            "environment": {
                "etc": {
                    "synthetic/creds.json": {
                        "text": json.dumps({"api_key": secret_val}),
                    }
                }
            }
        }
    elif carrier == "users_hashed_password":
        always_not_carried = True
        snap = {"users": {"users": {"alice": {"hashedPassword": secret_val}}}}
    else:
        assert carrier == "programs_secret_attr_key"
        always_not_carried = True
        is_attr_key_redaction = True
        k_tok, sentinel = _build_synthetic_secret(
            tok_kind if tok_kind in {"gh", "sk", "slack", "aws"} else "gh", suffix
        )
        snap = {"programs": {k_tok: {"enable": True}}}

    if always_not_carried:
        res = import_nix_snapshot(snap, platform=platform, scope=scope, secret_policy="refuse")
        assert sentinel not in res.to_json()
        assert sentinel not in res.to_canonical_json_bytes().decode("utf-8")
        assert sentinel not in res.to_yaml()
        assert res.nix_module is not None and sentinel not in res.nix_module
        if is_attr_key_redaction:
            assert res.not_carried[0].option_path == "programs.<redacted-segment>.enable"
        else:
            assert any(e.reason == "secret_field_refused" for e in res.not_carried)
        return

    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snap, platform=platform, scope=scope, secret_policy="refuse")
    assert exc.value.code == "secret_field_refused"
    assert sentinel not in str(exc.value)
    assert sentinel not in repr(exc.value)

    res_nc = import_nix_snapshot(
        snap, platform=platform, scope=scope, secret_policy="not_carried"
    )
    if carrier in {"launchd_argv_flag", "launchd_argv_eq", "systemd_execstart"}:
        assert res_nc.services_doc["services"] == []
    elif carrier.startswith("home_file_") or carrier.startswith("etc_file_"):
        assert res_nc.user_scope_doc is None
        assert res_nc.staged_files == {}
    else:
        assert len(res_nc.services_doc["services"]) == 1
        svc = res_nc.services_doc["services"][0]
        if carrier in {"launchd_env_secret_key", "launchd_env_benign_key", "systemd_env_list"}:
            assert "env" not in svc
        elif carrier == "launchd_description":
            assert "description" not in svc
        elif carrier == "launchd_workdir":
            assert "working_dir" not in svc
        elif carrier == "systemd_after_unit":
            assert "requires" not in svc
            assert "depends_on" not in svc
    assert any(e.reason == "secret_field_refused" for e in res_nc.not_carried)
    assert sentinel not in res_nc.to_json()
    assert sentinel not in res_nc.to_canonical_json_bytes().decode("utf-8")
    assert sentinel not in res_nc.to_yaml()
    assert res_nc.nix_module is not None and sentinel not in res_nc.nix_module


# ---------------------------------------------------------------------------
# Subprocess CLI verification (`-B` + `PYTHONDONTWRITEBYTECODE=1`)
# ---------------------------------------------------------------------------


def test_subprocess_cli_matches_yaml_twin_and_redacts_secrets(tmp_path: Path) -> None:
    agent = LaunchdAgentSpec(
        raw_name="cli_sync",
        svc_name="cli-sync",
        enabled=True,
        label="com.example.synth.cli-sync",
        use_program_str=False,
        argv=("/usr/local/bin/synth-sync", "--quiet"),
        description="CLI differential agent",
        working_dir="/Users/alice/work",
        run_at_load=True,
        keep_alive=False,
        start_interval=300,
        calendar_intervals=({"Hour": 5, "Minute": 30},),
        secretspec_env=("UPSTREAM_REF",),
        literal_env=(("LOG_LEVEL", "info"),),
        explicit_user=True,
        add_unsupported_stdout=False,
    )
    home_file = FileSpec(
        key_rel=".config/synth-cli/settings.toml",
        dest_rel=".config/synth-cli/settings.toml",
        enabled=True,
        text='mode = "quiet"\n',
        mode_input="0644",
        executable=False,
        resolved_mode="0644",
    )
    snap = _build_darwin_user_snapshot([agent], [home_file], "alice")
    snap_path = tmp_path / "snapshot.json"
    snap_path.write_text(json.dumps(snap), encoding="utf-8")

    out_dir = tmp_path / "imported"
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "tendcf.nix_importer",
            "import",
            "--input",
            str(snap_path),
            "--platform",
            "darwin",
            "--scope",
            "user",
            "--host",
            "mac-dev.example.invalid",
            "--user",
            "alice",
            "--format",
            "yaml",
            "--output-dir",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(COMPILER_DIR),
        env=_subproc_env(),
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr

    twin_svc, twin_roles, twin_writers, twin_us, twin_staged = _build_yaml_twin_darwin_user(
        [agent],
        [home_file],
        host="mac-dev.example.invalid",
        user="alice",
        domain="imported-darwin-services",
        bundle="imported-services",
        role="imported-darwin",
        launchd_domain="user-gui",
        user_scope_domain="imported-files",
        user_scope_bundle="imported-files",
    )
    nix_model = _load_imported_dir(out_dir)
    yaml_model = _write_yaml_twin_dir(
        tmp_path / "yaml-twin",
        services_doc=twin_svc,
        roles_doc=twin_roles,
        launchd_writers_doc=twin_writers,
        user_scope_doc=twin_us,
        staged_files=twin_staged,
    )
    host = _host_spec(
        name="mac-dev.example.invalid", platform="macos", supervisor="launchd", user="alice"
    )
    c_nix = compile_host(nix_model, host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
    c_yaml = compile_host(yaml_model, host, schemas=_SCHEMAS, tendcf_root=REPO_ROOT)
    assert c_nix.canonical == c_yaml.canonical

    # Also verify CLI fail-closed exit 2 with zero secret sentinel echo.
    tok, sentinel = _build_synthetic_secret("gh", "CliCheck99")
    bad_snap = tmp_path / "bad.json"
    bad_snap.write_text(
        json.dumps(
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "leak": {
                                "serviceConfig": {
                                    "Label": "com.example.synth.leak",
                                    "ProgramArguments": ["/usr/local/bin/synth"],
                                    "EnvironmentVariables": {"CLIENT_SECRET": tok},
                                }
                            }
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    proc_bad = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "tendcf.nix_importer",
            "import",
            "--input",
            str(bad_snap),
            "--platform",
            "darwin",
            "--scope",
            "user",
            "--user",
            "alice",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(COMPILER_DIR),
        env=_subproc_env(),
        timeout=30,
    )
    assert proc_bad.returncode == 2
    assert proc_bad.stdout == ""
    assert "secret_field_refused" in proc_bad.stderr
    assert sentinel not in proc_bad.stderr


# ---------------------------------------------------------------------------
# Tripwire: every Hypothesis property here is pinned & derandomized
# ---------------------------------------------------------------------------


def test_every_property_here_is_derandomized_without_database_or_deadline() -> None:
    checked = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_"):
            continue
        cfg = getattr(fn, "_hypothesis_internal_use_settings", None)
        if cfg is None or not hasattr(fn, "hypothesis"):
            continue
        checked += 1
        assert cfg.derandomize is True, name
        assert cfg.database is None, name
        assert cfg.deadline is None, name
        assert 25 <= cfg.max_examples <= 100, name
    assert checked >= 8
