"""The compile path: Site Model -> merged per-host picture -> conflict check ->
canonical goal file.

What this renders is the per-host **goal file** of guide §7 / paper §2.5,
checked by `schema/goal-file.schema.json` ("compiler output, consent object,
validator input"). It is *not* the CFEngine Augments file: that is produced
device-side, after approval, by tendcf's policy-free projector
(`tools/projector.py`; goal-file reconciliation §9). `tendcf compile --project`
runs that projector over this output as a preview only.

Per `docs/architecture/plugin-layout.md` §4 (D46 Step 4):
  - Renders ONLY the current `GOAL_FILE_SCHEMA_VERSION` (older-version
    rendering is removed until non-operator devices enroll).
  - Loads supervisor renderers (`launchd`, `systemd`, `runit`) strictly through
    the static in-tree plugin table (`tendcf.plugins.load_plugin`).
"""

from __future__ import annotations

import contextlib
import copy
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785

from .input_cache import InputCacheError, read_verified_cached_foreign_input
from .lockfile import LockfileError, SiteLock, read_foreign_inputs
from .plugins import PluginError, load_plugin
from .sitemodel import (
    GOAL_FILE_SCHEMA,
    SCHEMA_FOR,
    USER_SCOPE_SCHEMA,
    Document,
    Schemas,
    SiteModel,
    SiteModelError,
    load_document_bytes,
)
from .user_scope import (
    CompiledUserScope,
    HostUser,
    ReleaseV11Budget,
    UserScopeSource,
    compile_user_scope,
)
from .workspace import (
    OverrideInput,
    WorkspaceError,
    format_overrides_summary,
    normalize_overrides,
    refuse_release_if_tainted,
)

# Must equal the `const` of `schema/goal-file.schema.json` `schema_version`;
# CI fails when it does not (.github/workflows/check.yml).
# Per D46 §4 ("Current schema version only"), this compiler renders ONLY this version.
GOAL_FILE_SCHEMA_VERSION = 11

# The one state domain the reference projector reads
# (`tools/projector.py:PROJECTING_DOMAIN`).
SUPERVISION_DOMAIN = "supervision"

# Installer-owned scheduler units reserved exclusively for `tendcf-install`
# (issue #102): never emitted as a cfengine service or covered by any other writer.
RESERVED_LAUNCHD_UNIT = "org.tendcf.execd"
RESERVED_SYSTEMD_UNIT = "tendcf-execd.service"
RESERVED_SYSTEMD_SERVICE_IDS = frozenset(
    {
        RESERVED_SYSTEMD_UNIT,
        "tendcf-execd",
        "tendcf-execd.timer",
        "tendcf-execd.socket",
        "tendcf-execd.path",
    }
)

HOST_KEY = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
SUPERVISORS = ("launchd", "systemd", "runit", "nixos")
PLATFORM_SUPERVISORS = {
    "macos": ("launchd",),
    "linux": ("systemd", "runit", "nixos"),
}
NIXOS_REFUSAL = "host is nixos-supervised; its units are the Nix configuration's"

# `common.schema.json#/$defs/interlock` gives these as JSON Schema `default`s;
# the goal file forbids defaults, so the compiler states them.
INTERLOCK_EXPECT_EXIT_DEFAULT = 0
INTERLOCK_TIMEOUT_DEFAULT = 30

TOKEN = re.compile(r"^(service|port|path|class|package|device|network|secret):(.+)\Z")
UNCHECKED_TOKEN_KINDS = frozenset({"path", "secret"})
IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
INTERLOCK_CLASS_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")
MAX_IDENTIFIER_LENGTH = 64


class CompileError(Exception):
    """The compile is refused. `findings` carries one line per reason."""

    def __init__(self, findings: list[str]) -> None:
        super().__init__("\n".join(findings))
        self.findings = findings


@dataclass(frozen=True)
class HostSpec:
    """Who we are rendering for."""

    name: str
    platform: str
    supervisor: str
    key: str
    device_trust: dict[str, Any]
    users: Mapping[str, HostUser] = field(default_factory=dict)


@dataclass
class Selected:
    """One service record that applies to the host, with why."""

    record: dict[str, Any]
    reason: str  # "hosts" | "role:<name>"
    where: str


@dataclass
class CompileResult:
    goal_file: dict[str, Any]
    canonical: bytes
    diagnostics: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    overrides: tuple[OverrideInput, ...] = ()
    site_lock_sha256: str | None = None
    substituted_inputs: tuple[str, ...] = ()
    pinned_inputs: tuple[tuple[str, str], ...] = ()
    blobs: Mapping[str, bytes] = field(default_factory=dict)
    trees: Mapping[str, bytes] = field(default_factory=dict)

    @property
    def tainted(self) -> bool:
        return bool(self.overrides)

    def assert_releasable(self) -> None:
        """Fail closed if any dev-only `--override-input` tainted this compile."""
        refuse_release_if_tainted(self.overrides)


def _is_reserved_systemd_service_id(service_id: str) -> bool:
    """True if `service_id` targets tendcf-execd.service (explicit, suffixless, or companion unit)."""
    return service_id in RESERVED_SYSTEMD_SERVICE_IDS


def _reserved_service_errors(selected: list[Selected]) -> list[str]:
    """Refuse any selected service targeting an installer-owned scheduler unit."""
    errors: list[str] = []
    for sel in selected:
        rec = sel.record
        name = rec.get("name", "<unnamed>")
        launchd_cfg = rec.get("launchd")
        launchd_label = launchd_cfg.get("label") if isinstance(launchd_cfg, dict) else None
        if isinstance(launchd_label, str) and (
            launchd_label.lower() == RESERVED_LAUNCHD_UNIT
            or _is_reserved_systemd_service_id(launchd_label)
        ):
            errors.append(
                f"{sel.where}: service {name!r} targets reserved installer-owned unit "
                f"{launchd_label!r} (owned exclusively by 'tendcf-install'). "
                "Resolution: remove this service or choose a non-reserved launchd label"
            )
        systemd_cfg = rec.get("systemd")
        systemd_unit = systemd_cfg.get("unit") if isinstance(systemd_cfg, dict) else None
        if isinstance(systemd_unit, str) and (
            _is_reserved_systemd_service_id(systemd_unit)
            or systemd_unit.lower() == RESERVED_LAUNCHD_UNIT
        ):
            errors.append(
                f"{sel.where}: service {name!r} targets reserved installer-owned unit "
                f"{systemd_unit!r} (owned exclusively by 'tendcf-install'). "
                "Resolution: remove this service or choose a non-reserved systemd unit name"
            )
    return errors


# --------------------------------------------------------------------------
# Stage 1: merge — which services, with which resolved values, on this host
# --------------------------------------------------------------------------

def select_services(model: SiteModel, host: HostSpec) -> tuple[list[Selected], list[str], list[str]]:
    """Return (selected, diagnostics, errors)."""
    services: list[dict[str, Any]] = model.services.data.get("services", [])
    roles: dict[str, Any] = model.roles.data.get("roles", {})
    selected: list[Selected] = []
    diagnostics: list[str] = []
    errors: list[str] = []

    for record in services:
        name = record.get("name", "<unnamed>")
        where = model.services.where(record)
        reason: str | None = None
        raw_hosts = record.get("hosts")
        if raw_hosts is None:
            hosts: list[str] = []
        elif isinstance(raw_hosts, list) and all(isinstance(h, str) for h in raw_hosts):
            hosts = raw_hosts
        else:
            errors.append(
                f"{where}: service {name!r} has invalid `hosts` {raw_hosts!r} (expected list of strings)"
            )
            continue
        if host.name in hosts:
            reason = "hosts"
        role = record.get("role")
        if role is not None:
            if not isinstance(role, str) or not role:
                errors.append(
                    f"{where}: service {name!r} has invalid `role` {role!r} (expected non-empty string)"
                )
                continue
            if role not in roles:
                errors.append(
                    f"{where}: service {name!r} binds role {role!r}, which "
                    f"{model.roles.path} does not declare"
                )
                continue
            if roles[role].get("main") == host.name:
                reason = reason or f"role:{role}"
            elif host.name in (roles[role].get("backups") or []) or host.name in (
                roles[role].get("peers") or []
            ):
                diagnostics.append(
                    f"{where}: service {name!r}: host {host.name!r} is a backup/peer "
                    f"of role {role!r}; not rendered (only `main` receives a "
                    "role-bound service in this version)"
                )
        if reason is None:
            if not hosts and role is None:
                diagnostics.append(
                    f"{where}: service {name!r} has neither `hosts` nor `role`; "
                    "it is declared on no host and is not rendered"
                )
            continue

        platform = record.get("platform")
        if platform not in (host.platform, "any"):
            errors.append(
                f"{where}: service {name!r} is declared on host {host.name!r} "
                f"(via {reason}) but its platform is {platform!r} and the host is "
                f"{host.platform!r}. Resolution: fix `platform:` or `hosts:`/the "
                "role assignment so they agree"
            )
            continue

        managed_by = record.get("managed_by")
        if managed_by != "cfengine":
            diagnostics.append(
                f"{where}: service {name!r} is managed_by {managed_by!r}; only "
                "`cfengine` services render in this version — skipped"
            )
            continue

        selected.append(Selected(record, reason, where))

    return selected, diagnostics, errors


# --------------------------------------------------------------------------
# Stage 2: conflict check over the merged per-host picture
# --------------------------------------------------------------------------

def conflict_check(model: SiteModel, host: HostSpec, selected: list[Selected]) -> tuple[list[str], list[str]]:
    """Return (errors, diagnostics). Errors name resource, writers, values, fix."""
    errors: list[str] = []
    diagnostics: list[str] = []

    seen_names: dict[str, str] = {}
    all_services = model.services.data.get("services", [])
    for record in all_services:
        name = record.get("name")
        where = model.services.where(record)
        if name in seen_names:
            errors.append(
                f"service name {name!r} is declared twice: {seen_names[name]} and "
                f"{where}. Resolution: rename one; `name` is the id depends_on refers to"
            )
        else:
            seen_names[name] = where

    # Validate `depends_on` targets and detect cycles across all declared services
    # (issue #140 ruling: refuse unknown targets and cycles; D16 ordering inference
    # stays deferred, so valid `depends_on` still emits no goal-file edge).
    dep_edges: dict[str, set[str]] = {}
    for record in all_services:
        name = record.get("name")
        if not isinstance(name, str) or not name:
            continue
        if "depends_on" not in record:
            continue
        where = model.services.where(record)
        deps = record["depends_on"]
        if not isinstance(deps, list):
            errors.append(
                f"{where}: service {name!r} `depends_on` must be a list of service names. "
                "Resolution: declare `depends_on` as a list of declared service names"
            )
            continue
        for dep in deps:
            if not isinstance(dep, str) or not dep:
                errors.append(
                    f"{where}: service {name!r} has invalid `depends_on` target {dep!r}. "
                    "Resolution: reference a declared service name"
                )
                continue
            if dep not in seen_names:
                errors.append(
                    f"{where}: service {name!r} depends_on unknown service {dep!r}. "
                    "Resolution: declare the target service or remove it from `depends_on`"
                )
                continue
            dep_edges.setdefault(name, set()).add(dep)

    if dep_edges:
        # Iterative Tarjan strongly connected components (O(V + E), zero Python recursion)
        # so every member and origin of every cyclic SCC is reported independent of order.
        index_counter = 0
        indices: dict[str, int] = {}
        lowlink: dict[str, int] = {}
        tarjan_stack: list[str] = []
        on_stack: set[str] = set()
        cyclic_sccs: list[list[str]] = []

        for start in sorted(dep_edges):
            if start in indices:
                continue
            indices[start] = lowlink[start] = index_counter
            index_counter += 1
            tarjan_stack.append(start)
            on_stack.add(start)
            frames: list[tuple[str, list[str], int]] = [
                (start, sorted(dep_edges.get(start, ())), 0)
            ]
            while frames:
                node, neighbors, idx = frames[-1]
                if idx < len(neighbors):
                    frames[-1] = (node, neighbors, idx + 1)
                    nxt = neighbors[idx]
                    if nxt not in indices:
                        indices[nxt] = lowlink[nxt] = index_counter
                        index_counter += 1
                        tarjan_stack.append(nxt)
                        on_stack.add(nxt)
                        frames.append((nxt, sorted(dep_edges.get(nxt, ())), 0))
                    elif nxt in on_stack:
                        if indices[nxt] < lowlink[node]:
                            lowlink[node] = indices[nxt]
                else:
                    frames.pop()
                    if frames:
                        parent = frames[-1][0]
                        if lowlink[node] < lowlink[parent]:
                            lowlink[parent] = lowlink[node]
                    if lowlink[node] == indices[node]:
                        comp: list[str] = []
                        while True:
                            member = tarjan_stack.pop()
                            on_stack.remove(member)
                            comp.append(member)
                            if member == node:
                                break
                        if len(comp) > 1 or (len(comp) == 1 and comp[0] in dep_edges.get(comp[0], ())):
                            cyclic_sccs.append(sorted(comp))

        def _witness_cycle(members: list[str]) -> list[str]:
            """Find one deterministic real cycle path inside cyclic SCC `members` (iterative BFS)."""
            comp_set = set(members)
            root = members[0]
            if root in dep_edges.get(root, ()):
                return [root, root]
            parent_of: dict[str, str] = {}
            queue: list[str] = []
            q_head = 0
            for nxt in sorted(dep_edges.get(root, ())):
                if nxt in comp_set and nxt not in parent_of:
                    parent_of[nxt] = root
                    queue.append(nxt)
            while q_head < len(queue):
                cur = queue[q_head]
                q_head += 1
                for nxt in sorted(dep_edges.get(cur, ())):
                    if nxt not in comp_set:
                        continue
                    if nxt == root:
                        rev_path = [root, cur]
                        while cur != root:
                            cur = parent_of[cur]
                            rev_path.append(cur)
                        rev_path.reverse()
                        return rev_path
                    if nxt not in parent_of:
                        parent_of[nxt] = cur
                        queue.append(nxt)
            return [*members, root]

        for members in sorted(cyclic_sccs):
            chain = " -> ".join(_witness_cycle(members))
            locs = ", ".join(f"{n!r} ({seen_names[n]})" for n in members)
            errors.append(
                f"service `depends_on` cycle detected: {chain} ({locs}). "
                "Resolution: break the cycle by removing at least one `depends_on` edge"
            )

    errors.extend(_reserved_service_errors(selected))

    by_id: dict[str, Selected] = {}
    for sel in selected:
        launchd = sel.record.get("launchd")
        if not isinstance(launchd, dict) or "label" not in launchd:
            continue
        entry_id = launchd["label"]
        if entry_id in by_id:
            prior = by_id[entry_id]
            errors.append(
                f"entry id {entry_id!r} on host {host.name!r} is claimed by two "
                f"services: {prior.record['name']!r} ({prior.where}) and "
                f"{sel.record['name']!r} ({sel.where}). Resolution: give one a "
                "different launchd label, or move one off this host"
            )
        else:
            by_id[entry_id] = sel

    by_systemd_unit: dict[str, Selected] = {}
    for sel in selected:
        systemd = sel.record.get("systemd")
        if not isinstance(systemd, dict) or "unit" not in systemd:
            continue
        unit_id = systemd["unit"]
        if unit_id in by_systemd_unit:
            prior = by_systemd_unit[unit_id]
            errors.append(
                f"systemd unit {unit_id!r} on host {host.name!r} is claimed by two "
                f"services: {prior.record['name']!r} ({prior.where}) and "
                f"{sel.record['name']!r} ({sel.where}). Resolution: give one a "
                "different systemd unit, or move one off this host"
            )
        else:
            by_systemd_unit[unit_id] = sel

    token_owners: dict[str, list[Selected]] = {}
    for sel in selected:
        own_tokens: set[str] = {f"service:{sel.record['name']}"}  # auto-provide, guide §10
        for token in sel.record.get("provides") or []:
            own_tokens.add(token)
        for token in sorted(own_tokens):
            token_owners.setdefault(token, []).append(sel)
    for token, sels in sorted(token_owners.items()):
        if len(sels) > 1:
            writers = ", ".join(f"{s.record['name']!r} ({s.where})" for s in sels)
            errors.append(
                f"token {token!r} on host {host.name!r} is provided by {len(sels)} "
                f"services: {writers}. Resolution: only one may provide it — remove "
                "the duplicate `provides` entry, or rename/move one service"
            )

    provided = set(token_owners)
    roles = model.roles.data.get("roles", {})
    for role in roles.values():
        provided.update(role.get("provides") or [])
    unchecked: dict[str, int] = {}
    for sel in selected:
        for token in sel.record.get("requires") or []:
            if token in provided:
                continue
            m = TOKEN.match(token)
            kind = m.group(1) if m else "?"
            if kind in UNCHECKED_TOKEN_KINDS:
                unchecked[kind] = unchecked.get(kind, 0) + 1
                continue
            near = sorted(t for t in provided if t.startswith(kind + ":"))
            hint = f"; same-kind tokens present: {near}" if near else ""
            diagnostics.append(
                f"{sel.where}: service {sel.record['name']!r} requires {token!r}, "
                f"which nothing on host {host.name!r} provides{hint}"
            )
    for kind, count in sorted(unchecked.items()):
        diagnostics.append(
            f"{count} `requires` of kind {kind!r} on host {host.name!r} not checked: "
            "those tokens are provided by site registries the compiler is not wired to yet"
        )

    return errors, diagnostics


# --------------------------------------------------------------------------
# Stage 4: render (stage 3, inference, is deliberately absent)
# --------------------------------------------------------------------------

def _coverage(domain: dict[str, Any]) -> str:
    """Site Model boolean+reason -> goal file's single enum (reconciliation §4.1)."""
    if domain.get("comprehensive", True):
        return "comprehensive"
    return domain["opt_out_reason"]


def _supplied_supervisor_error(host: HostSpec) -> str | None:
    entries = host.device_trust.get("entries") if isinstance(host.device_trust, dict) else None
    if not isinstance(entries, dict) or "supervisor" not in entries:
        return None
    wanted = {"host": {"name": host.supervisor, "state": "present"}}
    if entries["supervisor"] == wanted:
        return None
    return (
        f"the supplied device-trust document carries supervisor entry "
        f"{entries['supervisor']!r}, but the host input says {host.supervisor!r} "
        f"(expected {wanted!r}). Resolution: make the document and --supervisor agree, "
        "or drop the entry from the document"
    )


def host_errors(host: HostSpec, schema_version: int = GOAL_FILE_SCHEMA_VERSION) -> list[str]:
    """Refusals that depend on the host's own facts, not on the Site Model."""
    errors: list[str] = []
    if not HOST_KEY.match(host.key):
        errors.append(f"host key {host.key!r} is not `ed25519:` + 64 lowercase hex")
    if isinstance(schema_version, bool) or schema_version != GOAL_FILE_SCHEMA_VERSION:
        errors.append(
            f"schema_version {schema_version!r} is not one this compiler renders "
            f"(only current schema_version {GOAL_FILE_SCHEMA_VERSION} is supported)"
        )
    if host.supervisor not in SUPERVISORS:
        errors.append(
            f"host {host.name!r}: supervisor {host.supervisor!r} is not one of "
            f"{list(SUPERVISORS)}. Resolution: state the host's supervisor; there is no default"
        )
    else:
        supplied = _supplied_supervisor_error(host)
        if supplied is not None:
            errors.append(supplied)
        allowed = PLATFORM_SUPERVISORS.get(host.platform)
        if allowed is None:
            errors.append(
                f"host {host.name!r} is {host.platform!r}; no supervisor is decided for "
                f"that platform (known: {sorted(PLATFORM_SUPERVISORS)})"
            )
        elif host.supervisor not in allowed:
            errors.append(
                f"host {host.name!r} is {host.platform!r} with supervisor "
                f"{host.supervisor!r}; a {host.platform} host has one of {list(allowed)}. "
                "Resolution: fix --platform or --supervisor"
            )
    return errors


def supervisor_refusals(
    host: HostSpec,
    selected: list[Selected],
    *,
    tendcf_root: Path | None = None,
) -> list[str]:
    """Selected services this host's supervisor cannot be given a unit for."""
    if not selected:
        return []
    names = ", ".join(f"{s.record['name']!r} ({s.where})" for s in selected)
    if host.supervisor == "nixos":
        return [
            f"host {host.name!r}: {NIXOS_REFUSAL}; refusing selected service(s): {names}. "
            "Resolution: move the service off this host, or declare it in the NixOS configuration"
        ]
    try:
        plugin = load_plugin("supervisor", host.supervisor, tendcf_root=tendcf_root)
    except PluginError as exc:
        return [str(exc)]
    if getattr(plugin, "RENDERED", False):
        return []
    return [plugin.refusal_message(host.name, names)]


def _trust_with_supervisor(host: HostSpec) -> tuple[dict[str, Any], list[str]]:
    """The device-trust domain with the host's `supervisor` entry stated."""
    trust = copy.deepcopy(host.device_trust)
    entries = trust.get("entries") if isinstance(trust, dict) else None
    if not isinstance(entries, dict):
        return trust, ["the supplied device-trust document has no `entries` object"]
    supplied = _supplied_supervisor_error(host)
    if supplied is not None:
        return trust, [supplied]
    entries["supervisor"] = {"host": {"name": host.supervisor, "state": "present"}}
    return trust, []


def render_goal_file(
    model: SiteModel,
    host: HostSpec,
    selected: list[Selected],
    schema_version: int = GOAL_FILE_SCHEMA_VERSION,
    *,
    tendcf_root: Path | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Build the goal-file document. Returns (document, errors)."""
    errors: list[str] = host_errors(host, schema_version)
    if not errors:
        errors = supervisor_refusals(host, selected, tendcf_root=tendcf_root)
    if not errors:
        errors = _reserved_service_errors(selected)
    if errors:
        return {}, errors
    supervisor = host.supervisor

    trust, errs = _trust_with_supervisor(host)
    if errs:
        return {}, errs
    domains: dict[str, Any] = {"device-trust": trust}
    doc: dict[str, Any] = {
        "schema_version": GOAL_FILE_SCHEMA_VERSION,
        "host": host.key,
        "domains": domains,
    }
    if supervisor == "nixos":
        domains[SUPERVISION_DOMAIN] = {"coverage": "deliberately-unmanaged"}
        return doc, errors
    if not selected:
        return doc, errors

    try:
        sup_plugin = load_plugin("supervisor", supervisor, tendcf_root=tendcf_root)
    except PluginError as exc:
        return {}, [str(exc)]

    site_domains: dict[str, Any] = model.services.data.get("domains", {})
    bundles: dict[str, Any] = model.services.data.get("bundles", {})

    used_domains = sorted({s.record["domain"] for s in selected})
    if len(used_domains) > 1:
        errors.append(
            f"host {host.name!r} draws cfengine-managed services from "
            f"{len(used_domains)} Site Model domains {used_domains}; the goal file "
            f"has one actuated domain ({SUPERVISION_DOMAIN!r}) and no decided "
            "mapping for several. Resolution: keep one host's services in one domain"
        )
        return doc, errors
    site_domain = used_domains[0]
    if site_domain not in site_domains:
        errors.append(f"domain {site_domain!r} is not declared under `domains`")
        return doc, errors
    coverage = _coverage(site_domains[site_domain])

    service_entries: dict[str, Any] = {}
    used_bundles: set[str] = set()
    for sel in selected:
        rec = sel.record
        bundle = rec["bundle"]
        if bundle not in bundles:
            errors.append(f"{sel.where}: bundle {bundle!r} is not declared under `bundles`")
            continue
        if bundles[bundle].get("domain") != site_domain:
            errors.append(
                f"{sel.where}: service {rec['name']!r} is in domain {site_domain!r} "
                f"but its bundle {bundle!r} belongs to domain "
                f"{bundles[bundle].get('domain')!r}. Resolution: a bundle and its "
                "members share one domain"
            )
            continue
        used_bundles.add(bundle)
        entry_id, entry, svc_errs = sup_plugin.render_service_entry(
            rec,
            bundle=bundle,
            where=sel.where,
            schema_version=GOAL_FILE_SCHEMA_VERSION,
        )
        if svc_errs:
            errors.extend(svc_errs)
            continue
        assert entry_id is not None and entry is not None
        service_entries[entry_id] = entry

    interlock_entries: dict[str, Any] = {}
    interlock_occurrences: dict[str, list[tuple[str, dict[str, Any], str]]] = {}
    class_occurrences: dict[str, list[tuple[str, str]]] = {}
    for bundle_id in sorted(used_bundles):
        for interlock in bundles[bundle_id].get("interlocks") or []:
            iid = interlock["id"]
            where = model.services.where(interlock)
            interlock_occurrences.setdefault(iid, []).append((where, interlock, bundle_id))
            if "defines_class" in interlock:
                class_occurrences.setdefault(interlock["defines_class"], []).append((iid, where))

    duplicate_interlock_ids: set[str] = set()
    for iid, occs in sorted(interlock_occurrences.items()):
        if len(occs) > 1:
            duplicate_interlock_ids.add(iid)
            locs = sorted(w for w, _, _ in occs)
            if len(locs) == 2:
                errors.append(
                    f"interlock id {iid!r} is declared twice: {locs[0]} and {locs[1]}. "
                    "Resolution: keep one declaration or rename one interlock so every interlock id is unique"
                )
            else:
                errors.append(
                    f"interlock id {iid!r} is declared {len(locs)} times: {', '.join(locs)}. "
                    "Resolution: keep one declaration or rename interlocks so every interlock id is unique"
                )

    colliding_interlock_classes: set[str] = set()
    for defines_class, owners in sorted(class_occurrences.items()):
        if len(owners) > 1:
            colliding_interlock_classes.add(defines_class)
            ordered = sorted(owners, key=lambda pair: (pair[0], pair[1]))
            writers = ", ".join(f"interlock {oid!r} ({owhere})" for oid, owhere in ordered)
            errors.append(
                f"interlock defines_class {defines_class!r} collides across {len(ordered)} "
                f"interlocks: {writers}. Resolution: give each interlock a distinct "
                "`defines_class` or remove one of the colliding interlocks"
            )

    for bundle_id in sorted(used_bundles):
        for interlock in bundles[bundle_id].get("interlocks") or []:
            iid = interlock["id"]
            where = model.services.where(interlock)
            if iid in duplicate_interlock_ids:
                continue
            if iid in service_entries:
                errors.append(
                    f"{where}: interlock id {iid!r} collides with a service entry id; "
                    "the projector keeps one id space across kinds (P-6.7). "
                    "Resolution: rename the interlock id so it does not collide with any service entry id"
                )
                continue
            if "defines_class" not in interlock:
                errors.append(
                    f"{where}: interlock {iid!r} has no `defines_class`; the goal "
                    "file requires one. Resolution: add `defines_class: <class>`"
                )
                continue
            defines_class = interlock["defines_class"]
            if defines_class in colliding_interlock_classes:
                continue
            pre = interlock["pre_action"]
            interlock_entries[iid] = {
                "state": "present",
                "bundle": bundle_id,
                "pre_action": {
                    "command": list(pre["command"]),
                    "expect_exit": pre.get("expect_exit", INTERLOCK_EXPECT_EXIT_DEFAULT),
                    "timeout_seconds": pre.get("timeout_seconds", INTERLOCK_TIMEOUT_DEFAULT),
                },
                "defines_class": defines_class,
                "blocks": "enclosing-bundle",
                "report": True,
            }

    writers: list[dict[str, Any]] = model.launchd_writers.data.get("writers", [])
    writer_entries, writer_errs = sup_plugin.render_unit_writers(
        writers,
        where_fn=model.launchd_writers.where,
        service_entries=service_entries,
        coverage=coverage,
        site_domain=site_domain,
        writers_path=model.launchd_writers.path,
    )
    errors.extend(writer_errs)

    entries: dict[str, Any] = {}
    if service_entries:
        entries["service"] = service_entries
    if interlock_entries:
        entries["interlock"] = interlock_entries
    if writer_entries:
        entries["unit-writer"] = writer_entries
    if coverage == "deliberately-unmanaged" and entries:
        errors.append(
            f"domain {site_domain!r} is deliberately-unmanaged but declares "
            f"{len(service_entries)} cfengine-managed service(s); the goal file makes "
            "that unrepresentable. Resolution: change the coverage or the services"
        )
    domain_doc: dict[str, Any] = {"coverage": coverage}
    if entries:
        domain_doc["entries"] = entries
    domains[SUPERVISION_DOMAIN] = domain_doc
    return doc, errors


def _non_nfc(node: Any, path: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str) and not unicodedata.is_normalized("NFC", k):
                found.append(f"{path}/{k} (key)")
            found.extend(_non_nfc(v, f"{path}/{k}"))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            found.extend(_non_nfc(v, f"{path}/{i}"))
    elif isinstance(node, str) and not unicodedata.is_normalized("NFC", node):
        found.append(path or "<root>")
    return found


def canonical_bytes(doc: dict[str, Any]) -> bytes:
    """RFC 8785 bytes, no trailing newline — the bytes are the contract."""
    try:
        return rfc8785.dumps(doc)
    except Exception as exc:  # noqa: BLE001 - rfc8785 raises several types
        raise CompileError([f"goal file carries a value JCS cannot represent: {type(exc).__name__}: {exc}"]) from exc


_VALID_SERVICE_PLATFORMS = frozenset({"macos", "linux", "android", "any"})
_VALID_MANAGED_BY = frozenset({"cfengine", "mise", "nix", "external", "unmanaged"})


def _validate_foreign_service_fields(
    rec: dict[str, Any], *, ns: str, raw_name: str, where: str
) -> list[str]:
    """Validate structural field types of a foreign service record (even when schemas=None)."""
    errs: list[str] = []
    domain = rec.get("domain")
    if not isinstance(domain, str) or not IDENTIFIER_RE.match(domain):
        errs.append(f"{where}: override {ns!r} service {raw_name!r} has invalid `domain` {domain!r}")
    platform = rec.get("platform")
    if not isinstance(platform, str) or platform not in _VALID_SERVICE_PLATFORMS:
        errs.append(
            f"{where}: override {ns!r} service {raw_name!r} has invalid `platform` {platform!r}"
        )
    managed_by = rec.get("managed_by")
    if not isinstance(managed_by, str) or managed_by not in _VALID_MANAGED_BY:
        errs.append(
            f"{where}: override {ns!r} service {raw_name!r} has invalid `managed_by` {managed_by!r}"
        )
    runs_as = rec.get("runs_as")
    if not isinstance(runs_as, str) or not runs_as:
        errs.append(
            f"{where}: override {ns!r} service {raw_name!r} has invalid `runs_as` {runs_as!r}"
        )
    command = rec.get("command")
    if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
        errs.append(
            f"{where}: override {ns!r} service {raw_name!r} has invalid `command` (expected non-empty string list)"
        )
    hosts = rec.get("hosts")
    if hosts is not None and (
        not isinstance(hosts, list) or not all(isinstance(h, str) and h for h in hosts)
    ):
        errs.append(
            f"{where}: override {ns!r} service {raw_name!r} has invalid `hosts` {hosts!r} (expected string list)"
        )
    role = rec.get("role")
    if role is not None and (not isinstance(role, str) or not role):
        errs.append(
            f"{where}: override {ns!r} service {raw_name!r} has invalid `role` {role!r} (expected non-empty string)"
        )
    for list_field in ("provides", "requires"):
        val = rec.get(list_field)
        if val is not None and (
            not isinstance(val, list) or not all(isinstance(item, str) and item for item in val)
        ):
            errs.append(
                f"{where}: override {ns!r} service {raw_name!r} has invalid `{list_field}` (expected string list)"
            )
    for map_field in ("launchd", "systemd", "termux"):
        val = rec.get(map_field)
        if val is not None and not isinstance(val, dict):
            errs.append(
                f"{where}: override {ns!r} service {raw_name!r} has invalid `{map_field}` (expected mapping)"
            )
    working_dir = rec.get("working_dir")
    if working_dir is not None and not isinstance(working_dir, str):
        errs.append(
            f"{where}: override {ns!r} service {raw_name!r} has invalid `working_dir` (expected string)"
        )
    return errs


def _compose_foreign_inputs(
    model: SiteModel,
    host: HostSpec,
    overrides: tuple[OverrideInput, ...],
    site_lock: SiteLock | None,
    schemas: Schemas | None,
    *,
    tendcf_root: Path | None,
    input_cache: Path | None = None,
    nofollow_input_cache: bool = False,
    close_stack: contextlib.ExitStack | None = None,
) -> tuple[
    SiteModel,
    list[str],
    tuple[str, ...],
    tuple[tuple[str, str], ...],
    dict[int, UserScopeSource],
    dict[int, str],
]:
    """Compose foreign `services.yml` and optional `user-scope.yml` inputs into a fresh SiteModel.

    Handles both:
      - **Pinned offline inputs** declared in `site.lock`: read and verified against
        their exact pinned Git `tree` hash from `input_cache` in a single dir-fd
        pass (untainted, releasable). Any foreign `user-scope.yml` blobs and
        artifact-trees are read strictly from that same verified in-memory
        snapshot (`UserScopeSource.memory_files`) with zero disk re-reads.
      - **Dev-only overrides** (`--override-input <ns>=<path>`): substitute a local
        checkout for a declared foreign namespace (marks build TAINTED; never releasable).

    Security & composition invariants (docs/architecture/architecture-DEFINITIVE-v3.md §3,
    docs/architecture/change-process.md §2, frdminc/tendcf#156 PR C):
      - Requires a validated `SiteLock` declaring each foreign `namespace`
        (applied at `site.lock`, never invented on the CLI; `'tendcf'` is reserved).
      - Every declared foreign namespace in `site.lock` is composed from either its
        dev override (if supplied) or its verified offline `input_cache` tree
        (failing closed if missing or tampered; never silently skipped).
      - Reads only non-symlink regular `services.yml` and/or `user-scope.yml`;
        never loads foreign `roles.yml` or `launchd-writers.yml`.
      - Never mutates the caller's `model` or private `domains` coverage declarations.
      - Namespaces foreign service names as `<ns>.<name>`, foreign bundles as
        `<ns>--<bundle>` (<= 64 chars), foreign artifact-trees as `<ns>--<tree>`,
        foreign interlock ids as `<ns>--<id>`, and foreign interlock `defines_class`
        as `<ns_underscore>__<defines_class>`.
      - Refuses collisions (conflict-as-error) and preserves exact `<path>:<line>`
        source locations for both private and foreign records.
    """
    has_locked_foreign = isinstance(site_lock, SiteLock) and bool(site_lock.foreign_by_namespace)
    if not overrides and not has_locked_foreign:
        return model, [], (), (), {}, {}

    if site_lock is None:
        raise CompileError(
            [
                "dev-only --override-input requires a validated site.lock declaring each "
                "overridden foreign namespace (place site.lock in site-private or pass --site-lock)"
            ]
        )
    if not isinstance(site_lock, SiteLock):
        raise CompileError(
            [f"invalid site_lock {site_lock!r}: expected SiteLock"]
        )
    if schemas is None:
        context = (
            "dev-only --override-input" if overrides else "pinned site.lock foreign inputs"
        )
        raise CompileError(
            [
                f"{context} requires trusted tendcf Schemas to validate "
                "foreign services.yml (pass schemas=Schemas(...) or --tendcf / TENDCF_DIR)"
            ]
        )

    errors: list[str] = []
    declared = site_lock.declared_namespaces()
    override_by_ns: dict[str, OverrideInput] = {}
    for ov in overrides:
        if ov.namespace == "tendcf":
            errors.append(
                "--override-input namespace 'tendcf' is reserved for the core tendcf input "
                "(use --tendcf in dev mode, never --override-input)"
            )
        elif not site_lock.has_namespace(ov.namespace):
            declared_text = ", ".join(declared) if declared else "(none)"
            errors.append(
                f"--override-input namespace {ov.namespace!r} is not declared as a foreign "
                f"input in {site_lock.path} (declared foreign namespaces: {declared_text})"
            )
        else:
            override_by_ns[ov.namespace] = ov
    if errors:
        raise CompileError(errors)

    private_data = model.services.data if isinstance(model.services.data, dict) else {}
    merged_domains: dict[str, Any] = copy.deepcopy(private_data.get("domains") or {})
    merged_bundles: dict[str, Any] = {}
    bundle_origins: dict[str, str] = {}
    merged_services: list[dict[str, Any]] = []
    merged_sources: dict[int, tuple[Path, int | None]] = {}
    seen_interlock_ids: dict[str, list[str]] = {}
    seen_defines_classes: dict[str, list[tuple[str, str]]] = {}
    foreign_interlock_ids: set[str] = set()
    foreign_defines_classes: set[str] = set()

    for bname, bdef in (private_data.get("bundles") or {}).items():
        bundle_origins[bname] = model.services.where(bdef)
        if not isinstance(bdef, dict):
            merged_bundles[bname] = copy.deepcopy(bdef)
            continue
        b_copy = copy.deepcopy(bdef)
        if isinstance(bdef.get("interlocks"), list):
            new_interlocks: list[dict[str, Any]] = []
            for il in bdef["interlocks"]:
                il_copy = copy.deepcopy(il)
                il_line = model.services.line_of(il)
                il_where = (
                    f"{model.services.path}:{il_line}" if il_line else str(model.services.path)
                )
                merged_sources[id(il_copy)] = (model.services.path, il_line)
                if isinstance(il_copy, dict):
                    iid = il_copy.get("id")
                    if isinstance(iid, str):
                        seen_interlock_ids.setdefault(iid, []).append(il_where)
                    dc = il_copy.get("defines_class")
                    if isinstance(dc, str):
                        owner_id = iid if isinstance(iid, str) else "<unnamed>"
                        seen_defines_classes.setdefault(dc, []).append((owner_id, il_where))
                new_interlocks.append(il_copy)
            b_copy["interlocks"] = new_interlocks
        merged_bundles[bname] = b_copy

    for rec in private_data.get("services") or []:
        rec_copy = copy.deepcopy(rec)
        merged_sources[id(rec_copy)] = (model.services.path, model.services.line_of(rec))
        merged_services.append(rec_copy)

    # Initialize merged user-scope structures from optional private model.user_scope.
    private_us_data = (
        model.user_scope.data
        if (model.user_scope is not None and isinstance(model.user_scope.data, dict))
        else {}
    )
    private_us_source: UserScopeSource | None = None
    if model.user_scope is not None:
        private_us_source = UserScopeSource(
            label="private user-scope",
            root_dir=model.user_scope_root or model.user_scope.path.parent,
            root_fd=model.user_scope_dir_fd,
        )
    merged_us_domains: dict[str, Any] = copy.deepcopy(private_us_data.get("domains") or {})
    merged_us_bundles: dict[str, Any] = {}
    us_bundle_origins: dict[str, str] = {}
    us_tree_origins: dict[tuple[str, str], tuple[str, str]] = {}  # (domain, rendered_tree_name) -> (origin_key, where)
    merged_us_trees: list[dict[str, Any]] = []
    merged_us_files: list[dict[str, Any]] = []
    merged_us_symlinks: list[dict[str, Any]] = []
    merged_us_link_writers: list[dict[str, Any]] = []
    merged_us_sources: dict[int, tuple[Path, int | None]] = {}
    us_entry_sources: dict[int, UserScopeSource] = {}
    us_entry_origins: dict[int, str] = {}
    has_any_user_scope = model.user_scope is not None

    if model.user_scope is not None:
        for bname, bdef in (private_us_data.get("bundles") or {}).items():
            us_bundle_origins[bname] = model.user_scope.where(bdef)
            merged_us_bundles[bname] = copy.deepcopy(bdef)
        for kind_key, target_list in (
            ("artifact_trees", merged_us_trees),
            ("files", merged_us_files),
            ("symlinks", merged_us_symlinks),
            ("link_writers", merged_us_link_writers),
        ):
            for rec in private_us_data.get(kind_key) or []:
                rec_copy = copy.deepcopy(rec)
                rec_where = model.user_scope.where(rec)
                merged_us_sources[id(rec_copy)] = (
                    model.user_scope.path,
                    model.user_scope.line_of(rec),
                )
                if private_us_source is not None:
                    us_entry_sources[id(rec_copy)] = private_us_source
                if kind_key in ("artifact_trees", "symlinks"):
                    us_entry_origins[id(rec_copy)] = "private"
                if kind_key == "artifact_trees" and isinstance(rec_copy, dict):
                    pdom = rec_copy.get("domain")
                    ptname = rec_copy.get("name")
                    if isinstance(pdom, str) and isinstance(ptname, str):
                        us_tree_origins.setdefault((pdom, ptname), ("private", rec_where))
                target_list.append(rec_copy)

    diagnostics: list[str] = []
    substituted: list[str] = []
    pinned: list[tuple[str, str]] = []
    foreign_host_claims: dict[str, list[tuple[str, str, str]]] = {}

    for ns in declared:
        ov = override_by_ns.get(ns)
        locked = site_lock.foreign_by_namespace[ns]
        origin_tag = f"override {ns!r}" if ov is not None else f"pinned input {ns!r}"
        foreign_services_path: Path | None = None
        raw_bytes: bytes | None = None
        foreign_us_path: Path | None = None
        raw_us_bytes: bytes | None = None
        foreign_us_source: UserScopeSource | None = None
        verified_tree: str | None = None
        try:
            if ov is not None:
                ov_in = read_foreign_inputs(ov.path, namespace=ns)
                if ov_in.content_dir_fd is not None:
                    if close_stack is not None:
                        close_stack.callback(ov_in.close)
                    else:
                        ov_in.close()
                foreign_services_path = ov_in.services_path
                raw_bytes = ov_in.services_bytes
                foreign_us_path = ov_in.user_scope_path
                raw_us_bytes = ov_in.user_scope_bytes
                ignored_private = list(ov_in.ignored_private)
                if raw_us_bytes is not None:
                    foreign_us_source = UserScopeSource(
                        label=origin_tag,
                        root_dir=ov_in.content_dir or ov_in.root_dir,
                        root_fd=ov_in.content_dir_fd if close_stack is not None else None,
                        base_rel_prefix="" if (close_stack is not None and ov_in.content_dir_fd is not None) else ov_in.base_rel_prefix,
                    )
            else:
                if input_cache is None:
                    raise InputCacheError(
                        f"pinned foreign input {ns!r} (tree {locked.tree}) declared in {site_lock.path} "
                        "requires an offline input cache (pass --input-cache or input_cache=..., "
                        f"or use dev-only --override-input {ns}=<path>)"
                    )
                cached = read_verified_cached_foreign_input(
                    input_cache, locked, nofollow_cache_root=nofollow_input_cache
                )
                foreign_services_path = cached.services_path
                raw_bytes = cached.services_bytes
                foreign_us_path = cached.user_scope_path
                raw_us_bytes = cached.user_scope_bytes
                ignored_private = list(cached.ignored_private_files)
                verified_tree = cached.tree
                if raw_us_bytes is not None:
                    foreign_us_source = UserScopeSource(
                        label=origin_tag,
                        memory_files=cached.tree_files,
                        base_rel_prefix=cached.base_rel_prefix,
                    )
            foreign_doc = (
                load_document_bytes(foreign_services_path, raw_bytes, tendcf_root=tendcf_root)
                if (foreign_services_path is not None and raw_bytes is not None)
                else None
            )
            foreign_us_doc = (
                load_document_bytes(foreign_us_path, raw_us_bytes, tendcf_root=tendcf_root)
                if (foreign_us_path is not None and raw_us_bytes is not None)
                else None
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

        if ignored_private:
            diagnostics.append(
                f"{origin_tag}: ignored private-only file(s) in foreign input "
                f"({', '.join(ignored_private)}); foreign inputs supply recipe files only"
            )

        ns_had_error = False
        if foreign_doc is not None and foreign_services_path is not None:
            schema_errs = schemas.errors(SCHEMA_FOR["services"], foreign_doc.data)
            if schema_errs:
                for se in schema_errs:
                    errors.append(f"{origin_tag} ({foreign_services_path}): {se}")
                ns_had_error = True
            else:
                fdata = foreign_doc.data
                if (
                    not isinstance(fdata, dict)
                    or not isinstance(fdata.get("domains"), dict)
                    or not isinstance(fdata.get("bundles"), dict)
                    or not isinstance(fdata.get("services"), list)
                ):
                    errors.append(
                        f"{origin_tag} ({foreign_services_path}): malformed services.yml "
                        "(expected object with 'domains', 'bundles', and 'services')"
                    )
                    ns_had_error = True
                else:
                    foreign_bundle_map: dict[str, str] = {}
                    ns_class_prefix = ns.replace("-", "_")
                    bundle_errors = False

                    for bname, bdef in fdata["bundles"].items():
                        if not isinstance(bname, str) or not IDENTIFIER_RE.match(bname):
                            errors.append(
                                f"{origin_tag} ({foreign_services_path}): invalid bundle identifier {bname!r}"
                            )
                            bundle_errors = True
                            continue
                        if not isinstance(bdef, dict):
                            errors.append(
                                f"{origin_tag} ({foreign_services_path}): bundle {bname!r} must be a mapping"
                            )
                            bundle_errors = True
                            continue
                        ns_bundle = f"{ns}--{bname}"
                        if len(ns_bundle) > MAX_IDENTIFIER_LENGTH:
                            errors.append(
                                f"{origin_tag} ({foreign_services_path}): namespaced bundle "
                                f"{ns_bundle!r} exceeds {MAX_IDENTIFIER_LENGTH} characters"
                            )
                            bundle_errors = True
                            continue
                        foreign_bwhere = foreign_doc.where(bdef)
                        if ns_bundle in merged_bundles:
                            existing_where = bundle_origins.get(ns_bundle, str(model.services.path))
                            errors.append(
                                f"{origin_tag} ({foreign_bwhere}): namespaced bundle "
                                f"{ns_bundle!r} collides with an existing bundle ({existing_where}). "
                                "Resolution: rename one of the colliding bundles or change the foreign input's namespace"
                            )
                            bundle_errors = True
                            continue

                        b_copy = copy.deepcopy(bdef)
                        if "interlocks" in bdef and bdef["interlocks"] is not None:
                            if not isinstance(bdef["interlocks"], list):
                                errors.append(
                                    f"{origin_tag} ({foreign_services_path}): bundle {bname!r} interlocks must be a list"
                                )
                                bundle_errors = True
                                continue
                            new_interlocks = []
                            for il in bdef["interlocks"]:
                                if not isinstance(il, dict):
                                    errors.append(
                                        f"{origin_tag} ({foreign_services_path}): bundle {bname!r} interlock must be a mapping"
                                    )
                                    bundle_errors = True
                                    continue
                                raw_iid = il.get("id")
                                if not isinstance(raw_iid, str) or not IDENTIFIER_RE.match(raw_iid):
                                    errors.append(
                                        f"{origin_tag} ({foreign_services_path}): invalid interlock id {raw_iid!r}"
                                    )
                                    bundle_errors = True
                                    continue
                                ns_iid = f"{ns}--{raw_iid}"
                                if len(ns_iid) > MAX_IDENTIFIER_LENGTH:
                                    errors.append(
                                        f"{origin_tag} ({foreign_services_path}): namespaced interlock id "
                                        f"{ns_iid!r} exceeds {MAX_IDENTIFIER_LENGTH} characters"
                                    )
                                    bundle_errors = True
                                    continue
                                il_where = foreign_doc.where(il)
                                foreign_il_origin = f"{origin_tag} ({il_where})"
                                il_valid = True
                                seen_interlock_ids.setdefault(ns_iid, []).append(foreign_il_origin)
                                foreign_interlock_ids.add(ns_iid)
                                if len(seen_interlock_ids[ns_iid]) > 1:
                                    bundle_errors = True
                                    il_valid = False

                                il_copy = copy.deepcopy(il)
                                il_copy["id"] = ns_iid
                                if "defines_class" in il and il["defines_class"] is not None:
                                    raw_dc = il["defines_class"]
                                    if not isinstance(raw_dc, str) or not INTERLOCK_CLASS_RE.match(raw_dc):
                                        errors.append(
                                            f"{il_where}: {origin_tag} invalid interlock defines_class {raw_dc!r}"
                                        )
                                        bundle_errors = True
                                        il_valid = False
                                    else:
                                        ns_dc = f"{ns_class_prefix}__{raw_dc}"
                                        if not INTERLOCK_CLASS_RE.match(ns_dc):
                                            errors.append(
                                                f"{il_where}: {origin_tag} namespaced defines_class {ns_dc!r} is invalid"
                                            )
                                            bundle_errors = True
                                            il_valid = False
                                        else:
                                            seen_defines_classes.setdefault(ns_dc, []).append(
                                                (ns_iid, foreign_il_origin)
                                            )
                                            foreign_defines_classes.add(ns_dc)
                                            if len(seen_defines_classes[ns_dc]) > 1:
                                                bundle_errors = True
                                                il_valid = False
                                            else:
                                                il_copy["defines_class"] = ns_dc
                                if not il_valid:
                                    continue
                                merged_sources[id(il_copy)] = (foreign_services_path, foreign_doc.line_of(il))
                                new_interlocks.append(il_copy)
                            b_copy["interlocks"] = new_interlocks

                        merged_bundles[ns_bundle] = b_copy
                        bundle_origins[ns_bundle] = foreign_bwhere
                        foreign_bundle_map[bname] = ns_bundle

                    if bundle_errors:
                        ns_had_error = True
                    else:
                        raw_foreign_service_names: set[str] = {
                            rec["name"]
                            for rec in fdata["services"]
                            if isinstance(rec, dict) and isinstance(rec.get("name"), str)
                        }
                        for rec in fdata["services"]:
                            if not isinstance(rec, dict):
                                errors.append(
                                    f"{origin_tag} ({foreign_services_path}): service entry must be a mapping"
                                )
                                continue
                            where = foreign_doc.where(rec)
                            raw_name = rec.get("name")
                            if not isinstance(raw_name, str) or not IDENTIFIER_RE.match(raw_name):
                                errors.append(
                                    f"{where}: {origin_tag} invalid service name {raw_name!r} "
                                    "(expected bare lowercase kebab identifier without dots)"
                                )
                                continue
                            raw_bundle = rec.get("bundle")
                            if not isinstance(raw_bundle, str) or raw_bundle not in foreign_bundle_map:
                                errors.append(
                                    f"{where}: {origin_tag} service {raw_name!r} references bundle "
                                    f"{raw_bundle!r}, which is not declared in {foreign_services_path} "
                                    "(foreign services cannot attach to private bundles)"
                                )
                                continue

                            field_errs = _validate_foreign_service_fields(
                                rec, ns=ns, raw_name=raw_name, where=where
                            )
                            if field_errs:
                                errors.extend(field_errs)
                                continue

                            rec_copy = copy.deepcopy(rec)
                            rec_copy["name"] = f"{ns}.{raw_name}"
                            rec_copy["bundle"] = foreign_bundle_map[raw_bundle]
                            for hname in rec_copy.get("hosts") or []:
                                foreign_host_claims.setdefault(hname, []).append((ns, rec_copy["name"], where))
                            if "depends_on" in rec_copy and rec_copy["depends_on"] is not None:
                                if not isinstance(rec_copy["depends_on"], list):
                                    errors.append(
                                        f"{where}: {origin_tag} service {raw_name!r} depends_on must be a list"
                                    )
                                    continue
                                rewritten_deps: list[str] = []
                                bad_dep = False
                                for dep in rec_copy["depends_on"]:
                                    if not isinstance(dep, str) or not IDENTIFIER_RE.match(dep):
                                        errors.append(
                                            f"{where}: {origin_tag} service {raw_name!r} has invalid depends_on target {dep!r}"
                                        )
                                        bad_dep = True
                                        break
                                    if dep not in raw_foreign_service_names:
                                        errors.append(
                                            f"{where}: {origin_tag} service {raw_name!r} depends_on unknown "
                                            f"foreign service {dep!r} (not declared in {foreign_services_path})"
                                        )
                                        bad_dep = True
                                        break
                                    rewritten_deps.append(f"{ns}.{dep}")
                                if bad_dep:
                                    continue
                                rec_copy["depends_on"] = rewritten_deps

                            merged_sources[id(rec_copy)] = (foreign_services_path, foreign_doc.line_of(rec))
                            merged_services.append(rec_copy)

        if foreign_us_doc is not None and foreign_us_path is not None:
            has_any_user_scope = True
            us_schema_errs = schemas.errors(USER_SCOPE_SCHEMA, foreign_us_doc.data)
            if us_schema_errs:
                for se in us_schema_errs:
                    errors.append(f"{origin_tag} ({foreign_us_path}): {se}")
                ns_had_error = True
            else:
                fus = foreign_us_doc.data
                us_bundle_map: dict[str, str] = {}
                us_bundle_errs = False
                for bname, bdef in (fus.get("bundles") or {}).items():
                    ns_bundle = f"{ns}--{bname}"
                    if len(ns_bundle) > MAX_IDENTIFIER_LENGTH:
                        errors.append(
                            f"{origin_tag} ({foreign_us_path}): namespaced user-scope bundle "
                            f"{ns_bundle!r} exceeds {MAX_IDENTIFIER_LENGTH} characters"
                        )
                        us_bundle_errs = True
                        continue
                    bwhere = foreign_us_doc.where(bdef)
                    if ns_bundle in merged_us_bundles:
                        existing_where = us_bundle_origins.get(ns_bundle, "<private>")
                        errors.append(
                            f"{origin_tag} ({bwhere}): namespaced user-scope bundle {ns_bundle!r} "
                            f"collides with existing bundle ({existing_where})"
                        )
                        us_bundle_errs = True
                        continue
                    merged_us_bundles[ns_bundle] = copy.deepcopy(bdef)
                    us_bundle_origins[ns_bundle] = bwhere
                    us_bundle_map[bname] = ns_bundle

                us_origin_key = f"foreign:{ns}"
                us_tree_map: dict[tuple[str, str], str] = {}
                for trec in fus.get("artifact_trees") or []:
                    twhere = foreign_us_doc.where(trec)
                    raw_tname = trec["name"]
                    tdom = trec["domain"]
                    ns_tname = f"{ns}--{raw_tname}"
                    if len(ns_tname) > MAX_IDENTIFIER_LENGTH:
                        errors.append(
                            f"{twhere}: {origin_tag} namespaced artifact_tree {ns_tname!r} "
                            f"exceeds {MAX_IDENTIFIER_LENGTH} characters"
                        )
                        us_bundle_errs = True
                        continue
                    existing_tree = us_tree_origins.get((tdom, ns_tname))
                    if existing_tree is not None and existing_tree[0] != us_origin_key:
                        errors.append(
                            f"{twhere}: {origin_tag} namespaced artifact_tree {ns_tname!r} in domain {tdom!r} "
                            f"collides with existing artifact_tree from {existing_tree[0]} ({existing_tree[1]}). "
                            "Resolution: rename one of the colliding artifact_trees or change the foreign input's namespace"
                        )
                        us_bundle_errs = True
                        continue
                    us_tree_origins.setdefault((tdom, ns_tname), (us_origin_key, twhere))
                    tcopy = copy.deepcopy(trec)
                    tcopy["name"] = ns_tname
                    for hname in tcopy.get("hosts") or []:
                        foreign_host_claims.setdefault(hname, []).append((ns, f"artifact-tree:{ns_tname}", twhere))
                    merged_us_sources[id(tcopy)] = (foreign_us_path, foreign_us_doc.line_of(trec))
                    if foreign_us_source is not None:
                        us_entry_sources[id(tcopy)] = foreign_us_source
                    us_entry_origins[id(tcopy)] = us_origin_key
                    merged_us_trees.append(tcopy)
                    us_tree_map[(tdom, raw_tname)] = ns_tname

                if us_bundle_errs:
                    ns_had_error = True
                else:
                    for frec in fus.get("files") or []:
                        fwhere = foreign_us_doc.where(frec)
                        fcopy = copy.deepcopy(frec)
                        if fcopy.get("state") == "present":
                            rb = fcopy.get("bundle")
                            if rb not in us_bundle_map:
                                errors.append(
                                    f"{fwhere}: {origin_tag} file references bundle {rb!r}, "
                                    f"which is not declared in {foreign_us_path} "
                                    "(foreign files cannot attach to private bundles)"
                                )
                                continue
                            fcopy["bundle"] = us_bundle_map[rb]
                        for hname in fcopy.get("hosts") or []:
                            lbl = fcopy.get("path") or fcopy.get("home_path") or "<file>"
                            foreign_host_claims.setdefault(hname, []).append((ns, f"file:{lbl}", fwhere))
                        merged_us_sources[id(fcopy)] = (foreign_us_path, foreign_us_doc.line_of(frec))
                        if foreign_us_source is not None:
                            us_entry_sources[id(fcopy)] = foreign_us_source
                        merged_us_files.append(fcopy)

                    for srec in fus.get("symlinks") or []:
                        swhere = foreign_us_doc.where(srec)
                        scopy = copy.deepcopy(srec)
                        if scopy.get("state") == "present":
                            rb = scopy.get("bundle")
                            if rb not in us_bundle_map:
                                errors.append(
                                    f"{swhere}: {origin_tag} symlink references bundle {rb!r}, "
                                    f"which is not declared in {foreign_us_path} "
                                    "(foreign symlinks cannot attach to private bundles)"
                                )
                                continue
                            scopy["bundle"] = us_bundle_map[rb]
                            tgt = scopy.get("target")
                            if isinstance(tgt, dict) and "tree" in tgt:
                                raw_tid = tgt["tree"]
                                sdom = scopy["domain"]
                                if (sdom, raw_tid) not in us_tree_map:
                                    errors.append(
                                        f"{swhere}: {origin_tag} symlink references artifact_tree {raw_tid!r} "
                                        f"in domain {sdom!r}, which is not declared in {foreign_us_path} "
                                        "(foreign symlinks cannot reference private or cross-domain artifact_trees)"
                                    )
                                    continue
                                scopy["target"]["tree"] = us_tree_map[(sdom, raw_tid)]
                        for hname in scopy.get("hosts") or []:
                            lbl = scopy.get("path") or scopy.get("home_path") or "<symlink>"
                            foreign_host_claims.setdefault(hname, []).append((ns, f"symlink:{lbl}", swhere))
                        merged_us_sources[id(scopy)] = (foreign_us_path, foreign_us_doc.line_of(srec))
                        if foreign_us_source is not None:
                            us_entry_sources[id(scopy)] = foreign_us_source
                        us_entry_origins[id(scopy)] = us_origin_key
                        merged_us_symlinks.append(scopy)

                    for lwrec in fus.get("link_writers") or []:
                        lwwhere = foreign_us_doc.where(lwrec)
                        lwcopy = copy.deepcopy(lwrec)
                        for hname in lwcopy.get("hosts") or []:
                            lbl = lwcopy.get("path") or lwcopy.get("home_path") or "<link-writer>"
                            foreign_host_claims.setdefault(hname, []).append((ns, f"link-writer:{lbl}", lwwhere))
                        merged_us_sources[id(lwcopy)] = (foreign_us_path, foreign_us_doc.line_of(lwrec))
                        merged_us_link_writers.append(lwcopy)

        if ns_had_error:
            continue

        if ov is not None:
            substituted.append(ns)
        elif verified_tree is not None:
            pinned.append((ns, verified_tree))

    # Multi-foreign direct hostname collision check (architecture-DEFINITIVE-v3.md §3):
    # Two foreign inputs both claiming the same target host via `hosts:` is a compile
    # error unless bound through private site roles/bindings.
    host_claims = foreign_host_claims.get(host.name) or []
    claiming_namespaces = sorted({ns for ns, _, _ in host_claims})
    if len(claiming_namespaces) > 1:
        claim_details = ", ".join(
            f"{svc_name!r} ({claim_where})" for _, svc_name, claim_where in host_claims
        )
        errors.append(
            f"ambiguous foreign host placement for host {host.name!r}: multiple foreign "
            f"inputs {claiming_namespaces} declare direct `hosts:` claims ({claim_details}). "
            "Resolution: bind foreign services through private site roles or remove the "
            "conflicting direct host claim (architecture-DEFINITIVE-v3.md §3)"
        )

    for ns_iid in sorted(foreign_interlock_ids):
        claimants = seen_interlock_ids[ns_iid]
        if len(claimants) > 1:
            locs = ", ".join(sorted(claimants))
            errors.append(
                f"namespaced interlock id {ns_iid!r} collides across {len(claimants)} "
                f"declarations ({locs}). Resolution: rename one of the colliding "
                "interlock ids or change the foreign input's namespace"
            )

    for ns_dc in sorted(foreign_defines_classes):
        claimants = seen_defines_classes[ns_dc]
        if len(claimants) > 1:
            ordered = sorted(claimants, key=lambda pair: (pair[0], pair[1]))
            writers = ", ".join(f"interlock {oid!r} ({owhere})" for oid, owhere in ordered)
            errors.append(
                f"namespaced defines_class {ns_dc!r} collides across {len(ordered)} "
                f"interlocks: {writers}. Resolution: give each interlock a distinct "
                "`defines_class` or change the foreign input's namespace"
            )

    if errors:
        raise CompileError(errors)

    merged_doc_data = dict(private_data)
    merged_doc_data["domains"] = merged_domains
    merged_doc_data["bundles"] = merged_bundles
    merged_doc_data["services"] = merged_services
    merged_services_doc = Document(
        path=model.services.path,
        data=merged_doc_data,
        lines=dict(model.services.lines),
        sources=merged_sources,
    )
    merged_us_doc: Document | None = None
    if has_any_user_scope:
        merged_us_data: dict[str, Any] = {
            "contract_version": 1,
            "domains": merged_us_domains,
            "bundles": merged_us_bundles,
        }
        if merged_us_trees:
            merged_us_data["artifact_trees"] = merged_us_trees
        if merged_us_files:
            merged_us_data["files"] = merged_us_files
        if merged_us_symlinks:
            merged_us_data["symlinks"] = merged_us_symlinks
        if merged_us_link_writers:
            merged_us_data["link_writers"] = merged_us_link_writers
        merged_us_doc = Document(
            path=model.user_scope.path if model.user_scope is not None else model.services.path.parent / "user-scope.yml",
            data=merged_us_data,
            lines=dict(model.user_scope.lines) if model.user_scope is not None else {},
            sources=merged_us_sources,
        )

    composed = SiteModel(
        services=merged_services_doc,
        roles=model.roles,
        launchd_writers=model.launchd_writers,
        user_scope=merged_us_doc,
        user_scope_root=model.user_scope_root,
        user_scope_dir_fd=model.user_scope_dir_fd,
    )
    return composed, diagnostics, tuple(substituted), tuple(pinned), us_entry_sources, us_entry_origins


def _compose_foreign_overrides(
    model: SiteModel,
    host: HostSpec,
    overrides: tuple[OverrideInput, ...],
    site_lock: SiteLock | None,
    schemas: Schemas | None,
    *,
    tendcf_root: Path | None,
) -> tuple[SiteModel, list[str], tuple[str, ...]]:
    """Backwards-compatible wrapper for override-only composition."""
    composed, diagnostics, substituted, _, _, _ = _compose_foreign_inputs(
        model,
        host,
        overrides,
        site_lock,
        schemas,
        tendcf_root=tendcf_root,
    )
    return composed, diagnostics, substituted


def compile_host(
    model: SiteModel,
    host: HostSpec,
    schemas: Schemas | None = None,
    schema_version: int = GOAL_FILE_SCHEMA_VERSION,
    overrides: Iterable[OverrideInput] | Mapping[str, Path | str] | None = None,
    *,
    tendcf_root: Path | None = None,
    site_lock: SiteLock | None = None,
    input_cache: Path | None = None,
    nofollow_input_cache: bool = False,
    v11_budget: ReleaseV11Budget | None = None,
) -> CompileResult:
    """The whole path for one host. Raises CompileError; never emits a wrong file.

    Renders ONLY `GOAL_FILE_SCHEMA_VERSION` (11); any other `schema_version` is
    refused.
    """
    try:
        override_tuple = normalize_overrides(overrides)
    except WorkspaceError as exc:
        raise CompileError([str(exc)]) from exc
    if site_lock is not None and not isinstance(site_lock, SiteLock):
        raise CompileError([f"invalid site_lock {site_lock!r}: expected SiteLock"])

    errors: list[str] = host_errors(host, schema_version)
    diagnostics: list[str] = []
    if errors and (override_tuple or (site_lock is not None and site_lock.foreign_by_namespace)):
        raise CompileError(errors)

    with contextlib.ExitStack() as host_tx_stack:
        if v11_budget is not None:
            host_tx_stack.enter_context(v11_budget.transaction())
        with contextlib.ExitStack() as fd_stack:
            (
                effective_model,
                comp_diag,
                substituted_inputs,
                pinned_inputs,
                us_entry_sources,
                us_entry_origins,
            ) = _compose_foreign_inputs(
                model,
                host,
                override_tuple,
                site_lock,
                schemas,
                tendcf_root=tendcf_root,
                input_cache=input_cache,
                nofollow_input_cache=nofollow_input_cache,
                close_stack=fd_stack,
            )
            diagnostics += comp_diag
            if pinned_inputs:
                assert site_lock is not None
                pinned_summary = ", ".join(f"{ns}@{tree[:12]}" for ns, tree in pinned_inputs)
                diagnostics.append(
                    f"verified pinned foreign input(s) [{pinned_summary}] from offline input cache "
                    f"against site.lock sha256:{site_lock.sha256}"
                )
            if override_tuple:
                assert site_lock is not None
                diagnostics.append(
                    f"TAINTED (not releasable): dev-only --override-input active "
                    f"({format_overrides_summary(override_tuple)}); substituted foreign services.yml"
                    f"{'/user-scope.yml' if effective_model.user_scope is not None else ''} "
                    f"for [{', '.join(substituted_inputs)}] against site.lock sha256:{site_lock.sha256}"
                )

            selected, diag, errs = select_services(effective_model, host)
            diagnostics += diag
            errors += errs
            if host.supervisor in SUPERVISORS:
                errors += supervisor_refusals(host, selected, tendcf_root=tendcf_root)
            if errors:
                raise CompileError(errors)

            errs, diag = conflict_check(effective_model, host, selected)
            errors += errs
            diagnostics += diag
            if errors:
                raise CompileError(errors)

            doc, errs = render_goal_file(
                effective_model, host, selected, schema_version, tendcf_root=tendcf_root
            )
            errors += errs
            if errors:
                raise CompileError(errors)

            compiled_us = CompiledUserScope()
            if effective_model.user_scope is not None:
                default_us_source = UserScopeSource(
                    label="private user-scope",
                    root_dir=effective_model.user_scope_root or effective_model.user_scope.path.parent,
                    root_fd=effective_model.user_scope_dir_fd,
                )
                compiled_us, us_errs = compile_user_scope(
                    user_scope_doc=effective_model.user_scope,
                    roles_doc=effective_model.roles,
                    host_name=host.name,
                    host_platform=host.platform,
                    host_supervisor=host.supervisor,
                    host_users=host.users,
                    default_source=default_us_source,
                    entry_sources=us_entry_sources,
                    entry_origins=us_entry_origins,
                    budget=v11_budget,
                )
                diagnostics.extend(compiled_us.diagnostics)
                errors.extend(us_errs)
                if errors:
                    raise CompileError(errors)
                for dom_name, dom_doc in compiled_us.domains.items():
                    if dom_name in doc["domains"]:
                        raise CompileError(
                            [f"user-scope domain {dom_name!r} collides with an existing goal-file domain"]
                        )
                    doc["domains"][dom_name] = dom_doc

        bad = _non_nfc(doc)
        if bad:
            raise CompileError([f"not NFC-normalized (JCS cannot see this; reconciliation §2.1): {p}" for p in bad])

        if schemas is not None:
            problems = schemas.errors(GOAL_FILE_SCHEMA, doc)
            if problems:
                raise CompileError(
                    [f"rendered goal file fails {GOAL_FILE_SCHEMA}: {p}" for p in problems]
                )
        else:
            diagnostics.append(
                "no tendcf schema directory found (not inside a tendcf checkout): the rendered "
                "goal file was NOT validated against goal-file.schema.json (pass --tendcf or set TENDCF_DIR)"
            )

        raw = canonical_bytes(doc)
        return CompileResult(
            goal_file=doc,
            canonical=raw,
            diagnostics=diagnostics,
            overrides=override_tuple,
            site_lock_sha256=site_lock.sha256 if site_lock is not None else None,
            substituted_inputs=substituted_inputs,
            pinned_inputs=pinned_inputs,
            blobs=compiled_us.blobs,
            trees=compiled_us.trees,
        )
