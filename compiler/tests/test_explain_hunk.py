"""Contract, provenance, L6 opacity, and adversarial tests for D44 `explain-hunk`."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf.compile import GOAL_FILE_SCHEMA_VERSION, HostSpec, compile_host
from tendcf.explain_hunk import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_UNRESOLVED,
    TRUST_LABEL,
    ExplainHunkError,
    ExplainHunkResult,
    HunkExplanation,
    build_provenance_index,
    canonical_diff_sha256,
    explain_hunks,
    load_goal_diff,
    main,
    parse_goal_diff_bytes,
    validate_goal_diff_object,
)
from tendcf.sitemodel import Schemas, SiteModel, load_document, load_site_model
from tendcf.user_scope import HostUser

COMPILER_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = COMPILER_DIR.parent
EXAMPLE_SITE = COMPILER_DIR / "examples" / "site"
HOST_KEY = "ed25519:" + ("a1" * 32)
OTHER_HOST_KEY = "ed25519:" + ("b2" * 32)


def _git_tree_sha1(files: dict[str, bytes]) -> str:
    """Compute canonical Git SHA-1 tree hash for a flat directory of regular 0644 files."""
    entries = []
    for name in sorted(files):
        data = files[name]
        blob_hdr = f"blob {len(data)}\0".encode("ascii")
        blob_digest = hashlib.sha1(blob_hdr + data).digest()
        entries.append(b"100644 " + name.encode("utf-8") + b"\0" + blob_digest)
    body = b"".join(entries)
    tree_hdr = f"tree {len(body)}\0".encode("ascii")
    return hashlib.sha1(tree_hdr + body).hexdigest()


@pytest.fixture(scope="session")
def schemas() -> Schemas:
    return Schemas(REPO_ROOT / "schema")


def _canon_sha256(obj: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(obj)).hexdigest()


def _make_diff_from_goals(
    baseline: dict[str, Any],
    proposed: dict[str, Any],
) -> dict[str, Any]:
    """Compute a Schema v11 canonical goal-diff between two compiled goal files."""
    base_sha = _canon_sha256(baseline)
    prop_sha = _canon_sha256(proposed)
    assert base_sha != prop_sha
    base_doms = baseline["domains"]
    prop_doms = proposed["domains"]
    coverage_changes: dict[str, dict[str, str]] = {}
    hunks: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
    for dom in sorted(set(base_doms) | set(prop_doms)):
        old_d = base_doms.get(dom)
        new_d = prop_doms.get(dom)
        old_cov = old_d["coverage"] if old_d is not None else "undeclared"
        new_cov = new_d["coverage"] if new_d is not None else "undeclared"
        if old_cov != new_cov:
            coverage_changes[dom] = {"old": old_cov, "new": new_cov}
        old_entries = (old_d or {}).get("entries") or {}
        new_entries = (new_d or {}).get("entries") or {}
        dom_h: dict[str, dict[str, dict[str, Any]]] = {}
        for kind in sorted(set(old_entries) | set(new_entries)):
            ob = old_entries.get(kind) or {}
            nb = new_entries.get(kind) or {}
            kind_h: dict[str, dict[str, Any]] = {}
            for eid in sorted(set(ob) | set(nb)):
                if eid in ob and eid in nb:
                    if rfc8785.dumps(ob[eid]) != rfc8785.dumps(nb[eid]):
                        kind_h[eid] = {"old": copy.deepcopy(ob[eid]), "new": copy.deepcopy(nb[eid])}
                elif eid in nb:
                    kind_h[eid] = {"new": copy.deepcopy(nb[eid])}
                else:
                    kind_h[eid] = {"old": copy.deepcopy(ob[eid])}
            if kind_h:
                dom_h[kind] = kind_h
        if dom_h:
            hunks[dom] = dom_h
    diff: dict[str, Any] = {
        "schema_version": GOAL_FILE_SCHEMA_VERSION,
        "host": proposed["host"],
        "baseline_sha256": base_sha,
        "proposed_sha256": prop_sha,
    }
    if coverage_changes:
        diff["coverage_changes"] = coverage_changes
    if hunks:
        diff["hunks"] = hunks
    return diff


def _minimal_baseline_goal(host_key: str = HOST_KEY, supervisor: str = "launchd") -> dict[str, Any]:
    trust = copy.deepcopy(load_document(EXAMPLE_SITE / "device-trust.json").data)
    trust["entries"]["supervisor"] = {"host": {"name": supervisor, "state": "present"}}
    return {
        "schema_version": GOAL_FILE_SCHEMA_VERSION,
        "host": host_key,
        "domains": {
            "device-trust": trust,
        },
    }


def _compile_example_site_diff(schemas: Schemas) -> dict[str, Any]:
    model = load_site_model(
        EXAMPLE_SITE / "services.yml",
        EXAMPLE_SITE / "roles.yml",
        EXAMPLE_SITE / "launchd-writers.yml",
    )
    trust = load_document(EXAMPLE_SITE / "device-trust.json").data
    host = HostSpec(name="mac", platform="macos", supervisor="launchd", key=HOST_KEY, device_trust=trust)
    proposed = compile_host(model, host, schemas).goal_file
    baseline = _minimal_baseline_goal(HOST_KEY, "launchd")
    return _make_diff_from_goals(baseline, proposed)


def _write_canonical_json(path: Path, obj: dict[str, Any]) -> bytes:
    raw = rfc8785.dumps(obj)
    path.write_bytes(raw)
    return raw


def _make_site_lock(inputs: dict[str, dict[str, Any]]) -> bytes:
    doc = {"schema_version": 1, "inputs": inputs}
    return rfc8785.dumps(doc)


def _tendcf_lock_input() -> dict[str, Any]:
    return {
        "type": "git",
        "url": "https://github.com/frdminc/tendcf",
        "ref": "refs/heads/master",
        "rev": "1" * 40,
        "tree": "2" * 40,
    }


# ---------------------------------------------------------------------------
# 1. End-to-end provenance on compiler/examples/site/
# ---------------------------------------------------------------------------


def test_example_site_end_to_end_all_hunks_resolved(schemas: Schemas, tmp_path: Path) -> None:
    diff_obj = _compile_example_site_diff(schemas)
    diff_path = tmp_path / "goal-diff.json"
    orig_bytes = _write_canonical_json(diff_path, diff_obj)
    orig_snapshot = copy.deepcopy(diff_obj)

    res = explain_hunks(EXAMPLE_SITE, diff_path, host_name="mac", select_all=True, schemas=schemas)

    # Wire-format immutability: file on disk and input dict remain untouched.
    assert diff_path.read_bytes() == orig_bytes
    assert diff_obj == orig_snapshot
    assert "attribution" not in json.loads(diff_path.read_bytes())

    # DC-3 advisory markings & digest bindings.
    assert res.trust_label == TRUST_LABEL == "compile-side-advisory-untrusted"
    assert res.authorizes is False
    assert res.inherits_plugin_trust is True
    assert res.goal_diff_sha256 == canonical_diff_sha256(diff_obj)
    assert res.baseline_goal_sha256 == diff_obj["baseline_sha256"]
    assert res.proposed_goal_sha256 == diff_obj["proposed_sha256"]
    assert res.unresolved_count == 0
    assert res.resolved_count == res.explained_count == res.total_hunks_in_diff
    assert res.exit_code == EXIT_OK
    assert res.host_id == "mac"

    by_kp = {e.key_path: e for e in res.explanations}

    # Direct-host service: caddy
    caddy = by_kp["hunks/supervision/service/com.djbclark.caddy"]
    assert caddy.status == "resolved"
    assert caddy.operation == "add"
    assert caddy.layer == "site-private"
    assert caddy.source_file == "services.yml"
    assert caddy.source_line == 55
    assert caddy.host_id == "mac"
    assert caddy.host_assignment_via == "direct-hosts"
    assert caddy.role_names == ()
    assert caddy.bundle == "edge-http"
    assert caddy.site_domain == "macos-launchd-services"
    assert caddy.relationships["service_name"] == "caddy"
    assert caddy.relationships["covering_unit_writers"] == ["com.djbclark.*"]
    assert caddy.relationships["env_keys"] == []

    # Role-bound service: litellm-proxy -> role llm-gateway -> roles.yml:15 -> main: mac
    litellm = by_kp["hunks/supervision/service/com.djbclark.litellm"]
    assert litellm.status == "resolved"
    assert litellm.layer == "site-private"
    assert litellm.source_file == "services.yml"
    assert litellm.source_line == 77
    assert litellm.host_id == "mac"
    assert litellm.host_assignment_via == "role"
    assert litellm.role_names == ("llm-gateway",)
    assert litellm.role_files == ({"role": "llm-gateway", "file": "roles.yml", "line": 15},)
    assert litellm.relationships["env_keys"] == ["LITELLM_MASTER_KEY", "OPENAI_API_KEY"]

    # Service with interlock: tailscaled <-> tailscale-authenticated-before-lockdown
    ts = by_kp["hunks/supervision/service/com.tendcf.example.tailscaled"]
    assert ts.status == "resolved"
    assert ts.source_file == "services.yml"
    assert ts.source_line == 98
    assert ts.bundle == "fleet-vpn"
    assert ts.relationships["linked_interlocks"] == ["tailscale-authenticated-before-lockdown"]

    il = by_kp["hunks/supervision/interlock/tailscale-authenticated-before-lockdown"]
    assert il.status == "resolved"
    assert il.layer == "site-private"
    assert il.source_file == "services.yml"
    assert il.source_line == 41
    assert il.bundle == "fleet-vpn"
    assert il.relationships["enclosing_bundle"] == "fleet-vpn"
    assert il.relationships["linked_services"] == ["tailscaled"]
    assert il.relationships["defines_class"] == "tailscale_authenticated"

    # Unit-writer: com.djbclark.* -> launchd-writers.yml:16
    uw = by_kp["hunks/supervision/unit-writer/com.djbclark.*"]
    assert uw.status == "resolved"
    assert uw.source_file == "launchd-writers.yml"
    assert uw.source_line == 16
    assert uw.relationships["writer"] == "cfengine"
    assert uw.relationships["declared_repo"] == "site-shared"
    assert uw.relationships["covered_services"] == ["caddy", "litellm-proxy"]

    # Coverage transition: supervision undeclared -> comprehensive
    cov = by_kp["coverage_changes/supervision"]
    assert cov.status == "resolved"
    assert cov.operation == "coverage-change"
    assert cov.source_file == "services.yml"
    assert cov.source_line == 15
    assert cov.site_domain == "macos-launchd-services"
    assert cov.relationships["old_coverage"] == "undeclared"
    assert cov.relationships["new_coverage"] == "comprehensive"

    # Every explanation carries DC-3 markers and strictly repo-relative paths.
    for exp in res.explanations:
        assert exp.trust_label == TRUST_LABEL
        assert exp.authorizes is False
        assert exp.inherits_plugin_trust is True
        if exp.source_file is not None:
            assert not exp.source_file.startswith("/")
            assert str(REPO_ROOT) not in exp.source_file


def test_selectors_index_tuple_and_string_forms(schemas: Schemas) -> None:
    diff_obj = _compile_example_site_diff(schemas)
    all_res = explain_hunks(EXAMPLE_SITE, diff_obj, host_name="mac", select_all=True, schemas=schemas)

    # By hunk_index
    idx_res = explain_hunks(EXAMPLE_SITE, diff_obj, host_name="mac", hunk_index=0, schemas=schemas)
    assert idx_res.explained_count == 1
    assert idx_res.explanations[0] == all_res.explanations[0]

    # By (domain, entry_id) tuple
    tup_res = explain_hunks(
        EXAMPLE_SITE, diff_obj, host_name="mac", selector=("supervision", "com.djbclark.litellm"), schemas=schemas
    )
    assert tup_res.explained_count == 1
    assert tup_res.explanations[0].entry_id == "com.djbclark.litellm"
    assert tup_res.explanations[0].role_names == ("llm-gateway",)

    # By <domain>:<entry_id> string
    str_res = explain_hunks(
        EXAMPLE_SITE, diff_obj, host_name="mac", selector="supervision:com.djbclark.caddy", schemas=schemas
    )
    assert str_res.explained_count == 1
    assert str_res.explanations[0].entry_id == "com.djbclark.caddy"

    # By <domain>:<kind>:<entry_id> string
    kind_res = explain_hunks(
        EXAMPLE_SITE,
        diff_obj,
        host_name="mac",
        selector="supervision:interlock:tailscale-authenticated-before-lockdown",
        schemas=schemas,
    )
    assert kind_res.explained_count == 1
    assert kind_res.explanations[0].kind == "interlock"

    # By canonical key_path
    kp_res = explain_hunks(
        EXAMPLE_SITE, diff_obj, host_name="mac", selector="coverage_changes/supervision", schemas=schemas
    )
    assert kp_res.explained_count == 1
    assert kp_res.explanations[0].operation == "coverage-change"

    # Deterministic canonical JSON output
    assert str_res.to_canonical_json() == explain_hunks(
        EXAMPLE_SITE, diff_obj, host_name="mac", selector="supervision:com.djbclark.caddy", schemas=schemas
    ).to_canonical_json()


# ---------------------------------------------------------------------------
# 2. Compiler-consumed layout, roles, site-shared, foreign-pinned + site.lock, compiler-derived
# ---------------------------------------------------------------------------


def test_compiler_layout_roles_services_interlocks_and_site_shared(
    schemas: Schemas, tmp_path: Path
) -> None:
    site = tmp_path / "site"
    (site / "site-shared").mkdir(parents=True)

    (site / "roles.yml").write_text(
        "contract_version: 1\n"
        "roles:\n"
        "  edge-proxy:\n"
        "    description: Edge reverse proxy\n"
        "    main: mac-prod\n"
        "    backups: [vps-2]\n",
        encoding="utf-8",
    )
    (site / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n"
        "  macos-launchd:\n"
        "    description: Launchd services\n"
        "bundles:\n"
        "  web-edge:\n"
        "    description: Web edge\n"
        "    domain: macos-launchd\n"
        "    interlocks:\n"
        "      - id: edge-config-ok\n"
        "        description: Validate caddy config\n"
        "        defines_class: edge_config_ok\n"
        "        pre_action:\n"
        "          command: [/opt/homebrew/bin/caddy, validate]\n"
        "        blocks: enclosing-bundle\n"
        "        report: true\n"
        "services:\n"
        "  - name: edge-caddy\n"
        "    description: Edge Caddy\n"
        "    domain: macos-launchd\n"
        "    bundle: web-edge\n"
        "    platform: macos\n"
        "    role: edge-proxy\n"
        "    runs_as: caddy\n"
        "    command: [/opt/homebrew/bin/caddy, run]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.example.edge.caddy\n",
        encoding="utf-8",
    )
    (site / "site-shared" / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n"
        "  macos-launchd:\n"
        "    description: Shared\n"
        "bundles:\n"
        "  metrics:\n"
        "    description: Shared metrics\n"
        "    domain: macos-launchd\n"
        "services:\n"
        "  - name: node-exporter\n"
        "    description: Node exporter\n"
        "    domain: macos-launchd\n"
        "    bundle: metrics\n"
        "    platform: macos\n"
        "    hosts: [mac-prod]\n"
        "    runs_as: metrics\n"
        "    command: [/opt/homebrew/bin/node_exporter]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.example.shared.exporter\n",
        encoding="utf-8",
    )
    shutil.copy2(EXAMPLE_SITE / "device-trust.json", site / "device-trust.json")

    diff_obj: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("10" * 32),
        "proposed_sha256": "sha256:" + ("20" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.example.edge.caddy": {
                        "new": {
                            "state": "present",
                            "bundle": "web-edge",
                            "run_as": "caddy",
                            "command": ["/opt/homebrew/bin/caddy", "run"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    },
                    "com.example.shared.exporter": {
                        "new": {
                            "state": "present",
                            "bundle": "metrics",
                            "run_as": "metrics",
                            "command": ["/opt/homebrew/bin/node_exporter"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    },
                },
                "interlock": {
                    "edge-config-ok": {
                        "new": {
                            "state": "present",
                            "bundle": "web-edge",
                            "pre_action": {"command": ["/opt/homebrew/bin/caddy", "validate"], "expect_exit": 0, "timeout_seconds": 30},
                            "defines_class": "edge_config_ok",
                            "blocks": "enclosing-bundle",
                            "report": True,
                        }
                    }
                },
            }
        },
    }

    res = explain_hunks(site, diff_obj, host_name="mac-prod", platform="macos", supervisor="launchd", select_all=True, schemas=schemas)
    assert res.unresolved_count == 0
    assert res.host_id == "mac-prod"
    by_kp = {e.key_path: e for e in res.explanations}

    edge = by_kp["hunks/supervision/service/com.example.edge.caddy"]
    assert edge.layer == "site-private"
    assert edge.source_file == "services.yml"
    assert edge.host_id == "mac-prod"
    assert edge.role_names == ("edge-proxy",)
    assert edge.role_files == ({"role": "edge-proxy", "file": "roles.yml", "line": 3},)
    assert edge.relationships["linked_interlocks"] == ["edge-config-ok"]

    il = by_kp["hunks/supervision/interlock/edge-config-ok"]
    assert il.layer == "site-private"
    assert il.source_file == "services.yml"
    assert il.role_names == ("edge-proxy",)
    assert il.relationships["linked_services"] == ["edge-caddy"]

    shared = by_kp["hunks/supervision/service/com.example.shared.exporter"]
    assert shared.layer == "site-shared"
    assert shared.source_file == "site-shared/services.yml"
    assert shared.host_id == "mac-prod"

    # Zero absolute host paths in JSON output.
    assert str(tmp_path) not in res.to_canonical_json().decode("utf-8")


def test_foreign_pinned_lockfile_and_input_cache_attribution(schemas: Schemas, tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml", "device-trust.json"):
        shutil.copy2(EXAMPLE_SITE / fname, site / fname)

    # Create a real Git-tree-verified cached foreign input for namespace "acme".
    foreign_src = tmp_path / "foreign-src"
    foreign_src.mkdir()
    (foreign_src / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n"
        "  macos-launchd-services:\n"
        "    description: Foreign placeholder\n"
        "bundles:\n"
        "  worker:\n"
        "    description: Acme worker bundle\n"
        "    domain: macos-launchd-services\n"
        "    interlocks:\n"
        "      - id: worker-ready\n"
        "        description: Readiness check\n"
        "        pre_action:\n"
        "          command: [/usr/bin/true]\n"
        "        defines_class: worker_ready\n"
        "        blocks: enclosing-bundle\n"
        "        report: true\n"
        "services:\n"
        "  - name: runner\n"
        "    description: Foreign runner\n"
        "    domain: macos-launchd-services\n"
        "    bundle: worker\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: runner\n"
        "    command: [/opt/acme/bin/runner]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.acme.runner\n",
        encoding="utf-8",
    )
    foreign_bytes = (foreign_src / "services.yml").read_bytes()
    tree_hash = _git_tree_sha1({"services.yml": foreign_bytes})
    cache_dir = tmp_path / "input-cache"
    cache_dir.mkdir()
    shutil.copytree(foreign_src, cache_dir / tree_hash)

    lock_bytes = _make_site_lock(
        {
            "tendcf": _tendcf_lock_input(),
            "acme-recipes": {
                "type": "git",
                "url": "https://github.com/example/acme-recipes",
                "ref": "refs/heads/main",
                "rev": "a" * 40,
                "tree": tree_hash,
                "namespace": "acme",
            },
        }
    )
    (site / "site.lock").write_bytes(lock_bytes)
    lock_sha = "sha256:" + hashlib.sha256(lock_bytes).hexdigest()

    diff_obj: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("30" * 32),
        "proposed_sha256": "sha256:" + ("40" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.acme.runner": {
                        "new": {
                            "state": "present",
                            "bundle": "acme--worker",
                            "run_as": "runner",
                            "command": ["/opt/acme/bin/runner"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    }
                },
                "interlock": {
                    "acme--worker-ready": {
                        "new": {
                            "state": "present",
                            "bundle": "acme--worker",
                            "pre_action": {"command": ["/usr/bin/true"], "expect_exit": 0, "timeout_seconds": 30},
                            "defines_class": "acme__worker_ready",
                            "blocks": "enclosing-bundle",
                            "report": True,
                        }
                    }
                },
            }
        },
    }

    # With verified input_cache: resolves cleanly to foreign-pinned layer + site.lock pin metadata.
    res = explain_hunks(site, diff_obj, host_name="mac", select_all=True, input_cache=cache_dir, schemas=schemas)
    assert res.unresolved_count == 0
    assert res.site_lock_sha256 == lock_sha
    by_kp = {e.key_path: e for e in res.explanations}

    svc = by_kp["hunks/supervision/service/com.acme.runner"]
    assert svc.status == "resolved"
    assert svc.layer == "foreign-pinned"
    assert svc.source_file == "foreign/acme/services.yml"
    assert svc.source_line == 18
    assert svc.bundle == "acme--worker"
    assert svc.lock_pin is not None
    assert svc.lock_pin.input_name == "acme-recipes"
    assert svc.lock_pin.namespace == "acme"
    assert svc.lock_pin.rev == "a" * 40
    assert svc.lock_pin.tree == tree_hash
    assert svc.lock_pin.lockfile_relpath == "site.lock"
    assert svc.lock_pin.site_lock_sha256 == lock_sha
    assert svc.lock_pin.override_tainted is False
    assert svc.relationships["linked_interlocks"] == ["acme--worker-ready"]

    il = by_kp["hunks/supervision/interlock/acme--worker-ready"]
    assert il.status == "resolved"
    assert il.layer == "foreign-pinned"
    assert il.source_file == "foreign/acme/services.yml"
    assert il.source_line == 10
    assert il.relationships["linked_services"] == ["acme.runner"]

    # Without input_cache: fails closed as `unresolved` (never fabricates foreign file/line!).
    no_cache_res = explain_hunks(site, diff_obj, host_name="mac", select_all=True, schemas=schemas)
    assert no_cache_res.unresolved_count == 2
    assert no_cache_res.exit_code == EXIT_UNRESOLVED
    for exp in no_cache_res.explanations:
        assert exp.status == "unresolved"
        assert exp.unresolved_reason == "foreign_input_cache_unavailable"
        assert exp.source_file is None
        assert exp.layer is None
        assert exp.lock_pin is not None
        assert exp.lock_pin.input_name == "acme-recipes"


def test_compiler_derived_version_bump_and_nixos_and_supervisor(
    schemas: Schemas, tmp_path: Path
) -> None:
    site = tmp_path / "site"
    site.mkdir(parents=True)
    # device-trust.json WITHOUT supervisor entry (compiler synthesizes it from --supervisor).
    dt = copy.deepcopy(load_document(EXAMPLE_SITE / "device-trust.json").data)
    del dt["entries"]["supervisor"]
    (site / "device-trust.json").write_text(json.dumps(dt, indent=2), encoding="utf-8")

    # 1. Migration version_bump diff
    mig_diff = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("50" * 32),
        "proposed_sha256": "sha256:" + ("60" * 32),
        "version_bump": {"old": 9, "new": 11},
    }
    mig_res = explain_hunks(site, mig_diff, host_name="nixbox", select_all=True, schemas=schemas)
    assert mig_res.unresolved_count == 0
    assert mig_res.explanations[0].layer == "compiler-derived"
    assert mig_res.explanations[0].operation == "version-bump"
    assert mig_res.explanations[0].relationships == {"old_version": 9, "new_version": 11}

    # 2. NixOS host synthesized `supervision` coverage + synthesized `device-trust/supervisor/host`
    nix_diff = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("51" * 32),
        "proposed_sha256": "sha256:" + ("61" * 32),
        "coverage_changes": {
            "supervision": {"old": "undeclared", "new": "deliberately-unmanaged"},
        },
        "hunks": {
            "device-trust": {
                "supervisor": {
                    "host": {"new": {"name": "nixos", "state": "present"}},
                }
            }
        },
    }
    nix_res = explain_hunks(
        site, nix_diff, host_name="nixbox", platform="linux", supervisor="nixos", select_all=True, schemas=schemas
    )
    assert nix_res.unresolved_count == 0
    by_kp = {e.key_path: e for e in nix_res.explanations}
    assert by_kp["coverage_changes/supervision"].layer == "compiler-derived"
    assert by_kp["coverage_changes/supervision"].relationships["derived_from_supervisor"] == "nixos"
    assert by_kp["hunks/device-trust/supervisor/host"].layer == "compiler-derived"
    assert by_kp["hunks/device-trust/supervisor/host"].relationships["derived_from_supervisor"] == "nixos"


# ---------------------------------------------------------------------------
# 3. Schema v11 user-scope.yml provenance (file, symlink, artifact-tree, link-writer, remove/baseline)
# ---------------------------------------------------------------------------


def test_user_scope_end_to_end_and_tombstone_and_baseline_removal(
    schemas: Schemas, tmp_path: Path
) -> None:
    site = tmp_path / "site"
    site.mkdir()
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml", "device-trust.json"):
        shutil.copy2(EXAMPLE_SITE / fname, site / fname)

    host_users = {"primary": HostUser(owner="alice", group="staff", home="/Users/alice")}
    (site / "files").mkdir()
    (site / "files" / "gitconfig").write_text("[user]\n  name = Alice\n", encoding="utf-8")
    (site / "trees" / "skills" / "demo").mkdir(parents=True)
    (site / "trees" / "skills" / "demo" / "SKILL.md").write_text("# Demo skill\n", encoding="utf-8")

    (site / "user-scope.yml").write_text(
        "contract_version: 1\n"
        "domains:\n"
        "  user-files:\n"
        "    description: User dotfiles and skills\n"
        "bundles:\n"
        "  dotfiles:\n"
        "    description: Core dotfiles\n"
        "    domain: user-files\n"
        "artifact_trees:\n"
        "  - name: core-skills\n"
        "    domain: user-files\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    source_dir: trees/skills\n"
        "files:\n"
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: dotfiles\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    user: primary\n"
        "    home_path: .gitconfig\n"
        "    mode: '0644'\n"
        "    source: files/gitconfig\n"
        "    conflict_policy: backup\n"
        "  - state: absent\n"
        "    domain: user-files\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    user: primary\n"
        "    home_path: .oldrc\n"
        "symlinks:\n"
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: dotfiles\n"
        "    platforms: [macos]\n"
        "    role: llm-gateway\n"
        "    user: primary\n"
        "    home_path: .claude/skills/demo\n"
        "    target:\n"
        "      tree: core-skills\n"
        "      relpath: demo\n"
        "    conflict_policy: refuse\n"
        "link_writers:\n"
        "  - domain: user-files\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    user: primary\n"
        "    home_path: .claude/skills/paseo*\n"
        "    writer: paseo\n",
        encoding="utf-8",
    )

    model = load_site_model(site / "services.yml", site / "roles.yml", site / "launchd-writers.yml")
    model = SiteModel(
        services=model.services,
        roles=model.roles,
        launchd_writers=model.launchd_writers,
        user_scope=load_document(site / "user-scope.yml"),
        user_scope_root=site,
    )
    trust = load_document(site / "device-trust.json").data
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=trust,
        users={"primary": HostUser(owner="alice", group="staff", home="/Users/alice")},
    )
    proposed = compile_host(model, host, schemas).goal_file

    # Craft baseline where `.oldrc` was present (so diff has a present->absent tombstone modify)
    # and `.retired-link` was present (so diff has an `old`-only remove).
    baseline = copy.deepcopy(proposed)
    baseline["domains"]["user-files"]["entries"]["file"]["/Users/alice/.oldrc"] = copy.deepcopy(
        proposed["domains"]["user-files"]["entries"]["file"]["/Users/alice/.gitconfig"]
    )
    baseline["domains"]["user-files"]["entries"]["symlink"]["/Users/alice/.claude/skills/retired"] = {
        "state": "present",
        "bundle": "dotfiles",
        "owner": "alice",
        "group": "staff",
        "target": {"tree": "core-skills", "relpath": "demo"},
        "conflict_policy": "refuse",
    }
    # Also remove gitconfig, core-skills, demo, paseo* from baseline so they show up as `add` hunks.
    del baseline["domains"]["user-files"]["entries"]["file"]["/Users/alice/.gitconfig"]
    del baseline["domains"]["user-files"]["entries"]["artifact-tree"]["core-skills"]
    del baseline["domains"]["user-files"]["entries"]["symlink"]["/Users/alice/.claude/skills/demo"]
    del baseline["domains"]["user-files"]["entries"]["link-writer"]["/Users/alice/.claude/skills/paseo*"]

    diff_obj = _make_diff_from_goals(baseline, proposed)

    res = explain_hunks(site, diff_obj, host_name="mac", host_users=host_users, select_all=True, schemas=schemas)
    by_kp = {e.key_path: e for e in res.explanations}

    # File add -> user-scope.yml
    f_exp = by_kp["hunks/user-files/file//Users/alice/.gitconfig"]
    assert f_exp.status == "resolved"
    assert f_exp.operation == "add"
    assert f_exp.source_file == "user-scope.yml"
    assert f_exp.source_line == 16
    assert f_exp.bundle == "dotfiles"
    assert f_exp.relationships["source_relpath"] == "files/gitconfig"
    assert f_exp.relationships["conflict_policy"] == "backup"
    assert f_exp.relationships["blob_sha256"].startswith("sha256:")

    # File present->absent tombstone modify -> user-scope.yml
    tomb = by_kp["hunks/user-files/file//Users/alice/.oldrc"]
    assert tomb.status == "resolved"
    assert tomb.operation == "modify"
    assert tomb.source_file == "user-scope.yml"
    assert tomb.source_line == 26
    assert tomb.relationships["state_transition"] == "present->absent"

    # Symlink -> user-scope.yml + role llm-gateway + linked_artifact_tree
    sym = by_kp["hunks/user-files/symlink//Users/alice/.claude/skills/demo"]
    assert sym.status == "resolved"
    assert sym.source_file == "user-scope.yml"
    assert sym.source_line == 33
    assert sym.role_names == ("llm-gateway",)
    assert sym.relationships["linked_artifact_tree"] == {
        "tree": "core-skills",
        "relpath": "demo",
        "source_dir": "trees/skills",
        "source_file": "user-scope.yml",
        "source_line": 10,
    }

    # Artifact-tree -> user-scope.yml + linked_symlinks
    tree = by_kp["hunks/user-files/artifact-tree/core-skills"]
    assert tree.status == "resolved"
    assert tree.source_file == "user-scope.yml"
    assert tree.source_line == 10
    assert tree.relationships["source_dir"] == "trees/skills"
    assert len(tree.relationships["linked_symlinks"]) == 1
    assert tree.relationships["linked_symlinks"][0]["relpath"] == "demo"

    # Link-writer -> user-scope.yml + same_dir_managed_sources
    lw = by_kp["hunks/user-files/link-writer//Users/alice/.claude/skills/paseo*"]
    assert lw.status == "resolved"
    assert lw.source_file == "user-scope.yml"
    assert lw.source_line == 45
    assert lw.relationships["writer"] == "paseo"
    assert lw.relationships["same_dir_managed_sources"] == ["symlink:user-scope.yml:33"]

    # Bare `old`-only removal without `--baseline-site` stays honestly `unresolved`.
    rem = by_kp["hunks/user-files/symlink//Users/alice/.claude/skills/retired"]
    assert rem.status == "unresolved"
    assert rem.operation == "remove"
    assert rem.unresolved_reason == "removed_entry_not_in_supplied_site_model"
    assert res.exit_code == EXIT_UNRESOLVED

    # With `--baseline-site` containing the retired symlink, it resolves cleanly from baseline!
    base_site = tmp_path / "baseline-site"
    shutil.copytree(site, base_site)
    us_text = (base_site / "user-scope.yml").read_text(encoding="utf-8")
    us_text = us_text.replace(
        "link_writers:\n",
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: dotfiles\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    user: primary\n"
        "    home_path: .claude/skills/retired\n"
        "    target:\n"
        "      tree: core-skills\n"
        "      relpath: demo\n"
        "    conflict_policy: refuse\n"
        "link_writers:\n",
    )
    (base_site / "user-scope.yml").write_text(us_text, encoding="utf-8")
    res_with_base = explain_hunks(
        site, diff_obj, host_name="mac", host_users=host_users, select_all=True, baseline_site=base_site, schemas=schemas
    )
    assert res_with_base.unresolved_count == 0
    rem_resolved = {e.key_path: e for e in res_with_base.explanations}[
        "hunks/user-files/symlink//Users/alice/.claude/skills/retired"
    ]
    assert rem_resolved.status == "resolved"
    assert rem_resolved.source_file == "user-scope.yml"
    assert rem_resolved.relationships["resolved_from_baseline"] is True


# ---------------------------------------------------------------------------
# 4. Negative & Adversarial Security Tests
# ---------------------------------------------------------------------------


def test_dc3_invariants_cannot_be_overridden() -> None:
    with pytest.raises(ValueError, match="authorizes=False"):
        HunkExplanation(
            hunk_index=0,
            key_path="version_bump",
            domain="schema",
            kind="version-bump",
            entry_id="schema_version",
            operation="version-bump",
            status="resolved",
            layer="compiler-derived",
            authorizes=True,
        )
    with pytest.raises(ValueError, match="trust_label"):
        ExplainHunkResult(
            host=HOST_KEY,
            goal_diff_sha256="sha256:" + ("0" * 64),
            baseline_goal_sha256="sha256:" + ("1" * 64),
            proposed_goal_sha256="sha256:" + ("2" * 64),
            total_hunks_in_diff=0,
            explanations=(),
            trust_label="device-verified",
        )
    with pytest.raises(ValueError, match="inherits_plugin_trust=True"):
        ExplainHunkResult(
            host=HOST_KEY,
            goal_diff_sha256="sha256:" + ("0" * 64),
            baseline_goal_sha256="sha256:" + ("1" * 64),
            proposed_goal_sha256="sha256:" + ("2" * 64),
            total_hunks_in_diff=0,
            explanations=(),
            inherits_plugin_trust=False,
        )


def test_digest_mismatch_refused_fail_closed(schemas: Schemas) -> None:
    diff_obj = _compile_example_site_diff(schemas)
    good_diff_sha = canonical_diff_sha256(diff_obj)
    wrong_sha = "sha256:" + ("f" * 64)

    # Matching expected digests succeed.
    ok_res = explain_hunks(
        EXAMPLE_SITE,
        diff_obj,
        host_name="mac",
        selector="supervision:com.djbclark.caddy",
        expected_diff_sha256=good_diff_sha,
        expected_baseline_sha256=diff_obj["baseline_sha256"],
        expected_proposed_sha256=diff_obj["proposed_sha256"],
        schemas=schemas,
    )
    assert ok_res.resolved_count == 1

    # Tampered goal_diff_sha256 fails closed.
    with pytest.raises(ExplainHunkError) as exc_diff:
        explain_hunks(
            EXAMPLE_SITE,
            diff_obj,
            select_all=True,
            expected_diff_sha256=wrong_sha,
            schemas=schemas,
        )
    assert exc_diff.value.code == "diff_digest_mismatch"

    # Tampered baseline_sha256 / proposed_sha256 / malformed digest fail closed.
    for kw in (
        {"expected_baseline_sha256": wrong_sha},
        {"expected_proposed_sha256": wrong_sha},
        {"expected_diff_sha256": "not-a-digest"},
    ):
        with pytest.raises(ExplainHunkError) as exc:
            explain_hunks(EXAMPLE_SITE, diff_obj, select_all=True, schemas=schemas, **kw)
        assert exc.value.code == "diff_digest_mismatch"


def test_wire_diff_with_injected_attribution_field_refused(schemas: Schemas) -> None:
    diff_obj = _compile_example_site_diff(schemas)
    diff_obj["attribution"] = {"com.djbclark.caddy": "services.yml:55"}
    with pytest.raises(ExplainHunkError) as exc:
        validate_goal_diff_object(diff_obj, schemas=schemas)
    assert exc.value.code == "diff_invalid"


def test_untraceable_and_wrong_host_hunks_marked_unresolved_never_guessed(
    schemas: Schemas, tmp_path: Path
) -> None:
    site = tmp_path / "site"
    shutil.copytree(EXAMPLE_SITE, site)
    # Add an external-managed service and an other-host service.
    extra = (
        "\n"
        "  - name: other-host-svc\n"
        "    domain: macos-launchd-services\n"
        "    bundle: edge-http\n"
        "    platform: macos\n"
        "    hosts: [other-host]\n"
        "    runs_as: djbclark\n"
        "    command: [/usr/bin/true]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.djbclark.other\n"
        "  - name: ext-svc\n"
        "    domain: macos-launchd-services\n"
        "    bundle: edge-http\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: djbclark\n"
        "    command: [/usr/bin/true]\n"
        "    managed_by: external\n"
        "    launchd:\n"
        "      label: com.djbclark.external\n"
    )
    (site / "services.yml").write_text(
        (site / "services.yml").read_text(encoding="utf-8") + extra,
        encoding="utf-8",
    )

    diff_obj: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("70" * 32),
        "proposed_sha256": "sha256:" + ("80" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.djbclark.injected.mystery": {
                        "new": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "nobody",
                            "command": ["/usr/bin/true"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    },
                    "com.djbclark.other": {
                        "new": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "djbclark",
                            "command": ["/usr/bin/true"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    },
                    "com.djbclark.external": {
                        "new": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "djbclark",
                            "command": ["/usr/bin/true"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    },
                }
            }
        },
    }

    res = explain_hunks(site, diff_obj, host_name="mac", select_all=True, schemas=schemas)
    assert res.resolved_count == 0
    assert res.unresolved_count == 3
    assert res.exit_code == EXIT_UNRESOLVED
    by_id = {e.entry_id: e for e in res.explanations}

    assert by_id["com.djbclark.injected.mystery"].status == "unresolved"
    assert by_id["com.djbclark.injected.mystery"].unresolved_reason == "no_matching_source_record"
    assert by_id["com.djbclark.injected.mystery"].layer is None
    assert by_id["com.djbclark.injected.mystery"].source_file is None

    assert by_id["com.djbclark.other"].status == "unresolved"
    assert by_id["com.djbclark.other"].unresolved_reason == "host_not_assigned"

    assert by_id["com.djbclark.external"].status == "unresolved"
    assert by_id["com.djbclark.external"].unresolved_reason == "service_not_cfengine_managed"


def test_symlink_escapes_and_path_traversal_refused(schemas: Schemas, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_outside = outside / "outside.yml"
    secret_outside.write_text("contract_version: 4\nservices: []\n", encoding="utf-8")

    # 1. Symlinked services.yml escaping --site
    site1 = tmp_path / "site1"
    site1.mkdir()
    os.symlink(secret_outside, site1 / "services.yml")
    with pytest.raises(ExplainHunkError) as exc1:
        build_provenance_index(site1, schemas=schemas)
    assert exc1.value.code == "symlink_refused"

    # 2. Symlinked site-shared/ directory escaping --site
    site2 = tmp_path / "site2"
    site2.mkdir()
    os.symlink(outside, site2 / "site-shared")
    with pytest.raises(ExplainHunkError) as exc2:
        build_provenance_index(site2, schemas=schemas)
    assert exc2.value.code == "symlink_refused"

    # 3. Symlinked user-scope blob source escaping --site (caught via lstat without reading bytes)
    site3 = tmp_path / "site3"
    site3.mkdir()
    (site3 / "files").mkdir()
    os.symlink(secret_outside, site3 / "files" / "app.conf")
    (site3 / "user-scope.yml").write_text(
        "contract_version: 1\n"
        "domains:\n"
        "  user-files:\n"
        "    description: Files\n"
        "bundles:\n"
        "  b1:\n"
        "    description: B1\n"
        "    domain: user-files\n"
        "files:\n"
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: b1\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    path: /etc/app.conf\n"
        "    owner: root\n"
        "    group: wheel\n"
        "    mode: '0644'\n"
        "    source: files/app.conf\n"
        "    conflict_policy: refuse\n",
        encoding="utf-8",
    )
    with pytest.raises(ExplainHunkError) as exc3:
        build_provenance_index(site3, schemas=schemas)
    assert exc3.value.code == "symlink_refused"

    # 4. Symlinked goal-diff.json refused
    diff_real = outside / "real-diff.json"
    _write_canonical_json(diff_real, _compile_example_site_diff(schemas))
    diff_link = tmp_path / "link-diff.json"
    os.symlink(diff_real, diff_link)
    with pytest.raises(ExplainHunkError) as exc4:
        load_goal_diff(diff_link, schemas=schemas)
    assert exc4.value.code == "symlink_refused"

    # 5. Path traversal in user-scope.yml file source
    site5 = tmp_path / "site5"
    site5.mkdir()
    (site5 / "user-scope.yml").write_text(
        "contract_version: 1\n"
        "domains:\n"
        "  user-files:\n"
        "    description: Files\n"
        "bundles:\n"
        "  b1:\n"
        "    description: B1\n"
        "    domain: user-files\n"
        "files:\n"
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: b1\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    path: /Users/alice/.app.conf\n"
        "    owner: alice\n"
        "    group: staff\n"
        "    mode: '0644'\n"
        "    source: ../outside/outside.yml\n"
        "    conflict_policy: refuse\n",
        encoding="utf-8",
    )
    with pytest.raises(ExplainHunkError) as exc5:
        build_provenance_index(site5, schemas=schemas)
    assert exc5.value.code in ("path_traversal_refused", "site_file_invalid")

    # 6. Path traversal in selector
    diff_obj = _compile_example_site_diff(schemas)
    with pytest.raises(ExplainHunkError) as exc6:
        explain_hunks(EXAMPLE_SITE, diff_obj, selector="supervision:../../etc/passwd", schemas=schemas)
    assert exc6.value.code == "path_traversal_refused"


def test_duplicate_json_yaml_keys_and_non_finite_numbers_refused(
    schemas: Schemas, tmp_path: Path
) -> None:
    # Duplicate JSON key in goal-diff.json
    dup_diff = (
        '{"schema_version":11,"schema_version":11,'
        f'"host":"{HOST_KEY}",'
        '"baseline_sha256":"sha256:' + ("1" * 64) + '",'
        '"proposed_sha256":"sha256:' + ("2" * 64) + '",'
        '"version_bump":{"old":9,"new":11}}'
    ).encode("utf-8")
    with pytest.raises(ExplainHunkError) as exc_dup:
        parse_goal_diff_bytes(dup_diff, schemas=schemas)
    assert exc_dup.value.code == "duplicate_json_key"

    # NaN and Infinity in goal-diff.json
    for bad_const in ("NaN", "Infinity", "-Infinity"):
        bad_diff = (
            '{"schema_version":' + bad_const + ","
            f'"host":"{HOST_KEY}",'
            '"baseline_sha256":"sha256:' + ("1" * 64) + '",'
            '"proposed_sha256":"sha256:' + ("2" * 64) + '",'
            '"version_bump":{"old":9,"new":11}}'
        ).encode("utf-8")
        with pytest.raises(ExplainHunkError) as exc_nan:
            parse_goal_diff_bytes(bad_diff, schemas=schemas)
        assert exc_nan.value.code == "non_finite_json_number"

    # Duplicate YAML key in site file
    site_dup = tmp_path / "site-dup"
    site_dup.mkdir()
    (site_dup / "roles.yml").write_text(
        "contract_version: 1\nroles:\n  a:\n    main: mac\n  a:\n    main: vps\n",
        encoding="utf-8",
    )
    with pytest.raises(ExplainHunkError) as exc_ydup:
        build_provenance_index(site_dup, schemas=schemas)
    assert exc_ydup.value.code == "duplicate_json_key"

    # Non-finite YAML float (.nan / .inf) in site file
    site_nan = tmp_path / "site-nan"
    site_nan.mkdir()
    (site_nan / "roles.yml").write_text(
        "contract_version: .nan\nroles: {}\n",
        encoding="utf-8",
    )
    with pytest.raises(ExplainHunkError) as exc_ynan:
        build_provenance_index(site_nan, schemas=schemas)
    assert exc_ynan.value.code == "non_finite_json_number"


def test_l6_opacity_never_echoes_secret_values_blob_bytes_or_abs_paths(
    schemas: Schemas, tmp_path: Path
) -> None:
    canary_env_val = "CANARY_ENV_VAL_99887766_DO_NOT_ECHO"
    canary_blob_bytes = "CANARY_BLOB_CONTENT_55443322_DO_NOT_ECHO"
    canary_cmd_arg = "CANARY_CMD_ARG_11223344_DO_NOT_ECHO"
    canary_prose = "CANARY_PROSE_NOTE_77665544_DO_NOT_ECHO"

    site = tmp_path / "private-workspace-dir"
    site.mkdir()
    (site / "files").mkdir()
    (site / "files" / "app.cfg").write_text(canary_blob_bytes, encoding="utf-8")
    shutil.copy2(EXAMPLE_SITE / "roles.yml", site / "roles.yml")
    shutil.copy2(EXAMPLE_SITE / "launchd-writers.yml", site / "launchd-writers.yml")
    shutil.copy2(EXAMPLE_SITE / "device-trust.json", site / "device-trust.json")

    (site / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n"
        "  macos-launchd-services:\n"
        f"    description: {canary_prose}\n"
        "bundles:\n"
        "  edge-http:\n"
        f"    description: {canary_prose}\n"
        "    domain: macos-launchd-services\n"
        "services:\n"
        "  - name: gateway\n"
        f"    description: {canary_prose}\n"
        "    domain: macos-launchd-services\n"
        "    bundle: edge-http\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: djbclark\n"
        f"    command: [/opt/bin/gateway, --flag, {canary_cmd_arg}]\n"
        "    env:\n"
        f"      SERVICE_CREDENTIAL_KEY: {canary_env_val}\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.djbclark.gateway\n",
        encoding="utf-8",
    )
    (site / "user-scope.yml").write_text(
        "contract_version: 1\n"
        "domains:\n"
        "  user-files:\n"
        f"    description: {canary_prose}\n"
        "bundles:\n"
        "  cfg:\n"
        f"    description: {canary_prose}\n"
        "    domain: user-files\n"
        "files:\n"
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: cfg\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    path: /etc/gateway.cfg\n"
        "    owner: root\n"
        "    group: wheel\n"
        "    mode: '0600'\n"
        "    source: files/app.cfg\n"
        "    conflict_policy: refuse\n"
        f"    description: {canary_prose}\n",
        encoding="utf-8",
    )

    blob_sha = "sha256:" + hashlib.sha256(canary_blob_bytes.encode("utf-8")).hexdigest()
    diff_obj: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("91" * 32),
        "proposed_sha256": "sha256:" + ("92" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.djbclark.gateway": {
                        "new": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "djbclark",
                            "command": ["/opt/bin/gateway", "--flag", canary_cmd_arg],
                            "env": {"SERVICE_CREDENTIAL_KEY": canary_env_val},
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    }
                }
            },
            "user-files": {
                "file": {
                    "/etc/gateway.cfg": {
                        "new": {
                            "state": "present",
                            "bundle": "cfg",
                            "owner": "root",
                            "group": "wheel",
                            "mode": "0600",
                            "content": {"blob": {"sha256": blob_sha, "size_bytes": len(canary_blob_bytes)}},
                            "conflict_policy": "refuse",
                        }
                    }
                }
            },
        },
    }

    res = explain_hunks(site, diff_obj, host_name="mac", select_all=True, schemas=schemas)
    assert res.unresolved_count == 0
    json_out = res.to_canonical_json().decode("utf-8")
    plain_out = res.to_plain_text()

    # Env key name and blob digest ARE emitted; raw values, blob bytes, prose, cmd args, and abs paths NEVER are!
    assert "SERVICE_CREDENTIAL_KEY" in json_out
    assert blob_sha in json_out
    assert "files/app.cfg" in json_out
    for forbidden in (
        canary_env_val,
        canary_blob_bytes,
        canary_cmd_arg,
        canary_prose,
        str(tmp_path),
        "private-workspace-dir",
    ):
        assert forbidden not in json_out
        assert forbidden not in plain_out


# ---------------------------------------------------------------------------
# 5. Standalone CLI tests (`python -m tendcf.explain_hunk`)
# ---------------------------------------------------------------------------


def test_cli_json_plain_and_error_exit_codes(
    schemas: Schemas, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    diff_obj = _compile_example_site_diff(schemas)
    diff_path = tmp_path / "goal-diff.json"
    orig_bytes = _write_canonical_json(diff_path, diff_obj)
    diff_sha = canonical_diff_sha256(diff_obj)

    # 1. Canonical JSON via main() with --all, --host mac, and verified --expected-diff-sha256
    rc = main(
        [
            "--site",
            str(EXAMPLE_SITE),
            "--diff",
            str(diff_path),
            "--host",
            "mac",
            "--all",
            "--expected-diff-sha256",
            diff_sha,
        ]
    )
    assert rc == EXIT_OK
    captured = capsys.readouterr()
    assert captured.err == ""
    parsed = json.loads(captured.out)
    assert parsed["trust_label"] == TRUST_LABEL
    assert parsed["authorizes"] is False
    assert parsed["inherits_plugin_trust"] is True
    assert parsed["goal_diff_sha256"] == diff_sha
    assert parsed["unresolved_count"] == 0
    assert diff_path.read_bytes() == orig_bytes

    # 2. Human-readable --plain for a single hunk via subprocess `python -B -m tendcf.explain_hunk` (F4: zero .pyc)
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "tendcf.explain_hunk",
            "--site",
            str(EXAMPLE_SITE),
            "--diff",
            str(diff_path),
            "--host",
            "mac",
            "--hunk",
            "supervision:com.djbclark.litellm",
            "--plain",
        ],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr
    assert "compile-side-advisory-untrusted" in proc.stdout
    assert "authorizes=false" in proc.stdout
    assert "services.yml:77" in proc.stdout
    assert "llm-gateway (roles.yml:15)" in proc.stdout
    assert str(REPO_ROOT) not in proc.stdout

    # 3. Digest mismatch via CLI -> EXIT_ERROR (2)
    rc_bad = main(
        [
            "--site",
            str(EXAMPLE_SITE),
            "--diff",
            str(diff_path),
            "--all",
            "--expected-diff-sha256",
            "sha256:" + ("0" * 64),
        ]
    )
    assert rc_bad == EXIT_ERROR
    err_out = capsys.readouterr().err
    assert "diff_digest_mismatch" in err_out
    assert str(tmp_path) not in err_out

    # 4. Unresolved hunk via CLI -> EXIT_UNRESOLVED (1)
    mystery_diff = {
        "schema_version": 11,
        "host": OTHER_HOST_KEY,
        "baseline_sha256": "sha256:" + ("a0" * 32),
        "proposed_sha256": "sha256:" + ("b0" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.djbclark.nonexistent": {
                        "new": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "nobody",
                            "command": ["/usr/bin/true"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    }
                }
            }
        },
    }
    mystery_path = tmp_path / "mystery-diff.json"
    _write_canonical_json(mystery_path, mystery_diff)
    rc_unres = main(["--site", str(EXAMPLE_SITE), "--diff", str(mystery_path), "--all"])
    assert rc_unres == EXIT_UNRESOLVED
    unres_json = json.loads(capsys.readouterr().out)
    assert unres_json["explanations"][0]["status"] == "unresolved"
    assert unres_json["explanations"][0]["layer"] is None


def test_device_trust_colon_entry_id_and_modify_operation(schemas: Schemas) -> None:
    advisor_key = "ed25519:" + ("b2" * 32)
    diff_obj: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("c1" * 32),
        "proposed_sha256": "sha256:" + ("c2" * 32),
        "hunks": {
            "device-trust": {
                "advisor-key": {
                    advisor_key: {
                        "old": {"role": "advisor", "state": "present"},
                        "new": {"role": "owner", "state": "present"},
                    }
                }
            },
            "supervision": {
                "service": {
                    "com.djbclark.caddy": {
                        "old": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "djbclark",
                            "command": ["/opt/homebrew/bin/caddy", "run"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": True}},
                        },
                        "new": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "djbclark",
                            "command": ["/opt/homebrew/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": True, "keep_alive": True}},
                        },
                    }
                }
            },
        },
    }

    # Selector with embedded colon (`ed25519:...`) works in both 2-part and 3-part forms.
    res_2part = explain_hunks(
        EXAMPLE_SITE, diff_obj, host_name="mac", selector=f"device-trust:{advisor_key}", schemas=schemas
    )
    res_3part = explain_hunks(
        EXAMPLE_SITE, diff_obj, host_name="mac", selector=f"device-trust:advisor-key:{advisor_key}", schemas=schemas
    )
    assert res_2part.resolved_count == 1
    assert res_2part.explanations[0] == res_3part.explanations[0]
    assert res_2part.explanations[0].source_file == "device-trust.json"
    assert res_2part.explanations[0].operation == "modify"

    # Modified service resolves to services.yml:55 with operation == "modify".
    mod_res = explain_hunks(
        EXAMPLE_SITE, diff_obj, host_name="mac", selector="supervision:com.djbclark.caddy", schemas=schemas
    )
    assert mod_res.resolved_count == 1
    assert mod_res.explanations[0].operation == "modify"
    assert mod_res.explanations[0].source_file == "services.yml"
    assert mod_res.explanations[0].source_line == 55


def test_host_mismatch_and_selector_errors_fail_closed(schemas: Schemas, tmp_path: Path) -> None:
    site = tmp_path / "site"
    shutil.copytree(EXAMPLE_SITE, site)
    diff_obj = _compile_example_site_diff(schemas)

    with pytest.raises(ExplainHunkError) as exc_hm:
        explain_hunks(site, diff_obj, host_name="", select_all=True, schemas=schemas)
    assert exc_hm.value.code == "host_mismatch"

    with pytest.raises(ExplainHunkError) as exc_oor:
        explain_hunks(site, diff_obj, hunk_index=999, schemas=schemas)
    assert exc_oor.value.code == "hunk_not_found"

    with pytest.raises(ExplainHunkError) as exc_neg:
        explain_hunks(site, diff_obj, hunk_index=-1, schemas=schemas)
    assert exc_neg.value.code == "selector_invalid"

    with pytest.raises(ExplainHunkError) as exc_bool:
        explain_hunks(site, diff_obj, hunk_index=True, schemas=schemas)
    assert exc_bool.value.code == "selector_invalid"

    with pytest.raises(ExplainHunkError) as exc_combo:
        explain_hunks(
            site, diff_obj, select_all=True, selector="supervision:com.djbclark.caddy", schemas=schemas
        )
    assert exc_combo.value.code == "selector_invalid"

    with pytest.raises(ExplainHunkError) as exc_ctrl:
        explain_hunks(site, diff_obj, selector="supervision:bad\nentry", schemas=schemas)
    assert exc_ctrl.value.code == "selector_invalid"

    with pytest.raises(ExplainHunkError) as exc_nf:
        explain_hunks(site, diff_obj, selector="supervision:does.not.exist", schemas=schemas)
    assert exc_nf.value.code == "hunk_not_found"


def test_override_input_and_undeclared_override_and_nested_site_subdir(
    schemas: Schemas, tmp_path: Path
) -> None:
    site = tmp_path / "site"
    (site / "site").mkdir(parents=True)
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml", "device-trust.json"):
        shutil.copy2(EXAMPLE_SITE / fname, site / "site" / fname)

    override_dir = tmp_path / "local-override-acme"
    override_dir.mkdir()
    (override_dir / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n"
        "  macos-launchd-services:\n"
        "    description: Placeholder\n"
        "bundles:\n"
        "  ops:\n"
        "    description: Ops\n"
        "    domain: macos-launchd-services\n"
        "services:\n"
        "  - name: agent\n"
        "    domain: macos-launchd-services\n"
        "    bundle: ops\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: ops\n"
        "    command: [/opt/acme/bin/agent]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.acme.agent\n",
        encoding="utf-8",
    )
    tree_hash = _git_tree_sha1({"services.yml": (override_dir / "services.yml").read_bytes()})
    (site / "site.lock").write_bytes(
        _make_site_lock(
            {
                "tendcf": _tendcf_lock_input(),
                "acme": {
                    "type": "git",
                    "url": "https://github.com/example/acme",
                    "ref": "refs/heads/main",
                    "rev": "b" * 40,
                    "tree": tree_hash,
                    "namespace": "acme",
                },
            }
        )
    )

    diff_obj: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("d1" * 32),
        "proposed_sha256": "sha256:" + ("d2" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.djbclark.caddy": {
                        "new": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "djbclark",
                            "command": ["/opt/homebrew/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": True, "keep_alive": True}},
                        }
                    },
                    "com.acme.agent": {
                        "new": {
                            "state": "present",
                            "bundle": "acme--ops",
                            "run_as": "ops",
                            "command": ["/opt/acme/bin/agent"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    },
                }
            }
        },
    }

    res = explain_hunks(
        site, diff_obj, host_name="mac", select_all=True, overrides={"acme": override_dir}, schemas=schemas
    )
    assert res.unresolved_count == 0
    by_id = {e.entry_id: e for e in res.explanations}
    assert by_id["com.djbclark.caddy"].source_file == "site/services.yml"
    assert by_id["com.acme.agent"].layer == "foreign-pinned"
    assert by_id["com.acme.agent"].source_file == "foreign/acme/services.yml"
    assert by_id["com.acme.agent"].lock_pin is not None
    assert by_id["com.acme.agent"].lock_pin.override_tainted is True
    assert str(tmp_path) not in res.to_canonical_json().decode("utf-8")

    with pytest.raises(ExplainHunkError) as exc_undec:
        explain_hunks(
            site, diff_obj, select_all=True, overrides={"undeclared": override_dir}, schemas=schemas
        )
    assert exc_undec.value.code == "lockfile_invalid"


def test_symlinked_roles_leaf_and_site_lock_and_malformed_lock_refused(
    schemas: Schemas, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "roles.yml").write_text("contract_version: 1\nroles: {}\n", encoding="utf-8")
    (outside / "site.lock").write_bytes(_make_site_lock({"tendcf": _tendcf_lock_input()}))

    # Symlinked roles.yml
    s1 = tmp_path / "s1"
    s1.mkdir(parents=True)
    os.symlink(outside / "roles.yml", s1 / "roles.yml")
    with pytest.raises(ExplainHunkError) as exc1:
        build_provenance_index(s1, schemas=schemas)
    assert exc1.value.code == "symlink_refused"

    # Symlinked site.lock
    s2 = tmp_path / "s2"
    s2.mkdir()
    os.symlink(outside / "site.lock", s2 / "site.lock")
    with pytest.raises(ExplainHunkError) as exc2:
        build_provenance_index(s2, schemas=schemas)
    assert exc2.value.code == "symlink_refused"

    # Duplicate key in site.lock
    s3 = tmp_path / "s3"
    s3.mkdir()
    (s3 / "site.lock").write_text('{"schema_version":1,"schema_version":1,"inputs":{}}', encoding="utf-8")
    with pytest.raises(ExplainHunkError) as exc3:
        build_provenance_index(s3, schemas=schemas)
    assert exc3.value.code == "duplicate_json_key"


# ---------------------------------------------------------------------------
# 6. Regression Tests: Rendered-Entry Verification & Local Foreign Tree Pinning
# ---------------------------------------------------------------------------


def test_tampered_rendered_supervision_and_device_trust_entries_unresolved(
    schemas: Schemas,
) -> None:
    """Manually edited diff entries with matching IDs MUST fail closed as `unresolved`."""
    base_diff = _compile_example_site_diff(schemas)

    # 1. Tamper Caddy service fields one by one (command, bundle, run_as, working_dir, launchd flags).
    mutations = [
        lambda e: e.__setitem__("command", ["/tmp/evil", "--serve"]),
        lambda e: e.__setitem__("bundle", "fleet-vpn"),
        lambda e: e.__setitem__("run_as", "root"),
        lambda e: e.__setitem__("working_dir", "/tmp"),
        lambda e: e["unit"]["launchd"].__setitem__("keep_alive", False),
    ]
    for mutate in mutations:
        tampered = copy.deepcopy(base_diff)
        mutate(tampered["hunks"]["supervision"]["service"]["com.djbclark.caddy"]["new"])
        res = explain_hunks(
            EXAMPLE_SITE, tampered, host_name="mac", selector="supervision:com.djbclark.caddy", schemas=schemas
        )
        assert res.resolved_count == 0
        assert res.unresolved_count == 1
        assert res.exit_code == EXIT_UNRESOLVED
        exp = res.explanations[0]
        assert exp.status == "unresolved"
        assert exp.unresolved_reason == "rendered_entry_mismatch"
        assert exp.layer is None
        assert exp.source_file is None

    # 2. Tamper LiteLLM service env mapping.
    tampered_env = copy.deepcopy(base_diff)
    tampered_env["hunks"]["supervision"]["service"]["com.djbclark.litellm"]["new"]["env"][
        "INJECTED_SECRET"
    ] = "INJECTED_SECRET"
    res_env = explain_hunks(
        EXAMPLE_SITE, tampered_env, host_name="mac", selector="supervision:com.djbclark.litellm", schemas=schemas
    )
    assert res_env.explanations[0].status == "unresolved"
    assert res_env.explanations[0].unresolved_reason == "rendered_entry_mismatch"

    # 3. Tamper interlock pre_action command and timeout_seconds.
    tampered_il = copy.deepcopy(base_diff)
    tampered_il["hunks"]["supervision"]["interlock"]["tailscale-authenticated-before-lockdown"]["new"][
        "pre_action"
    ]["command"] = ["/usr/bin/true"]
    res_il = explain_hunks(
        EXAMPLE_SITE,
        tampered_il,
        host_name="mac",
        selector="supervision:interlock:tailscale-authenticated-before-lockdown",
        schemas=schemas,
    )
    assert res_il.explanations[0].status == "unresolved"
    assert res_il.explanations[0].unresolved_reason == "rendered_entry_mismatch"

    # 4. Tamper unit-writer `writer` value.
    tampered_uw = copy.deepcopy(base_diff)
    tampered_uw["hunks"]["supervision"]["unit-writer"]["com.djbclark.*"]["new"]["writer"] = "external"
    res_uw = explain_hunks(
        EXAMPLE_SITE,
        tampered_uw,
        host_name="mac",
        selector="supervision:unit-writer:com.djbclark.*",
        schemas=schemas,
    )
    assert res_uw.explanations[0].status == "unresolved"
    assert res_uw.explanations[0].unresolved_reason == "rendered_entry_mismatch"

    # 5. Tamper coverage_changes new coverage value.
    tampered_cov = copy.deepcopy(base_diff)
    tampered_cov["coverage_changes"]["supervision"]["new"] = "not-yet-migrated"
    res_cov = explain_hunks(
        EXAMPLE_SITE,
        tampered_cov,
        host_name="mac",
        selector="coverage_changes/supervision",
        schemas=schemas,
    )
    assert res_cov.explanations[0].status == "unresolved"
    assert res_cov.explanations[0].unresolved_reason == "rendered_entry_mismatch"

    # 6. Tamper device-trust advisor-key role and supervisor name.
    advisor_key = "ed25519:" + ("b2" * 32)
    tampered_dt: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("e1" * 32),
        "proposed_sha256": "sha256:" + ("e2" * 32),
        "hunks": {
            "device-trust": {
                "advisor-key": {
                    advisor_key: {
                        "old": {"role": "owner", "state": "present"},
                        "new": {"role": "advisor", "state": "present"},
                    }
                },
                "supervisor": {
                    "host": {
                        "old": {"name": "launchd", "state": "present"},
                        "new": {"name": "systemd", "state": "present"},
                    }
                },
            }
        },
    }
    res_dt = explain_hunks(EXAMPLE_SITE, tampered_dt, host_name="mac", select_all=True, schemas=schemas)
    assert res_dt.resolved_count == 0
    assert res_dt.unresolved_count == 2
    for exp in res_dt.explanations:
        assert exp.status == "unresolved"
        assert exp.unresolved_reason == "rendered_entry_mismatch"

    # 7. Contradicted `remove` hunk: Caddy is still declared in EXAMPLE_SITE -> must stay unresolved
    #    even when `baseline_site` also has Caddy.
    caddy_entry = copy.deepcopy(base_diff["hunks"]["supervision"]["service"]["com.djbclark.caddy"]["new"])
    contradicted_remove: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("e3" * 32),
        "proposed_sha256": "sha256:" + ("e4" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.djbclark.caddy": {"old": caddy_entry},
                }
            }
        },
    }
    res_rem = explain_hunks(
        EXAMPLE_SITE,
        contradicted_remove,
        host_name="mac",
        select_all=True,
        baseline_site=EXAMPLE_SITE,
        schemas=schemas,
    )
    assert res_rem.unresolved_count == 1
    assert res_rem.explanations[0].status == "unresolved"
    assert res_rem.explanations[0].unresolved_reason == "removed_entry_still_present_in_site_model"


def test_tampered_rendered_user_scope_and_baseline_removal_entries_unresolved(
    schemas: Schemas, tmp_path: Path
) -> None:
    """Tampered Schema v11 user-scope entries (and tampered baseline removals) fail closed as unresolved."""
    site = tmp_path / "site"
    site.mkdir()
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml", "device-trust.json"):
        shutil.copy2(EXAMPLE_SITE / fname, site / fname)

    host_users = {"primary": HostUser(owner="alice", group="staff", home="/Users/alice")}
    (site / "files").mkdir()
    (site / "files" / "gitconfig").write_text("[user]\n  name = Alice\n", encoding="utf-8")
    (site / "trees" / "skills" / "demo").mkdir(parents=True)
    (site / "trees" / "skills" / "demo" / "SKILL.md").write_text("# Demo skill\n", encoding="utf-8")
    (site / "user-scope.yml").write_text(
        "contract_version: 1\n"
        "domains:\n"
        "  user-files:\n"
        "    description: User dotfiles and skills\n"
        "bundles:\n"
        "  dotfiles:\n"
        "    description: Core dotfiles\n"
        "    domain: user-files\n"
        "artifact_trees:\n"
        "  - name: core-skills\n"
        "    domain: user-files\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    source_dir: trees/skills\n"
        "files:\n"
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: dotfiles\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    user: primary\n"
        "    home_path: .gitconfig\n"
        "    mode: '0644'\n"
        "    source: files/gitconfig\n"
        "    conflict_policy: backup\n"
        "symlinks:\n"
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: dotfiles\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    user: primary\n"
        "    home_path: .claude/skills/demo\n"
        "    target:\n"
        "      tree: core-skills\n"
        "      relpath: demo\n"
        "    conflict_policy: refuse\n"
        "link_writers:\n"
        "  - domain: user-files\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    user: primary\n"
        "    home_path: .claude/skills/paseo*\n"
        "    writer: paseo\n",
        encoding="utf-8",
    )

    model = load_site_model(site / "services.yml", site / "roles.yml", site / "launchd-writers.yml")
    model = SiteModel(
        services=model.services,
        roles=model.roles,
        launchd_writers=model.launchd_writers,
        user_scope=load_document(site / "user-scope.yml"),
        user_scope_root=site,
    )
    trust = load_document(site / "device-trust.json").data
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=trust,
        users={"primary": HostUser(owner="alice", group="staff", home="/Users/alice")},
    )
    proposed = compile_host(model, host, schemas).goal_file
    baseline = _minimal_baseline_goal(HOST_KEY, "launchd")
    clean_diff = _make_diff_from_goals(baseline, proposed)

    # Tamper each user-scope entry (file blob digest, artifact-tree digest, symlink target, link-writer).
    tampered = copy.deepcopy(clean_diff)
    tampered["hunks"]["user-files"]["file"]["/Users/alice/.gitconfig"]["new"]["content"]["blob"][
        "sha256"
    ] = "sha256:" + ("0" * 64)
    tampered["hunks"]["user-files"]["artifact-tree"]["core-skills"]["new"]["sha256"] = "sha256:" + ("1" * 64)
    tampered["hunks"]["user-files"]["symlink"]["/Users/alice/.claude/skills/demo"]["new"]["target"][
        "relpath"
    ] = "tampered"
    tampered["hunks"]["user-files"]["link-writer"]["/Users/alice/.claude/skills/paseo*"]["new"][
        "writer"
    ] = "external"

    res = explain_hunks(
        site,
        tampered,
        host_name="mac",
        host_users=host_users,
        selectors=[
            "user-files:file:/Users/alice/.gitconfig",
            "user-files:artifact-tree:core-skills",
            "user-files:symlink:/Users/alice/.claude/skills/demo",
            "user-files:link-writer:/Users/alice/.claude/skills/paseo*",
        ],
        schemas=schemas,
    )
    assert res.resolved_count == 0
    assert res.unresolved_count == 4
    for exp in res.explanations:
        assert exp.status == "unresolved"
        assert exp.unresolved_reason == "rendered_entry_mismatch"
        assert exp.layer is None

    # Tampered `old` value on a `remove` hunk resolved against `--baseline-site` MUST stay unresolved!
    base_site = tmp_path / "baseline-site"
    shutil.copytree(site, base_site)
    us_text = (base_site / "user-scope.yml").read_text(encoding="utf-8")
    us_text = us_text.replace(
        "link_writers:\n",
        "  - state: present\n"
        "    domain: user-files\n"
        "    bundle: dotfiles\n"
        "    platforms: [macos]\n"
        "    hosts: [mac]\n"
        "    user: primary\n"
        "    home_path: .claude/skills/retired\n"
        "    target:\n"
        "      tree: core-skills\n"
        "      relpath: demo\n"
        "    conflict_policy: refuse\n"
        "link_writers:\n",
    )
    (base_site / "user-scope.yml").write_text(us_text, encoding="utf-8")

    tampered_rem_diff: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("f1" * 32),
        "proposed_sha256": "sha256:" + ("f2" * 32),
        "hunks": {
            "user-files": {
                "symlink": {
                    "/Users/alice/.claude/skills/retired": {
                        "old": {
                            "state": "present",
                            "bundle": "dotfiles",
                            "owner": "alice",
                            "group": "staff",
                            "target": {"tree": "core-skills", "relpath": "wrong-relpath"},
                            "conflict_policy": "refuse",
                        }
                    }
                }
            }
        },
    }
    res_rem = explain_hunks(
        site, tampered_rem_diff, host_name="mac", host_users=host_users, select_all=True, baseline_site=base_site, schemas=schemas
    )
    assert res_rem.resolved_count == 0
    assert res_rem.unresolved_count == 1
    assert res_rem.explanations[0].status == "unresolved"
    assert res_rem.explanations[0].unresolved_reason == "rendered_entry_mismatch"


def test_local_foreign_tree_and_pinned_site_shared_verified_against_site_lock(
    schemas: Schemas, tmp_path: Path
) -> None:
    """In-site `foreign/<ns>/` and pinned `site-shared/` MUST verify against `site.lock` before attaching pins."""
    site = tmp_path / "site"
    site.mkdir()
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml", "device-trust.json"):
        shutil.copy2(EXAMPLE_SITE / fname, site / fname)

    foreign_dir = site / "foreign" / "acme"
    foreign_dir.mkdir(parents=True)
    foreign_services_text = (
        "contract_version: 4\n"
        "domains:\n"
        "  macos-launchd-services:\n"
        "    description: Foreign placeholder\n"
        "bundles:\n"
        "  worker:\n"
        "    description: Acme worker bundle\n"
        "    domain: macos-launchd-services\n"
        "services:\n"
        "  - name: runner\n"
        "    description: Foreign runner\n"
        "    domain: macos-launchd-services\n"
        "    bundle: worker\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: runner\n"
        "    command: [/opt/acme/bin/runner]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.acme.runner\n"
    )
    (foreign_dir / "services.yml").write_text(foreign_services_text, encoding="utf-8")
    foreign_tree = _git_tree_sha1({"services.yml": foreign_services_text.encode("utf-8")})

    shared_dir = site / "site-shared"
    shared_dir.mkdir()
    shared_services_text = (
        "contract_version: 4\n"
        "domains:\n"
        "  macos-launchd-services:\n"
        "    description: Shared\n"
        "bundles:\n"
        "  metrics:\n"
        "    description: Shared metrics\n"
        "    domain: macos-launchd-services\n"
        "services:\n"
        "  - name: exporter\n"
        "    domain: macos-launchd-services\n"
        "    bundle: metrics\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: metrics\n"
        "    command: [/opt/homebrew/bin/node_exporter]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.example.shared.exporter\n"
    )
    (shared_dir / "services.yml").write_text(shared_services_text, encoding="utf-8")
    shared_tree = _git_tree_sha1({"services.yml": shared_services_text.encode("utf-8")})

    lock_bytes = _make_site_lock(
        {
            "tendcf": _tendcf_lock_input(),
            "site-shared": {
                "type": "git",
                "url": "https://github.com/example/site-shared",
                "ref": "refs/heads/main",
                "rev": "c" * 40,
                "tree": shared_tree,
            },
            "acme-recipes": {
                "type": "git",
                "url": "https://github.com/example/acme-recipes",
                "ref": "refs/heads/main",
                "rev": "a" * 40,
                "tree": foreign_tree,
                "namespace": "acme",
            },
        }
    )
    (site / "site.lock").write_bytes(lock_bytes)

    diff_obj: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("31" * 32),
        "proposed_sha256": "sha256:" + ("41" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.acme.runner": {
                        "new": {
                            "state": "present",
                            "bundle": "acme--worker",
                            "run_as": "runner",
                            "command": ["/opt/acme/bin/runner"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    },
                    "com.example.shared.exporter": {
                        "new": {
                            "state": "present",
                            "bundle": "metrics",
                            "run_as": "metrics",
                            "command": ["/opt/homebrew/bin/node_exporter"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    },
                }
            }
        },
    }

    # 1. Exact tree match for both local `foreign/acme/` and pinned `site-shared/`: resolves with verified pins.
    ok_res = explain_hunks(site, diff_obj, host_name="mac", select_all=True, schemas=schemas)
    assert ok_res.unresolved_count == 0
    by_id = {e.entry_id: e for e in ok_res.explanations}
    assert by_id["com.acme.runner"].layer == "foreign-pinned"
    assert by_id["com.acme.runner"].lock_pin is not None
    assert by_id["com.acme.runner"].lock_pin.tree == foreign_tree
    assert by_id["com.acme.runner"].lock_pin.override_tainted is False
    assert by_id["com.example.shared.exporter"].layer == "site-shared"
    assert by_id["com.example.shared.exporter"].lock_pin is not None
    assert by_id["com.example.shared.exporter"].lock_pin.tree == shared_tree
    assert by_id["com.example.shared.exporter"].lock_pin.override_tainted is False

    # 2. Locally modified `foreign/acme/services.yml` without updating `site.lock`: fails closed!
    (foreign_dir / "services.yml").write_text(
        foreign_services_text + "# local uncommitted edit\n", encoding="utf-8"
    )
    with pytest.raises(ExplainHunkError) as exc_mod:
        explain_hunks(site, diff_obj, host_name="mac", select_all=True, schemas=schemas)
    assert exc_mod.value.code == "input_cache_invalid"

    # 3. Restore services.yml, add an extra untracked file in `foreign/acme/`: still fails closed!
    (foreign_dir / "services.yml").write_text(foreign_services_text, encoding="utf-8")
    (foreign_dir / "extra.txt").write_text("unpinned\n", encoding="utf-8")
    with pytest.raises(ExplainHunkError) as exc_extra:
        explain_hunks(site, diff_obj, host_name="mac", select_all=True, schemas=schemas)
    assert exc_extra.value.code == "input_cache_invalid"
    (foreign_dir / "extra.txt").unlink()

    # 4. Symlink inside `foreign/acme/`: fails closed!
    outside = tmp_path / "outside.yml"
    outside.write_text(foreign_services_text, encoding="utf-8")
    (foreign_dir / "services.yml").unlink()
    os.symlink(outside, foreign_dir / "services.yml")
    with pytest.raises(ExplainHunkError) as exc_sym:
        explain_hunks(site, diff_obj, host_name="mac", select_all=True, schemas=schemas)
    assert exc_sym.value.code == "input_cache_invalid"
    (foreign_dir / "services.yml").unlink()
    (foreign_dir / "services.yml").write_text(foreign_services_text, encoding="utf-8")

    # 5. Locally modified pinned `site-shared/services.yml`: fails closed!
    (shared_dir / "services.yml").write_text(
        shared_services_text + "# tampered shared\n", encoding="utf-8"
    )
    with pytest.raises(ExplainHunkError) as exc_shared:
        explain_hunks(site, diff_obj, host_name="mac", select_all=True, schemas=schemas)
    assert exc_shared.value.code == "input_cache_invalid"


# ---------------------------------------------------------------------------
# 7. Seat 1 R1 Regression Tests (F1, F2, F3)
# ---------------------------------------------------------------------------


def test_f1_unconsumed_subdirs_never_indexed_and_invalid_site_schemas_refused(
    schemas: Schemas, tmp_path: Path
) -> None:
    """F1: files `tendcf compile` never reads must NEVER produce provenance; malformed site YAML fails closed."""
    diff_obj = _compile_example_site_diff(schemas)

    # Probe P5: copy EXAMPLE_SITE, rename caddy in root services.yml, put original in services/mirror.yml.
    site = tmp_path / "site"
    shutil.copytree(EXAMPLE_SITE, site)
    (site / "services").mkdir()
    shutil.copy2(EXAMPLE_SITE / "services.yml", site / "services" / "mirror.yml")
    (site / "services.yml").write_text(
        (site / "services.yml").read_text(encoding="utf-8").replace(
            "com.djbclark.caddy", "com.djbclark.caddy.renamed"
        ),
        encoding="utf-8",
    )
    res = explain_hunks(
        site, diff_obj, host_name="mac", selector="supervision:com.djbclark.caddy", schemas=schemas
    )
    assert res.resolved_count == 0
    assert res.unresolved_count == 1
    assert res.explanations[0].status == "unresolved"
    assert res.explanations[0].unresolved_reason == "no_matching_source_record"
    assert res.explanations[0].source_file is None

    # Probe P4a: schema-invalid services.yml (hosts: 5) refused with site_file_invalid.
    bad_svc = tmp_path / "bad-svc"
    shutil.copytree(EXAMPLE_SITE, bad_svc)
    (bad_svc / "services.yml").write_text(
        (bad_svc / "services.yml").read_text(encoding="utf-8").replace("hosts: [mac]", "hosts: 5"),
        encoding="utf-8",
    )
    with pytest.raises(ExplainHunkError) as exc_svc:
        build_provenance_index(bad_svc, schemas=schemas)
    assert exc_svc.value.code == "site_file_invalid"

    # Probe P4b: schema-invalid roles.yml (roles: [1, 2]) refused with site_file_invalid.
    bad_roles = tmp_path / "bad-roles"
    shutil.copytree(EXAMPLE_SITE, bad_roles)
    (bad_roles / "roles.yml").write_text("contract_version: 1\nroles: [1, 2]\n", encoding="utf-8")
    with pytest.raises(ExplainHunkError) as exc_roles:
        build_provenance_index(bad_roles, schemas=schemas)
    assert exc_roles.value.code == "site_file_invalid"


def test_f2_unbound_host_fails_closed_without_inferring_host_id(
    schemas: Schemas, tmp_path: Path
) -> None:
    """F2: omitting `--host` / `host_name` MUST fail closed as `host_unbound`, never inferring host_id."""
    # Probe P1: foreign host key on EXAMPLE_SITE with no host_name -> all 11 hunks host_unbound, host_id None.
    diff_foreign = _compile_example_site_diff(schemas)
    diff_foreign["host"] = OTHER_HOST_KEY
    res_p1 = explain_hunks(EXAMPLE_SITE, diff_foreign, select_all=True, schemas=schemas)
    assert res_p1.host_id is None
    assert res_p1.resolved_count == 0
    assert res_p1.unresolved_count == res_p1.total_hunks_in_diff == 11
    assert res_p1.exit_code == EXIT_UNRESOLVED
    for exp in res_p1.explanations:
        assert exp.status == "unresolved"
        assert exp.unresolved_reason == "host_unbound"
        assert exp.host_id is None

    # Probe P2: other-host service with no host_name -> host_unbound (never resolves to `other-host`).
    site = tmp_path / "site"
    shutil.copytree(EXAMPLE_SITE, site)
    extra = (
        "\n"
        "  - name: other-host-svc\n"
        "    domain: macos-launchd-services\n"
        "    bundle: edge-http\n"
        "    platform: macos\n"
        "    hosts: [other-host]\n"
        "    runs_as: djbclark\n"
        "    command: [/usr/bin/true]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.djbclark.other\n"
    )
    (site / "services.yml").write_text(
        (site / "services.yml").read_text(encoding="utf-8") + extra, encoding="utf-8"
    )
    other_diff: dict[str, Any] = {
        "schema_version": 11,
        "host": HOST_KEY,
        "baseline_sha256": "sha256:" + ("71" * 32),
        "proposed_sha256": "sha256:" + ("81" * 32),
        "hunks": {
            "supervision": {
                "service": {
                    "com.djbclark.other": {
                        "new": {
                            "state": "present",
                            "bundle": "edge-http",
                            "run_as": "djbclark",
                            "command": ["/usr/bin/true"],
                            "working_dir": "/",
                            "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
                        }
                    }
                }
            }
        },
    }
    res_p2 = explain_hunks(site, other_diff, select_all=True, schemas=schemas)
    assert res_p2.host_id is None
    assert res_p2.resolved_count == 0
    assert res_p2.explanations[0].status == "unresolved"
    assert res_p2.explanations[0].unresolved_reason == "host_unbound"
    assert res_p2.explanations[0].host_id is None


def test_f3_unicode_c1_bidi_zero_width_refused_across_diff_host_selector_and_cli(
    schemas: Schemas, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """F3: C1, BiDi, and zero-width Unicode characters (Cc/Cf/Cs/Co/Cn) are refused and never echoed raw."""
    base_diff = _compile_example_site_diff(schemas)

    # Probe P3a: diff entry_id carrying C1 CSI, BiDi RLO/LRI, or zero-width space is refused.
    for bad_ch in ("\u009b", "\u202e", "\u200b", "\u2066"):
        bad_diff = copy.deepcopy(base_diff)
        bad_diff["hunks"]["supervision"]["service"][f"com.djbclark.bad{bad_ch}id"] = copy.deepcopy(
            base_diff["hunks"]["supervision"]["service"]["com.djbclark.caddy"]
        )
        with pytest.raises(ExplainHunkError) as exc_eid:
            validate_goal_diff_object(bad_diff, schemas=schemas)
        assert exc_eid.value.code == "diff_invalid"

    # Probe P3b: --host with BiDi / C1 refused via library and CLI with zero raw control chars on stdout/stderr.
    bad_host = "mac\u202e\u009b"
    with pytest.raises(ExplainHunkError) as exc_host:
        explain_hunks(EXAMPLE_SITE, base_diff, host_name=bad_host, select_all=True, schemas=schemas)
    assert exc_host.value.code == "host_mismatch"

    diff_path = tmp_path / "diff.json"
    _write_canonical_json(diff_path, base_diff)
    rc = main(["--site", str(EXAMPLE_SITE), "--diff", str(diff_path), "--host", bad_host, "--all"])
    assert rc == EXIT_ERROR
    cap = capsys.readouterr()
    assert cap.out == ""
    assert "host_mismatch" in cap.err
    assert "\u202e" not in cap.err
    assert "\u009b" not in cap.err

    # Selector with BiDi / C1 refused.
    with pytest.raises(ExplainHunkError) as exc_sel:
        explain_hunks(
            EXAMPLE_SITE, base_diff, host_name="mac", selector="supervision:foo\u202ebar", schemas=schemas
        )
    assert exc_sel.value.code == "selector_invalid"
