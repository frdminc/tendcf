"""Stage 9 / D33 / D50 fleet role-move planner & split-brain verifier test suite.

All hostnames use ``.example.invalid`` and all keys/digests are synthetic.
"""

from __future__ import annotations

import copy
import errno
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import tendcf.role_move as role_move_mod
from tendcf.compile import HostSpec
from tendcf.role_move import (
    TRANSITION_CUTOVER_PAIRED,
    TRANSITION_DRAIN_THEN_ACTIVATE,
    FleetHost,
    FleetRole,
    FleetSnapshot,
    RoleEntryRef,
    RoleMoveError,
    _classify_entry_privilege,
    _is_privileged_path,
    _validate_goal_file_structure,
    build_fleet_from_site_model,
    canonical_sha256,
    compute_goal_diff,
    load_fleet_file,
    main as role_move_main,
    parse_fleet_json,
    plan_role_move,
    verify_role_move_plan,
)
from tendcf.sitemodel import Document, Schemas, SiteModel
from tendcf.user_scope import HostUser

COMPILER_ROOT = Path(__file__).resolve().parent.parent
TENDCF_ROOT = COMPILER_ROOT.parent

KEY_HOST_A = "ed25519:" + "11" * 32
KEY_HOST_B = "ed25519:" + "22" * 32
KEY_HOST_C = "ed25519:" + "33" * 32
KEY_LINUX_B = "ed25519:" + "44" * 32
KEY_NIX_GW = "ed25519:" + "55" * 32
KEY_RUNIT_D = "ed25519:" + "66" * 32
KEY_OWNER = "ed25519:" + "aa" * 32

SHA_TREE = "sha256:" + "ab" * 32
SHA_AGENT = "sha256:" + "cd" * 32
SHA_BLOB = "sha256:" + "ef" * 32


@pytest.fixture(scope="session")
def schemas() -> Schemas:
    return Schemas(TENDCF_ROOT / "schema")


@pytest.fixture(scope="session")
def schema_lint():
    spec = importlib.util.spec_from_file_location(
        "tendcf_schema_lint_role_move", TENDCF_ROOT / "tools" / "schema_lint.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _cross_file_findings(schema_lint, doc: dict[str, Any]) -> list[Any]:
    with schema_lint.capture_findings() as found:
        schema_lint.check_goal_file_cross_file({"goal-file.json": doc}, "goal-file.json")
    return list(found)


def _device_trust(
    supervisor: str,
    *,
    tier: str = "operator",
    local_yes_required: bool = False,
) -> dict[str, Any]:
    entries: dict[str, Any] = {
        "policy-tree": {"tree": {"state": "present", "sha256": SHA_TREE}},
        "trust-policy": {
            "consent": {
                "state": "present",
                "tier": tier,
                "local_yes_required": local_yes_required,
            }
        },
        "agent": {
            "tendcf-agent": {
                "state": "present",
                "version": "2026.12.18",
                "sha256": SHA_AGENT,
            }
        },
        "supervisor": {"host": {"state": "present", "name": supervisor}},
    }
    if local_yes_required:
        entries["advisor-key"] = {
            KEY_OWNER: {"state": "present", "role": "owner"}
        }
    return {"coverage": "comprehensive", "entries": entries}


def _launchd_service(
    *,
    bundle: str = "archive-ops",
    run_as: str = "root",
    command: list[str] | None = None,
    domain: str = "system",
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": bundle,
        "run_as": run_as,
        "command": command or ["/usr/local/bin/log-archive", "--serve"],
        "working_dir": "/",
        "unit": {
            "launchd": {
                "domain": domain,
                "run_at_load": True,
                "keep_alive": True,
            }
        },
    }


def _systemd_service(
    *,
    bundle: str = "dns-ops",
    run_as: str = "dnsrelay",
    command: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": bundle,
        "run_as": run_as,
        "command": command or ["/usr/bin/dns-relay", "--listen"],
        "working_dir": "/",
        "unit": {
            "systemd": {
                "enabled": True,
                "restart": "on-failure",
                "wanted_by": "multi-user.target",
            }
        },
    }


def _interlock(
    *,
    bundle: str = "archive-ops",
    defines_class: str = "archive_disk_ready",
    command: list[str] | None = None,
    expect_exit: int = 0,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": bundle,
        "pre_action": {
            "command": command or ["/usr/bin/test", "-d", "/var/archive"],
            "expect_exit": expect_exit,
            "timeout_seconds": timeout_seconds,
        },
        "defines_class": defines_class,
        "blocks": "enclosing-bundle",
        "report": True,
    }


def _goal_file(
    host_key: str,
    supervisor: str,
    *,
    tier: str = "operator",
    local_yes_required: bool = False,
    supervision_coverage: str | None = "comprehensive",
    supervision_entries: dict[str, Any] | None = None,
    extra_domains: dict[str, Any] | None = None,
) -> dict[str, Any]:
    domains: dict[str, Any] = {
        "device-trust": _device_trust(
            supervisor, tier=tier, local_yes_required=local_yes_required
        )
    }
    if supervisor == "nixos":
        domains["supervision"] = {"coverage": "deliberately-unmanaged"}
    elif supervision_coverage is not None:
        sup_dom: dict[str, Any] = {"coverage": supervision_coverage}
        if supervision_entries:
            sup_dom["entries"] = supervision_entries
        domains["supervision"] = sup_dom
    if extra_domains:
        domains.update(copy.deepcopy(extra_domains))
    return {
        "schema_version": 11,
        "host": host_key,
        "domains": domains,
    }


def _base_log_archive_fleet() -> FleetSnapshot:
    """Two macOS launchd hosts + one client peer; host-a holds singleton log-archive."""
    goal_a = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_entries={
            "service": {
                "com.example.log-archive": _launchd_service(
                    bundle="archive-ops", run_as="root", domain="system"
                )
            },
            "interlock": {
                "archive-disk-ready": _interlock(
                    bundle="archive-ops", defines_class="archive_disk_ready"
                )
            },
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            },
        },
    )
    goal_b = _goal_file(
        KEY_HOST_B,
        "launchd",
        supervision_entries={
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            }
        },
    )
    goal_c = _goal_file(
        KEY_HOST_C,
        "launchd",
        tier="managed",
        local_yes_required=True,
        supervision_coverage=None,
    )
    return FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_a,
                peer_allowlist=("client-c.example.invalid",),
                role_entries={
                    "log-archive": (
                        RoleEntryRef("supervision", "service", "com.example.log-archive"),
                    )
                },
                provides=("device:archive-storage",),
            ),
            "host-b.example.invalid": FleetHost(
                name="host-b.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_B,
                goal_file=goal_b,
                peer_allowlist=(),
                provides=("device:archive-storage",),
            ),
            "client-c.example.invalid": FleetHost(
                name="client-c.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_C,
                goal_file=goal_c,
                peer_allowlist=("host-a.example.invalid",),
                requires=("service:log-archive",),
            ),
        },
        roles={
            "log-archive": FleetRole(
                name="log-archive",
                main="host-a.example.invalid",
                description="Fleet audit log archive sink",
                backups=("host-b.example.invalid",),
                trust_tier_required="operator",
                provides=("service:log-archive",),
                requires=("device:archive-storage",),
                peer_clients=("client-c.example.invalid",),
            )
        },
    )


# ---------------------------------------------------------------------------
# 1. Core Cutover Modes (Singleton drain-then-activate & Stateless cutover-paired)
# ---------------------------------------------------------------------------


def test_singleton_drain_then_activate_log_archive(
    schemas: Schemas, schema_lint
) -> None:
    fleet = _base_log_archive_fleet()
    plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        singleton=True,
        transition_mode=TRANSITION_DRAIN_THEN_ACTIVATE,
        schemas=schemas,
    )

    assert plan.role_name == "log-archive"
    assert plan.singleton is True
    assert plan.transition_mode == TRANSITION_DRAIN_THEN_ACTIVATE
    assert plan.split_brain_invariant == "no_dual_active"
    assert plan.already_converged is False
    assert plan.interlocks_preserved == ("archive-disk-ready",)
    assert len(plan.phases) == 2

    # Phase 1: Retire on host-a with explicit state: absent tombstone (E3).
    p1, p2 = plan.phases
    assert p1.phase_number == 1
    assert p1.action == "retire"
    assert p1.target_host == "host-a.example.invalid"
    assert p1.gated_on_phase is None
    assert "from_host_owner_consent" in p1.completion_gates
    assert "from_host_absence_confirmed" in p1.completion_gates

    p1_sup = p1.candidate.proposed_goal_file["domains"]["supervision"]["entries"]
    assert p1_sup["service"]["com.example.log-archive"] == {"state": "absent"}
    # Covering unit-writer stays present so the tombstone passes schema_lint.
    assert p1_sup["unit-writer"]["com.example.*"] == {
        "state": "present",
        "writer": "cfengine",
    }
    # Orphaned bundle interlock removed on host-a, preserved intact on host-b.
    assert "interlock" not in p1_sup
    assert p1.candidate.change_summary.tombstoned == (
        {
            "domain": "supervision",
            "entry_id": "com.example.log-archive",
            "kind": "service",
        },
    )

    # Phase 2: Activate on host-b, gated on Phase 1 signed apply-attestation + absence.
    assert p2.phase_number == 2
    assert p2.action == "activate"
    assert p2.target_host == "host-b.example.invalid"
    assert p2.gated_on_phase == 1
    assert any(
        pr == f"phase_1_signed_apply_attestation:{KEY_HOST_A}:{p1.candidate.proposed_sha256}"
        for pr in p2.prerequisites
    )
    assert "phase_1_absence_confirmed" in p2.prerequisites

    p2_sup = p2.candidate.proposed_goal_file["domains"]["supervision"]["entries"]
    assert p2_sup["service"]["com.example.log-archive"]["state"] == "present"
    assert p2_sup["interlock"]["archive-disk-ready"] == _interlock(
        bundle="archive-ops", defines_class="archive_disk_ready"
    )

    # Both candidate goal files pass tendcf's full schema_lint cross-file rules!
    assert _cross_file_findings(schema_lint, p1.candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, p2.candidate.proposed_goal_file) == []

    # device-trust is never mutated; peer allowlist updates are strictly advisory.
    assert (
        p1.candidate.proposed_goal_file["domains"]["device-trust"]
        == fleet.hosts["host-a.example.invalid"].goal_file["domains"]["device-trust"]
    )
    assert (
        p2.candidate.proposed_goal_file["domains"]["device-trust"]
        == fleet.hosts["host-b.example.invalid"].goal_file["domains"]["device-trust"]
    )
    assert plan.peer_trust_advisories
    assert all(a.advisory_only and not a.auto_applied for a in plan.peer_trust_advisories)
    assert any(
        a.subject_host == "client-c.example.invalid"
        and a.action == "allowlist_add_peer"
        and a.peer_host == "host-b.example.invalid"
        for a in plan.peer_trust_advisories
    )
    assert any(
        a.subject_host == "client-c.example.invalid"
        and a.action == "allowlist_review_revoke_old_peer"
        and a.peer_host == "host-a.example.invalid"
        for a in plan.peer_trust_advisories
    )

    # Privileged root LaunchDaemon flagged for per-change owner consent.
    assert p1.candidate.owner_consent_required is True
    assert p2.candidate.owner_consent_required is True
    assert any(
        f.host == "host-b.example.invalid" and f.entry_id == "com.example.log-archive"
        for f in plan.privilege_flags
    )

    # Verifier round-trip passes and returns identical plan_sha256.
    verified = verify_role_move_plan(fleet, plan.to_dict(), schemas=schemas)
    assert verified == plan.plan_sha256


def test_stateless_cutover_paired_monitor_zero_gap(
    schemas: Schemas, schema_lint
) -> None:
    goal_a = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_entries={
            "service": {
                "com.example.monitor": _launchd_service(
                    bundle="monitor-ops",
                    run_as="monitor",
                    command=["/usr/local/bin/fleet-monitor", "--poll"],
                    domain="user-background",
                )
            },
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            },
        },
    )
    goal_b = _goal_file(
        KEY_HOST_B,
        "launchd",
        supervision_entries={
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            }
        },
    )
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_a,
                role_entries={
                    "monitor": (
                        RoleEntryRef("supervision", "service", "com.example.monitor"),
                    )
                },
            ),
            "host-b.example.invalid": FleetHost(
                name="host-b.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_B,
                goal_file=goal_b,
            ),
        },
        roles={
            "monitor": FleetRole(
                name="monitor",
                main="host-a.example.invalid",
                description="Stateless fleet monitor",
                singleton=False,
                provides=("service:monitor",),
            )
        },
    )

    plan = plan_role_move(
        fleet,
        "monitor",
        "host-a.example.invalid",
        "host-b.example.invalid",
        singleton=False,
        transition_mode=TRANSITION_CUTOVER_PAIRED,
        schemas=schemas,
    )

    assert plan.singleton is False
    assert plan.transition_mode == TRANSITION_CUTOVER_PAIRED
    assert plan.split_brain_invariant == "zero_service_gap"
    p1, p2 = plan.phases

    # Phase 1 activates host-b BEFORE Phase 2 retires host-a.
    assert p1.phase_number == 1
    assert p1.action == "activate"
    assert p1.target_host == "host-b.example.invalid"
    assert "to_host_health_confirmed" in p1.completion_gates
    assert (
        p1.candidate.proposed_goal_file["domains"]["supervision"]["entries"]["service"][
            "com.example.monitor"
        ]["state"]
        == "present"
    )

    # Phase 2 retires host-a with explicit state: absent tombstone, gated on Phase 1 health.
    assert p2.phase_number == 2
    assert p2.action == "retire"
    assert p2.target_host == "host-a.example.invalid"
    assert p2.gated_on_phase == 1
    assert "phase_1_health_confirmed" in p2.prerequisites
    assert p2.candidate.proposed_goal_file["domains"]["supervision"]["entries"][
        "service"
    ]["com.example.monitor"] == {"state": "absent"}

    # Non-root user-background service with local_yes_required=False has zero privilege flags.
    assert plan.privilege_flags == ()
    assert p1.candidate.owner_consent_required is False
    assert _cross_file_findings(schema_lint, p1.candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, p2.candidate.proposed_goal_file) == []
    assert verify_role_move_plan(fleet, plan.to_dict(), schemas=schemas) == plan.plan_sha256


def test_singleton_refuses_cutover_paired_split_brain(schemas: Schemas) -> None:
    fleet = _base_log_archive_fleet()
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            singleton=True,
            transition_mode=TRANSITION_CUTOVER_PAIRED,
            schemas=schemas,
        )
    assert "split_brain_mode_forbidden" in exc_info.value.codes


# ---------------------------------------------------------------------------
# 2. Shared-Entry Preservation & SiteModel Integration
# ---------------------------------------------------------------------------


def test_shared_entries_and_shared_bundle_interlock_preserved_on_from_host(
    schemas: Schemas, schema_lint
) -> None:
    """Entries owned by both log-archive and backup-sink on host-a are NOT tombstoned."""
    goal_a = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_entries={
            "service": {
                "com.example.log-archive": _launchd_service(
                    bundle="archive-ops", run_as="root"
                ),
                "com.example.shared-spool": _launchd_service(
                    bundle="archive-ops",
                    run_as="ops",
                    command=["/usr/local/bin/spool-helper"],
                    domain="user-background",
                ),
                "com.example.backup-sink": _launchd_service(
                    bundle="archive-ops",
                    run_as="ops",
                    command=["/usr/local/bin/backup-sink"],
                    domain="user-background",
                ),
            },
            "interlock": {
                "archive-disk-ready": _interlock(
                    bundle="archive-ops", defines_class="archive_disk_ready"
                )
            },
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            },
        },
    )
    goal_b = _goal_file(
        KEY_HOST_B,
        "launchd",
        supervision_entries={
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            }
        },
    )
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_a,
                role_entries={
                    "log-archive": (
                        RoleEntryRef("supervision", "service", "com.example.log-archive"),
                        RoleEntryRef("supervision", "service", "com.example.shared-spool"),
                    ),
                    "backup-sink": (
                        RoleEntryRef("supervision", "service", "com.example.backup-sink"),
                        RoleEntryRef("supervision", "service", "com.example.shared-spool"),
                    ),
                },
            ),
            "host-b.example.invalid": FleetHost(
                name="host-b.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_B,
                goal_file=goal_b,
            ),
        },
        roles={
            "log-archive": FleetRole(name="log-archive", main="host-a.example.invalid"),
            "backup-sink": FleetRole(name="backup-sink", main="host-a.example.invalid"),
        },
    )

    # F1: For a singleton role (no_dual_active), a shared service that must remain present on
    # host-a while activating on host-b MUST be refused fail-closed!
    with pytest.raises(RoleMoveError) as exc_singleton_shared:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            singleton=True,
            schemas=schemas,
        )
    assert "singleton_shared_service_dual_active" in exc_singleton_shared.value.codes
    assert "dual_active_detected" in exc_singleton_shared.value.codes

    # For a non-singleton (stateless / cutover-paired) role, shared services and shared-bundle
    # interlocks stay present on host-a while activating on host-b.
    fleet_stateless = FleetSnapshot(
        hosts=fleet.hosts,
        roles={
            "log-archive": FleetRole(
                name="log-archive", main="host-a.example.invalid", singleton=False
            ),
            "backup-sink": FleetRole(name="backup-sink", main="host-a.example.invalid"),
        },
    )
    plan = plan_role_move(
        fleet_stateless,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        singleton=False,
        transition_mode=TRANSITION_CUTOVER_PAIRED,
        schemas=schemas,
    )
    p1_activate, p2_retire = plan.phases
    p2_entries = p2_retire.candidate.proposed_goal_file["domains"]["supervision"]["entries"]
    # Exclusive entry tombstoned on host-a:
    assert p2_entries["service"]["com.example.log-archive"] == {"state": "absent"}
    # Shared service, remaining role service, and shared-bundle interlock STAY PRESENT on host-a!
    assert p2_entries["service"]["com.example.shared-spool"]["state"] == "present"
    assert p2_entries["service"]["com.example.backup-sink"]["state"] == "present"
    assert p2_entries["interlock"]["archive-disk-ready"]["state"] == "present"

    preserved_ids = {e["entry_id"] for e in p2_retire.candidate.change_summary.preserved_shared}
    assert "com.example.shared-spool" in preserved_ids
    assert "archive-disk-ready" in preserved_ids

    # Destination host-b gets log-archive, shared-spool, AND archive-disk-ready!
    p1_entries = p1_activate.candidate.proposed_goal_file["domains"]["supervision"]["entries"]
    assert p1_entries["service"]["com.example.log-archive"]["state"] == "present"
    assert p1_entries["service"]["com.example.shared-spool"]["state"] == "present"
    assert p1_entries["interlock"]["archive-disk-ready"]["state"] == "present"

    assert _cross_file_findings(schema_lint, p1_activate.candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, p2_retire.candidate.proposed_goal_file) == []

    # Adversarial check: attempting to tombstone the shared entry is refused fail-closed!
    bad_from = copy.deepcopy(p2_retire.candidate.proposed_goal_file)
    bad_from["domains"]["supervision"]["entries"]["service"]["com.example.shared-spool"] = {
        "state": "absent"
    }
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet_stateless,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            singleton=False,
            transition_mode=TRANSITION_CUTOVER_PAIRED,
            proposed_from_goal=bad_from,
            schemas=schemas,
        )
    assert "shared_entry_tombstoned" in exc_info.value.codes


def test_build_fleet_from_site_model_end_to_end(schemas: Schemas, schema_lint) -> None:
    """Compile baselines from a SiteModel and plan a role move cleanly."""
    services_doc = Document(
        path=Path("services.yml"),
        data={
            "contract_version": 4,
            "domains": {
                "supervision": {
                    "description": "Fleet supervision domain",
                    "comprehensive": True,
                }
            },
            "bundles": {
                "archive-ops": {
                    "description": "Log archive bundle",
                    "domain": "supervision",
                    "interlocks": [
                        {
                            "id": "archive-disk-ready",
                            "description": "Archive mount must exist",
                            "pre_action": {
                                "command": ["/usr/bin/test", "-d", "/var/archive"],
                                "expect_exit": 0,
                                "timeout_seconds": 30,
                            },
                            "defines_class": "archive_disk_ready",
                            "blocks": "enclosing-bundle",
                            "report": True,
                        }
                    ],
                }
            },
            "services": [
                {
                    "name": "log-archive",
                    "domain": "supervision",
                    "bundle": "archive-ops",
                    "platform": "macos",
                    "role": "log-archive",
                    "runs_as": "ops",
                    "command": ["/usr/local/bin/log-archive", "--serve"],
                    "managed_by": "cfengine",
                    "launchd": {
                        "label": "com.example.log-archive",
                        "domain": "user-background",
                        "run_at_load": True,
                        "keep_alive": True,
                    },
                },
                {
                    "name": "host-agent",
                    "domain": "supervision",
                    "bundle": "archive-ops",
                    "platform": "macos",
                    "hosts": ["host-a.example.invalid", "host-b.example.invalid"],
                    "runs_as": "ops",
                    "command": ["/usr/local/bin/host-agent"],
                    "managed_by": "cfengine",
                    "launchd": {
                        "label": "com.example.host-agent",
                        "domain": "user-background",
                        "run_at_load": True,
                        "keep_alive": True,
                    },
                },
            ],
        },
    )
    roles_doc = Document(
        path=Path("roles.yml"),
        data={
            "contract_version": 1,
            "roles": {
                "log-archive": {
                    "description": "Singleton log archive",
                    "main": "host-a.example.invalid",
                    "backups": ["host-b.example.invalid"],
                    "provides": ["service:log-archive"],
                }
            },
        },
    )
    writers_doc = Document(
        path=Path("launchd-writers.yml"),
        data={
            "contract_version": 1,
            "writers": [
                {
                    "prefix": "com.example.*",
                    "writer": "cfengine",
                    "note": "Managed example units",
                }
            ],
        },
    )
    model = SiteModel(
        services=services_doc, roles=roles_doc, launchd_writers=writers_doc
    )
    host_specs = {
        "host-a.example.invalid": HostSpec(
            name="host-a.example.invalid",
            platform="macos",
            supervisor="launchd",
            key=KEY_HOST_A,
            device_trust=_device_trust("launchd"),
        ),
        "host-b.example.invalid": HostSpec(
            name="host-b.example.invalid",
            platform="macos",
            supervisor="launchd",
            key=KEY_HOST_B,
            device_trust=_device_trust("launchd"),
        ),
    }

    fleet = build_fleet_from_site_model(model, host_specs, schemas=schemas)
    plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    p1, p2 = plan.phases
    assert p1.candidate.proposed_goal_file["domains"]["supervision"]["entries"][
        "service"
    ]["com.example.log-archive"] == {"state": "absent"}
    assert (
        p1.candidate.proposed_goal_file["domains"]["supervision"]["entries"]["service"][
            "com.example.host-agent"
        ]["state"]
        == "present"
    )
    assert (
        p2.candidate.proposed_goal_file["domains"]["supervision"]["entries"]["service"][
            "com.example.log-archive"
        ]["state"]
        == "present"
    )
    assert _cross_file_findings(schema_lint, p1.candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, p2.candidate.proposed_goal_file) == []


# ---------------------------------------------------------------------------
# 3. Supervisor, Platform & NixOS Passthrough Compatibility
# ---------------------------------------------------------------------------


def test_refuse_launchd_service_onto_systemd_without_mapping(schemas: Schemas) -> None:
    fleet = _base_log_archive_fleet()
    hosts = dict(fleet.hosts)
    hosts["linux-b.example.invalid"] = FleetHost(
        name="linux-b.example.invalid",
        platform="linux",
        supervisor="systemd",
        key=KEY_LINUX_B,
        goal_file=_goal_file(
            KEY_LINUX_B,
            "systemd",
            supervision_entries={
                "unit-writer": {
                    "example-*": {"state": "present", "writer": "cfengine"}
                }
            },
        ),
        provides=("device:archive-storage",),
    )
    fleet_mixed = FleetSnapshot(hosts=hosts, roles=fleet.roles)

    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet_mixed,
            "log-archive",
            "host-a.example.invalid",
            "linux-b.example.invalid",
            schemas=schemas,
        )
    assert "incompatible_supervisor" in exc_info.value.codes


def test_refuse_moving_role_onto_nixos_passthrough(schemas: Schemas) -> None:
    fleet = _base_log_archive_fleet()
    hosts = dict(fleet.hosts)
    hosts["nix-gw.example.invalid"] = FleetHost(
        name="nix-gw.example.invalid",
        platform="linux",
        supervisor="nixos",
        key=KEY_NIX_GW,
        goal_file=_goal_file(KEY_NIX_GW, "nixos"),
        provides=("device:archive-storage",),
    )
    fleet_nix = FleetSnapshot(hosts=hosts, roles=fleet.roles)

    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet_nix,
            "log-archive",
            "host-a.example.invalid",
            "nix-gw.example.invalid",
            schemas=schemas,
        )
    assert "nixos_passthrough_refused" in exc_info.value.codes


def test_portable_role_cross_supervisor_move_with_mapping_succeeds(
    schemas: Schemas, schema_lint
) -> None:
    """A portable role with explicit supervisor_entries['systemd'] moves launchd -> systemd."""
    il = _interlock(
        bundle="dns-ops",
        defines_class="dns_config_valid",
        command=["/usr/bin/test", "-f", "/etc/dns-relay.conf"],
    )
    goal_mac = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_entries={
            "service": {
                "com.example.dns-relay": _launchd_service(
                    bundle="dns-ops",
                    run_as="dnsrelay",
                    command=["/usr/bin/dns-relay", "--listen"],
                    domain="user-background",
                )
            },
            "interlock": {"dns-config-valid": il},
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            },
        },
    )
    goal_linux = _goal_file(
        KEY_LINUX_B,
        "systemd",
        supervision_entries={
            "unit-writer": {
                "dns-relay.service": {"state": "present", "writer": "cfengine"}
            }
        },
    )
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_mac,
                role_entries={
                    "dns-relay": (
                        RoleEntryRef("supervision", "service", "com.example.dns-relay"),
                    )
                },
            ),
            "linux-b.example.invalid": FleetHost(
                name="linux-b.example.invalid",
                platform="linux",
                supervisor="systemd",
                key=KEY_LINUX_B,
                goal_file=goal_linux,
            ),
        },
        roles={
            "dns-relay": FleetRole(
                name="dns-relay",
                main="host-a.example.invalid",
                provides=("service:dns-relay",),
                supervisor_entries={
                    "systemd": {
                        "supervision": {
                            "service": {
                                "dns-relay.service": _systemd_service(bundle="dns-ops")
                            },
                            "interlock": {"dns-config-valid": il},
                            "unit-writer": {
                                "dns-relay.service": {
                                    "state": "present",
                                    "writer": "cfengine",
                                }
                            },
                        }
                    }
                },
            )
        },
    )

    plan = plan_role_move(
        fleet,
        "dns-relay",
        "host-a.example.invalid",
        "linux-b.example.invalid",
        singleton=False,
        transition_mode=TRANSITION_CUTOVER_PAIRED,
        schemas=schemas,
    )
    p1, p2 = plan.phases
    assert p1.target_host == "linux-b.example.invalid"
    assert (
        p1.candidate.proposed_goal_file["domains"]["supervision"]["entries"]["service"][
            "dns-relay.service"
        ]["unit"]["systemd"]["enabled"]
        is True
    )
    assert p2.candidate.proposed_goal_file["domains"]["supervision"]["entries"][
        "service"
    ]["com.example.dns-relay"] == {"state": "absent"}
    assert _cross_file_findings(schema_lint, p1.candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, p2.candidate.proposed_goal_file) == []


def test_refuse_darwin_only_file_kind_onto_systemd(schemas: Schemas) -> None:
    goal_mac = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_coverage=None,
        extra_domains={
            "user-cfg": {
                "coverage": "comprehensive",
                "entries": {
                    "file": {
                        "/Users/ops/.config/archive.conf": {
                            "state": "present",
                            "bundle": "cfg-ops",
                            "owner": "ops",
                            "group": "staff",
                            "mode": "0644",
                            "content": {"blob": {"sha256": SHA_BLOB, "size_bytes": 12}},
                            "conflict_policy": "refuse",
                        }
                    }
                },
            }
        },
    )
    goal_linux = _goal_file(KEY_LINUX_B, "systemd", supervision_coverage=None)
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_mac,
                role_entries={
                    "backup-sink": (
                        RoleEntryRef("user-cfg", "file", "/Users/ops/.config/archive.conf"),
                    )
                },
            ),
            "linux-b.example.invalid": FleetHost(
                name="linux-b.example.invalid",
                platform="linux",
                supervisor="systemd",
                key=KEY_LINUX_B,
                goal_file=goal_linux,
            ),
        },
        roles={
            "backup-sink": FleetRole(
                name="backup-sink",
                main="host-a.example.invalid",
                supervisor_entries={
                    "systemd": {
                        "user-cfg": {
                            "file": {
                                "/Users/ops/.config/archive.conf": {
                                    "state": "present",
                                    "bundle": "cfg-ops",
                                    "owner": "ops",
                                    "group": "staff",
                                    "mode": "0644",
                                    "content": {
                                        "blob": {"sha256": SHA_BLOB, "size_bytes": 12}
                                    },
                                    "conflict_policy": "refuse",
                                }
                            }
                        }
                    }
                },
            )
        },
    )
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet,
            "backup-sink",
            "host-a.example.invalid",
            "linux-b.example.invalid",
            schemas=schemas,
        )
    assert "incompatible_supervisor" in exc_info.value.codes


# ---------------------------------------------------------------------------
# 4. Pre-condition, Idempotency & Trust-Tier Refusals
# ---------------------------------------------------------------------------


def test_refuse_same_host_unknown_host_unknown_role_and_unassigned_role(
    schemas: Schemas,
) -> None:
    fleet = _base_log_archive_fleet()

    with pytest.raises(RoleMoveError) as exc_same:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-a.example.invalid",
            schemas=schemas,
        )
    assert "same_host" in exc_same.value.codes

    with pytest.raises(RoleMoveError) as exc_unknown_host:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "ghost.example.invalid",
            schemas=schemas,
        )
    assert "unknown_host" in exc_unknown_host.value.codes

    with pytest.raises(RoleMoveError) as exc_unknown_role:
        plan_role_move(
            fleet,
            "nonexistent-role",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "unknown_role" in exc_unknown_role.value.codes

    with pytest.raises(RoleMoveError) as exc_unassigned:
        plan_role_move(
            fleet,
            "log-archive",
            "client-c.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "role_not_on_from_host" in exc_unassigned.value.codes


def test_refuse_already_active_on_to_host_and_support_explicit_idempotency(
    schemas: Schemas,
) -> None:
    fleet = _base_log_archive_fleet()
    # Role is already on host-a; asking to move host-b -> host-a without allow_idempotent refuses.
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet,
            "log-archive",
            "host-b.example.invalid",
            "host-a.example.invalid",
            schemas=schemas,
        )
    assert "role_already_active_on_to_host" in exc_info.value.codes

    # With allow_idempotent=True and host-b already converged/absent, returns no-op plan.
    plan_noop = plan_role_move(
        fleet,
        "log-archive",
        "host-b.example.invalid",
        "host-a.example.invalid",
        allow_idempotent=True,
        schemas=schemas,
    )
    assert plan_noop.already_converged is True
    assert plan_noop.phases == ()
    assert verify_role_move_plan(fleet, plan_noop.to_dict(), schemas=schemas) == plan_noop.plan_sha256

    # If host-b ALSO still has present exclusive service (dual-active!), even allow_idempotent refuses!
    hosts_dual = dict(fleet.hosts)
    goal_b_dual = copy.deepcopy(hosts_dual["host-b.example.invalid"].goal_file)
    goal_b_dual["domains"]["supervision"]["entries"]["service"] = {
        "com.example.log-archive": _launchd_service()
    }
    hosts_dual["host-b.example.invalid"] = FleetHost(
        name="host-b.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_B,
        goal_file=goal_b_dual,
        role_entries={
            "log-archive": (
                RoleEntryRef("supervision", "service", "com.example.log-archive"),
            )
        },
        provides=("device:archive-storage",),
    )
    fleet_dual = FleetSnapshot(hosts=hosts_dual, roles=fleet.roles)
    with pytest.raises(RoleMoveError) as exc_dual:
        plan_role_move(
            fleet_dual,
            "log-archive",
            "host-b.example.invalid",
            "host-a.example.invalid",
            allow_idempotent=True,
            schemas=schemas,
        )
    assert "dual_active_detected" in exc_dual.value.codes


def test_refuse_insufficient_trust_tier_on_destination(schemas: Schemas) -> None:
    fleet = _base_log_archive_fleet()
    # client-c is tier='managed', but log-archive requires trust_tier_required='operator'.
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "client-c.example.invalid",
            schemas=schemas,
        )
    assert "trust_tier_insufficient" in exc_info.value.codes


# ---------------------------------------------------------------------------
# 5. Interlock Continuity, provides/requires, Coverage Retreat & E3 Refusals
# ---------------------------------------------------------------------------


def test_refuse_dropped_or_weakened_interlock(schemas: Schemas) -> None:
    fleet = _base_log_archive_fleet()
    plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    valid_to = plan.phases[1].candidate.proposed_goal_file

    # Case A: Interlock completely dropped from destination goal file.
    dropped_to = copy.deepcopy(valid_to)
    del dropped_to["domains"]["supervision"]["entries"]["interlock"]
    with pytest.raises(RoleMoveError) as exc_drop:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_to_goal=dropped_to,
            schemas=schemas,
        )
    assert "interlock_dropped" in exc_drop.value.codes

    # Case B: Interlock weakened (command altered to /usr/bin/true).
    weakened_to = copy.deepcopy(valid_to)
    weakened_to["domains"]["supervision"]["entries"]["interlock"]["archive-disk-ready"][
        "pre_action"
    ]["command"] = ["/usr/bin/true"]
    with pytest.raises(RoleMoveError) as exc_weak:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_to_goal=weakened_to,
            schemas=schemas,
        )
    assert "interlock_weakened" in exc_weak.value.codes


def test_refuse_unsatisfied_provides_requires_continuity(schemas: Schemas) -> None:
    # Case A: Destination lacks host-local token required by role.
    fleet = _base_log_archive_fleet()
    hosts_no_disk = dict(fleet.hosts)
    hosts_no_disk["host-b.example.invalid"] = FleetHost(
        name="host-b.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_B,
        goal_file=fleet.hosts["host-b.example.invalid"].goal_file,
        provides=(),  # missing device:archive-storage!
    )
    with pytest.raises(RoleMoveError) as exc_local:
        plan_role_move(
            FleetSnapshot(hosts=hosts_no_disk, roles=fleet.roles),
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "unsatisfied_requires" in exc_local.value.codes

    # Case B: Remaining local consumer on from_host requires host-local port provided only by departing role.
    hosts_dep = dict(fleet.hosts)
    hosts_dep["host-a.example.invalid"] = FleetHost(
        name="host-a.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_A,
        goal_file=fleet.hosts["host-a.example.invalid"].goal_file,
        role_entries=fleet.hosts["host-a.example.invalid"].role_entries,
        provides=("device:archive-storage",),
        requires=("port:5140",),
    )
    roles_dep = {
        "log-archive": FleetRole(
            name="log-archive",
            main="host-a.example.invalid",
            trust_tier_required="operator",
            provides=("service:log-archive", "port:5140"),
            requires=("device:archive-storage",),
        )
    }
    with pytest.raises(RoleMoveError) as exc_from:
        plan_role_move(
            FleetSnapshot(hosts=hosts_dep, roles=roles_dep),
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "unsatisfied_requires" in exc_from.value.codes


def test_refuse_coverage_retreat_on_from_or_to_host(schemas: Schemas) -> None:
    fleet = _base_log_archive_fleet()

    # Case A: Retreat coverage on from_host (comprehensive -> not-yet-migrated).
    with pytest.raises(RoleMoveError) as exc_from:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            target_coverage_overrides={
                "host-a.example.invalid": {"supervision": "not-yet-migrated"}
            },
            schemas=schemas,
        )
    assert "coverage_retreat" in exc_from.value.codes

    # Case B: Retreat coverage on to_host (comprehensive -> not-yet-migrated).
    with pytest.raises(RoleMoveError) as exc_to:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            target_coverage_overrides={
                "host-b.example.invalid": {"supervision": "not-yet-migrated"}
            },
            schemas=schemas,
        )
    assert "coverage_retreat" in exc_to.value.codes

    # Case C: Destination host baseline already has weaker coverage ('not-yet-migrated')
    # than the comprehensive domain the role is leaving.
    hosts_weak = dict(fleet.hosts)
    hosts_weak["host-b.example.invalid"] = FleetHost(
        name="host-b.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_B,
        goal_file=_goal_file(
            KEY_HOST_B,
            "launchd",
            supervision_coverage="not-yet-migrated",
            supervision_entries={
                "unit-writer": {
                    "com.example.*": {"state": "present", "writer": "cfengine"}
                }
            },
        ),
        provides=("device:archive-storage",),
    )
    with pytest.raises(RoleMoveError) as exc_weak_dst:
        plan_role_move(
            FleetSnapshot(hosts=hosts_weak, roles=fleet.roles),
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "coverage_retreat" in exc_weak_dst.value.codes


def test_refuse_e3_silent_deletion_and_device_trust_mutation(schemas: Schemas) -> None:
    fleet = _base_log_archive_fleet()
    plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )

    # E3 silent deletion: drop service entry from from_host instead of {"state": "absent"}.
    silent_del_from = copy.deepcopy(plan.phases[0].candidate.proposed_goal_file)
    del silent_del_from["domains"]["supervision"]["entries"]["service"]
    with pytest.raises(RoleMoveError) as exc_e3:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_from_goal=silent_del_from,
            schemas=schemas,
        )
    assert "silent_deletion_e3" in exc_e3.value.codes

    # Device-trust mutation refused fail-closed.
    mutated_to = copy.deepcopy(plan.phases[1].candidate.proposed_goal_file)
    mutated_to["domains"]["device-trust"]["entries"]["advisor-key"] = {
        KEY_OWNER: {"state": "present", "role": "owner"}
    }
    with pytest.raises(RoleMoveError) as exc_dt:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_to_goal=mutated_to,
            schemas=schemas,
        )
    assert "device_trust_mutation_forbidden" in exc_dt.value.codes


# ---------------------------------------------------------------------------
# 6. Malformed Fleet, Duplicate JSON Keys, Tampering & Determinism
# ---------------------------------------------------------------------------


def _fleet_to_json_dict(fleet: FleetSnapshot) -> dict[str, Any]:
    return {
        "fleet_version": 1,
        "hosts": {
            hname: {
                "platform": h.platform,
                "supervisor": h.supervisor,
                "key": h.key,
                "goal_file": copy.deepcopy(h.goal_file),
                "peer_allowlist": list(h.peer_allowlist),
                "role_entries": {
                    rk: [r.to_dict() for r in rv]
                    for rk, rv in h.role_entries.items()
                },
                "provides": list(h.provides),
                "requires": list(h.requires),
            }
            for hname, h in fleet.hosts.items()
        },
        "roles": {
            rname: {
                "main": r.main,
                "description": r.description,
                "backups": list(r.backups),
                "peers": list(r.peers),
                "trust_tier_required": r.trust_tier_required,
                **({"singleton": r.singleton} if r.singleton is not None else {}),
                "provides": list(r.provides),
                "requires": list(r.requires),
                "peer_clients": list(r.peer_clients),
                **(
                    {
                        "service_provides": {
                            sid: list(toks) for sid, toks in r.service_provides.items()
                        }
                    }
                    if r.service_provides
                    else {}
                ),
            }
            for rname, r in fleet.roles.items()
        },
    }


def test_refuse_duplicate_json_keys_and_malformed_fleet(
    schemas: Schemas, tmp_path: Path
) -> None:
    # Duplicate JSON key refused fail-closed.
    dup_json = '{"fleet_version": 1, "fleet_version": 1, "hosts": {}, "roles": {}}'
    with pytest.raises(RoleMoveError) as exc_dup:
        parse_fleet_json(dup_json, schemas=schemas)
    assert "duplicate_json_key" in exc_dup.value.codes

    # Duplicate nested key inside goal_file refused.
    fleet_dict = _fleet_to_json_dict(_base_log_archive_fleet())
    raw_valid = json.dumps(fleet_dict)
    raw_nested_dup = raw_valid.replace(
        '"schema_version": 11', '"schema_version": 11, "schema_version": 11', 1
    )
    with pytest.raises(RoleMoveError) as exc_nested:
        parse_fleet_json(raw_nested_dup, schemas=schemas)
    assert "duplicate_json_key" in exc_nested.value.codes

    # Non-standard JSON NaN constant refused.
    with pytest.raises(RoleMoveError) as exc_nan:
        parse_fleet_json('{"fleet_version": NaN, "hosts": {}, "roles": {}}', schemas=schemas)
    assert "invalid_json" in exc_nan.value.codes

    # Duplicate host public key across two hosts refused.
    dup_key_dict = copy.deepcopy(fleet_dict)
    dup_key_dict["hosts"]["host-b.example.invalid"]["key"] = KEY_HOST_A
    dup_key_dict["hosts"]["host-b.example.invalid"]["goal_file"]["host"] = KEY_HOST_A
    with pytest.raises(RoleMoveError) as exc_hkey:
        parse_fleet_json(json.dumps(dup_key_dict), schemas=schemas)
    assert "invalid_fleet" in exc_hkey.value.codes

    # Symlinked fleet file refused fail-closed.
    real_file = tmp_path / "fleet.json"
    real_file.write_text(raw_valid, encoding="utf-8")
    link_file = tmp_path / "fleet-link.json"
    link_file.symlink_to(real_file)
    with pytest.raises(RoleMoveError) as exc_sym:
        load_fleet_file(link_file, schemas=schemas)
    assert "unsafe_path" in exc_sym.value.codes


def test_verify_refuses_tampered_digest_and_swapped_phases(schemas: Schemas) -> None:
    fleet = _base_log_archive_fleet()
    plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )

    # Tampered digest refused.
    tampered = plan.to_dict()
    tampered["warnings"] = ["injected"]
    with pytest.raises(RoleMoveError) as exc_dig:
        verify_role_move_plan(fleet, tampered, schemas=schemas)
    assert "plan_digest_mismatch" in exc_dig.value.codes

    # Swapped Phase 1 / Phase 2 with recomputed digest refused (split-brain phase order!).
    swapped = plan.to_dict(include_digest=False)
    p1_orig, p2_orig = swapped["phases"]
    p2_as_1 = copy.deepcopy(p2_orig)
    p2_as_1["phase_number"] = 1
    p2_as_1["gated_on_phase"] = None
    p1_as_2 = copy.deepcopy(p1_orig)
    p1_as_2["phase_number"] = 2
    p1_as_2["gated_on_phase"] = 1
    swapped["phases"] = [p2_as_1, p1_as_2]
    swapped["plan_sha256"] = canonical_sha256(swapped)
    with pytest.raises(RoleMoveError) as exc_ord:
        verify_role_move_plan(fleet, swapped, schemas=schemas)
    assert "invalid_phase_order" in exc_ord.value.codes


def test_canonical_determinism_independent_of_input_key_order(schemas: Schemas) -> None:
    fleet_dict = _fleet_to_json_dict(_base_log_archive_fleet())
    # Build second dict with completely reversed host insertion order and key order.
    reversed_dict = {
        "roles": dict(reversed(list(fleet_dict["roles"].items()))),
        "hosts": dict(reversed(list(fleet_dict["hosts"].items()))),
        "fleet_version": 1,
    }
    fleet_1 = parse_fleet_json(json.dumps(fleet_dict), schemas=schemas)
    fleet_2 = parse_fleet_json(json.dumps(reversed_dict), schemas=schemas)

    plan_1 = plan_role_move(
        fleet_1,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    plan_2 = plan_role_move(
        fleet_2,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    assert plan_1.plan_sha256 == plan_2.plan_sha256
    assert plan_1.canonical_json == plan_2.canonical_json


def test_cli_plan_and_verify_roundtrip(tmp_path: Path) -> None:
    fleet_path = tmp_path / "fleet.json"
    plan_path = tmp_path / "plan.json"
    fleet_path.write_text(
        json.dumps(_fleet_to_json_dict(_base_log_archive_fleet()), indent=2),
        encoding="utf-8",
    )

    rc_plan = role_move_main(
        [
            "plan",
            "--fleet",
            str(fleet_path),
            "--role",
            "log-archive",
            "--from-host",
            "host-a.example.invalid",
            "--to-host",
            "host-b.example.invalid",
            "--singleton",
            "--canonical",
            "--tendcf",
            str(TENDCF_ROOT),
            "--output",
            str(plan_path),
        ]
    )
    assert rc_plan == 0
    raw = plan_path.read_bytes()
    parsed = json.loads(raw.decode("utf-8"))
    assert parsed["plan_sha256"].startswith("sha256:")
    assert parsed["phases"][0]["action"] == "retire"
    assert parsed["phases"][1]["action"] == "activate"

    # Verify via module subprocess (`python -B -m tendcf.role_move verify ...`).
    env = dict(os.environ)
    env["PYTHONPATH"] = str(COMPILER_ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "tendcf.role_move",
            "verify",
            "--fleet",
            str(fleet_path),
            "--plan",
            str(plan_path),
            "--tendcf",
            str(TENDCF_ROOT),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert parsed["plan_sha256"] in proc.stdout

    # Refused invocation exits 1.
    rc_bad = role_move_main(
        [
            "plan",
            "--fleet",
            str(fleet_path),
            "--role",
            "log-archive",
            "--from-host",
            "host-a.example.invalid",
            "--to-host",
            "host-b.example.invalid",
            "--singleton",
            "--transition-mode",
            "cutover-paired",
            "--tendcf",
            str(TENDCF_ROOT),
        ]
    )
    assert rc_bad == 1

    # Symlinked --output path refused fail-closed (exit 1).
    real_out = tmp_path / "real-out.json"
    real_out.write_text("{}", encoding="utf-8")
    link_out = tmp_path / "link-out.json"
    link_out.symlink_to(real_out)
    rc_sym = role_move_main(
        [
            "plan",
            "--fleet",
            str(fleet_path),
            "--role",
            "log-archive",
            "--from-host",
            "host-a.example.invalid",
            "--to-host",
            "host-b.example.invalid",
            "--tendcf",
            str(TENDCF_ROOT),
            "--output",
            str(link_out),
        ]
    )
    assert rc_sym == 1


def test_refuse_idempotent_when_destination_not_converged(schemas: Schemas) -> None:
    """Premature role.main flip with missing present service on destination fails closed."""
    fleet = _base_log_archive_fleet()
    hosts = dict(fleet.hosts)
    # Remove active service from host-a while keeping role.main='host-a.example.invalid'.
    goal_a_absent = copy.deepcopy(hosts["host-a.example.invalid"].goal_file)
    goal_a_absent["domains"]["supervision"]["entries"]["service"][
        "com.example.log-archive"
    ] = {"state": "absent"}
    del goal_a_absent["domains"]["supervision"]["entries"]["interlock"]
    hosts["host-a.example.invalid"] = FleetHost(
        name="host-a.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_A,
        goal_file=goal_a_absent,
        role_entries={
            "log-archive": (
                RoleEntryRef("supervision", "service", "com.example.log-archive"),
            )
        },
        provides=("device:archive-storage",),
    )
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            FleetSnapshot(hosts=hosts, roles=fleet.roles),
            "log-archive",
            "host-b.example.invalid",
            "host-a.example.invalid",
            allow_idempotent=True,
            schemas=schemas,
        )
    assert "not_converged" in exc_info.value.codes


# ---------------------------------------------------------------------------
# 7. Security Hardening & Regression Suite (PR #260 Review Findings)
# ---------------------------------------------------------------------------


def _no_interlock_fleet() -> FleetSnapshot:
    """Two launchd hosts with a role that has NO interlocks and NO provides."""
    goal_a = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_entries={
            "service": {
                "com.example.worker": _launchd_service(
                    bundle="worker-ops",
                    run_as="ops",
                    command=["/usr/local/bin/worker", "--run"],
                    domain="user-background",
                ),
                "com.example.keep-me": _launchd_service(
                    bundle="keep-ops",
                    run_as="ops",
                    command=["/usr/local/bin/keep-me"],
                    domain="user-background",
                ),
            },
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            },
        },
    )
    goal_b = _goal_file(
        KEY_HOST_B,
        "launchd",
        supervision_entries={
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            }
        },
    )
    return FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_a,
                role_entries={
                    "worker": (
                        RoleEntryRef("supervision", "service", "com.example.worker"),
                    )
                },
                direct_entries=(
                    RoleEntryRef("supervision", "service", "com.example.keep-me"),
                ),
            ),
            "host-b.example.invalid": FleetHost(
                name="host-b.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_B,
                goal_file=goal_b,
            ),
        },
        roles={
            "worker": FleetRole(
                name="worker",
                main="host-a.example.invalid",
                description="Interlock-free worker role",
            )
        },
    )


def _redigest_tampered_plan(
    fleet: FleetSnapshot,
    plan_doc: dict[str, Any],
    *,
    phase_index: int,
    new_goal_file: dict[str, Any],
) -> dict[str, Any]:
    """Consistently recompute candidate diff/sha/summary and plan_sha256 for a tampered goal."""
    mutated = copy.deepcopy(plan_doc)
    mutated.pop("plan_sha256", None)
    phase = mutated["phases"][phase_index]
    cand = phase["candidate"]
    host = fleet.hosts[phase["target_host"]]
    new_diff = compute_goal_diff(host.goal_file, new_goal_file)
    new_prop_sha = canonical_sha256(new_goal_file)
    cand["proposed_goal_file"] = copy.deepcopy(new_goal_file)
    cand["proposed_sha256"] = new_prop_sha
    cand["goal_diff"] = new_diff
    # Keep phase-2 prerequisite attestation reference consistent if phase 1 was mutated.
    if phase_index == 0 and len(mutated["phases"]) == 2:
        mutated["phases"][1]["prerequisites"] = [
            f"phase_1_signed_apply_attestation:{host.key}:{new_prop_sha}",
            mutated["phases"][1]["prerequisites"][1],
        ]
    mutated["plan_sha256"] = canonical_sha256(mutated)
    return mutated


def test_plan_refuses_supplied_proposed_to_goal_omitting_activation_without_interlocks(
    schemas: Schemas,
) -> None:
    """P1 (:2815): Unchanged destination baseline on a role without interlocks MUST be refused."""
    fleet = _no_interlock_fleet()
    unchanged_dst = copy.deepcopy(fleet.hosts["host-b.example.invalid"].goal_file)
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet,
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_to_goal=unchanged_dst,
            schemas=schemas,
        )
    assert "missing_activation_entry" in exc_info.value.codes


def test_plan_refuses_supplied_proposed_goals_that_mutate_argv_inject_unit_or_add_tombstone(
    schemas: Schemas,
) -> None:
    """HIGH + P1 (:2815): Caller-supplied proposed goals cannot alter argv, inject units, or add tombstones."""
    fleet = _no_interlock_fleet()
    clean_plan = plan_role_move(
        fleet,
        "worker",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    valid_from = clean_plan.phases[0].candidate.proposed_goal_file
    valid_to = clean_plan.phases[1].candidate.proposed_goal_file

    # Exact computed goals succeed cleanly.
    roundtrip = plan_role_move(
        fleet,
        "worker",
        "host-a.example.invalid",
        "host-b.example.invalid",
        proposed_from_goal=valid_from,
        proposed_to_goal=valid_to,
        schemas=schemas,
    )
    assert roundtrip.plan_sha256 == clean_plan.plan_sha256

    # Mutating service command argv on to_host refused.
    mutated_argv_to = copy.deepcopy(valid_to)
    mutated_argv_to["domains"]["supervision"]["entries"]["service"][
        "com.example.worker"
    ]["command"] = ["/bin/sh", "-c", "id"]
    with pytest.raises(RoleMoveError) as exc_argv:
        plan_role_move(
            fleet,
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_to_goal=mutated_argv_to,
            schemas=schemas,
        )
    assert "proposed_goal_mismatch" in exc_argv.value.codes

    # Injecting an extra root LaunchDaemon on to_host refused.
    injected_unit_to = copy.deepcopy(valid_to)
    injected_unit_to["domains"]["supervision"]["entries"]["service"][
        "com.example.injected-root"
    ] = _launchd_service(
        bundle="worker-ops",
        run_as="root",
        command=["/usr/local/bin/injected"],
        domain="system",
    )
    with pytest.raises(RoleMoveError) as exc_inject:
        plan_role_move(
            fleet,
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_to_goal=injected_unit_to,
            schemas=schemas,
        )
    assert "proposed_goal_mismatch" in exc_inject.value.codes

    # Adding an extra tombstone for an unrelated service on from_host refused.
    extra_tombstone_from = copy.deepcopy(valid_from)
    extra_tombstone_from["domains"]["supervision"]["entries"]["service"][
        "com.example.keep-me"
    ] = {"state": "absent"}
    with pytest.raises(RoleMoveError) as exc_tomb:
        plan_role_move(
            fleet,
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_from_goal=extra_tombstone_from,
            schemas=schemas,
        )
    assert "proposed_goal_mismatch" in exc_tomb.value.codes


def test_verify_refuses_consistently_redigested_tampered_proposed_goals(
    schemas: Schemas, tmp_path: Path
) -> None:
    """HIGH Security (:2815): verify_role_move_plan & CLI verify must reject tampered plans even when re-digested."""
    fleet = _no_interlock_fleet()
    clean_plan = plan_role_move(
        fleet,
        "worker",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    base_doc = clean_plan.to_dict()
    valid_from = base_doc["phases"][0]["candidate"]["proposed_goal_file"]
    valid_to = base_doc["phases"][1]["candidate"]["proposed_goal_file"]

    # Attack 1: Rewrite service command argv in Phase 2 activate goal and re-digest.
    evil_argv_to = copy.deepcopy(valid_to)
    evil_argv_to["domains"]["supervision"]["entries"]["service"][
        "com.example.worker"
    ]["command"] = ["/bin/sh", "-c", "evil"]
    tampered_argv = _redigest_tampered_plan(
        fleet, base_doc, phase_index=1, new_goal_file=evil_argv_to
    )
    with pytest.raises(RoleMoveError) as exc_argv:
        verify_role_move_plan(fleet, tampered_argv, schemas=schemas)
    assert "plan_content_mismatch" in exc_argv.value.codes

    # Attack 2: Inject an extra root LaunchDaemon in Phase 2 activate goal and re-digest.
    evil_daemon_to = copy.deepcopy(valid_to)
    evil_daemon_to["domains"]["supervision"]["entries"]["service"][
        "com.example.backdoor"
    ] = _launchd_service(
        bundle="worker-ops",
        run_as="root",
        command=["/usr/local/bin/backdoor"],
        domain="system",
    )
    tampered_daemon = _redigest_tampered_plan(
        fleet, base_doc, phase_index=1, new_goal_file=evil_daemon_to
    )
    with pytest.raises(RoleMoveError) as exc_daemon:
        verify_role_move_plan(fleet, tampered_daemon, schemas=schemas)
    assert "plan_content_mismatch" in exc_daemon.value.codes

    # Attack 3: Omit activation completely (unchanged destination baseline) and re-digest.
    unchanged_to = copy.deepcopy(fleet.hosts["host-b.example.invalid"].goal_file)
    tampered_noop_to = _redigest_tampered_plan(
        fleet, base_doc, phase_index=1, new_goal_file=unchanged_to
    )
    with pytest.raises(RoleMoveError) as exc_omit:
        verify_role_move_plan(fleet, tampered_noop_to, schemas=schemas)
    assert "plan_content_mismatch" in exc_omit.value.codes

    # Attack 4: Add extra tombstone for unrelated service on Phase 1 retire goal and re-digest.
    extra_tomb_from = copy.deepcopy(valid_from)
    extra_tomb_from["domains"]["supervision"]["entries"]["service"][
        "com.example.keep-me"
    ] = {"state": "absent"}
    tampered_tomb = _redigest_tampered_plan(
        fleet, base_doc, phase_index=0, new_goal_file=extra_tomb_from
    )
    with pytest.raises(RoleMoveError) as exc_tomb:
        verify_role_move_plan(fleet, tampered_tomb, schemas=schemas)
    assert "plan_content_mismatch" in exc_tomb.value.codes

    # Verify CLI also refuses the consistently re-digested tampered plan (exit 1).
    fleet_path = tmp_path / "fleet.json"
    plan_path = tmp_path / "tampered-plan.json"
    fleet_dict = _fleet_to_json_dict(fleet)
    fleet_dict["hosts"]["host-a.example.invalid"]["direct_entries"] = [
        {"domain": "supervision", "kind": "service", "entry_id": "com.example.keep-me"}
    ]
    fleet_path.write_text(json.dumps(fleet_dict), encoding="utf-8")
    plan_path.write_text(json.dumps(tampered_argv), encoding="utf-8")
    rc = role_move_main(
        [
            "verify",
            "--fleet",
            str(fleet_path),
            "--plan",
            str(plan_path),
            "--tendcf",
            str(TENDCF_ROOT),
        ]
    )
    assert rc == 1


def test_privileged_path_classification_parity_with_v11_contract(schemas: Schemas) -> None:
    """HIGH Security (:727): _is_privileged_path and _classify_entry_privilege match tools/v11_contract.py."""
    spec = importlib.util.spec_from_file_location(
        "tendcf_v11_contract_role_move_test", TENDCF_ROOT / "tools" / "v11_contract.py"
    )
    assert spec is not None and spec.loader is not None
    v11_contract = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = v11_contract
    spec.loader.exec_module(v11_contract)

    from tendcf.toolchain_mise import (
        FORBIDDEN_HOME_USER_NAMES_FOLDED,
        HOME_PRIVILEGED_RELPATHS_FOLDED,
        HOME_ROOT_ANCESTORS_FOLDED,
        SYSTEM_VALIDATOR_STATE_PATHS_FOLDED,
    )

    assert HOME_PRIVILEGED_RELPATHS_FOLDED == v11_contract.HOME_PRIVILEGED_RELPATHS_FOLDED
    assert SYSTEM_VALIDATOR_STATE_PATHS_FOLDED == v11_contract.SYSTEM_VALIDATOR_STATE_PATHS_FOLDED
    assert FORBIDDEN_HOME_USER_NAMES_FOLDED == v11_contract.FORBIDDEN_HOME_USER_NAMES_FOLDED
    assert HOME_ROOT_ANCESTORS_FOLDED == v11_contract.HOME_ROOT_ANCESTORS_FOLDED

    cases: list[tuple[str, str | None, bool]] = [
        ("/Users/ops/.ssh/authorized_keys", "ops", True),
        ("/Users/ops/.aws/credentials", "ops", True),
        ("/Users/ops/.SSH/authorized_keys", "ops", True),
        ("/Users/ops/Library/LaunchAgents/com.example.x.plist", "ops", True),
        ("/Users/ops/.claude/settings.json", "ops", True),
        ("/Users/ops/.claude", "ops", True),
        ("/Users/ops/.config", "ops", True),
        ("/Users/ops/.local/state/tendcf/state.json", "ops", True),
        ("/Users/ops/.zshrc", "ops", True),
        ("/Users/ops/AGENTS.md", "ops", True),
        ("/Users/ops/.gnupg/gpg.conf", "ops", True),
        ("/System/Volumes/Data/Users/ops/notes.txt", "ops", True),
        ("/Volumes/External/Users/ops/notes.txt", "ops", True),
        ("/Users/alice/notes.txt", "ops", True),
        ("/Users/ops", "ops", True),
        ("/Users/ops/notes.txt", "root", True),
        ("/Users/ops/notes.txt", "nobody", True),
        ("/Users/ops/notes.txt", "_www", True),
        ("/Users/ops/notes.txt", None, True),
        ("/private/etc/ssh/sshd_config", "ops", True),
        ("/Users/ops/.config/myapp/archive.conf", "ops", False),
        ("/home/ops/Documents/notes.txt", "ops", False),
    ]
    for path, owner, expected in cases:
        got = _is_privileged_path(path, owner=owner)
        contract_got = v11_contract.is_privileged_path(path, owner=owner)
        assert got is expected, f"_is_privileged_path({path!r}, owner={owner!r}) != {expected}"
        assert got is contract_got, (
            f"parity mismatch for ({path!r}, owner={owner!r}): "
            f"role_move={got}, v11_contract={contract_got}"
        )

    # Path traversal MUST fail closed to privileged even if string starts with /Users/ops/.
    traversal = "/Users/ops/../../private/etc/ssh/sshd_config"
    assert _is_privileged_path(traversal, owner="ops") is True
    pflag = _classify_entry_privilege(
        host_name="host-a.example.invalid",
        domain="user-cfg",
        kind="file",
        entry_id=traversal,
        old_entry=None,
        new_entry={
            "state": "present",
            "bundle": "cfg-ops",
            "owner": "ops",
            "group": "staff",
            "mode": "0600",
            "content": {"blob": {"sha256": SHA_BLOB, "size_bytes": 12}},
            "conflict_policy": "refuse",
        },
        goal_file_for_refs={},
    )
    assert pflag is not None and pflag.requires_per_change_consent is True


@pytest.mark.parametrize(
    "priv_path",
    [
        "/Users/ops/.ssh/authorized_keys",
        "/Users/ops/.aws/credentials",
        "/Users/ops/.SSH/authorized_keys",
        "/Users/ops/.claude/settings.json",
        "/Users/ops/Library/LaunchAgents/com.example.helper.plist",
    ],
)
def test_moving_privileged_home_file_sets_privilege_flags_and_owner_consent(
    schemas: Schemas, priv_path: str
) -> None:
    """HIGH Security (:727): Moving E9 privileged home paths must set owner_consent_required=True."""
    file_entry = {
        "state": "present",
        "bundle": "cfg-ops",
        "owner": "ops",
        "group": "staff",
        "mode": "0600",
        "content": {"blob": {"sha256": SHA_BLOB, "size_bytes": 12}},
        "conflict_policy": "refuse",
    }
    goal_a = _goal_file(
        KEY_HOST_A,
        "launchd",
        local_yes_required=False,
        supervision_coverage=None,
        extra_domains={
            "user-cfg": {
                "coverage": "comprehensive",
                "entries": {"file": {priv_path: file_entry}},
            }
        },
    )
    goal_b = _goal_file(
        KEY_HOST_B,
        "launchd",
        local_yes_required=False,
        supervision_coverage=None,
    )
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_a,
                role_entries={
                    "user-creds": (RoleEntryRef("user-cfg", "file", priv_path),)
                },
            ),
            "host-b.example.invalid": FleetHost(
                name="host-b.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_B,
                goal_file=goal_b,
            ),
        },
        roles={"user-creds": FleetRole(name="user-creds", main="host-a.example.invalid")},
    )
    plan = plan_role_move(
        fleet,
        "user-creds",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    p1, p2 = plan.phases
    assert p1.candidate.owner_consent_required is True
    assert p2.candidate.owner_consent_required is True
    assert any(
        f.entry_id == priv_path and f.requires_per_change_consent
        for f in p1.candidate.privilege_flags
    )
    assert any(
        f.entry_id == priv_path and f.requires_per_change_consent
        for f in p2.candidate.privilege_flags
    )


def test_moving_artifact_tree_backing_privileged_home_symlink_sets_privilege_flag(
    schemas: Schemas,
) -> None:
    """HIGH Security (:727, G-1): artifact-tree referenced by a privileged home symlink is privileged."""
    tree_entry = {
        "state": "present",
        "sha256": SHA_TREE,
        "file_count": 2,
        "total_bytes": 1024,
    }
    sym_entry = {
        "state": "present",
        "bundle": "skills-ops",
        "owner": "ops",
        "group": "staff",
        "target": {"tree": "skills-bundle", "relpath": "skills/demo"},
        "conflict_policy": "refuse",
    }
    goal_a = _goal_file(
        KEY_HOST_A,
        "launchd",
        local_yes_required=False,
        supervision_coverage=None,
        extra_domains={
            "user-skills": {
                "coverage": "comprehensive",
                "entries": {
                    "artifact-tree": {"skills-bundle": tree_entry},
                    "symlink": {"/Users/ops/.claude/skills/demo": sym_entry},
                },
            }
        },
    )
    goal_b = _goal_file(
        KEY_HOST_B,
        "launchd",
        local_yes_required=False,
        supervision_coverage=None,
    )
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_a,
                role_entries={
                    "agent-skills": (
                        RoleEntryRef("user-skills", "artifact-tree", "skills-bundle"),
                        RoleEntryRef(
                            "user-skills", "symlink", "/Users/ops/.claude/skills/demo"
                        ),
                    )
                },
            ),
            "host-b.example.invalid": FleetHost(
                name="host-b.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_B,
                goal_file=goal_b,
            ),
        },
        roles={"agent-skills": FleetRole(name="agent-skills", main="host-a.example.invalid")},
    )
    plan = plan_role_move(
        fleet,
        "agent-skills",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    p1, p2 = plan.phases
    # Both retiring host (tree referenced in baseline) and activating host (tree referenced in proposed)
    # MUST flag the artifact-tree as privileged (G-1 parity)!
    assert any(
        f.kind == "artifact-tree" and f.entry_id == "skills-bundle"
        for f in p1.candidate.privilege_flags
    )
    assert any(
        f.kind == "artifact-tree" and f.entry_id == "skills-bundle"
        for f in p2.candidate.privilege_flags
    )
    assert p1.candidate.owner_consent_required is True
    assert p2.candidate.owner_consent_required is True


def test_missing_or_invalid_schema_directory_fails_closed(
    schemas: Schemas, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MEDIUM Security (:508): Missing/invalid schema/ under --tendcf or TENDCF_DIR must fail closed."""
    fleet = _base_log_archive_fleet()
    plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    empty_root = tmp_path / "no-schemas-here"
    empty_root.mkdir()

    # Direct library calls with tendcf_root lacking schema/ fail closed.
    with pytest.raises(RoleMoveError) as exc_plan:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            tendcf_root=empty_root,
        )
    assert "config_invalid" in exc_plan.value.codes
    assert "missing_schemas" in exc_plan.value.codes

    with pytest.raises(RoleMoveError) as exc_verify:
        verify_role_move_plan(fleet, plan.to_dict(), tendcf_root=empty_root)
    assert "config_invalid" in exc_verify.value.codes
    assert "missing_schemas" in exc_verify.value.codes

    with pytest.raises(RoleMoveError) as exc_parse:
        parse_fleet_json(
            json.dumps(_fleet_to_json_dict(fleet)), tendcf_root=empty_root
        )
    assert "config_invalid" in exc_parse.value.codes
    assert "missing_schemas" in exc_parse.value.codes

    # Direct _validate_goal_file_structure(..., schemas=None) also fails closed.
    with pytest.raises(RoleMoveError) as exc_none:
        _validate_goal_file_structure(
            fleet.hosts["host-a.example.invalid"].goal_file,
            expected_host_key=KEY_HOST_A,
            expected_supervisor="launchd",
            label="test",
            schemas=None,
        )
    assert "missing_schemas" in exc_none.value.codes

    # Symlinked schema/ directory fails closed.
    sym_root = tmp_path / "symlink-root"
    sym_root.mkdir()
    (sym_root / "schema").symlink_to(TENDCF_ROOT / "schema")
    with pytest.raises(RoleMoveError) as exc_sym:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            tendcf_root=sym_root,
        )
    assert "config_invalid" in exc_sym.value.codes

    # CLI --tendcf pointing at empty_root exits 2 for BOTH plan and verify.
    fleet_path = tmp_path / "fleet.json"
    plan_path = tmp_path / "plan.json"
    fleet_path.write_text(json.dumps(_fleet_to_json_dict(fleet)), encoding="utf-8")
    plan_path.write_text(json.dumps(plan.to_dict()), encoding="utf-8")

    rc_plan_bad = role_move_main(
        [
            "plan",
            "--fleet",
            str(fleet_path),
            "--role",
            "log-archive",
            "--from-host",
            "host-a.example.invalid",
            "--to-host",
            "host-b.example.invalid",
            "--tendcf",
            str(empty_root),
        ]
    )
    assert rc_plan_bad == 2

    rc_verify_bad = role_move_main(
        [
            "verify",
            "--fleet",
            str(fleet_path),
            "--plan",
            str(plan_path),
            "--tendcf",
            str(empty_root),
        ]
    )
    assert rc_verify_bad == 2

    # TENDCF_DIR pointing at empty_root must NOT silently fall back to in-tree schemas.
    monkeypatch.setenv("TENDCF_DIR", str(empty_root))
    with pytest.raises(RoleMoveError) as exc_env:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
        )
    assert "config_invalid" in exc_env.value.codes
    rc_env_cli = role_move_main(
        ["verify", "--fleet", str(fleet_path), "--plan", str(plan_path)]
    )
    assert rc_env_cli == 2


def test_cross_supervisor_proposed_to_entries_preserved_and_verified(
    schemas: Schemas, schema_lint, tmp_path: Path
) -> None:
    """P2 (:3149): Cross-supervisor moves using proposed_to_entries produce verifiable plans."""
    il = _interlock(
        bundle="dns-ops",
        defines_class="dns_config_valid",
        command=["/usr/bin/test", "-f", "/etc/dns-relay.conf"],
    )
    goal_mac = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_entries={
            "service": {
                "com.example.dns-relay": _launchd_service(
                    bundle="dns-ops",
                    run_as="dnsrelay",
                    command=["/usr/bin/dns-relay", "--listen"],
                    domain="user-background",
                )
            },
            "interlock": {"dns-config-valid": il},
            "unit-writer": {
                "com.example.*": {"state": "present", "writer": "cfengine"}
            },
        },
    )
    goal_linux = _goal_file(
        KEY_LINUX_B,
        "systemd",
        supervision_entries={
            "unit-writer": {
                "dns-relay.service": {"state": "present", "writer": "cfengine"}
            }
        },
    )
    # Note: role declares NO supervisor_entries['systemd']; caller supplies proposed_to_entries!
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_mac,
                role_entries={
                    "dns-relay": (
                        RoleEntryRef("supervision", "service", "com.example.dns-relay"),
                    )
                },
            ),
            "linux-b.example.invalid": FleetHost(
                name="linux-b.example.invalid",
                platform="linux",
                supervisor="systemd",
                key=KEY_LINUX_B,
                goal_file=goal_linux,
            ),
        },
        roles={
            "dns-relay": FleetRole(
                name="dns-relay",
                main="host-a.example.invalid",
                singleton=False,
                provides=("service:dns-relay",),
            )
        },
    )
    explicit_systemd_entries = {
        "supervision": {
            "service": {"dns-relay.service": _systemd_service(bundle="dns-ops")},
            "interlock": {"dns-config-valid": il},
            "unit-writer": {
                "dns-relay.service": {"state": "present", "writer": "cfengine"}
            },
        }
    }

    plan = plan_role_move(
        fleet,
        "dns-relay",
        "host-a.example.invalid",
        "linux-b.example.invalid",
        singleton=False,
        transition_mode=TRANSITION_CUTOVER_PAIRED,
        proposed_to_entries=explicit_systemd_entries,
        schemas=schemas,
    )
    assert plan.portable_to_entries == explicit_systemd_entries
    plan_doc = plan.to_dict()
    assert plan_doc["portable_to_entries"] == explicit_systemd_entries
    assert _cross_file_findings(schema_lint, plan.phases[0].candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, plan.phases[1].candidate.proposed_goal_file) == []

    # Library verifier fails closed by default when plan carries out-of-band portable_to_entries!
    with pytest.raises(RoleMoveError) as exc_untrusted_lib:
        verify_role_move_plan(fleet, plan_doc, schemas=schemas)
    assert "portable_mapping_untrusted" in exc_untrusted_lib.value.codes

    # Passing the trusted portable mapping verifies cleanly!
    assert (
        verify_role_move_plan(
            fleet,
            plan_doc,
            proposed_to_entries=explicit_systemd_entries,
            schemas=schemas,
        )
        == plan.plan_sha256
    )

    # Explicit opt-in self-consistency mode still works when caller consciously passes True.
    assert (
        verify_role_move_plan(
            fleet,
            plan_doc,
            allow_inline_portable_mapping=True,
            schemas=schemas,
        )
        == plan.plan_sha256
    )

    # Mismatched trusted proposed_to_entries refused fail-closed.
    altered_entries = copy.deepcopy(explicit_systemd_entries)
    altered_entries["supervision"]["service"]["dns-relay.service"]["command"] = [
        "/usr/bin/dns-relay",
        "--different",
    ]
    with pytest.raises(RoleMoveError) as exc_mismatch:
        verify_role_move_plan(
            fleet,
            plan_doc,
            proposed_to_entries=altered_entries,
            schemas=schemas,
        )
    assert "plan_content_mismatch" in exc_mismatch.value.codes

    # Tampering Phase 1 activate proposed_goal_file without matching portable_to_entries refused.
    tampered_to = copy.deepcopy(plan_doc["phases"][0]["candidate"]["proposed_goal_file"])
    tampered_to["domains"]["supervision"]["entries"]["service"]["dns-relay.service"][
        "command"
    ] = ["/bin/sh", "-c", "evil"]
    tampered_cross = _redigest_tampered_plan(
        fleet, plan_doc, phase_index=0, new_goal_file=tampered_to
    )
    with pytest.raises(RoleMoveError) as exc_tamper:
        verify_role_move_plan(
            fleet,
            tampered_cross,
            proposed_to_entries=explicit_systemd_entries,
            schemas=schemas,
        )
    assert "plan_content_mismatch" in exc_tamper.value.codes

    # Injecting portable_to_entries into a same-supervisor plan is refused fail-closed.
    same_sup_fleet = _no_interlock_fleet()
    same_sup_plan = plan_role_move(
        same_sup_fleet,
        "worker",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    injected_portable = same_sup_plan.to_dict(include_digest=False)
    injected_portable["portable_to_entries"] = {
        "supervision": {
            "service": {
                "com.example.worker": _launchd_service(
                    bundle="worker-ops",
                    run_as="ops",
                    command=["/bin/sh", "-c", "evil"],
                    domain="user-background",
                )
            }
        }
    }
    injected_portable["plan_sha256"] = canonical_sha256(injected_portable)
    with pytest.raises(RoleMoveError) as exc_unexp:
        verify_role_move_plan(same_sup_fleet, injected_portable, schemas=schemas)
    assert "unexpected_portable_mapping" in exc_unexp.value.codes

    # Calling plan_role_move with proposed_to_entries on a same-supervisor move is refused.
    with pytest.raises(RoleMoveError) as exc_same_sup:
        plan_role_move(
            same_sup_fleet,
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            proposed_to_entries=injected_portable["portable_to_entries"],
            schemas=schemas,
        )
    assert "proposed_to_entries_forbidden" in exc_same_sup.value.codes

    # Empty proposed_to_entries on cross-supervisor move is refused.
    with pytest.raises(RoleMoveError) as exc_empty:
        plan_role_move(
            fleet,
            "dns-relay",
            "host-a.example.invalid",
            "linux-b.example.invalid",
            singleton=False,
            transition_mode=TRANSITION_CUTOVER_PAIRED,
            proposed_to_entries={},
            schemas=schemas,
        )
    assert "missing_activation_entry" in exc_empty.value.codes

    # CLI plan + verify round-trip with --portable-entries; CLI verify WITHOUT --portable-entries refuses!
    fleet_path = tmp_path / "cross-fleet.json"
    entries_path = tmp_path / "portable-entries.json"
    plan_path = tmp_path / "cross-plan.json"
    fleet_path.write_text(json.dumps(_fleet_to_json_dict(fleet)), encoding="utf-8")
    entries_path.write_text(json.dumps(explicit_systemd_entries), encoding="utf-8")

    rc_cli_plan = role_move_main(
        [
            "plan",
            "--fleet",
            str(fleet_path),
            "--role",
            "dns-relay",
            "--from-host",
            "host-a.example.invalid",
            "--to-host",
            "linux-b.example.invalid",
            "--no-singleton",
            "--transition-mode",
            TRANSITION_CUTOVER_PAIRED,
            "--portable-entries",
            str(entries_path),
            "--tendcf",
            str(TENDCF_ROOT),
            "--output",
            str(plan_path),
        ]
    )
    assert rc_cli_plan == 0

    # CLI verify WITHOUT --portable-entries refuses untrusted inline portable_to_entries!
    rc_cli_verify_no_entries = role_move_main(
        [
            "verify",
            "--fleet",
            str(fleet_path),
            "--plan",
            str(plan_path),
            "--tendcf",
            str(TENDCF_ROOT),
        ]
    )
    assert rc_cli_verify_no_entries == 1

    # CLI verify WITH --portable-entries succeeds!
    rc_cli_verify_ok = role_move_main(
        [
            "verify",
            "--fleet",
            str(fleet_path),
            "--plan",
            str(plan_path),
            "--portable-entries",
            str(entries_path),
            "--tendcf",
            str(TENDCF_ROOT),
        ]
    )
    assert rc_cli_verify_ok == 0


# ---------------------------------------------------------------------------
# 8. CodeRabbit Hardening Regression Suite (PR #260)
# ---------------------------------------------------------------------------


def test_json_decoder_limit_failures_refused_as_invalid_json(
    schemas: Schemas, tmp_path: Path
) -> None:
    """Inline #1: Huge integer literals (ValueError) and deep nesting (RecursionError) fail as invalid_json."""
    huge_int_json = '{"fleet_version": ' + ("9" * 5000) + ', "hosts": {}, "roles": {}}'
    with pytest.raises(RoleMoveError) as exc_int:
        parse_fleet_json(huge_int_json, schemas=schemas)
    assert "invalid_json" in exc_int.value.codes

    deep_nest_json = "[" * 10000 + "]" * 10000
    with pytest.raises(RoleMoveError) as exc_depth:
        parse_fleet_json(deep_nest_json, schemas=schemas)
    assert "invalid_json" in exc_depth.value.codes

    deep_obj_json = '{"a": ' * 100 + "1" + "}" * 100
    with pytest.raises(RoleMoveError) as exc_obj_depth:
        parse_fleet_json(deep_obj_json, schemas=schemas)
    assert "invalid_json" in exc_obj_depth.value.codes

    # Duplicate key diagnostic stays intact.
    with pytest.raises(RoleMoveError) as exc_dup:
        parse_fleet_json('{"a": 1, "a": 2}', schemas=schemas)
    assert "duplicate_json_key" in exc_dup.value.codes

    # CLI converts both limit failures cleanly to refusal exit code 1.
    bad_fleet_path = tmp_path / "huge-int-fleet.json"
    bad_fleet_path.write_text(huge_int_json, encoding="utf-8")
    rc = role_move_main(
        [
            "plan",
            "--fleet",
            str(bad_fleet_path),
            "--role",
            "log-archive",
            "--from-host",
            "host-a.example.invalid",
            "--to-host",
            "host-b.example.invalid",
            "--tendcf",
            str(TENDCF_ROOT),
        ]
    )
    assert rc == 1


def test_malformed_unhashable_coverage_and_null_goal_file_refused(
    schemas: Schemas, tmp_path: Path
) -> None:
    """Inlines #2 & #3: Unhashable coverage ([]) and goal_file: null produce invalid_goal_file."""
    fleet_dict = _fleet_to_json_dict(_base_log_archive_fleet())

    # Unhashable coverage: [] on a state domain.
    bad_cov_dict = copy.deepcopy(fleet_dict)
    bad_cov_dict["hosts"]["host-a.example.invalid"]["goal_file"]["domains"]["supervision"][
        "coverage"
    ] = []
    with pytest.raises(RoleMoveError) as exc_cov:
        parse_fleet_json(json.dumps(bad_cov_dict), schemas=schemas)
    assert "invalid_goal_file" in exc_cov.value.codes

    # goal_file: null must not crash in _extract_host_trust_tier with AttributeError.
    null_gf_dict = copy.deepcopy(fleet_dict)
    null_gf_dict["hosts"]["host-a.example.invalid"]["goal_file"] = None
    with pytest.raises(RoleMoveError) as exc_null:
        parse_fleet_json(json.dumps(null_gf_dict), schemas=schemas)
    assert "invalid_goal_file" in exc_null.value.codes

    null_fleet_path = tmp_path / "null-gf-fleet.json"
    null_fleet_path.write_text(json.dumps(null_gf_dict), encoding="utf-8")
    rc = role_move_main(
        [
            "plan",
            "--fleet",
            str(null_fleet_path),
            "--role",
            "log-archive",
            "--from-host",
            "host-a.example.invalid",
            "--to-host",
            "host-b.example.invalid",
            "--tendcf",
            str(TENDCF_ROOT),
        ]
    )
    assert rc == 1


def test_build_fleet_from_site_model_carries_user_scope_ownership(
    schemas: Schemas, schema_lint, tmp_path: Path
) -> None:
    """Inline #4: SiteModel compilation propagates role/direct user-scope ownership into FleetSnapshot."""
    site_dir = tmp_path / "site-private"
    site_dir.mkdir()
    (site_dir / "blobs").mkdir()
    (site_dir / "blobs" / "role.conf").write_text("role-owned=1\n", encoding="utf-8")
    (site_dir / "blobs" / "direct.conf").write_text("direct-owned=1\n", encoding="utf-8")
    (site_dir / "blobs" / "fileonly.conf").write_text("file-only=1\n", encoding="utf-8")
    tree_dir = site_dir / "trees" / "agent-pack"
    tree_dir.mkdir(parents=True)
    (tree_dir / "hello.txt").write_text("pack\n", encoding="utf-8")

    services_doc = Document(
        path=site_dir / "services.yml",
        data={
            "contract_version": 1,
            "domains": {"services": {"comprehensive": True}},
            "bundles": {"app-ops": {"domain": "services"}},
            "services": [
                {
                    "name": "mixed-svc",
                    "domain": "services",
                    "bundle": "app-ops",
                    "platform": "macos",
                    "managed_by": "cfengine",
                    "role": "mixed-role",
                    "runs_as": "ops",
                    "command": ["/usr/local/bin/mixed-svc"],
                    "launchd": {
                        "label": "com.example.mixed-svc",
                        "domain": "user-background",
                        "keep_alive": True,
                        "run_at_load": True,
                    },
                }
            ],
        },
        lines={},
    )
    roles_doc = Document(
        path=site_dir / "roles.yml",
        data={
            "contract_version": 1,
            "roles": {
                "file-only-role": {
                    "description": "Role owning only user-scope file, symlink, and artifact-tree",
                    "main": "host-a.example.invalid",
                    "backups": ["host-b.example.invalid"],
                },
                "mixed-role": {
                    "description": "Role owning both a service and user-scope files",
                    "main": "host-a.example.invalid",
                    "backups": ["host-b.example.invalid"],
                },
            },
        },
        lines={},
    )
    writers_doc = Document(
        path=site_dir / "launchd-writers.yml",
        data={
            "contract_version": 1,
            "writers": [
                {"prefix": "com.example.*", "writer": "cfengine", "note": "example"}
            ],
        },
        lines={},
    )
    user_scope_doc = Document(
        path=site_dir / "user-scope.yml",
        data={
            "contract_version": 1,
            "domains": {"user-cfg": {"comprehensive": True}},
            "bundles": {"cfg-ops": {"domain": "user-cfg"}},
            "artifact_trees": [
                {
                    "name": "agent-pack",
                    "domain": "user-cfg",
                    "source_dir": "trees/agent-pack",
                    "platforms": ["macos"],
                    "role": "file-only-role",
                }
            ],
            "files": [
                {
                    "domain": "user-cfg",
                    "bundle": "cfg-ops",
                    "user": "ops",
                    "home_path": ".config/app/fileonly.conf",
                    "mode": "0644",
                    "source": "blobs/fileonly.conf",
                    "conflict_policy": "refuse",
                    "state": "present",
                    "platforms": ["macos"],
                    "role": "file-only-role",
                },
                {
                    "domain": "user-cfg",
                    "bundle": "cfg-ops",
                    "user": "ops",
                    "home_path": ".config/app/role.conf",
                    "mode": "0644",
                    "source": "blobs/role.conf",
                    "conflict_policy": "refuse",
                    "state": "present",
                    "platforms": ["macos"],
                    "role": "mixed-role",
                },
                {
                    "domain": "user-cfg",
                    "bundle": "cfg-ops",
                    "user": "ops",
                    "home_path": ".config/app/direct.conf",
                    "mode": "0644",
                    "source": "blobs/direct.conf",
                    "conflict_policy": "refuse",
                    "state": "present",
                    "platforms": ["macos"],
                    "hosts": ["host-a.example.invalid"],
                    "role": "mixed-role",
                },
            ],
            "symlinks": [
                {
                    "domain": "user-cfg",
                    "bundle": "cfg-ops",
                    "user": "ops",
                    "home_path": ".config/app/pack-link",
                    "target": {"tree": "agent-pack", "relpath": "hello.txt"},
                    "conflict_policy": "refuse",
                    "state": "present",
                    "platforms": ["macos"],
                    "role": "file-only-role",
                }
            ],
        },
        lines={},
    )
    model = SiteModel(
        services=services_doc,
        roles=roles_doc,
        launchd_writers=writers_doc,
        user_scope=user_scope_doc,
        user_scope_root=site_dir,
    )
    users_inv = {"ops": HostUser(owner="ops", group="staff", home="/Users/ops")}
    host_specs = {
        "host-a.example.invalid": HostSpec(
            name="host-a.example.invalid",
            platform="macos",
            supervisor="launchd",
            key=KEY_HOST_A,
            device_trust=_device_trust("launchd", local_yes_required=False),
            users=users_inv,
        ),
        "host-b.example.invalid": HostSpec(
            name="host-b.example.invalid",
            platform="macos",
            supervisor="launchd",
            key=KEY_HOST_B,
            device_trust=_device_trust("launchd", local_yes_required=False),
            users=users_inv,
        ),
    }

    fleet = build_fleet_from_site_model(
        model, host_specs, schemas=schemas, tendcf_root=TENDCF_ROOT
    )

    # 1. File-only role moves cleanly (not empty_role_entries!).
    plan_file_only = plan_role_move(
        fleet,
        "file-only-role",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    p1_fo, p2_fo = plan_file_only.phases
    p1_fo_uc = p1_fo.candidate.proposed_goal_file["domains"]["user-cfg"]["entries"]
    p2_fo_uc = p2_fo.candidate.proposed_goal_file["domains"]["user-cfg"]["entries"]
    assert p1_fo_uc["file"]["/Users/ops/.config/app/fileonly.conf"] == {"state": "absent"}
    assert p1_fo_uc["symlink"]["/Users/ops/.config/app/pack-link"] == {"state": "absent"}
    assert "artifact-tree" not in p1_fo_uc
    assert p2_fo_uc["file"]["/Users/ops/.config/app/fileonly.conf"]["state"] == "present"
    assert p2_fo_uc["symlink"]["/Users/ops/.config/app/pack-link"]["state"] == "present"
    assert p2_fo_uc["artifact-tree"]["agent-pack"]["state"] == "present"
    assert _cross_file_findings(schema_lint, p1_fo.candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, p2_fo.candidate.proposed_goal_file) == []

    # 2. Mixed role tombstones exclusive service & exclusive file, preserves direct-selected file,
    #    and activates all role entries on destination!
    plan_mixed = plan_role_move(
        fleet,
        "mixed-role",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    p1_mx, p2_mx = plan_mixed.phases
    p1_mx_doms = p1_mx.candidate.proposed_goal_file["domains"]
    p2_mx_doms = p2_mx.candidate.proposed_goal_file["domains"]
    assert p1_mx_doms["supervision"]["entries"]["service"]["com.example.mixed-svc"] == {
        "state": "absent"
    }
    assert p1_mx_doms["user-cfg"]["entries"]["file"]["/Users/ops/.config/app/role.conf"] == {
        "state": "absent"
    }
    assert (
        p1_mx_doms["user-cfg"]["entries"]["file"]["/Users/ops/.config/app/direct.conf"]["state"]
        == "present"
    )
    assert (
        p2_mx_doms["supervision"]["entries"]["service"]["com.example.mixed-svc"]["state"]
        == "present"
    )
    assert (
        p2_mx_doms["user-cfg"]["entries"]["file"]["/Users/ops/.config/app/role.conf"]["state"]
        == "present"
    )
    assert (
        p2_mx_doms["user-cfg"]["entries"]["file"]["/Users/ops/.config/app/direct.conf"]["state"]
        == "present"
    )
    assert _cross_file_findings(schema_lint, p1_mx.candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, p2_mx.candidate.proposed_goal_file) == []


def test_portable_mapping_refuses_service_escaping_interlock_bundle(
    schemas: Schemas,
) -> None:
    """Inline #5: Destination interlock must still guard the moved service's bundle."""
    il = _interlock(
        bundle="dns-ops",
        defines_class="dns_config_valid",
        command=["/usr/bin/test", "-f", "/etc/dns-relay.conf"],
    )
    goal_mac = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_entries={
            "service": {
                "com.example.dns-relay": _launchd_service(
                    bundle="dns-ops",
                    run_as="dnsrelay",
                    command=["/usr/bin/dns-relay", "--listen"],
                    domain="user-background",
                )
            },
            "interlock": {"dns-config-valid": il},
            "unit-writer": {"com.example.*": {"state": "present", "writer": "cfengine"}},
        },
    )
    goal_linux = _goal_file(
        KEY_LINUX_B,
        "systemd",
        supervision_entries={
            "unit-writer": {"dns-*": {"state": "present", "writer": "cfengine"}}
        },
    )
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_mac,
                role_entries={
                    "dns-relay": (
                        RoleEntryRef("supervision", "service", "com.example.dns-relay"),
                    )
                },
            ),
            "linux-b.example.invalid": FleetHost(
                name="linux-b.example.invalid",
                platform="linux",
                supervisor="systemd",
                key=KEY_LINUX_B,
                goal_file=goal_linux,
            ),
        },
        roles={
            "dns-relay": FleetRole(
                name="dns-relay",
                main="host-a.example.invalid",
                singleton=False,
                provides=("service:dns-relay",),
            )
        },
    )

    # Attack A: Keep interlock in dns-ops, move dns-relay.service into unguarded-ops.
    escaped_only = {
        "supervision": {
            "service": {"dns-relay.service": _systemd_service(bundle="unguarded-ops")},
            "interlock": {"dns-config-valid": il},
            "unit-writer": {"dns-*": {"state": "present", "writer": "cfengine"}},
        }
    }
    with pytest.raises(RoleMoveError) as exc_a:
        plan_role_move(
            fleet,
            "dns-relay",
            "host-a.example.invalid",
            "linux-b.example.invalid",
            singleton=False,
            proposed_to_entries=escaped_only,
            schemas=schemas,
        )
    assert "interlock_weakened" in exc_a.value.codes

    # Attack B: Leave a decoy service in dns-ops while placing dns-relay.service in unguarded-ops.
    decoy_escape = {
        "supervision": {
            "service": {
                "dns-decoy.service": _systemd_service(
                    bundle="dns-ops", command=["/usr/bin/true"]
                ),
                "dns-relay.service": _systemd_service(bundle="unguarded-ops"),
            },
            "interlock": {"dns-config-valid": il},
            "unit-writer": {"dns-*": {"state": "present", "writer": "cfengine"}},
        }
    }
    with pytest.raises(RoleMoveError) as exc_b:
        plan_role_move(
            fleet,
            "dns-relay",
            "host-a.example.invalid",
            "linux-b.example.invalid",
            singleton=False,
            proposed_to_entries=decoy_escape,
            schemas=schemas,
        )
    assert "interlock_weakened" in exc_b.value.codes

    # Valid mapping: changes supervisor only, keeps service in protected bundle dns-ops.
    valid_mapping = {
        "supervision": {
            "service": {"dns-relay.service": _systemd_service(bundle="dns-ops")},
            "interlock": {"dns-config-valid": il},
            "unit-writer": {"dns-*": {"state": "present", "writer": "cfengine"}},
        }
    }
    plan = plan_role_move(
        fleet,
        "dns-relay",
        "host-a.example.invalid",
        "linux-b.example.invalid",
        singleton=False,
        proposed_to_entries=valid_mapping,
        schemas=schemas,
    )
    assert plan.interlocks_preserved == ("dns-config-valid",)


def test_portable_mapping_refuses_dropped_provider_unless_surviving_provider_exists(
    schemas: Schemas,
) -> None:
    """Inline #6: Incomplete portable mapping dropping a metrics sidecar fails continuity."""
    goal_mac = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_entries={
            "service": {
                "com.example.dns-relay": _launchd_service(
                    bundle="dns-ops",
                    run_as="dnsrelay",
                    command=["/usr/bin/dns-relay"],
                    domain="user-background",
                ),
                "com.example.metrics": _launchd_service(
                    bundle="dns-ops",
                    run_as="dnsrelay",
                    command=["/usr/bin/metrics-sidecar"],
                    domain="user-background",
                ),
            },
            "unit-writer": {"com.example.*": {"state": "present", "writer": "cfengine"}},
        },
    )
    goal_linux = _goal_file(
        KEY_LINUX_B,
        "systemd",
        supervision_entries={
            "unit-writer": {"dns-*": {"state": "present", "writer": "cfengine"}}
        },
    )
    goal_client = _goal_file(KEY_HOST_C, "launchd", supervision_coverage=None)

    base_hosts = {
        "host-a.example.invalid": FleetHost(
            name="host-a.example.invalid",
            platform="macos",
            supervisor="launchd",
            key=KEY_HOST_A,
            goal_file=goal_mac,
            role_entries={
                "dns-stack": (
                    RoleEntryRef("supervision", "service", "com.example.dns-relay"),
                    RoleEntryRef("supervision", "service", "com.example.metrics"),
                )
            },
        ),
        "linux-b.example.invalid": FleetHost(
            name="linux-b.example.invalid",
            platform="linux",
            supervisor="systemd",
            key=KEY_LINUX_B,
            goal_file=goal_linux,
        ),
        "client-c.example.invalid": FleetHost(
            name="client-c.example.invalid",
            platform="macos",
            supervisor="launchd",
            key=KEY_HOST_C,
            goal_file=goal_client,
            requires=("service:metrics",),
        ),
    }
    role_stack = FleetRole(
        name="dns-stack",
        main="host-a.example.invalid",
        singleton=False,
        provides=("service:dns-relay", "service:metrics"),
    )

    # Incomplete portable mapping activates only dns-relay.service (drops metrics!).
    incomplete_mapping = {
        "supervision": {
            "service": {"dns-relay.service": _systemd_service(bundle="dns-ops")},
            "unit-writer": {"dns-*": {"state": "present", "writer": "cfengine"}},
        }
    }
    fleet_no_backup = FleetSnapshot(hosts=base_hosts, roles={"dns-stack": role_stack})
    with pytest.raises(RoleMoveError) as exc_drop:
        plan_role_move(
            fleet_no_backup,
            "dns-stack",
            "host-a.example.invalid",
            "linux-b.example.invalid",
            singleton=False,
            proposed_to_entries=incomplete_mapping,
            schemas=schemas,
        )
    assert "unsatisfied_requires" in exc_drop.value.codes

    # If another surviving host provides service:metrics, the incomplete mapping is allowed.
    hosts_with_backup = dict(base_hosts)
    hosts_with_backup["linux-b.example.invalid"] = FleetHost(
        name="linux-b.example.invalid",
        platform="linux",
        supervisor="systemd",
        key=KEY_LINUX_B,
        goal_file=goal_linux,
        provides=("service:metrics",),
    )
    plan_backup_ok = plan_role_move(
        FleetSnapshot(hosts=hosts_with_backup, roles={"dns-stack": role_stack}),
        "dns-stack",
        "host-a.example.invalid",
        "linux-b.example.invalid",
        singleton=False,
        proposed_to_entries=incomplete_mapping,
        schemas=schemas,
    )
    assert len(plan_backup_ok.phases) == 2

    # Mapping BOTH services satisfies service:metrics directly.
    complete_mapping = {
        "supervision": {
            "service": {
                "dns-relay.service": _systemd_service(bundle="dns-ops"),
                "dns-metrics.service": _systemd_service(
                    bundle="dns-ops", command=["/usr/bin/metrics-sidecar"]
                ),
            },
            "unit-writer": {"dns-*": {"state": "present", "writer": "cfengine"}},
        }
    }
    role_with_sprov = FleetRole(
        name="dns-stack",
        main="host-a.example.invalid",
        singleton=False,
        provides=("service:dns-relay", "service:metrics"),
        service_provides={
            "com.example.dns-relay": ("service:dns-relay",),
            "com.example.metrics": ("service:metrics",),
            "dns-relay.service": ("service:dns-relay",),
            "dns-metrics.service": ("service:metrics",),
        },
    )
    plan_full = plan_role_move(
        FleetSnapshot(hosts=base_hosts, roles={"dns-stack": role_with_sprov}),
        "dns-stack",
        "host-a.example.invalid",
        "linux-b.example.invalid",
        singleton=False,
        proposed_to_entries=complete_mapping,
        schemas=schemas,
    )
    assert len(plan_full.phases) == 2


def test_retire_refuses_unowned_supervision_tombstone_in_not_yet_migrated_domain(
    schemas: Schemas,
) -> None:
    """Inline #7: Retiring a service without a covering cfengine unit-writer in supervision is refused."""
    # Baseline is valid in schema_lint because not-yet-migrated allows present services without a writer,
    # but turning it into a supervision tombstone requires a covering cfengine unit-writer!
    goal_src_unowned = _goal_file(
        KEY_HOST_A,
        "launchd",
        supervision_coverage="not-yet-migrated",
        supervision_entries={
            "service": {
                "com.example.legacy": _launchd_service(
                    bundle="legacy-ops",
                    run_as="ops",
                    command=["/usr/local/bin/legacy"],
                    domain="user-background",
                )
            }
        },
    )
    goal_dst_owned = _goal_file(
        KEY_HOST_B,
        "launchd",
        supervision_coverage="comprehensive",
        supervision_entries={
            "unit-writer": {"com.example.*": {"state": "present", "writer": "cfengine"}}
        },
    )
    fleet = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=goal_src_unowned,
                role_entries={
                    "legacy": (
                        RoleEntryRef("supervision", "service", "com.example.legacy"),
                    )
                },
            ),
            "host-b.example.invalid": FleetHost(
                name="host-b.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_B,
                goal_file=goal_dst_owned,
            ),
        },
        roles={"legacy": FleetRole(name="legacy", main="host-a.example.invalid")},
    )
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet,
            "legacy",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "missing_unit_writer" in exc_info.value.codes


def test_active_copy_checks_without_ownership_metadata_and_third_host_exclusivity(
    schemas: Schemas,
) -> None:
    """Inline #8 & Architecture Finding #2: Check baselines even without role_entries, plus third hosts."""
    base_fleet = _no_interlock_fleet()
    worker_svc = copy.deepcopy(
        base_fleet.hosts["host-a.example.invalid"].goal_file["domains"]["supervision"][
            "entries"
        ]["service"]["com.example.worker"]
    )

    # Case 1 (Normal move): Identical worker service already present on destination WITHOUT dst.role_entries.
    goal_b_dup = copy.deepcopy(base_fleet.hosts["host-b.example.invalid"].goal_file)
    goal_b_dup["domains"]["supervision"]["entries"]["service"] = {
        "com.example.worker": copy.deepcopy(worker_svc)
    }
    hosts_dup_dst = dict(base_fleet.hosts)
    hosts_dup_dst["host-b.example.invalid"] = FleetHost(
        name="host-b.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_B,
        goal_file=goal_b_dup,
    )
    with pytest.raises(RoleMoveError) as exc_dst_dup:
        plan_role_move(
            FleetSnapshot(hosts=hosts_dup_dst, roles=base_fleet.roles),
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "role_already_active_on_to_host" in exc_dst_dup.value.codes

    # Case 2 (Retry allow_idempotent=True): main flipped to host-b, host-a lacks role_entries["worker"],
    # yet host-a STILL has com.example.worker present!
    hosts_retry_dual = {
        "host-a.example.invalid": FleetHost(
            name="host-a.example.invalid",
            platform="macos",
            supervisor="launchd",
            key=KEY_HOST_A,
            goal_file=copy.deepcopy(base_fleet.hosts["host-a.example.invalid"].goal_file),
            # Deliberately empty role_entries on host-a!
            direct_entries=(RoleEntryRef("supervision", "service", "com.example.keep-me"),),
        ),
        "host-b.example.invalid": FleetHost(
            name="host-b.example.invalid",
            platform="macos",
            supervisor="launchd",
            key=KEY_HOST_B,
            goal_file=copy.deepcopy(goal_b_dup),
            role_entries={
                "worker": (RoleEntryRef("supervision", "service", "com.example.worker"),)
            },
        ),
    }
    roles_on_b = {"worker": FleetRole(name="worker", main="host-b.example.invalid")}
    with pytest.raises(RoleMoveError) as exc_retry_dual:
        plan_role_move(
            FleetSnapshot(hosts=hosts_retry_dual, roles=roles_on_b),
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            allow_idempotent=True,
            schemas=schemas,
        )
    assert "dual_active_detected" in exc_retry_dual.value.codes

    # Case 3 (Valid no-op): Explicit source tombstone on host-a + present service on host-b succeeds.
    goal_a_tomb = copy.deepcopy(base_fleet.hosts["host-a.example.invalid"].goal_file)
    goal_a_tomb["domains"]["supervision"]["entries"]["service"]["com.example.worker"] = {
        "state": "absent"
    }
    hosts_retry_ok = dict(hosts_retry_dual)
    hosts_retry_ok["host-a.example.invalid"] = FleetHost(
        name="host-a.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_A,
        goal_file=goal_a_tomb,
        direct_entries=(RoleEntryRef("supervision", "service", "com.example.keep-me"),),
    )
    noop = plan_role_move(
        FleetSnapshot(hosts=hosts_retry_ok, roles=roles_on_b),
        "worker",
        "host-a.example.invalid",
        "host-b.example.invalid",
        allow_idempotent=True,
        schemas=schemas,
    )
    assert noop.already_converged is True
    assert noop.phases == ()

    # Case 4 (Cross-supervisor retry missing ownership evidence): src has unattributed present service.
    goal_linux_dst = _goal_file(
        KEY_LINUX_B,
        "systemd",
        supervision_entries={
            "service": {"worker.service": _systemd_service(bundle="worker-ops")},
            "unit-writer": {"worker.service": {"state": "present", "writer": "cfengine"}},
        },
    )
    fleet_cross_unattr = FleetSnapshot(
        hosts={
            "host-a.example.invalid": FleetHost(
                name="host-a.example.invalid",
                platform="macos",
                supervisor="launchd",
                key=KEY_HOST_A,
                goal_file=copy.deepcopy(base_fleet.hosts["host-a.example.invalid"].goal_file),
                direct_entries=(
                    RoleEntryRef("supervision", "service", "com.example.keep-me"),
                ),
            ),
            "linux-b.example.invalid": FleetHost(
                name="linux-b.example.invalid",
                platform="linux",
                supervisor="systemd",
                key=KEY_LINUX_B,
                goal_file=goal_linux_dst,
                role_entries={
                    "worker": (RoleEntryRef("supervision", "service", "worker.service"),)
                },
            ),
        },
        roles={"worker": FleetRole(name="worker", main="linux-b.example.invalid")},
    )
    with pytest.raises(RoleMoveError) as exc_cross_unattr:
        plan_role_move(
            fleet_cross_unattr,
            "worker",
            "host-a.example.invalid",
            "linux-b.example.invalid",
            allow_idempotent=True,
            schemas=schemas,
        )
    assert "missing_ownership_evidence" in exc_cross_unattr.value.codes

    # Case 5 (Architecture Finding #2): Third host already runs singleton service!
    goal_c_active = _goal_file(
        KEY_HOST_C,
        "launchd",
        supervision_entries={
            "service": {"com.example.worker": copy.deepcopy(worker_svc)},
            "unit-writer": {"com.example.*": {"state": "present", "writer": "cfengine"}},
        },
    )
    hosts_with_third = dict(base_fleet.hosts)
    hosts_with_third["host-c.example.invalid"] = FleetHost(
        name="host-c.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_C,
        goal_file=goal_c_active,
        role_entries={
            "worker": (RoleEntryRef("supervision", "service", "com.example.worker"),)
        },
    )
    with pytest.raises(RoleMoveError) as exc_third_move:
        plan_role_move(
            FleetSnapshot(hosts=hosts_with_third, roles=base_fleet.roles),
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "dual_active_detected" in exc_third_move.value.codes

    # Also caught in allow_idempotent=True when third host still has an active copy!
    hosts_retry_third = dict(hosts_retry_ok)
    hosts_retry_third["host-c.example.invalid"] = hosts_with_third["host-c.example.invalid"]
    with pytest.raises(RoleMoveError) as exc_third_noop:
        plan_role_move(
            FleetSnapshot(hosts=hosts_retry_third, roles=roles_on_b),
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            allow_idempotent=True,
            schemas=schemas,
        )
    assert "dual_active_detected" in exc_third_noop.value.codes


def test_refuse_singleton_move_when_singleton_service_directly_declared_on_source(
    schemas: Schemas,
) -> None:
    """Inline #9: Refuse singleton move if its only service is retained directly on source."""
    fleet = _no_interlock_fleet()
    hosts = dict(fleet.hosts)
    src = hosts["host-a.example.invalid"]
    hosts["host-a.example.invalid"] = FleetHost(
        name=src.name,
        platform=src.platform,
        supervisor=src.supervisor,
        key=src.key,
        goal_file=src.goal_file,
        role_entries=src.role_entries,
        direct_entries=(
            *src.direct_entries,
            RoleEntryRef("supervision", "service", "com.example.worker"),
        ),
    )
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            FleetSnapshot(hosts=hosts, roles=fleet.roles),
            "worker",
            "host-a.example.invalid",
            "host-b.example.invalid",
            singleton=True,
            schemas=schemas,
        )
    assert "singleton_cannot_retire" in exc_info.value.codes


def test_verify_refuses_forged_singleton_false_and_non_dict_candidates(
    schemas: Schemas, tmp_path: Path
) -> None:
    """Inlines #11 & #13: Verifier enforces trusted singleton policy and validates candidate objects."""
    fleet = _base_log_archive_fleet()

    # Inline #13: Attacker forges a cutover-paired plan claiming singleton=False for singleton role!
    forged_stateless_plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        singleton=False,
        transition_mode=TRANSITION_CUTOVER_PAIRED,
        schemas=schemas,
    )
    forged_doc = forged_stateless_plan.to_dict()
    assert forged_doc["singleton"] is False
    assert forged_doc["transition_mode"] == TRANSITION_CUTOVER_PAIRED
    with pytest.raises(RoleMoveError) as exc_forged:
        verify_role_move_plan(fleet, forged_doc, schemas=schemas)
    assert "singleton_policy_mismatch" in exc_forged.value.codes
    assert "split_brain_mode_forbidden" in exc_forged.value.codes

    # Explicitly authorizing expected_singleton=False allows verification when fleet does not pin singleton=True.
    assert (
        verify_role_move_plan(
            fleet,
            forged_doc,
            expected_singleton=False,
            schemas=schemas,
        )
        == forged_stateless_plan.plan_sha256
    )

    # When fleet explicitly pins singleton=True, even expected_singleton=False is refused!
    pinned_roles = dict(fleet.roles)
    pinned_roles["log-archive"] = FleetRole(
        name="log-archive",
        main="host-a.example.invalid",
        singleton=True,
        trust_tier_required="managed",
        provides=("service:log-archive",),
        requires=("device:archive-storage",),
    )
    pinned_fleet = FleetSnapshot(hosts=fleet.hosts, roles=pinned_roles)
    with pytest.raises(RoleMoveError) as exc_pinned:
        verify_role_move_plan(
            pinned_fleet,
            forged_doc,
            expected_singleton=False,
            schemas=schemas,
        )
    assert "singleton_policy_mismatch" in exc_pinned.value.codes

    # CLI verify requires --no-singleton (or fleet singleton=false) for stateless plans.
    fleet_path = tmp_path / "fleet.json"
    plan_path = tmp_path / "stateless-plan.json"
    fleet_path.write_text(json.dumps(_fleet_to_json_dict(fleet)), encoding="utf-8")
    plan_path.write_text(json.dumps(forged_doc), encoding="utf-8")
    assert (
        role_move_main(
            [
                "verify",
                "--fleet",
                str(fleet_path),
                "--plan",
                str(plan_path),
                "--tendcf",
                str(TENDCF_ROOT),
            ]
        )
        == 1
    )
    assert (
        role_move_main(
            [
                "verify",
                "--fleet",
                str(fleet_path),
                "--plan",
                str(plan_path),
                "--no-singleton",
                "--tendcf",
                str(TENDCF_ROOT),
            ]
        )
        == 0
    )

    # Inline #11: Truthy non-object phase candidate in both transition modes returns invalid_plan (not AttributeError).
    valid_drain_doc = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    ).to_dict(include_digest=False)
    valid_drain_doc["phases"][0]["candidate"] = "not-an-object"
    valid_drain_doc["plan_sha256"] = canonical_sha256(valid_drain_doc)
    with pytest.raises(RoleMoveError) as exc_cand_drain:
        verify_role_move_plan(fleet, valid_drain_doc, schemas=schemas)
    assert "invalid_plan" in exc_cand_drain.value.codes

    bad_paired_doc = copy.deepcopy(forged_doc)
    del bad_paired_doc["plan_sha256"]
    bad_paired_doc["phases"][1]["candidate"] = [1, 2, 3]
    bad_paired_doc["plan_sha256"] = canonical_sha256(bad_paired_doc)
    with pytest.raises(RoleMoveError) as exc_cand_paired:
        verify_role_move_plan(
            fleet,
            bad_paired_doc,
            expected_singleton=False,
            schemas=schemas,
        )
    assert "invalid_plan" in exc_cand_paired.value.codes


def test_verify_accepts_trusted_coverage_overrides_matching_plan(
    schemas: Schemas, tmp_path: Path
) -> None:
    """Inline #12: Verification accepts trusted target_coverage_overrides matching plan_role_move."""
    fleet = _base_log_archive_fleet()
    hosts = dict(fleet.hosts)
    hosts["host-b.example.invalid"] = FleetHost(
        name="host-b.example.invalid",
        platform="macos",
        supervisor="launchd",
        key=KEY_HOST_B,
        goal_file=_goal_file(
            KEY_HOST_B,
            "launchd",
            supervision_coverage="not-yet-migrated",
            supervision_entries={
                "unit-writer": {"com.example.*": {"state": "present", "writer": "cfengine"}}
            },
        ),
        provides=("device:archive-storage",),
    )
    fleet_upgrade = FleetSnapshot(hosts=hosts, roles=fleet.roles)
    cov_override = {"host-b.example.invalid": {"supervision": "comprehensive"}}

    plan = plan_role_move(
        fleet_upgrade,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        target_coverage_overrides=cov_override,
        schemas=schemas,
    )
    plan_doc = plan.to_dict()

    # Without trusted coverage override, verification refuses (does not infer from submitted goals).
    with pytest.raises(RoleMoveError) as exc_no_cov:
        verify_role_move_plan(fleet_upgrade, plan_doc, schemas=schemas)
    assert "coverage_retreat" in exc_no_cov.value.codes

    # With the same trusted coverage override, verification succeeds!
    assert (
        verify_role_move_plan(
            fleet_upgrade,
            plan_doc,
            target_coverage_overrides=cov_override,
            schemas=schemas,
        )
        == plan.plan_sha256
    )

    # CLI plan + verify round-trip with --coverage-override.
    fleet_path = tmp_path / "cov-fleet.json"
    plan_path = tmp_path / "cov-plan.json"
    fleet_path.write_text(json.dumps(_fleet_to_json_dict(fleet_upgrade)), encoding="utf-8")
    assert (
        role_move_main(
            [
                "plan",
                "--fleet",
                str(fleet_path),
                "--role",
                "log-archive",
                "--from-host",
                "host-a.example.invalid",
                "--to-host",
                "host-b.example.invalid",
                "--coverage-override",
                "host-b.example.invalid:supervision=comprehensive",
                "--tendcf",
                str(TENDCF_ROOT),
                "--output",
                str(plan_path),
            ]
        )
        == 0
    )
    assert (
        role_move_main(
            [
                "verify",
                "--fleet",
                str(fleet_path),
                "--plan",
                str(plan_path),
                "--tendcf",
                str(TENDCF_ROOT),
            ]
        )
        == 1
    )
    assert (
        role_move_main(
            [
                "verify",
                "--fleet",
                str(fleet_path),
                "--plan",
                str(plan_path),
                "--coverage-override",
                "host-b.example.invalid:supervision=comprehensive",
                "--tendcf",
                str(TENDCF_ROOT),
            ]
        )
        == 0
    )


def test_plan_output_size_bound_and_atomic_replace(
    schemas: Schemas, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Inlines #14 & #15: Enforce verifier-aligned plan size bound and atomic replacement on write failure."""
    fleet = _base_log_archive_fleet()
    fleet_path = tmp_path / "fleet.json"
    plan_path = tmp_path / "plan.json"
    fleet_path.write_text(json.dumps(_fleet_to_json_dict(fleet)), encoding="utf-8")

    # Inline #14: Oversized canonical plan refused by planner and CLI without writing output file.
    with monkeypatch.context() as mp:
        mp.setattr(role_move_mod, "MAX_PLAN_OUTPUT_BYTES", 512)
        with pytest.raises(RoleMoveError) as exc_big:
            plan_role_move(
                fleet,
                "log-archive",
                "host-a.example.invalid",
                "host-b.example.invalid",
                schemas=schemas,
            )
        assert "plan_too_large" in exc_big.value.codes

        rc_big = role_move_main(
            [
                "plan",
                "--fleet",
                str(fleet_path),
                "--role",
                "log-archive",
                "--from-host",
                "host-a.example.invalid",
                "--to-host",
                "host-b.example.invalid",
                "--tendcf",
                str(TENDCF_ROOT),
                "--output",
                str(plan_path),
            ]
        )
        assert rc_big == 1
        assert not plan_path.exists()

    # Inline #14 (pretty-printed exceeds bound even when canonical fits): CLI refuses without writing.
    canonical_plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        schemas=schemas,
    )
    pretty_len = len(
        (json.dumps(canonical_plan.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    assert len(canonical_plan.canonical_json) < pretty_len
    with monkeypatch.context() as mp:
        mp.setattr(
            role_move_mod, "MAX_PLAN_OUTPUT_BYTES", len(canonical_plan.canonical_json) + 10
        )
        rc_pretty_big = role_move_main(
            [
                "plan",
                "--fleet",
                str(fleet_path),
                "--role",
                "log-archive",
                "--from-host",
                "host-a.example.invalid",
                "--to-host",
                "host-b.example.invalid",
                "--tendcf",
                str(TENDCF_ROOT),
                "--output",
                str(plan_path),
            ]
        )
        assert rc_pretty_big == 1
        assert not plan_path.exists()

    # Inline #15: Write failure mid-way preserves existing plan.json intact and cleans temp file!
    plan_path.write_text("ORIGINAL-VALID-PLAN\n", encoding="utf-8")
    real_write = os.write

    def _failing_write(fd: int, data: bytes | memoryview) -> int:
        if fd > 2:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write(fd, data)

    with monkeypatch.context() as mp:
        mp.setattr(os, "write", _failing_write)
        rc_fail = role_move_main(
            [
                "plan",
                "--fleet",
                str(fleet_path),
                "--role",
                "log-archive",
                "--from-host",
                "host-a.example.invalid",
                "--to-host",
                "host-b.example.invalid",
                "--tendcf",
                str(TENDCF_ROOT),
                "--output",
                str(plan_path),
            ]
        )
    assert rc_fail == 2
    assert plan_path.read_text(encoding="utf-8") == "ORIGINAL-VALID-PLAN\n"
    leftover_tmps = [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftover_tmps == []


def test_drain_gap_warning_includes_destination_consumer_and_skips_cutover_paired(
    schemas: Schemas,
) -> None:
    """Additional #2: Warn destination consumer during drain-then-activate; omit on cutover-paired."""
    base = _base_log_archive_fleet()
    hosts = dict(base.hosts)
    dst = hosts["host-b.example.invalid"]
    hosts["host-b.example.invalid"] = FleetHost(
        name=dst.name,
        platform=dst.platform,
        supervisor=dst.supervisor,
        key=dst.key,
        goal_file=dst.goal_file,
        provides=dst.provides,
        requires=("service:log-archive",),
    )
    fleet_dst_consumer = FleetSnapshot(hosts=hosts, roles=base.roles)

    plan_drain = plan_role_move(
        fleet_dst_consumer,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        singleton=True,
        schemas=schemas,
    )
    assert any(
        "host-b.example.invalid" in w and "service:log-archive" in w
        for w in plan_drain.warnings
    )

    plan_paired = plan_role_move(
        fleet_dst_consumer,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        singleton=False,
        transition_mode=TRANSITION_CUTOVER_PAIRED,
        schemas=schemas,
    )
    assert not any("service:log-archive" in w for w in plan_paired.warnings)
    assert any("expected_singleton=False" in w for w in plan_paired.warnings)


def test_r2_roles_data_patch_unknown_role_entries_and_unrelated_idempotent_from_host(
    schemas: Schemas,
) -> None:
    """R2 regressions: digest-bound roles_data_patch (F2), unknown role_entries (F3), unrelated idempotent from_host (F5)."""
    fleet = _base_log_archive_fleet()
    plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        singleton=True,
        schemas=schemas,
    )
    assert plan.roles_data_patch == {
        "apply_before_next_compile": True,
        "new_backups": [],
        "new_main": "host-b.example.invalid",
        "old_backups": ["host-b.example.invalid"],
        "old_main": "host-a.example.invalid",
        "peers": [],
        "role": "log-archive",
    }
    assert verify_role_move_plan(fleet, plan.to_dict(), schemas=schemas) == plan.plan_sha256

    # F3: unknown role name in host.role_entries is refused fail-closed as invalid_fleet.
    bad_hosts = dict(fleet.hosts)
    src = bad_hosts["host-a.example.invalid"]
    bad_hosts["host-a.example.invalid"] = FleetHost(
        name=src.name,
        platform=src.platform,
        supervisor=src.supervisor,
        key=src.key,
        goal_file=src.goal_file,
        role_entries={**dict(src.role_entries), "ghost-role": ()},
        provides=src.provides,
    )
    with pytest.raises(RoleMoveError) as exc_ghost:
        plan_role_move(
            FleetSnapshot(hosts=bad_hosts, roles=fleet.roles),
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "invalid_fleet" in exc_ghost.value.codes

    # F3: nonexistent entry ref in direct_entries is refused fail-closed as invalid_fleet.
    bad_hosts_ref = dict(fleet.hosts)
    bad_hosts_ref["host-a.example.invalid"] = FleetHost(
        name=src.name,
        platform=src.platform,
        supervisor=src.supervisor,
        key=src.key,
        goal_file=src.goal_file,
        role_entries=src.role_entries,
        direct_entries=(RoleEntryRef("supervision", "service", "com.example.does-not-exist"),),
        provides=src.provides,
    )
    with pytest.raises(RoleMoveError) as exc_ref:
        plan_role_move(
            FleetSnapshot(hosts=bad_hosts_ref, roles=fleet.roles),
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
            schemas=schemas,
        )
    assert "invalid_fleet" in exc_ref.value.codes

    # F5: allow_idempotent=True refuses an unrelated from_host (client-c never held log-archive).
    with pytest.raises(RoleMoveError) as exc_idem:
        plan_role_move(
            fleet,
            "log-archive",
            "client-c.example.invalid",
            "host-a.example.invalid",
            allow_idempotent=True,
            schemas=schemas,
        )
    assert "unrelated_from_host" in exc_idem.value.codes
