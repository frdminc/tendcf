"""Stage 9 / D33 / D50 fleet role-move planner & split-brain verifier test suite.

All hostnames use ``.example.invalid`` and all keys/digests are synthetic.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tendcf.compile import HostSpec
from tendcf.role_move import (
    TRANSITION_CUTOVER_PAIRED,
    TRANSITION_DRAIN_THEN_ACTIVATE,
    FleetHost,
    FleetRole,
    FleetSnapshot,
    RoleEntryRef,
    RoleMoveError,
    build_fleet_from_site_model,
    canonical_sha256,
    load_fleet_file,
    main as role_move_main,
    parse_fleet_json,
    plan_role_move,
    verify_role_move_plan,
)
from tendcf.sitemodel import Document, Schemas, SiteModel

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

    plan = plan_role_move(
        fleet,
        "log-archive",
        "host-a.example.invalid",
        "host-b.example.invalid",
        singleton=True,
        schemas=schemas,
    )
    p1, p2 = plan.phases
    p1_entries = p1.candidate.proposed_goal_file["domains"]["supervision"]["entries"]
    # Exclusive entry tombstoned on host-a:
    assert p1_entries["service"]["com.example.log-archive"] == {"state": "absent"}
    # Shared service, remaining role service, and shared-bundle interlock STAY PRESENT on host-a!
    assert p1_entries["service"]["com.example.shared-spool"]["state"] == "present"
    assert p1_entries["service"]["com.example.backup-sink"]["state"] == "present"
    assert p1_entries["interlock"]["archive-disk-ready"]["state"] == "present"

    preserved_ids = {e["entry_id"] for e in p1.candidate.change_summary.preserved_shared}
    assert "com.example.shared-spool" in preserved_ids
    assert "archive-disk-ready" in preserved_ids

    # Destination host-b gets log-archive, shared-spool, AND archive-disk-ready!
    p2_entries = p2.candidate.proposed_goal_file["domains"]["supervision"]["entries"]
    assert p2_entries["service"]["com.example.log-archive"]["state"] == "present"
    assert p2_entries["service"]["com.example.shared-spool"]["state"] == "present"
    assert p2_entries["interlock"]["archive-disk-ready"]["state"] == "present"

    assert _cross_file_findings(schema_lint, p1.candidate.proposed_goal_file) == []
    assert _cross_file_findings(schema_lint, p2.candidate.proposed_goal_file) == []

    # Adversarial check: attempting to tombstone the shared entry is refused fail-closed!
    bad_from = copy.deepcopy(p1.candidate.proposed_goal_file)
    bad_from["domains"]["supervision"]["entries"]["service"]["com.example.shared-spool"] = {
        "state": "absent"
    }
    with pytest.raises(RoleMoveError) as exc_info:
        plan_role_move(
            fleet,
            "log-archive",
            "host-a.example.invalid",
            "host-b.example.invalid",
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
                "provides": list(r.provides),
                "requires": list(r.requires),
                "peer_clients": list(r.peer_clients),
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

    # Verify via module subprocess (`python -m tendcf.role_move verify ...`).
    env = dict(os.environ)
    env["PYTHONPATH"] = str(COMPILER_ROOT)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.role_move",
            "verify",
            "--fleet",
            str(fleet_path),
            "--plan",
            str(plan_path),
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
