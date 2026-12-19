"""Comprehensive tests for Stage 12 legacy schedule migration & retirement planner."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import plistlib
import random
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf.sched_migrate import (
    FORBIDDEN_HOME_USER_NAMES_FOLDED,
    HOME_PRIVILEGED_RELPATHS_FOLDED,
    SYSTEM_VALIDATOR_STATE_PATHS_FOLDED,
    DuplicateScheduleError,
    EmbeddedSecretError,
    LegacyScheduleInput,
    MalformedScheduleError,
    MigrationTarget,
    PrivilegedDestinationError,
    PrivilegedScheduleError,
    TargetConfigError,
    UnsafePathError,
    main,
    parse_crontab,
    parse_launchd_plist,
    parse_systemd_unit_text,
    parse_systemd_user_units,
    plan_schedule_migration,
)
from tendcf.sitemodel import Schemas

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = REPO_ROOT / "schema"

HOST_KEY_MAC = "ed25519:" + "11" * 32
HOST_KEY_LINUX = "ed25519:" + "22" * 32
OWNER_KEY = "ed25519:" + "aa" * 32
POLICY_SHA = "sha256:" + "bb" * 32
AGENT_SHA = "sha256:" + "cc" * 32

MAC_AGENT_SRC = "/Users/alice/Library/LaunchAgents/com.example.synthetic.plist"
MAC_CRON_SRC = "/Users/alice/.config/cron/user.crontab"
LIN_SVC_SRC = "/home/bob/.config/systemd/user/synthetic.service"
LIN_TIMER_SRC = "/home/bob/.config/systemd/user/synthetic.timer"
LIN_CRON_SRC = "/home/bob/.config/cron/user.crontab"


def _load_v11_contract() -> Any:
    path = REPO_ROOT / "tools" / "v11_contract.py"
    spec = importlib.util.spec_from_file_location("test_v11_contract_sched_migrate", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["test_v11_contract_sched_migrate"] = mod
    spec.loader.exec_module(mod)
    return mod


def _darwin_target(
    *,
    domain: str = "sched-ops",
    user_home_rel_root: str = ".config/tendcf-schedules",
    coverage: str = "not-yet-migrated",
) -> MigrationTarget:
    return MigrationTarget(
        host_id="workstation.example.invalid",
        platform="darwin",
        domain=domain,
        user_home_rel_root=user_home_rel_root,
        owner="alice",
        group="staff",
        user_home="/Users/alice",
        coverage=coverage,
    )


def _linux_target(
    *,
    domain: str = "sched-ops",
    user_home_rel_root: str = ".config/tendcf-schedules",
    coverage: str = "not-yet-migrated",
) -> MigrationTarget:
    return MigrationTarget(
        host_id="server.example.invalid",
        platform="linux",
        domain=domain,
        user_home_rel_root=user_home_rel_root,
        owner="bob",
        group="users",
        user_home="/home/bob",
        coverage=coverage,
    )


def _plist_bytes(payload: dict[str, Any]) -> bytes:
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def _wrap_goal_file(
    *,
    supervisor: str,
    host_key: str,
    extra_domains: dict[str, Any],
) -> dict[str, Any]:
    domains: dict[str, Any] = {
        "device-trust": {
            "coverage": "comprehensive",
            "entries": {
                "policy-tree": {"tree": {"state": "present", "sha256": POLICY_SHA}},
                "trust-policy": {
                    "consent": {
                        "state": "present",
                        "tier": "operator",
                        "local_yes_required": True,
                    }
                },
                "advisor-key": {
                    OWNER_KEY: {"state": "present", "role": "owner"},
                },
                "agent": {
                    "tendcf-agent": {
                        "state": "present",
                        "version": "2026.12.18",
                        "sha256": AGENT_SHA,
                    }
                },
                "supervisor": {
                    "host": {"state": "present", "name": supervisor},
                },
            },
        },
    }
    domains.update(extra_domains)
    return {
        "schema_version": 11,
        "host": host_key,
        "domains": domains,
    }


def _sample_systemd_timer() -> str:
    return textwrap.dedent(
        """\
        [Unit]
        Description=Synthetic nightly cleanup timer

        [Timer]
        OnCalendar=*-*-* 03:15:00
        OnUnitActiveSec=6h
        Persistent=true

        [Install]
        WantedBy=timers.target
        """
    )


def _sample_systemd_service(*, service_type: str = "simple") -> str:
    return textwrap.dedent(
        f"""\
        [Unit]
        Description=Synthetic nightly cleanup service

        [Service]
        Type={service_type}
        WorkingDirectory=/home/bob/.local/state/synthetic-cleanup
        Environment="SYNTHETIC_API_KEY=secretspec:SYNTHETIC_API_KEY"
        ExecStart=/usr/local/bin/synthetic-cleanup --prune --days 14
        Restart=on-failure

        [Install]
        WantedBy=default.target
        """
    )


# ---------------------------------------------------------------------------
# 1. Launchd user-agent plist migration
# ---------------------------------------------------------------------------


def test_launchd_plist_migration_full_schema_and_name_only_env() -> None:
    target = _darwin_target()
    # Resident / RunAtLoad launchd user agent using explicit secretspec env references only
    # (F1: literal env values route to not_migrated; F4: StandardOutPath/ErrorPath route to not_migrated).
    plist = _plist_bytes(
        {
            "Label": "com.example.synthetic.backup",
            "ProgramArguments": ["/usr/local/bin/synthetic-backup", "--mode", "incremental"],
            "WorkingDirectory": "/Users/alice/.local/state/synthetic-backup",
            "EnvironmentVariables": {
                "SYNTHETIC_WEBHOOK_TOKEN": "secretspec:SYNTHETIC_BACKUP_WEBHOOK",
            },
            "RunAtLoad": True,
            "KeepAlive": False,
            "LimitLoadToSessionType": "Aqua",
        }
    )

    plan = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="launchd",
                source_path="/Users/alice/Library/LaunchAgents/com.example.synthetic.backup.plist",
                plist_bytes=plist,
                legacy_unmanaged_files=("/Users/alice/.config/legacy-sched/backup.state",),
            )
        ],
        target,
    )

    assert plan.plan_version == 1
    assert plan.schema_version == 11
    assert plan.not_migrated == ()

    desc_entry = plan.adopt_entries["unit_descriptors"]["com.example.synthetic.backup"]
    desc = desc_entry["descriptor"]
    assert desc["unit_id"] == "com.example.synthetic.backup"
    assert desc["command"] == ["/usr/local/bin/synthetic-backup", "--mode", "incremental"]
    assert desc["launchd_domain"] == "user-gui"
    assert desc["run_at_load"] is True
    assert desc["keep_alive"] is False
    assert desc["schedule"] == {}
    assert desc["env_var_names"] == ["SYNTHETIC_WEBHOOK_TOKEN"]

    # Blob digest matches exact canonical RFC 8785 bytes.
    blob_key = desc_entry["blob_target"]
    blob_bytes = plan.blobs[blob_key]
    assert f"sha256:{hashlib.sha256(blob_bytes).hexdigest()}" == desc_entry["sha256"]
    assert len(blob_bytes) == desc_entry["size_bytes"]

    # Service env carries ONLY explicit secretspec key-name references (F1).
    svc_goal = plan.adopt_entries["service_goal_entries"]["com.example.synthetic.backup"]
    assert svc_goal["env"] == {
        "SYNTHETIC_WEBHOOK_TOKEN": "SYNTHETIC_BACKUP_WEBHOOK",
    }
    assert svc_goal["unit"] == {
        "launchd": {"domain": "user-gui", "run_at_load": True, "keep_alive": False}
    }

    # F6 / N2: Machine-checkable contract_version=2 launchd-writers.yml fragment emitted for adopted Darwin label.
    assert plan.adopt_entries["launchd_writers_delta"] == {
        "advisory_legacy_writer_must_not_cover": True,
        "contract_version": 2,
        "domain": {
            "comprehensive": False,
            "description": "Stage 12 migrated scheduled jobs for domain 'sched-ops' on host 'workstation.example.invalid'.",
            "opt_out_reason": "not-yet-migrated",
        },
        "writers": [
            {
                "label": "com.example.synthetic.backup",
                "writer": "cfengine",
            }
        ],
    }

    # Validate emitted Site Models, launchd-writers fragment, and Goal File domains against real tendcf JSON Schemas.
    schemas = Schemas(SCHEMA_DIR)
    assert schemas.errors("services.schema.json", plan.adopt_entries["services_site_model"]) == []
    assert schemas.errors("user-scope.schema.json", plan.adopt_entries["user_scope_site_model"]) == []
    lw_frag = {
        "contract_version": plan.adopt_entries["launchd_writers_delta"]["contract_version"],
        "domain": plan.adopt_entries["launchd_writers_delta"]["domain"],
        "writers": plan.adopt_entries["launchd_writers_delta"]["writers"],
    }
    assert schemas.errors("launchd-writers.schema.json", lw_frag) == []

    goal_doc = _wrap_goal_file(
        supervisor="launchd",
        host_key=HOST_KEY_MAC,
        extra_domains={
            **plan.adopt_entries["user_scope_domain"],
            "supervision": {
                "coverage": "not-yet-migrated",
                "entries": {
                    "service": plan.adopt_entries["service_goal_entries"],
                },
            },
        },
    )
    assert schemas.errors("goal-file.schema.json", goal_doc) == []

    # Verify 3-stage handback checklist and separate retirement tombstones.
    step_ids = [s["id"] for s in plan.legacy_handback_checklist]
    assert step_ids[:5] == [
        "freeze_legacy_writer",
        "verify_doctor_pre_cutover",
        "commit_capsule_generation",
        "verify_legacy_writer_quiesced",
        "issue_separate_retirement_tombstones",
    ]
    assert plan.retirement_tombstones["separate_signed_release_required"] is True
    assert "service" not in plan.retirement_tombstones["entries"]
    assert plan.retirement_tombstones["entries"]["file"] == {
        "/Users/alice/.config/legacy-sched/backup.state": {"state": "absent"}
    }
    assert plan.legacy_handback_checklist[4]["targets"] == [
        "/Users/alice/.config/legacy-sched/backup.state"
    ]

    # Validate retirement tombstones inside a separate Goal File against schema/goal-file.schema.json.
    retire_goal = _wrap_goal_file(
        supervisor="launchd",
        host_key=HOST_KEY_MAC,
        extra_domains={
            target.domain: {
                "coverage": "not-yet-migrated",
                "entries": {
                    "file": plan.retirement_tombstones["entries"]["file"],
                },
            },
        },
    )
    assert schemas.errors("goal-file.schema.json", retire_goal) == []


def test_launchd_unsupported_features_routed_to_not_migrated() -> None:
    target = _darwin_target()
    plist = _plist_bytes(
        {
            "Label": "com.example.synthetic.watch",
            "ProgramArguments": ["/usr/local/bin/synthetic-watch"],
            "KeepAlive": {"NetworkState": True},
            "WatchPaths": ["/Users/alice/.local/state/watch-dir"],
        }
    )

    plan = plan_schedule_migration(
        [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist)], target
    )
    assert plan.adopt_entries["unit_descriptors"] == {}
    assert len(plan.not_migrated) == 1
    item = plan.not_migrated[0]
    assert item["job_id"] == "com.example.synthetic.watch"
    assert item["source_kind"] == "launchd"
    assert item["unsupported_reason"] == "unsupported_launchd_features"
    assert "complex_keep_alive_dict" in item["unsupported_features"]
    assert "unsupported_plist_key:WatchPaths" in item["unsupported_features"]
    assert plan.legacy_handback_checklist[-1]["id"] == "resolve_not_migrated_before_comprehensive"


# ---------------------------------------------------------------------------
# 2. Systemd user timer + service migration (F3: all user-scope systemd routed to not_migrated)
# ---------------------------------------------------------------------------


def test_systemd_user_timer_and_service_migration() -> None:
    target = _linux_target()

    # Timer + service pair parses cleanly in the read-only parser...
    parsed_timer = parse_systemd_user_units(
        unit_name="synthetic-cleanup.timer",
        timer_text=_sample_systemd_timer(),
        service_text=_sample_systemd_service(service_type="oneshot"),
        timer_source_path="/home/bob/.config/systemd/user/synthetic-cleanup.timer",
        service_source_path="/home/bob/.config/systemd/user/synthetic-cleanup.service",
        target=target,
    )
    assert parsed_timer.timer_unit == "synthetic-cleanup.timer"
    assert parsed_timer.service_unit == "synthetic-cleanup.service"
    assert parsed_timer.on_calendar == ("*-*-* 03:15:00",)
    assert parsed_timer.on_unit_active_sec == "6h"
    assert parsed_timer.persistent is True
    assert parsed_timer.env_var_names == ("SYNTHETIC_API_KEY",)
    assert "unsupported_service_type:oneshot" in parsed_timer.unsupported_features

    # ...and the planner routes timer-triggered jobs to `not_migrated` so schedule triggers
    # are never silently dropped into a plain `.service` unit.
    timer_plan = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-cleanup.timer",
                timer_text=_sample_systemd_timer(),
                service_text=_sample_systemd_service(service_type="oneshot"),
                timer_source_path="/home/bob/.config/systemd/user/synthetic-cleanup.timer",
                service_source_path="/home/bob/.config/systemd/user/synthetic-cleanup.service",
            )
        ],
        target,
    )
    assert timer_plan.adopt_entries["service_goal_entries"] == {}
    assert timer_plan.retirement_tombstones["entries"] == {}
    assert len(timer_plan.not_migrated) == 1
    assert timer_plan.not_migrated[0]["job_id"] == "synthetic-cleanup.timer"
    assert set(timer_plan.not_migrated[0]["unsupported_features"]) == {
        "systemd_user_scope_channel_unavailable",
        "uncompilable_schedule_trigger:OnCalendar",
        "uncompilable_schedule_trigger:OnUnitActiveSec",
        "uncompilable_schedule_trigger:systemd_timer",
        "unsupported_service_type:oneshot",
    }

    # F3: Even a service-only user unit routes to `not_migrated` until a user-scope systemd
    # channel exists (never silently converted to a system-manager unit or tombstoning its files).
    plan = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-cleanup.service",
                service_text=_sample_systemd_service(service_type="simple"),
                service_source_path="/home/bob/.config/systemd/user/synthetic-cleanup.service",
                legacy_unmanaged_files=("/home/bob/.config/legacy-sched/cleanup.state",),
            )
        ],
        target,
    )

    assert plan.adopt_entries["user_scope_v11_linux_gated"] is True
    assert plan.adopt_entries["service_goal_entries"] == {}
    assert plan.retirement_tombstones["entries"] == {}
    assert len(plan.not_migrated) == 1
    assert plan.not_migrated[0]["job_id"] == "synthetic-cleanup.service"
    assert plan.not_migrated[0]["unsupported_reason"] == "systemd_user_scope_channel_unavailable"
    assert plan.not_migrated[0]["unsupported_features"] == ["systemd_user_scope_channel_unavailable"]


def test_systemd_unsupported_directives_routed_to_not_migrated() -> None:
    target = _linux_target()
    svc_txt = textwrap.dedent(
        """\
        [Unit]
        Description=Synthetic service with EnvironmentFile

        [Service]
        Type=forking
        EnvironmentFile=/home/bob/.config/synthetic/env
        ExecStartPre=/usr/local/bin/synthetic-precheck
        ExecStart=/usr/local/bin/synthetic-daemon --foreground
        """
    )
    plan = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-daemon.service",
                service_text=svc_txt,
                service_source_path=LIN_SVC_SRC,
            )
        ],
        target,
    )
    assert plan.adopt_entries["unit_descriptors"] == {}
    assert len(plan.not_migrated) == 1
    feats = plan.not_migrated[0]["unsupported_features"]
    assert "environment_file_requires_secretspec_migration" in feats
    assert "unsupported_service_type:forking" in feats
    assert "unsupported_service_directive:ExecStartPre" in feats


# ---------------------------------------------------------------------------
# 3. Crontab migration (simple vs complex shell pipelines / extensions)
# ---------------------------------------------------------------------------


def test_crontab_simple_and_complex_entries_never_silently_mangled() -> None:
    target = _linux_target()
    cron_text = textwrap.dedent(
        """\
        # Synthetic user crontab fixture
        TZ=UTC
        LOG_LEVEL=warn

        15 2 * * * /usr/local/bin/synthetic-compact --quiet
        0 4 * * 1-5 /usr/local/bin/synthetic-dump | /usr/bin/gzip > /home/bob/dump.gz
        30 5 * * * /usr/local/bin/step-one && /usr/local/bin/step-two; /usr/local/bin/step-three
        0 6 * * * /usr/local/bin/synthetic-tag --stamp $(/bin/date)
        0 7 * * * /usr/local/bin/synthetic-legacy `/bin/hostname`
        @reboot /usr/local/bin/synthetic-onboot --init
        0 8 * * * /bin/sh -c "/usr/local/bin/synthetic-wrapped"
        """
    )

    # Parser accurately separates the 1 portable 5-field direct command from the 6 complex lines.
    parsed = parse_crontab(cron_text, job_id_prefix="ops", target=target)
    portable = [e for e in parsed if e.unsupported_reason is None]
    assert len(portable) == 1
    assert portable[0].command_argv == ("/usr/local/bin/synthetic-compact", "--quiet")
    assert portable[0].schedule_expr == "15 2 * * *"
    assert portable[0].env_var_names == ("LOG_LEVEL", "TZ")

    # Planner routes ALL 7 crontab entries to `not_migrated` (never emitting trigger-less services
    # or retirement instructions for working cron schedules).
    plan = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="crontab",
                source_path=LIN_CRON_SRC,
                crontab_text=cron_text,
                job_id_prefix="ops",
            )
        ],
        target,
    )

    assert plan.adopt_entries["unit_descriptors"] == {}
    assert plan.adopt_entries["service_goal_entries"] == {}
    assert plan.retirement_tombstones["entries"] == {}

    assert len(plan.not_migrated) == 7
    reasons = {item["unsupported_reason"] for item in plan.not_migrated}
    assert "uncompilable_schedule_trigger" in reasons
    assert "shell_metacharacters_require_manual_conversion" in reasons
    assert "non_portable_cron_extension" in reasons
    assert "shell_wrapper_requires_manual_conversion" in reasons

    all_features = {f for item in plan.not_migrated for f in item["unsupported_features"]}
    assert "uncompilable_schedule_trigger:cron_5field" in all_features
    assert "shell_pipe" in all_features
    assert "shell_redirect" in all_features
    assert "shell_and_chain" in all_features
    assert "shell_semicolon" in all_features
    assert "shell_command_substitution" in all_features
    assert "shell_backtick_substitution" in all_features
    assert "at_macro:@reboot" in all_features
    assert "shell_wrapper:sh" in all_features


def test_comprehensive_coverage_refused_when_not_migrated_non_empty() -> None:
    target = _darwin_target(coverage="comprehensive")
    cron_text = "0 3 * * * /usr/local/bin/synthetic-a | /usr/bin/cat\n"
    with pytest.raises(TargetConfigError, match="comprehensive"):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="crontab", source_path=MAC_CRON_SRC, crontab_text=cron_text)],
            target,
        )


# ---------------------------------------------------------------------------
# 4. Security, privilege, E9, and L6 secret refusals
# ---------------------------------------------------------------------------


def test_e9_privileged_path_floor_parity_with_v11_contract() -> None:
    contract = _load_v11_contract()
    assert HOME_PRIVILEGED_RELPATHS_FOLDED == contract.HOME_PRIVILEGED_RELPATHS_FOLDED
    assert SYSTEM_VALIDATOR_STATE_PATHS_FOLDED == contract.SYSTEM_VALIDATOR_STATE_PATHS_FOLDED
    assert FORBIDDEN_HOME_USER_NAMES_FOLDED == contract.FORBIDDEN_HOME_USER_NAMES_FOLDED


@pytest.mark.parametrize(
    "privileged_rel",
    [
        ".ssh",
        ".ssh/sched",
        ".aws/schedules",
        ".config/gh/sched",
        ".claude/hooks/sched",
        ".claude/skills/sched",
        "Library/LaunchAgents",
        "library/launchagents/sub",
        ".config/systemd/user",
        ".local/bin/sched",
        ".local/state/tendcf/sched",
        ".gnupg/sched",
        ".npmrc",
        "AGENTS.md",
        "CLAUDE.md",
    ],
)
def test_e9_privileged_home_destination_refused(privileged_rel: str) -> None:
    with pytest.raises(PrivilegedDestinationError):
        _darwin_target(user_home_rel_root=privileged_rel)


def test_launchd_privileged_root_and_system_daemon_refused() -> None:
    target = _darwin_target()

    # Root UserName inside plist
    plist_root = _plist_bytes(
        {
            "Label": "com.example.synthetic.rootjob",
            "UserName": "root",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
        }
    )
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_root)],
            target,
        )

    # System LaunchDaemons source_path
    plist_ok = _plist_bytes(
        {
            "Label": "com.example.synthetic.sysdaemon",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
        }
    )
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="launchd",
                    source_path="/Library/LaunchDaemons/com.example.synthetic.sysdaemon.plist",
                    plist_bytes=plist_ok,
                )
            ],
            target,
        )

    # Reserved tendcf-install unit
    plist_reserved = _plist_bytes(
        {
            "Label": "org.tendcf.execd",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
        }
    )
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_reserved)],
            target,
        )

    # Privileged StandardOutPath targeting ~/.ssh
    plist_bad_log = _plist_bytes(
        {
            "Label": "com.example.synthetic.badlog",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
            "StandardOutPath": "/Users/alice/.ssh/authorized_keys",
        }
    )
    with pytest.raises(PrivilegedDestinationError):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_bad_log)],
            target,
        )

    # Privileged legacy_unmanaged_files tombstone targeting ~/Library/LaunchAgents
    with pytest.raises(PrivilegedDestinationError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="launchd",
                    source_path=MAC_AGENT_SRC,
                    plist_bytes=plist_ok,
                    legacy_unmanaged_files=("/Users/alice/Library/LaunchAgents/com.example.synthetic.sysdaemon.plist",),
                )
            ],
            target,
        )


def test_systemd_privileged_directives_and_system_paths_refused() -> None:
    target = _linux_target()

    # /etc/systemd/system source path
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-sys.service",
                    service_text=_sample_systemd_service(),
                    service_source_path="/etc/systemd/system/synthetic-sys.service",
                )
            ],
            target,
        )

    # User=root
    svc_root = "[Service]\nUser=root\nExecStart=/usr/local/bin/synthetic-job\n"
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-root.service",
                    service_text=svc_root,
                    service_source_path=LIN_SVC_SRC,
                )
            ],
            target,
        )

    # Privileged '+' ExecStart prefix
    svc_plus = "[Service]\nExecStart=+/usr/local/bin/synthetic-job\n"
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-plus.service",
                    service_text=svc_plus,
                    service_source_path=LIN_SVC_SRC,
                )
            ],
            target,
        )

    # System target multi-user.target
    svc_sys_target = "[Service]\nExecStart=/usr/local/bin/synthetic-job\n[Install]\nWantedBy=multi-user.target\n"
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-mt.service",
                    service_text=svc_sys_target,
                    service_source_path=LIN_SVC_SRC,
                )
            ],
            target,
        )


def test_crontab_privileged_paths_and_sudo_refused() -> None:
    target = _linux_target()

    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="crontab",
                    source_path="/etc/cron.d/synthetic-job",
                    crontab_text="0 1 * * * /usr/local/bin/synthetic-job\n",
                )
            ],
            target,
        )

    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="crontab",
                    source_path=LIN_CRON_SRC,
                    crontab_text="0 1 * * * root /usr/local/bin/synthetic-job\n",
                )
            ],
            target,
        )

    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="crontab",
                    source_path=LIN_CRON_SRC,
                    crontab_text="0 1 * * * /usr/local/bin/prep && sudo /usr/local/bin/synthetic-job\n",
                )
            ],
            target,
        )


def test_secret_shaped_env_values_refused_without_echoing_l6() -> None:
    # Construct synthetic secret sentinels dynamically so static scanners never confuse them for live creds.
    secret_sentinel_a = "SYNTHETIC_NEVER_ECHO_" + "Z9qW7mK4pL2xV8nB"
    secret_sentinel_b = "Bearer " + "SyntheticOpaqueHeader" + "9876543210AbCdEf"
    secret_sentinel_c = "postgres://synthuser:" + "SyntheticDbPass9911" + "@db.example.invalid/app"

    # 1. Launchd EnvironmentVariables with secret-named key
    plist_secret = _plist_bytes(
        {
            "Label": "com.example.synthetic.secret",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
            "EnvironmentVariables": {"SYNTHETIC_API_TOKEN": secret_sentinel_a},
        }
    )
    with pytest.raises(EmbeddedSecretError) as exc_l:
        parse_launchd_plist(plist_secret)
    assert exc_l.value.code == "embedded_secret_value"
    assert secret_sentinel_a not in str(exc_l.value)
    assert "SYNTHETIC_NEVER_ECHO" not in str(exc_l.value)
    assert "SYNTHETIC_API_TOKEN" in str(exc_l.value)

    # 2. Systemd Environment= with innocuous key name but Bearer value shape
    svc_secret = f'[Service]\nEnvironment="EXTRA_HEADER={secret_sentinel_b}"\nExecStart=/usr/local/bin/synthetic-job\n'
    with pytest.raises(EmbeddedSecretError) as exc_s:
        parse_systemd_user_units(unit_name="synthetic-sec.service", service_text=svc_secret)
    assert exc_s.value.code == "embedded_secret_value"
    assert secret_sentinel_b not in str(exc_s.value)
    assert "SyntheticOpaqueHeader" not in str(exc_s.value)

    # 3. Crontab env assignment with embedded URI password
    cron_secret = f"UPSTREAM_ENDPOINT={secret_sentinel_c}\n0 3 * * * /usr/local/bin/synthetic-job\n"
    with pytest.raises(EmbeddedSecretError) as exc_c:
        parse_crontab(cron_secret)
    assert exc_c.value.code == "embedded_secret_value"
    assert secret_sentinel_c not in str(exc_c.value)
    assert "SyntheticDbPass9911" not in str(exc_c.value)


def test_duplicate_labels_and_units_refused() -> None:
    target_mac = _darwin_target()
    p1 = _plist_bytes(
        {
            "Label": "com.example.synthetic.dup",
            "ProgramArguments": ["/usr/local/bin/synthetic-one"],
        }
    )
    p2 = _plist_bytes(
        {
            "Label": "com.example.synthetic.DUP",
            "ProgramArguments": ["/usr/local/bin/synthetic-two"],
        }
    )
    with pytest.raises(DuplicateScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=p1),
                LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=p2),
            ],
            target_mac,
        )

    target_lin = _linux_target()
    with pytest.raises(DuplicateScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-dup.service",
                    service_text=_sample_systemd_service(),
                    service_source_path=LIN_SVC_SRC,
                ),
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-dup.service",
                    service_text=_sample_systemd_service(),
                    service_source_path=LIN_SVC_SRC,
                ),
            ],
            target_lin,
        )


def test_path_traversal_darwin_alias_and_relative_exec_refused() -> None:
    with pytest.raises(UnsafePathError):
        _darwin_target(user_home_rel_root="../escape")

    target = _darwin_target()
    # Non-absolute ProgramArguments[0]
    p_rel = _plist_bytes(
        {
            "Label": "com.example.synthetic.rel",
            "ProgramArguments": ["synthetic-rel", "--run"],
        }
    )
    with pytest.raises(UnsafePathError):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=p_rel)], target
        )

    # Unresolved Darwin alias in WorkingDirectory
    p_alias = _plist_bytes(
        {
            "Label": "com.example.synthetic.alias",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
            "WorkingDirectory": "/System/Volumes/Data/Users/alice/work",
        }
    )
    with pytest.raises(UnsafePathError):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=p_alias)], target
        )


def test_malformed_xml_systemd_and_crontab_refused_cleanly() -> None:
    # Malformed XML
    with pytest.raises(MalformedScheduleError):
        parse_launchd_plist(b"<plist><dict><unclosed></plist>")

    # XML entity expansion attempt
    entity_xml = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE plist [<!ENTITY xxe "boom">]>'
        b"<plist><dict><key>Label</key><string>com.example.a</string></dict></plist>"
    )
    with pytest.raises(MalformedScheduleError):
        parse_launchd_plist(entity_xml)

    # Malformed systemd INI (directive outside section, missing '=')
    with pytest.raises(MalformedScheduleError):
        parse_systemd_unit_text("ExecStart=/usr/local/bin/a\n", label="bad.service")
    with pytest.raises(MalformedScheduleError):
        parse_systemd_unit_text("[Service]\nNotAKeyValueLine\n", label="bad.service")

    # Mismatched [Timer] Unit=
    bad_timer = "[Timer]\nOnCalendar=daily\nUnit=other.service\n"
    with pytest.raises(MalformedScheduleError):
        parse_systemd_user_units(
            unit_name="synthetic-a.timer",
            timer_text=bad_timer,
            service_text=_sample_systemd_service(),
        )

    # Malformed crontab (out-of-range minute, missing command, unclosed quote)
    with pytest.raises(MalformedScheduleError):
        parse_crontab("99 2 * * * /usr/local/bin/synthetic-job\n")
    with pytest.raises(MalformedScheduleError):
        parse_crontab("0 2 * *\n")
    with pytest.raises(MalformedScheduleError):
        parse_crontab('0 2 * * * /usr/local/bin/synthetic-job --arg "unclosed\n')


def test_platform_mismatch_refused() -> None:
    plist = _plist_bytes(
        {
            "Label": "com.example.synthetic.maconly",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
        }
    )
    with pytest.raises(TargetConfigError):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist)],
            _linux_target(),
        )

    with pytest.raises(TargetConfigError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-linonly.service",
                    service_text=_sample_systemd_service(),
                    service_source_path=LIN_SVC_SRC,
                )
            ],
            _darwin_target(),
        )


# ---------------------------------------------------------------------------
# 5. Determinism across input orderings
# ---------------------------------------------------------------------------


def test_deterministic_byte_identical_plan_across_input_orderings() -> None:
    target = _darwin_target()
    plist_migratable = _plist_bytes(
        {
            "Label": "com.example.synthetic.resident",
            "ProgramArguments": ["/usr/local/bin/synthetic-resident", "--serve"],
            "RunAtLoad": True,
            "KeepAlive": True,
            "EnvironmentVariables": {
                "Z_VAR": "secretspec:Z_VAR",
                "A_VAR": "secretspec:A_VAR",
            },
        }
    )
    plist_a = _plist_bytes(
        {
            "Label": "com.example.synthetic.alpha",
            "ProgramArguments": ["/usr/local/bin/synthetic-alpha", "--flag"],
            "StartInterval": 300,
            "EnvironmentVariables": {
                "Z_VAR": "secretspec:Z_VAR",
                "A_VAR": "secretspec:A_VAR",
            },
        }
    )
    plist_b = _plist_bytes(
        {
            "Label": "com.example.synthetic.beta",
            "ProgramArguments": ["/usr/local/bin/synthetic-beta"],
            "StartCalendarInterval": [
                {"Hour": 22, "Minute": 0},
                {"Hour": 6, "Minute": 15},
            ],
        }
    )
    cron_in = LegacyScheduleInput(
        kind="crontab",
        source_path=MAC_CRON_SRC,
        crontab_text=(
            "0 3 * * * /usr/local/bin/synthetic-gamma --run\n"
            "5 4 * * * /usr/local/bin/synthetic-delta | /usr/bin/wc -l\n"
        ),
        job_id_prefix="cron",
    )
    batch = [
        LegacyScheduleInput(
            kind="launchd",
            source_path=MAC_AGENT_SRC,
            plist_bytes=plist_migratable,
            legacy_unmanaged_files=("/Users/alice/.config/legacy-sched/resident.state",),
        ),
        LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_a),
        LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_b),
        cron_in,
    ]

    baseline_plan = plan_schedule_migration(batch, target)
    baseline_bytes = baseline_plan.canonical_json_bytes()
    assert baseline_bytes == bytes(rfc8785.dumps(baseline_plan.to_dict()))
    assert list(baseline_plan.adopt_entries["unit_descriptors"]) == ["com.example.synthetic.resident"]
    assert len(baseline_plan.not_migrated) == 4

    rng = random.Random(20261218)
    for _ in range(10):
        shuffled = list(batch)
        rng.shuffle(shuffled)
        alt_plan = plan_schedule_migration(shuffled, target)
        assert alt_plan.canonical_json_bytes() == baseline_bytes
        assert alt_plan.plan_sha256 == baseline_plan.plan_sha256
        assert dict(alt_plan.blobs) == dict(baseline_plan.blobs)

    # Also verify shuffled crontab line ordering produces identical bytes.
    cron_reversed = LegacyScheduleInput(
        kind="crontab",
        source_path=MAC_CRON_SRC,
        crontab_text=(
            "5 4 * * * /usr/local/bin/synthetic-delta | /usr/bin/wc -l\n"
            "0 3 * * * /usr/local/bin/synthetic-gamma --run\n"
        ),
        job_id_prefix="cron",
    )
    rev_plan = plan_schedule_migration(
        [
            cron_reversed,
            LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_b),
            LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_a),
            LegacyScheduleInput(
                kind="launchd",
                source_path=MAC_AGENT_SRC,
                plist_bytes=plist_migratable,
                legacy_unmanaged_files=("/Users/alice/.config/legacy-sched/resident.state",),
            ),
        ],
        target,
    )
    assert rev_plan.canonical_json_bytes() == baseline_bytes


# ---------------------------------------------------------------------------
# 6. CLI round-trip, out-dir packaging, symlink refusal, and L6 stderr tests
# ---------------------------------------------------------------------------


def test_cli_round_trip_launchd_and_out_dir(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    plist_xml = _plist_bytes(
        {
            "Label": "com.example.synthetic.cli",
            "ProgramArguments": ["/usr/local/bin/synthetic-cli", "--check"],
            "RunAtLoad": True,
            "KeepAlive": True,
            "EnvironmentVariables": {"SYNTHETIC_TOKEN": "secretspec:SYNTHETIC_CLI_TOKEN"},
        }
    ).decode("utf-8")
    manifest_file = tmp_path / "launchd-batch.json"
    manifest_file.write_text(
        json.dumps(
            {
                "jobs": [
                    {
                        "kind": "launchd",
                        "source_path": "/Users/alice/Library/LaunchAgents/com.example.synthetic.cli.plist",
                        "plist_xml": plist_xml,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    rc = main(
        [
            "plan",
            "--host-id",
            "workstation.example.invalid",
            "--platform",
            "darwin",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "alice",
            "--group",
            "staff",
            "--user-home",
            "/Users/alice",
            "--manifest",
            str(manifest_file),
            "--out-dir",
            str(out_dir),
            "--compact",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    plan_obj = json.loads(captured.out)
    assert plan_obj["target"]["host_id"] == "workstation.example.invalid"
    assert "com.example.synthetic.cli" in plan_obj["adopt_entries"]["unit_descriptors"]
    assert "service" not in plan_obj["retirement_tombstones"]["entries"]

    # Check emitted out_dir files, launchd-writers-delta.json (F6), and blob SHA-256 parity.
    assert (out_dir / "migration-plan.json").is_file()
    assert (out_dir / "launchd-writers-delta.json").is_file()
    assert (out_dir / "services-site-model.json").is_file()
    assert (out_dir / "user-scope-site-model.json").is_file()
    assert (out_dir / "retirement-tombstones.json").is_file()
    desc_meta = plan_obj["adopt_entries"]["unit_descriptors"]["com.example.synthetic.cli"]
    blob_file = out_dir / desc_meta["blob_target"]
    assert blob_file.is_file()
    assert f"sha256:{hashlib.sha256(blob_file.read_bytes()).hexdigest()}" == desc_meta["sha256"]


def test_cli_systemd_pair_and_manifest_round_trip(tmp_path: Path) -> None:
    cli_env = {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT / "compiler"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    manifest_file = tmp_path / "batch.json"
    manifest_file.write_text(
        json.dumps(
            {
                "jobs": [
                    {
                        "kind": "systemd",
                        "unit_name": "synthetic-cleanup.timer",
                        "timer_source_path": "/home/bob/.config/systemd/user/synthetic-cleanup.timer",
                        "service_source_path": "/home/bob/.config/systemd/user/synthetic-cleanup.service",
                        "timer_text": _sample_systemd_timer(),
                        "service_text": _sample_systemd_service(service_type="oneshot"),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    proc_m = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "tendcf.sched_migrate",
            "plan",
            "--host-id",
            "server.example.invalid",
            "--platform",
            "linux",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "bob",
            "--group",
            "users",
            "--user-home",
            "/home/bob",
            "--manifest",
            str(manifest_file),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=cli_env,
    )
    assert proc_m.returncode == 0, proc_m.stderr
    doc_m = json.loads(proc_m.stdout)
    assert doc_m["adopt_entries"]["service_goal_entries"] == {}
    assert doc_m["retirement_tombstones"]["entries"] == {}
    assert len(doc_m["not_migrated"]) == 1
    assert doc_m["not_migrated"][0]["job_id"] == "synthetic-cleanup.timer"

    # F3: Service-only systemd manifest also routes to not_migrated until user-scope systemd channel exists.
    svc_manifest = tmp_path / "svc-only.json"
    svc_manifest.write_text(
        json.dumps(
            {
                "jobs": [
                    {
                        "kind": "systemd",
                        "unit_name": "synthetic-cleanup.service",
                        "service_source_path": "/home/bob/.config/systemd/user/synthetic-cleanup.service",
                        "service_text": _sample_systemd_service(service_type="simple"),
                        "legacy_unmanaged_files": ["/home/bob/.config/legacy-sched/old.state"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    proc_svc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "tendcf.sched_migrate",
            "plan",
            "--host-id",
            "server.example.invalid",
            "--platform",
            "linux",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "bob",
            "--group",
            "users",
            "--user-home",
            "/home/bob",
            "--manifest",
            str(svc_manifest),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=cli_env,
    )
    assert proc_svc.returncode == 0, proc_svc.stderr
    doc_svc = json.loads(proc_svc.stdout)
    assert doc_svc["adopt_entries"]["service_goal_entries"] == {}
    assert doc_svc["retirement_tombstones"]["entries"] == {}
    assert len(doc_svc["not_migrated"]) == 1
    assert doc_svc["not_migrated"][0]["unsupported_reason"] == "systemd_user_scope_channel_unavailable"

    # F2: Direct CLI --systemd-pair outside user home (/etc/systemd/system/...) MUST fail closed before open!
    proc_priv = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "tendcf.sched_migrate",
            "plan",
            "--host-id",
            "server.example.invalid",
            "--platform",
            "linux",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "bob",
            "--group",
            "users",
            "--user-home",
            "/home/bob",
            "--systemd-pair",
            "/etc/systemd/system/root.timer:/etc/systemd/system/root.service",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=cli_env,
    )
    assert proc_priv.returncode == 2
    assert "privileged_schedule_refused" in proc_priv.stderr


def test_cli_refuses_symlinks_and_never_echoes_secret_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real_manifest = tmp_path / "real.json"
    real_manifest.write_text(
        json.dumps(
            {
                "jobs": [
                    {
                        "kind": "launchd",
                        "source_path": MAC_AGENT_SRC,
                        "plist_xml": _plist_bytes(
                            {
                                "Label": "com.example.synthetic.sym",
                                "ProgramArguments": ["/usr/local/bin/synthetic-sym"],
                            }
                        ).decode("utf-8"),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    sym_manifest = tmp_path / "link.json"
    sym_manifest.symlink_to(real_manifest)

    rc_sym = main(
        [
            "plan",
            "--host-id",
            "workstation.example.invalid",
            "--platform",
            "darwin",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "alice",
            "--group",
            "staff",
            "--user-home",
            "/Users/alice",
            "--manifest",
            str(sym_manifest),
        ]
    )
    out_sym = capsys.readouterr()
    assert rc_sym == 2
    assert "unsafe_path" in out_sym.err

    # Secret refusal via CLI must never echo secret value to stdout or stderr.
    cli_secret = "CLI_SENTINEL_SECRET_" + "QwErTy987654321"
    secret_manifest = tmp_path / "secret.json"
    secret_manifest.write_text(
        json.dumps(
            {
                "jobs": [
                    {
                        "kind": "launchd",
                        "source_path": MAC_AGENT_SRC,
                        "plist_xml": _plist_bytes(
                            {
                                "Label": "com.example.synthetic.clisec",
                                "ProgramArguments": ["/usr/local/bin/synthetic-clisec"],
                                "EnvironmentVariables": {"SYNTHETIC_CLIENT_SECRET": cli_secret},
                            }
                        ).decode("utf-8"),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    rc_sec = main(
        [
            "plan",
            "--host-id",
            "workstation.example.invalid",
            "--platform",
            "darwin",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "alice",
            "--group",
            "staff",
            "--user-home",
            "/Users/alice",
            "--manifest",
            str(secret_manifest),
        ]
    )
    out_sec = capsys.readouterr()
    assert rc_sec == 2
    assert "embedded_secret_value" in out_sec.err
    assert cli_secret not in out_sec.err
    assert cli_secret not in out_sec.out
    assert "CLI_SENTINEL_SECRET" not in out_sec.err


def test_launchd_single_dict_calendar_and_bool_int_trap_refused() -> None:
    target = _darwin_target()
    plist_single = _plist_bytes(
        {
            "Label": "com.example.synthetic.daily",
            "ProgramArguments": ["/usr/local/bin/synthetic-daily"],
            "StartCalendarInterval": {"Hour": 5, "Minute": 0},
        }
    )
    parsed = parse_launchd_plist(plist_single, source_path=MAC_AGENT_SRC, target=target)
    assert parsed.start_calendar_intervals == ({"Hour": 5, "Minute": 0},)

    plan = plan_schedule_migration(
        [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_single)], target
    )
    assert plan.adopt_entries["unit_descriptors"] == {}
    assert plan.retirement_tombstones["entries"] == {}
    assert len(plan.not_migrated) == 1
    assert plan.not_migrated[0]["job_id"] == "com.example.synthetic.daily"
    assert plan.not_migrated[0]["unsupported_reason"] == "uncompilable_schedule_trigger"
    assert plan.not_migrated[0]["unsupported_features"] == [
        "uncompilable_schedule_trigger:StartCalendarInterval"
    ]

    # Python bool is a subclass of int; StartInterval=True and Hour=True must fail closed.
    plist_bool_interval = _plist_bytes(
        {
            "Label": "com.example.synthetic.boolint",
            "ProgramArguments": ["/usr/local/bin/synthetic-daily"],
            "StartInterval": True,
        }
    )
    with pytest.raises(MalformedScheduleError):
        parse_launchd_plist(plist_bool_interval)

    plist_bad_hour = _plist_bytes(
        {
            "Label": "com.example.synthetic.badhour",
            "ProgramArguments": ["/usr/local/bin/synthetic-daily"],
            "StartCalendarInterval": {"Hour": 25},
        }
    )
    with pytest.raises(MalformedScheduleError):
        parse_launchd_plist(plist_bad_hour)


def test_systemd_multi_on_calendar_sorted_and_service_only() -> None:
    target = _linux_target()
    timer_a = textwrap.dedent(
        """\
        [Timer]
        OnCalendar=*-*-* 18:00:00
        OnCalendar=*-*-* 06:00:00
        """
    )
    timer_b = textwrap.dedent(
        """\
        [Timer]
        OnCalendar=*-*-* 06:00:00
        OnCalendar=*-*-* 18:00:00
        """
    )
    parsed_a = parse_systemd_user_units(
        unit_name="synthetic-multi.timer",
        timer_text=timer_a,
        service_text=_sample_systemd_service(service_type="oneshot"),
        target=target,
    )
    parsed_b = parse_systemd_user_units(
        unit_name="synthetic-multi.timer",
        timer_text=timer_b,
        service_text=_sample_systemd_service(service_type="oneshot"),
        target=target,
    )
    assert parsed_a.on_calendar == ("*-*-* 06:00:00", "*-*-* 18:00:00")
    assert parsed_b.on_calendar == ("*-*-* 06:00:00", "*-*-* 18:00:00")

    plan_a = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-multi.timer",
                timer_text=timer_a,
                service_text=_sample_systemd_service(service_type="oneshot"),
                timer_source_path=LIN_TIMER_SRC,
                service_source_path=LIN_SVC_SRC,
            )
        ],
        target,
    )
    plan_b = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-multi.timer",
                timer_text=timer_b,
                service_text=_sample_systemd_service(service_type="oneshot"),
                timer_source_path=LIN_TIMER_SRC,
                service_source_path=LIN_SVC_SRC,
            )
        ],
        target,
    )
    assert plan_a.canonical_json_bytes() == plan_b.canonical_json_bytes()
    assert plan_a.adopt_entries["unit_descriptors"] == {}
    assert plan_a.retirement_tombstones["entries"] == {}
    assert len(plan_a.not_migrated) == 1
    assert set(plan_a.not_migrated[0]["unsupported_features"]) == {
        "systemd_user_scope_channel_unavailable",
        "uncompilable_schedule_trigger:OnCalendar",
        "uncompilable_schedule_trigger:systemd_timer",
        "unsupported_service_type:oneshot",
    }

    # F3: Service-only user unit routes to not_migrated (zero tombstones).
    plan_svc = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-worker.service",
                service_text=_sample_systemd_service(service_type="simple"),
                service_source_path=LIN_SVC_SRC,
            )
        ],
        target,
    )
    assert plan_svc.adopt_entries["service_goal_entries"] == {}
    assert plan_svc.retirement_tombstones["entries"] == {}
    assert plan_svc.not_migrated[0]["unsupported_reason"] == "systemd_user_scope_channel_unavailable"


def test_crontab_non_portable_extensions_and_root_spool_refusal() -> None:
    target = _darwin_target()
    cron_ext = textwrap.dedent(
        """\
        0 0 L * * /usr/local/bin/synthetic-month-end
        0 9 * * MON /usr/local/bin/synthetic-monday
        0 10 * * * /usr/local/bin/synthetic-stdin %payload
        """
    )
    plan = plan_schedule_migration(
        [LegacyScheduleInput(kind="crontab", source_path=MAC_CRON_SRC, crontab_text=cron_ext)], target
    )
    assert plan.adopt_entries["unit_descriptors"] == {}
    assert len(plan.not_migrated) == 3
    all_feats = {f for item in plan.not_migrated for f in item["unsupported_features"]}
    assert "non_portable_cron_field:day_of_month" in all_feats
    assert "non_portable_cron_field:day_of_week" in all_feats
    assert "cron_percent_stdin" in all_feats

    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="crontab",
                    source_path="/var/spool/cron/crontabs/root",
                    crontab_text="0 1 * * * /usr/local/bin/synthetic-job\n",
                )
            ],
            _linux_target(),
        )


def test_cli_crontab_round_trip_and_symlink_out_dir_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cron_manifest = tmp_path / "cron-batch.json"
    cron_manifest.write_text(
        json.dumps(
            {
                "jobs": [
                    {
                        "kind": "crontab",
                        "source_path": MAC_CRON_SRC,
                        "crontab_text": "0 2 * * * /usr/local/bin/synthetic-nightly --ok\n",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    rc = main(
        [
            "plan",
            "--host-id",
            "workstation.example.invalid",
            "--platform",
            "darwin",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "alice",
            "--group",
            "staff",
            "--user-home",
            "/Users/alice",
            "--manifest",
            str(cron_manifest),
        ]
    )
    out = capsys.readouterr()
    assert rc == 0, out.err
    doc = json.loads(out.out)
    assert doc["adopt_entries"]["unit_descriptors"] == {}
    assert doc["retirement_tombstones"]["entries"] == {}
    assert len(doc["not_migrated"]) == 1
    assert doc["not_migrated"][0]["unsupported_reason"] == "uncompilable_schedule_trigger"

    # Symlink --out-dir must be refused fail-closed.
    real_out = tmp_path / "real_out"
    real_out.mkdir()
    sym_out = tmp_path / "sym_out"
    sym_out.symlink_to(real_out)

    rc_out = main(
        [
            "plan",
            "--host-id",
            "workstation.example.invalid",
            "--platform",
            "darwin",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "alice",
            "--group",
            "staff",
            "--user-home",
            "/Users/alice",
            "--manifest",
            str(cron_manifest),
            "--out-dir",
            str(sym_out),
        ]
    )
    err_out = capsys.readouterr()
    assert rc_out == 2
    assert "ERROR" in err_out.err


# ---------------------------------------------------------------------------
# 7. P1 regression tests: trigger fidelity, tombstone identity exclusion,
#    and migration-gated legacy file retirement
# ---------------------------------------------------------------------------


def test_p1_periodic_schedule_triggers_never_silently_dropped() -> None:
    mac_target = _darwin_target()

    plist_interval_only = _plist_bytes(
        {
            "Label": "com.example.synthetic.intervalonly",
            "ProgramArguments": ["/usr/local/bin/synthetic-poll"],
            "StartInterval": 900,
        }
    )
    plist_interval_and_run = _plist_bytes(
        {
            "Label": "com.example.synthetic.intervalrun",
            "ProgramArguments": ["/usr/local/bin/synthetic-poll", "--boot"],
            "StartInterval": 900,
            "RunAtLoad": True,
        }
    )
    plist_both = _plist_bytes(
        {
            "Label": "com.example.synthetic.both",
            "ProgramArguments": ["/usr/local/bin/synthetic-poll", "--watch"],
            "StartInterval": 60,
            "WatchPaths": ["/Users/alice/.local/state/watch-dir"],
        }
    )
    plist_calendar = _plist_bytes(
        {
            "Label": "com.example.synthetic.cal",
            "ProgramArguments": ["/usr/local/bin/synthetic-cal"],
            "StartCalendarInterval": [{"Hour": 4, "Minute": 30}],
        }
    )

    plan_mac = plan_schedule_migration(
        [
            LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_interval_only),
            LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_interval_and_run),
            LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_both),
            LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_calendar),
        ],
        mac_target,
    )
    assert plan_mac.adopt_entries["service_goal_entries"] == {}
    assert plan_mac.adopt_entries["unit_descriptors"] == {}
    assert plan_mac.retirement_tombstones["entries"] == {}
    by_id = {item["job_id"]: item for item in plan_mac.not_migrated}
    assert set(by_id) == {
        "com.example.synthetic.intervalonly",
        "com.example.synthetic.intervalrun",
        "com.example.synthetic.both",
        "com.example.synthetic.cal",
    }
    assert by_id["com.example.synthetic.intervalonly"]["unsupported_reason"] == "uncompilable_schedule_trigger"
    assert by_id["com.example.synthetic.intervalonly"]["unsupported_features"] == [
        "uncompilable_schedule_trigger:StartInterval"
    ]
    assert by_id["com.example.synthetic.intervalrun"]["unsupported_reason"] == "uncompilable_schedule_trigger"
    assert by_id["com.example.synthetic.both"]["unsupported_reason"] == "unsupported_launchd_features"
    assert by_id["com.example.synthetic.both"]["unsupported_features"] == [
        "uncompilable_schedule_trigger:StartInterval",
        "unsupported_plist_key:WatchPaths",
    ]
    assert by_id["com.example.synthetic.cal"]["unsupported_features"] == [
        "uncompilable_schedule_trigger:StartCalendarInterval"
    ]

    with pytest.raises(TargetConfigError, match="comprehensive"):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_interval_only)],
            _darwin_target(coverage="comprehensive"),
        )

    for tgt, csrc in ((_darwin_target(), MAC_CRON_SRC), (_linux_target(), LIN_CRON_SRC)):
        plan_cron = plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="crontab",
                    source_path=csrc,
                    crontab_text="*/15 * * * * /usr/local/bin/synthetic-heartbeat --ping\n",
                )
            ],
            tgt,
        )
        assert plan_cron.adopt_entries["service_goal_entries"] == {}
        assert len(plan_cron.not_migrated) == 1
        assert plan_cron.not_migrated[0]["unsupported_reason"] == "uncompilable_schedule_trigger"
        assert plan_cron.not_migrated[0]["unsupported_features"] == [
            "uncompilable_schedule_trigger:cron_5field"
        ]

    timer_interval_only = "[Timer]\nOnUnitActiveSec=15m\n"
    plan_lin = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-poll.timer",
                timer_text=timer_interval_only,
                service_text=_sample_systemd_service(service_type="oneshot"),
                timer_source_path=LIN_TIMER_SRC,
                service_source_path=LIN_SVC_SRC,
            )
        ],
        _linux_target(),
    )
    assert plan_lin.adopt_entries["service_goal_entries"] == {}
    assert plan_lin.retirement_tombstones["entries"] == {}
    assert len(plan_lin.not_migrated) == 1
    assert set(plan_lin.not_migrated[0]["unsupported_features"]) == {
        "systemd_user_scope_channel_unavailable",
        "uncompilable_schedule_trigger:OnUnitActiveSec",
        "uncompilable_schedule_trigger:systemd_timer",
        "unsupported_service_type:oneshot",
    }


def test_p1_adopted_service_identities_excluded_from_retirement_tombstones() -> None:
    mac_target = _darwin_target()
    plist_resident = _plist_bytes(
        {
            "Label": "com.example.synthetic.daemon",
            "ProgramArguments": ["/usr/local/bin/synthetic-daemon"],
            "RunAtLoad": True,
            "KeepAlive": True,
        }
    )
    plan_mac_no_files = plan_schedule_migration(
        [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_resident)],
        mac_target,
    )
    assert "com.example.synthetic.daemon" in plan_mac_no_files.adopt_entries["service_goal_entries"]
    assert plan_mac_no_files.retirement_tombstones["entries"] == {}
    assert plan_mac_no_files.legacy_handback_checklist[4]["targets"] == []

    plan_mac_with_file = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="launchd",
                source_path=MAC_AGENT_SRC,
                plist_bytes=plist_resident,
                legacy_unmanaged_files=("/Users/alice/.config/legacy-sched/daemon.state",),
            )
        ],
        mac_target,
    )
    assert "com.example.synthetic.daemon" in plan_mac_with_file.adopt_entries["service_goal_entries"]
    assert "service" not in plan_mac_with_file.retirement_tombstones["entries"]
    assert plan_mac_with_file.retirement_tombstones["entries"]["file"] == {
        "/Users/alice/.config/legacy-sched/daemon.state": {"state": "absent"}
    }
    assert "com.example.synthetic.daemon" not in plan_mac_with_file.legacy_handback_checklist[4]["targets"]

    descriptor_dest = f"{mac_target.dest_root_abs}/com.example.synthetic.daemon.schedule.json"
    with pytest.raises(DuplicateScheduleError, match="collides"):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="launchd",
                    source_path=MAC_AGENT_SRC,
                    plist_bytes=plist_resident,
                    legacy_unmanaged_files=(descriptor_dest,),
                )
            ],
            mac_target,
        )


def test_p1_legacy_file_retirement_gated_on_successful_migration() -> None:
    mac_target = _darwin_target()
    plist_ok = _plist_bytes(
        {
            "Label": "com.example.synthetic.good",
            "ProgramArguments": ["/usr/local/bin/synthetic-good"],
            "RunAtLoad": True,
        }
    )
    plist_unsupported = _plist_bytes(
        {
            "Label": "com.example.synthetic.badwatch",
            "ProgramArguments": ["/usr/local/bin/synthetic-badwatch"],
            "WatchPaths": ["/Users/alice/.local/state/watch-dir"],
        }
    )
    plist_periodic = _plist_bytes(
        {
            "Label": "com.example.synthetic.periodic",
            "ProgramArguments": ["/usr/local/bin/synthetic-periodic"],
            "StartInterval": 300,
        }
    )

    plan_unmigrated_mac = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="launchd",
                source_path=MAC_AGENT_SRC,
                plist_bytes=plist_unsupported,
                legacy_unmanaged_files=("/Users/alice/.config/legacy-sched/badwatch.state",),
            ),
            LegacyScheduleInput(
                kind="launchd",
                source_path=MAC_AGENT_SRC,
                plist_bytes=plist_periodic,
                legacy_unmanaged_files=("/Users/alice/.config/legacy-sched/periodic.state",),
            ),
            LegacyScheduleInput(
                kind="crontab",
                source_path=MAC_CRON_SRC,
                crontab_text="0 3 * * * /usr/local/bin/synthetic-cron\n",
                legacy_unmanaged_files=("/Users/alice/.config/legacy-sched/user.crontab",),
            ),
        ],
        mac_target,
    )
    assert plan_unmigrated_mac.adopt_entries["service_goal_entries"] == {}
    assert plan_unmigrated_mac.retirement_tombstones["entries"] == {}
    assert plan_unmigrated_mac.legacy_handback_checklist[4]["targets"] == []

    in_good = LegacyScheduleInput(
        kind="launchd",
        source_path=MAC_AGENT_SRC,
        plist_bytes=plist_ok,
        legacy_unmanaged_files=(
            "/Users/alice/.config/legacy-sched/good-only.state",
            "/Users/alice/.config/legacy-sched/shared.conf",
        ),
    )
    in_bad = LegacyScheduleInput(
        kind="launchd",
        source_path=MAC_AGENT_SRC,
        plist_bytes=plist_unsupported,
        legacy_unmanaged_files=(
            "/Users/alice/.config/legacy-sched/bad-only.state",
            "/Users/alice/.config/legacy-sched/shared.conf",
        ),
    )
    plan_mix_a = plan_schedule_migration([in_good, in_bad], mac_target)
    plan_mix_b = plan_schedule_migration([in_bad, in_good], mac_target)
    assert plan_mix_a.canonical_json_bytes() == plan_mix_b.canonical_json_bytes()
    assert list(plan_mix_a.adopt_entries["service_goal_entries"]) == ["com.example.synthetic.good"]
    assert plan_mix_a.retirement_tombstones["entries"] == {
        "file": {"/Users/alice/.config/legacy-sched/good-only.state": {"state": "absent"}}
    }
    assert plan_mix_a.legacy_handback_checklist[4]["targets"] == [
        "/Users/alice/.config/legacy-sched/good-only.state"
    ]

    # E9 privileged destination validation STILL fails closed even on unmigrated inputs.
    with pytest.raises(PrivilegedDestinationError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="launchd",
                    source_path=MAC_AGENT_SRC,
                    plist_bytes=plist_unsupported,
                    legacy_unmanaged_files=("/Users/alice/.ssh/config",),
                )
            ],
            mac_target,
        )


# ---------------------------------------------------------------------------
# 8. Seat 1 R1 Hardening Regressions (F1-F8)
# ---------------------------------------------------------------------------


def test_r1_f1_literal_env_values_routed_to_not_migrated_never_rewritten_as_secretspec() -> None:
    target = _darwin_target()
    plist = _plist_bytes(
        {
            "Label": "com.example.synthetic.litenv",
            "ProgramArguments": ["/usr/local/bin/synthetic-litenv"],
            "RunAtLoad": True,
            "EnvironmentVariables": {
                "LANG": "en_US.UTF-8",
                "PATH": "/opt/homebrew/bin:/usr/bin",
            },
        }
    )
    plan = plan_schedule_migration(
        [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist)], target
    )
    assert plan.adopt_entries["service_goal_entries"] == {}
    assert len(plan.not_migrated) == 1
    feats = set(plan.not_migrated[0]["unsupported_features"])
    assert "literal_env_value_requires_manual_conversion:LANG" in feats
    assert "literal_env_value_requires_manual_conversion:PATH" in feats


def test_r1_f2_missing_source_path_and_cli_privileged_paths_refused(
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = _darwin_target()
    plist = _plist_bytes(
        {
            "Label": "com.example.synthetic.nosrc",
            "ProgramArguments": ["/usr/local/bin/synthetic-nosrc"],
            "RunAtLoad": True,
        }
    )
    with pytest.raises(MalformedScheduleError):
        plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=plist)], target)

    # CLI --launchd-plist pointing at /Library/LaunchDaemons/ MUST fail closed as privileged_schedule_refused.
    rc = main(
        [
            "plan",
            "--host-id",
            "workstation.example.invalid",
            "--platform",
            "darwin",
            "--domain",
            "sched-ops",
            "--user-home-rel-root",
            ".config/tendcf-schedules",
            "--owner",
            "alice",
            "--group",
            "staff",
            "--user-home",
            "/Users/alice",
            "--launchd-plist",
            "/Library/LaunchDaemons/com.example.root.plist",
        ]
    )
    err = capsys.readouterr().err
    assert rc == 2
    assert "privileged_schedule_refused" in err


def test_r1_f3_f4_systemd_oneshot_static_and_launchd_log_and_default_session() -> None:
    # F3: Static oneshot + Restart=always with no [Install] -> not_migrated with all 3 explicit flags.
    lin = _linux_target()
    svc_oneshot = "[Service]\nType=oneshot\nExecStart=/usr/local/bin/tool --run\nRestart=always\n"
    plan_lin = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-oneshot.service",
                service_text=svc_oneshot,
                service_source_path=LIN_SVC_SRC,
            )
        ],
        lin,
    )
    assert plan_lin.adopt_entries["service_goal_entries"] == {}
    feats_lin = set(plan_lin.not_migrated[0]["unsupported_features"])
    assert "systemd_user_scope_channel_unavailable" in feats_lin
    assert "unsupported_service_type:oneshot" in feats_lin
    assert "missing_install_wanted_by" in feats_lin

    # F4a: StandardOutPath routes to not_migrated (unsupported_launchd_log_redirection).
    mac = _darwin_target()
    plist_log = _plist_bytes(
        {
            "Label": "com.example.synthetic.logged",
            "ProgramArguments": ["/usr/local/bin/synthetic-logged"],
            "RunAtLoad": True,
            "StandardOutPath": "/Users/alice/Library/Logs/synthetic.out.log",
        }
    )
    plan_log = plan_schedule_migration(
        [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_log)], mac
    )
    assert plan_log.adopt_entries["service_goal_entries"] == {}
    assert "unsupported_launchd_log_redirection" in plan_log.not_migrated[0]["unsupported_features"]

    # F4b: Missing LimitLoadToSessionType defaults to user-gui (Apple LaunchAgent Aqua default).
    plist_default_session = _plist_bytes(
        {
            "Label": "com.example.synthetic.defgui",
            "ProgramArguments": ["/usr/local/bin/synthetic-defgui"],
            "RunAtLoad": True,
        }
    )
    plan_gui = plan_schedule_migration(
        [LegacyScheduleInput(kind="launchd", source_path=MAC_AGENT_SRC, plist_bytes=plist_default_session)],
        mac,
    )
    assert (
        plan_gui.adopt_entries["service_goal_entries"]["com.example.synthetic.defgui"]["unit"]["launchd"][
            "domain"
        ]
        == "user-gui"
    )


def test_r1_f5_f7_f8_flag_pair_secrets_dup_plist_keys_and_manifest_hardening(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # F5: Separate flag-value and `=` secret arguments (including hyphenated flags tested individually)
    # in launchd and crontab are refused without echoing values.
    pw_val = "plain" + "SecretPass99"
    key_val = "abcd1234" + "efgh5678"
    for flag_args in (
        ["--password", pw_val],
        ["--api-key", key_val],
        [f"--api-key={key_val}"],
        ["--access-key", key_val],
        ["--private-key", key_val],
    ):
        plist_flag_secret = _plist_bytes(
            {
                "Label": "com.example.synthetic.flagsec",
                "ProgramArguments": ["/usr/local/bin/tool", *flag_args],
                "RunAtLoad": True,
            }
        )
        with pytest.raises(EmbeddedSecretError) as exc_l:
            parse_launchd_plist(plist_flag_secret, source_path=MAC_AGENT_SRC, target=_darwin_target())
        assert pw_val not in str(exc_l.value)
        assert key_val not in str(exc_l.value)

    for cron_args in (
        f"--password {pw_val}",
        f"--api-key {key_val}",
        f"--api-key={key_val}",
        f"--access-key {key_val}",
        f"--private-key {key_val}",
    ):
        with pytest.raises(EmbeddedSecretError) as exc_c:
            parse_crontab(
                f"0 3 * * * /usr/local/bin/tool {cron_args}\n",
                source_path=MAC_CRON_SRC,
                target=_darwin_target(),
            )
        assert pw_val not in str(exc_c.value)
        assert key_val not in str(exc_c.value)

    # F7: Duplicate XML <key> in launchd plist refused with DuplicateScheduleError.
    dup_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b"<plist version=\"1.0\"><dict>"
        b"<key>Label</key><string>com.example.synthetic.first</string>"
        b"<key>Label</key><string>com.example.synthetic.second</string>"
        b"<key>ProgramArguments</key><array><string>/usr/local/bin/tool</string></array>"
        b"</dict></plist>\n"
    )
    with pytest.raises(DuplicateScheduleError):
        parse_launchd_plist(dup_xml, source_path=MAC_AGENT_SRC, target=_darwin_target())

    # F8: Manifest with int job_id_prefix, NaN, and 100k nested `[` exit 2 cleanly with zero traceback.
    for name, body in (
        ("int-prefix.json", json.dumps({"jobs": [{"kind": "crontab", "source_path": MAC_CRON_SRC, "crontab_text": "0 1 * * * /usr/bin/true\n", "job_id_prefix": 5}]})),
        ("nan.json", '{"jobs":[{"kind":"crontab","extra":NaN}]}'),
        ("deep.json", "[" * 5000 + "]" * 5000),
    ):
        mf = tmp_path / name
        mf.write_text(body, encoding="utf-8")
        rc = main(
            [
                "plan",
                "--host-id",
                "workstation.example.invalid",
                "--platform",
                "darwin",
                "--domain",
                "sched-ops",
                "--user-home-rel-root",
                ".config/tendcf-schedules",
                "--owner",
                "alice",
                "--group",
                "staff",
                "--user-home",
                "/Users/alice",
                "--manifest",
                str(mf),
            ]
        )
        err = capsys.readouterr().err
        assert rc == 2
        assert "Traceback" not in err
        assert "malformed_schedule" in err
