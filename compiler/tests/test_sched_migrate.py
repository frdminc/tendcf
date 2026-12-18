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


def _sample_systemd_service() -> str:
    return textwrap.dedent(
        """\
        [Unit]
        Description=Synthetic nightly cleanup service

        [Service]
        Type=oneshot
        WorkingDirectory=/home/bob/.local/state/synthetic-cleanup
        Environment=LOG_LEVEL=info "SYNTHETIC_API_KEY=secretspec:SYNTHETIC_API_KEY"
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
    plist = _plist_bytes(
        {
            "Label": "com.example.synthetic.backup",
            "ProgramArguments": ["/usr/local/bin/synthetic-backup", "--mode", "incremental"],
            "StartInterval": 900,
            "StartCalendarInterval": [
                {"Hour": 4, "Minute": 30},
                {"Weekday": 0, "Hour": 2, "Minute": 0},
            ],
            "WorkingDirectory": "/Users/alice/.local/state/synthetic-backup",
            "EnvironmentVariables": {
                "LOG_LEVEL": "info",
                "TZ": "UTC",
                "SYNTHETIC_WEBHOOK_TOKEN": "secretspec:SYNTHETIC_BACKUP_WEBHOOK",
            },
            "StandardOutPath": "/Users/alice/Library/Logs/synthetic-backup.out.log",
            "StandardErrorPath": "/Users/alice/Library/Logs/synthetic-backup.err.log",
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

    # Verify name-only env handling: zero literal values like "info" or "UTC" leaked into service env or descriptors.
    desc_entry = plan.adopt_entries["unit_descriptors"]["com.example.synthetic.backup"]
    desc = desc_entry["descriptor"]
    assert desc["unit_id"] == "com.example.synthetic.backup"
    assert desc["command"] == ["/usr/local/bin/synthetic-backup", "--mode", "incremental"]
    assert desc["launchd_domain"] == "user-gui"
    assert desc["run_at_load"] is True
    assert desc["keep_alive"] is False
    assert desc["schedule"]["start_interval_seconds"] == 900
    assert len(desc["schedule"]["start_calendar_intervals"]) == 2
    assert desc["env_var_names"] == ["LOG_LEVEL", "SYNTHETIC_WEBHOOK_TOKEN", "TZ"]
    assert desc["standard_out_path"] == "/Users/alice/Library/Logs/synthetic-backup.out.log"
    assert desc["standard_error_path"] == "/Users/alice/Library/Logs/synthetic-backup.err.log"

    # Blob digest matches exact canonical RFC 8785 bytes.
    blob_key = desc_entry["blob_target"]
    blob_bytes = plan.blobs[blob_key]
    assert f"sha256:{hashlib.sha256(blob_bytes).hexdigest()}" == desc_entry["sha256"]
    assert len(blob_bytes) == desc_entry["size_bytes"]
    assert b"UTC" not in blob_bytes
    assert b"info" not in blob_bytes

    # Service env carries only secretspec key names, never raw values.
    svc_goal = plan.adopt_entries["service_goal_entries"]["com.example.synthetic.backup"]
    assert svc_goal["env"] == {
        "LOG_LEVEL": "LOG_LEVEL",
        "SYNTHETIC_WEBHOOK_TOKEN": "SYNTHETIC_BACKUP_WEBHOOK",
        "TZ": "TZ",
    }
    assert svc_goal["unit"] == {
        "launchd": {"domain": "user-gui", "run_at_load": True, "keep_alive": False}
    }

    # Validate emitted Site Models and Goal File domains against real tendcf JSON Schemas.
    schemas = Schemas(SCHEMA_DIR)
    assert schemas.errors("services.schema.json", plan.adopt_entries["services_site_model"]) == []
    assert schemas.errors("user-scope.schema.json", plan.adopt_entries["user_scope_site_model"]) == []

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
    assert plan.retirement_tombstones["entries"]["service"] == {
        "com.example.synthetic.backup": {"state": "absent"}
    }
    assert plan.retirement_tombstones["entries"]["file"] == {
        "/Users/alice/.config/legacy-sched/backup.state": {"state": "absent"}
    }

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
            "supervision": {
                "coverage": "not-yet-migrated",
                "entries": {
                    "service": plan.retirement_tombstones["entries"]["service"],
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

    plan = plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=plist)], target)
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
# 2. Systemd user timer + service migration
# ---------------------------------------------------------------------------


def test_systemd_user_timer_and_service_migration() -> None:
    target = _linux_target()
    plan = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-cleanup.timer",
                timer_text=_sample_systemd_timer(),
                service_text=_sample_systemd_service(),
                timer_source_path="/home/bob/.config/systemd/user/synthetic-cleanup.timer",
                service_source_path="/home/bob/.config/systemd/user/synthetic-cleanup.service",
            )
        ],
        target,
    )

    assert plan.not_migrated == ()
    assert plan.adopt_entries["user_scope_v11_linux_gated"] is True

    desc_entry = plan.adopt_entries["unit_descriptors"]["synthetic-cleanup.service"]
    desc = desc_entry["descriptor"]
    assert desc["timer_unit"] == "synthetic-cleanup.timer"
    assert desc["service_unit"] == "synthetic-cleanup.service"
    assert desc["description"] == "Synthetic nightly cleanup service"
    assert desc["command"] == ["/usr/local/bin/synthetic-cleanup", "--prune", "--days", "14"]
    assert desc["schedule"] == {
        "on_calendar": ["*-*-* 03:15:00"],
        "on_unit_active_sec": "6h",
        "persistent": True,
    }
    assert desc["env_var_names"] == ["LOG_LEVEL", "SYNTHETIC_API_KEY"]

    svc_goal = plan.adopt_entries["service_goal_entries"]["synthetic-cleanup.service"]
    assert svc_goal["unit"] == {
        "systemd": {"enabled": True, "restart": "on-failure", "wanted_by": "timers.target"}
    }
    assert svc_goal["env"] == {
        "LOG_LEVEL": "LOG_LEVEL",
        "SYNTHETIC_API_KEY": "SYNTHETIC_API_KEY",
    }

    # Both timer and service units get canonical state: "absent" tombstones.
    assert plan.retirement_tombstones["entries"]["service"] == {
        "synthetic-cleanup.service": {"state": "absent"},
        "synthetic-cleanup.timer": {"state": "absent"},
    }

    # Validate emitted Site Models and Linux systemd Goal File against real schemas.
    schemas = Schemas(SCHEMA_DIR)
    assert schemas.errors("services.schema.json", plan.adopt_entries["services_site_model"]) == []
    assert schemas.errors("user-scope.schema.json", plan.adopt_entries["user_scope_site_model"]) == []

    goal_doc = _wrap_goal_file(
        supervisor="systemd",
        host_key=HOST_KEY_LINUX,
        extra_domains={
            "supervision": {
                "coverage": "not-yet-migrated",
                "entries": {
                    "service": plan.adopt_entries["service_goal_entries"],
                },
            },
        },
    )
    assert schemas.errors("goal-file.schema.json", goal_doc) == []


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
        [LegacyScheduleInput(kind="systemd", unit_name="synthetic-daemon.service", service_text=svc_txt)],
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

    plan = plan_schedule_migration(
        [LegacyScheduleInput(kind="crontab", crontab_text=cron_text, job_id_prefix="ops")],
        target,
    )

    # Exactly the 1 portable direct command migrates cleanly.
    assert len(plan.adopt_entries["unit_descriptors"]) == 1
    only_desc = next(iter(plan.adopt_entries["unit_descriptors"].values()))["descriptor"]
    assert only_desc["command"] == ["/usr/local/bin/synthetic-compact", "--quiet"]
    assert only_desc["schedule"] == {"cron_5field": "15 2 * * *"}
    assert only_desc["env_var_names"] == ["LOG_LEVEL", "TZ"]
    assert len(plan.retirement_tombstones["manual_retirements"]) == 1

    # All 6 complex/non-portable entries are preserved in not_migrated with explicit reasons.
    assert len(plan.not_migrated) == 6
    reasons = {item["unsupported_reason"] for item in plan.not_migrated}
    assert "shell_metacharacters_require_manual_conversion" in reasons
    assert "non_portable_cron_extension" in reasons
    assert "shell_wrapper_requires_manual_conversion" in reasons

    all_features = {f for item in plan.not_migrated for f in item["unsupported_features"]}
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
        plan_schedule_migration([LegacyScheduleInput(kind="crontab", crontab_text=cron_text)], target)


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
        plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=plist_root)], target)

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
        plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=plist_reserved)], target)

    # Privileged StandardOutPath targeting ~/.ssh
    plist_bad_log = _plist_bytes(
        {
            "Label": "com.example.synthetic.badlog",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
            "StandardOutPath": "/Users/alice/.ssh/authorized_keys",
        }
    )
    with pytest.raises(PrivilegedDestinationError):
        plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=plist_bad_log)], target)

    # Privileged legacy_unmanaged_files tombstone targeting ~/Library/LaunchAgents
    with pytest.raises(PrivilegedDestinationError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="launchd",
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
            [LegacyScheduleInput(kind="systemd", unit_name="synthetic-root.service", service_text=svc_root)],
            target,
        )

    # Privileged '+' ExecStart prefix
    svc_plus = "[Service]\nExecStart=+/usr/local/bin/synthetic-job\n"
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="systemd", unit_name="synthetic-plus.service", service_text=svc_plus)],
            target,
        )

    # System target multi-user.target
    svc_sys_target = "[Service]\nExecStart=/usr/local/bin/synthetic-job\n[Install]\nWantedBy=multi-user.target\n"
    with pytest.raises(PrivilegedScheduleError):
        plan_schedule_migration(
            [LegacyScheduleInput(kind="systemd", unit_name="synthetic-mt.service", service_text=svc_sys_target)],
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
                LegacyScheduleInput(kind="launchd", plist_bytes=p1),
                LegacyScheduleInput(kind="launchd", plist_bytes=p2),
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
                ),
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-dup.service",
                    service_text=_sample_systemd_service(),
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
        plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=p_rel)], target)

    # Unresolved Darwin alias in WorkingDirectory
    p_alias = _plist_bytes(
        {
            "Label": "com.example.synthetic.alias",
            "ProgramArguments": ["/usr/local/bin/synthetic-job"],
            "WorkingDirectory": "/System/Volumes/Data/Users/alice/work",
        }
    )
    with pytest.raises(UnsafePathError):
        plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=p_alias)], target)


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
        plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=plist)], _linux_target())

    with pytest.raises(TargetConfigError):
        plan_schedule_migration(
            [
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name="synthetic-linonly.service",
                    service_text=_sample_systemd_service(),
                )
            ],
            _darwin_target(),
        )


# ---------------------------------------------------------------------------
# 5. Determinism across input orderings
# ---------------------------------------------------------------------------


def test_deterministic_byte_identical_plan_across_input_orderings() -> None:
    target = _darwin_target()
    plist_a = _plist_bytes(
        {
            "Label": "com.example.synthetic.alpha",
            "ProgramArguments": ["/usr/local/bin/synthetic-alpha", "--flag"],
            "StartInterval": 300,
            "EnvironmentVariables": {"Z_VAR": "one", "A_VAR": "two"},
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
        crontab_text=(
            "0 3 * * * /usr/local/bin/synthetic-gamma --run\n"
            "5 4 * * * /usr/local/bin/synthetic-delta | /usr/bin/wc -l\n"
        ),
        job_id_prefix="cron",
    )
    batch = [
        LegacyScheduleInput(kind="launchd", plist_bytes=plist_a),
        LegacyScheduleInput(kind="launchd", plist_bytes=plist_b),
        cron_in,
    ]

    baseline_plan = plan_schedule_migration(batch, target)
    baseline_bytes = baseline_plan.canonical_json_bytes()
    assert baseline_bytes == bytes(rfc8785.dumps(baseline_plan.to_dict()))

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
        crontab_text=(
            "5 4 * * * /usr/local/bin/synthetic-delta | /usr/bin/wc -l\n"
            "0 3 * * * /usr/local/bin/synthetic-gamma --run\n"
        ),
        job_id_prefix="cron",
    )
    rev_plan = plan_schedule_migration(
        [
            cron_reversed,
            LegacyScheduleInput(kind="launchd", plist_bytes=plist_b),
            LegacyScheduleInput(kind="launchd", plist_bytes=plist_a),
        ],
        target,
    )
    assert rev_plan.canonical_json_bytes() == baseline_bytes


# ---------------------------------------------------------------------------
# 6. CLI round-trip, out-dir packaging, symlink refusal, and L6 stderr tests
# ---------------------------------------------------------------------------


def test_cli_round_trip_launchd_and_out_dir(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    plist_file = tmp_path / "com.example.synthetic.cli.plist"
    plist_file.write_bytes(
        _plist_bytes(
            {
                "Label": "com.example.synthetic.cli",
                "ProgramArguments": ["/usr/local/bin/synthetic-cli", "--check"],
                "StartInterval": 600,
                "EnvironmentVariables": {"LOG_LEVEL": "info"},
            }
        )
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
            "--launchd-plist",
            str(plist_file),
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

    # Check emitted out_dir files and blob SHA-256 parity.
    assert (out_dir / "migration-plan.json").is_file()
    assert (out_dir / "services-site-model.json").is_file()
    assert (out_dir / "user-scope-site-model.json").is_file()
    assert (out_dir / "retirement-tombstones.json").is_file()
    desc_meta = plan_obj["adopt_entries"]["unit_descriptors"]["com.example.synthetic.cli"]
    blob_file = out_dir / desc_meta["blob_target"]
    assert blob_file.is_file()
    assert f"sha256:{hashlib.sha256(blob_file.read_bytes()).hexdigest()}" == desc_meta["sha256"]


def test_cli_systemd_pair_and_manifest_round_trip(tmp_path: Path) -> None:
    timer_file = tmp_path / "synthetic-cleanup.timer"
    service_file = tmp_path / "synthetic-cleanup.service"
    timer_file.write_text(_sample_systemd_timer(), encoding="utf-8")
    service_file.write_text(_sample_systemd_service(), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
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
            f"{timer_file}:{service_file}",
        ],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "compiler")},
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert "synthetic-cleanup.service" in doc["adopt_entries"]["service_goal_entries"]
    assert set(doc["retirement_tombstones"]["entries"]["service"]) == {
        "synthetic-cleanup.service",
        "synthetic-cleanup.timer",
    }

    # Manifest round-trip produces identical plan_sha256.
    manifest_file = tmp_path / "batch.json"
    manifest_file.write_text(
        json.dumps(
            {
                "jobs": [
                    {
                        "kind": "systemd",
                        "unit_name": "synthetic-cleanup.timer",
                        "timer_text": _sample_systemd_timer(),
                        "service_text": _sample_systemd_service(),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    proc_m = subprocess.run(
        [
            sys.executable,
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
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "compiler")},
    )
    assert proc_m.returncode == 0, proc_m.stderr
    doc_m = json.loads(proc_m.stdout)
    assert doc_m["plan_sha256"] == doc["plan_sha256"]


def test_cli_refuses_symlinks_and_never_echoes_secret_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real_plist = tmp_path / "real.plist"
    real_plist.write_bytes(
        _plist_bytes(
            {
                "Label": "com.example.synthetic.sym",
                "ProgramArguments": ["/usr/local/bin/synthetic-sym"],
            }
        )
    )
    sym_plist = tmp_path / "link.plist"
    sym_plist.symlink_to(real_plist)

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
            "--launchd-plist",
            str(sym_plist),
        ]
    )
    out_sym = capsys.readouterr()
    assert rc_sym == 2
    assert "unsafe_path" in out_sym.err

    # Secret refusal via CLI must never echo secret value to stdout or stderr.
    cli_secret = "CLI_SENTINEL_SECRET_" + "QwErTy987654321"
    secret_plist = tmp_path / "secret.plist"
    secret_plist.write_bytes(
        _plist_bytes(
            {
                "Label": "com.example.synthetic.clisec",
                "ProgramArguments": ["/usr/local/bin/synthetic-clisec"],
                "EnvironmentVariables": {"SYNTHETIC_CLIENT_SECRET": cli_secret},
            }
        )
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
            "--launchd-plist",
            str(secret_plist),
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
    plan = plan_schedule_migration([LegacyScheduleInput(kind="launchd", plist_bytes=plist_single)], target)
    desc = plan.adopt_entries["unit_descriptors"]["com.example.synthetic.daily"]["descriptor"]
    assert desc["schedule"]["start_calendar_intervals"] == [{"Hour": 5, "Minute": 0}]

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
    plan_a = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-multi.timer",
                timer_text=timer_a,
                service_text=_sample_systemd_service(),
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
                service_text=_sample_systemd_service(),
            )
        ],
        target,
    )
    assert plan_a.canonical_json_bytes() == plan_b.canonical_json_bytes()
    desc = plan_a.adopt_entries["unit_descriptors"]["synthetic-multi.service"]["descriptor"]
    assert desc["schedule"]["on_calendar"] == ["*-*-* 06:00:00", "*-*-* 18:00:00"]

    # Service-only unit (no timer) migrates cleanly and tombstones only the .service unit.
    plan_svc = plan_schedule_migration(
        [
            LegacyScheduleInput(
                kind="systemd",
                unit_name="synthetic-worker.service",
                service_text=_sample_systemd_service(),
            )
        ],
        target,
    )
    assert plan_svc.retirement_tombstones["entries"]["service"] == {
        "synthetic-worker.service": {"state": "absent"}
    }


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
        [LegacyScheduleInput(kind="crontab", crontab_text=cron_ext)], target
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
    cron_file = tmp_path / "user.crontab"
    cron_file.write_text("0 2 * * * /usr/local/bin/synthetic-nightly --ok\n", encoding="utf-8")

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
            "--crontab",
            str(cron_file),
        ]
    )
    out = capsys.readouterr()
    assert rc == 0, out.err
    doc = json.loads(out.out)
    assert len(doc["adopt_entries"]["unit_descriptors"]) == 1
    assert len(doc["retirement_tombstones"]["manual_retirements"]) == 1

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
            "--crontab",
            str(cron_file),
            "--out-dir",
            str(sym_out),
        ]
    )
    err_out = capsys.readouterr()
    assert rc_out == 2
    assert "ERROR" in err_out.err
