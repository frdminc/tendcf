# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for D49 & B7 one-shot pure-data NixOS / nix-darwin option importer."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest
import yaml

from tendcf import nix_importer
from tendcf.nix_importer import (
    HOME_PRIVILEGED_RELPATHS_FOLDED,
    MAX_JSON_DEPTH,
    NOT_CARRIED_REASONS,
    ImportOptions,
    NixImportError,
    PrivilegedPathError,
    SecretFieldRefusedError,
    SnapshotParseError,
    UnsafePathError,
    import_nix_file,
    import_nix_json,
    import_nix_snapshot,
    main as cli_main,
    parse_snapshot_json,
    write_import_output,
)
from tendcf.nix_subset import validate_closure
from tendcf.plugins import load_plugin
from tendcf.sitemodel import OPTIONAL_SITE_FILES, Document, Schemas, SiteModel, validate_site_model

COMPILER = Path(__file__).resolve().parent.parent
REPO_ROOT = COMPILER.parent


@pytest.fixture(scope="module")
def schemas() -> Schemas:
    return Schemas(REPO_ROOT / "schema")


def _validate_result_against_schemas(result: nix_importer.NixImportResult, schemas: Schemas) -> None:
    model = SiteModel(
        services=Document(path=Path("imported#services"), data=result.services_doc),
        roles=Document(path=Path("imported#roles"), data=result.roles_doc),
        launchd_writers=Document(path=Path("imported#launchd_writers"), data=result.launchd_writers_doc),
        user_scope=(
            Document(path=Path("imported#user_scope"), data=result.user_scope_doc)
            if result.user_scope_doc is not None
            else None
        ),
    )
    findings = validate_site_model(model, schemas)
    assert findings == [], f"schema validation failed: {findings}"


def _validate_nix_subset(nix_text: str) -> None:
    closure = validate_closure(
        "site.nix",
        lambda rel: nix_text.encode("utf-8") if rel == "site.nix" else b"",
        lambda _rel: False,
    )
    assert set(closure) == {"site.nix"}


def _load_v11_contract() -> Any:
    script = REPO_ROOT / "tools" / "v11_contract.py"
    spec = importlib.util.spec_from_file_location("tendcf_test_v11_contract", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Architectural invariants & parity
# ---------------------------------------------------------------------------


def test_nix_importer_has_zero_subprocess_usage() -> None:
    src_path = COMPILER / "tendcf" / "nix_importer.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "subprocess" not in imported


def test_e9_privileged_home_paths_exact_parity_with_v11_contract() -> None:
    v11 = _load_v11_contract()
    assert HOME_PRIVILEGED_RELPATHS_FOLDED == v11.HOME_PRIVILEGED_RELPATHS_FOLDED


# ---------------------------------------------------------------------------
# Positive tests: nix-darwin (`launchd.user.agents` + `home.file`)
# ---------------------------------------------------------------------------


def test_darwin_user_agents_and_home_files_positive_import(schemas: Schemas) -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "sync_agent": {
                        "description": "Synthetic periodic workspace sync agent",
                        "serviceConfig": {
                            "Label": "com.example.synthetic.sync-agent",
                            "ProgramArguments": [
                                "/usr/local/bin/synthetic-sync",
                                "--host",
                                "node.example.invalid",
                            ],
                            "RunAtLoad": True,
                            "KeepAlive": False,
                            "StartInterval": 300,
                            "StartCalendarInterval": {"Hour": 3, "Minute": 15},
                            "WorkingDirectory": "/Users/alice/work",
                            "EnvironmentVariables": {
                                "LOG_LEVEL": "info",
                                "SYNC_ENDPOINT_KEY": "SYNC_ENDPOINT_KEY",
                            },
                        },
                    },
                    "calendar_batch": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.calendar-batch",
                            "ProgramArguments": ["/usr/local/bin/synthetic-batch"],
                            "StartCalendarInterval": [
                                {"Weekday": 1, "Hour": 9, "Minute": 0},
                                {"Weekday": 5, "Hour": 17, "Minute": 30},
                            ],
                        },
                    },
                }
            }
        },
        "home": {
            "file": {
                ".config/synthetic-app/settings.toml": {
                    "text": "[app]\nmode = \"quiet\"\nendpoint = \"https://api.example.invalid\"\n",
                    "mode": "0644",
                },
                ".config/synthetic-app/run-helper.sh": {
                    "text": "#!/bin/sh\necho synthetic-ok\n",
                    "executable": True,
                },
            }
        },
    }

    result = import_nix_snapshot(
        snapshot,
        platform="darwin",
        scope="user",
        host="mac-alice.example.invalid",
        user="alice",
        launchd_domain="user-background",
    )

    _validate_result_against_schemas(result, schemas)
    assert [(e.option_path, e.reason) for e in result.not_carried] == [
        (
            "launchd.user.agents.calendar_batch.serviceConfig.StartCalendarInterval",
            "unsupported_family",
        ),
        (
            "launchd.user.agents.sync_agent.serviceConfig.EnvironmentVariables.LOG_LEVEL",
            "unsupported_family",
        ),
        (
            "launchd.user.agents.sync_agent.serviceConfig.StartCalendarInterval",
            "unsupported_family",
        ),
        (
            "launchd.user.agents.sync_agent.serviceConfig.StartInterval",
            "unsupported_family",
        ),
    ]
    assert result.single_writer_disclosure is not None
    assert "Mode 1 single-writer" in result.single_writer_disclosure
    assert result.nix_module is not None
    _validate_nix_subset(result.nix_module)

    services = {s["name"]: s for s in result.services_doc["services"]}
    assert sorted(services.keys()) == ["calendar-batch", "sync-agent"]

    sync = services["sync-agent"]
    assert sync["platform"] == "macos"
    assert sync["runs_as"] == "alice"
    assert sync["command"] == ["/usr/local/bin/synthetic-sync", "--host", "node.example.invalid"]
    assert sync["working_dir"] == "/Users/alice/work"
    assert sync["launchd"] == {
        "label": "com.example.synthetic.sync-agent",
        "domain": "user-background",
        "run_at_load": True,
        "keep_alive": False,
    }
    # Only explicit secretspec refs (val == key) are carried; literal LOG_LEVEL="info" is
    # recorded in not_carried instead of inventing a bogus secret:LOG_LEVEL requirement.
    assert sync["env"] == {"SYNC_ENDPOINT_KEY": "SYNC_ENDPOINT_KEY"}
    assert "info" not in json.dumps(sync["env"])
    assert sync["requires"] == ["secret:SYNC_ENDPOINT_KEY"]
    assert "start_interval=300" in sync["platform_notes"]
    assert result.schedules["sync-agent"] == {
        "start_interval": 300,
        "start_calendar_interval": [{"Hour": 3, "Minute": 15}],
    }
    assert result.schedules["calendar-batch"]["start_calendar_interval"] == [
        {"Hour": 9, "Minute": 0, "Weekday": 1},
        {"Hour": 17, "Minute": 30, "Weekday": 5},
    ]

    # launchd_writers claims both exact labels under cfengine.
    writer_labels = [w["label"] for w in result.launchd_writers_doc["writers"]]
    assert writer_labels == [
        "com.example.synthetic.calendar-batch",
        "com.example.synthetic.sync-agent",
    ]

    # user_scope carries both home.file entries safely with conflict_policy="refuse".
    assert result.user_scope_doc is not None
    files = {f["home_path"]: f for f in result.user_scope_doc["files"]}
    assert sorted(files.keys()) == [
        ".config/synthetic-app/run-helper.sh",
        ".config/synthetic-app/settings.toml",
    ]
    assert files[".config/synthetic-app/settings.toml"]["mode"] == "0644"
    assert files[".config/synthetic-app/settings.toml"]["conflict_policy"] == "refuse"
    assert files[".config/synthetic-app/run-helper.sh"]["mode"] == "0755"
    assert "files/home/.config/synthetic-app/settings.toml" in result.staged_files

    # Nix module snippet uses nix-darwin aligned `launchd.user.agents`.
    assert "launchd.user.agents = {" in result.nix_module
    assert 'Label = "com.example.synthetic.sync-agent";' in result.nix_module
    assert 'launchdDomain = "user-background";' in result.nix_module
    assert "RunAtLoad = true;" in result.nix_module
    assert "KeepAlive = false;" in result.nix_module


def test_darwin_host_scope_refuses_launchd_daemons_per_mode1_b6(schemas: Schemas) -> None:
    snapshot = {
        "launchd": {
            "daemons": {
                "edge-proxy": {
                    "description": "Synthetic host LaunchDaemon",
                    "serviceConfig": {
                        "Label": "com.example.synthetic.edge-proxy",
                        "ProgramArguments": ["/opt/homebrew/bin/caddy", "run"],
                        "UserName": "bob",
                        "RunAtLoad": True,
                        "KeepAlive": True,
                    },
                }
            }
        }
    }
    result = import_nix_snapshot(snapshot, platform="darwin", scope="host", host="mac-host.example.invalid")
    _validate_result_against_schemas(result, schemas)
    assert result.services_doc["services"] == []
    assert len(result.not_carried) == 1
    assert result.not_carried[0].option_path == "launchd.daemons.edge-proxy"
    assert result.not_carried[0].reason == "privileged_scope_refused"
    assert "#262" in result.not_carried[0].detail
    assert "nix-darwin" in result.not_carried[0].detail
    assert result.nix_module is not None
    assert "launchd.daemons = {" not in result.nix_module
    _validate_nix_subset(result.nix_module)


# ---------------------------------------------------------------------------
# Positive tests: NixOS (`systemd.user.services`, `systemd.services`, `environment.etc`)
# ---------------------------------------------------------------------------


def test_nixos_systemd_host_scope_and_etc_files_positive_import(schemas: Schemas) -> None:
    snapshot = {
        "systemd": {
            "services": {
                "metrics-collector": {
                    "description": "Synthetic metrics collector",
                    "enable": True,
                    "after": ["network-online.target"],
                    "wants": ["network-online.target"],
                    "serviceConfig": {
                        "ExecStart": "/usr/local/bin/metrics-collector --port 9400",
                        "WorkingDirectory": "/var/lib/metrics",
                        "Restart": "on-failure",
                        "User": "alice",
                        "Environment": [
                            "LOG_FORMAT=json",
                            "METRICS_INGEST_KEY=METRICS_INGEST_KEY",
                        ],
                    },
                },
                "metrics-forwarder": {
                    "description": "Synthetic metrics forwarder",
                    "enable": True,
                    "after": ["metrics-collector.service", "network-online.target"],
                    "wants": ["metrics-collector.service"],
                    "serviceConfig": {
                        "ExecStart": [
                            "/usr/local/bin/metrics-forwarder",
                            "--upstream",
                            "https://sink.example.invalid",
                        ],
                        "Restart": "always",
                        "User": "alice",
                    },
                },
                "disabled-unit": {
                    "description": "Synthetic disabled unit",
                    "enable": False,
                },
            },
            "user": {
                "services": {
                    "user-watcher": {
                        "description": "Synthetic user systemd watcher",
                        "enable": True,
                        "serviceConfig": {
                            "ExecStart": "/usr/local/bin/user-watcher --quiet",
                            "Restart": "no",
                        },
                    }
                }
            },
        },
        "environment": {
            "etc": {
                "synthetic/collector.toml": {
                    "text": "listen = \"127.0.0.1:9400\"\n",
                    "mode": "0644",
                }
            }
        },
    }

    result = import_nix_snapshot(
        snapshot,
        platform="linux",
        scope="host",
        host="vps-01.example.invalid",
        user="alice",
    )
    _validate_result_against_schemas(result, schemas)
    assert result.nix_module is not None
    _validate_nix_subset(result.nix_module)

    services = {s["name"]: s for s in result.services_doc["services"]}
    assert sorted(services.keys()) == ["metrics-collector", "metrics-forwarder", "user-watcher"]

    collector = services["metrics-collector"]
    assert collector["platform"] == "linux"
    assert collector["systemd"] == {"unit": "metrics-collector.service"}
    assert collector["command"] == ["/usr/local/bin/metrics-collector", "--port", "9400"]
    assert collector["working_dir"] == "/var/lib/metrics"
    assert collector["env"] == {
        "METRICS_INGEST_KEY": "METRICS_INGEST_KEY",
    }
    assert "network:network-online.target" in collector["requires"]
    assert "secret:METRICS_INGEST_KEY" in collector["requires"]
    assert "secret:LOG_FORMAT" not in collector["requires"]
    assert result.systemd_metadata["metrics-collector"]["restart"] == "on-failure"

    forwarder = services["metrics-forwarder"]
    assert forwarder["depends_on"] == ["metrics-collector"]
    assert "service:metrics-collector" in forwarder["requires"]

    # Disabled service and literal env value are explicitly recorded in not_carried, never silently dropped.
    nc_map = {e.option_path: e.reason for e in result.not_carried}
    assert nc_map == {
        "systemd.services.disabled-unit": "unsupported_family",
        "systemd.services.metrics-collector.serviceConfig.Environment.LOG_FORMAT": "unsupported_family",
    }

    # environment.etc file emitted into user_scope_doc with /etc/ path.
    assert result.user_scope_doc is not None
    etc_entry = result.user_scope_doc["files"][0]
    assert etc_entry["path"] == "/etc/synthetic/collector.toml"
    assert etc_entry["owner"] == "root"
    assert etc_entry["group"] == "root"
    assert etc_entry["mode"] == "0644"
    assert etc_entry["conflict_policy"] == "refuse"

    # Emitted Nix module snippet aligns with `plugins/frontends/nix/modules/services.nix`.
    assert "services = {" in result.nix_module
    assert 'unit = "metrics-collector.service";' in result.nix_module
    assert 'workingDirectory = "/var/lib/metrics";' in result.nix_module
    assert 'dependsOn = [ "metrics-collector" ];' in result.nix_module


def test_nixos_user_scope_carries_user_services_and_refuses_root_units(schemas: Schemas) -> None:
    snapshot = {
        "systemd": {
            "user": {
                "services": {
                    "desktop-sync": {
                        "description": "Synthetic desktop user sync",
                        "enable": True,
                        "serviceConfig": {
                            "ExecStart": "/usr/local/bin/desktop-sync",
                            "Restart": "on-failure",
                        },
                    }
                }
            },
            "services": {
                "sshd": {
                    "after": ["network.target"],
                    "serviceConfig": {"Restart": "always"},
                }
            },
        },
        "environment": {
            "etc": {
                "synthetic/system.conf": {"text": "mode = host\n"},
            }
        },
    }

    result = import_nix_snapshot(snapshot, platform="linux", scope="user", user="alice")
    _validate_result_against_schemas(result, schemas)
    assert [s["name"] for s in result.services_doc["services"]] == ["desktop-sync"]
    nc = {e.option_path: e.reason for e in result.not_carried}
    assert nc["systemd.services.sshd"] == "privileged_scope_refused"
    assert nc["environment.etc.synthetic/system.conf"] == "privileged_scope_refused"


# ---------------------------------------------------------------------------
# Explicit `not_carried` ledger tests (zero silent drops)
# ---------------------------------------------------------------------------


def test_not_carried_ledger_covers_all_five_typed_reasons_with_zero_silent_drops(
    schemas: Schemas,
) -> None:
    secret_hash_sentinel = "synthetic-password-hash-sentinel-8812"
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "good-agent": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.good",
                            "ProgramArguments": ["/usr/local/bin/synthetic-good"],
                            "StandardOutPath": "/tmp/synthetic.log",
                            "KeepAlive": {"SuccessfulExit": False},
                            "MysteryServiceKey": "ignored-but-recorded",
                        },
                        "extraUnknownFlag": True,
                    },
                    "impure-script-agent": {
                        "script": "echo impure",
                        "serviceConfig": {
                            "Label": "com.example.synthetic.impure-script",
                            "ProgramArguments": [
                                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg/bin/tool"
                            ],
                        },
                    },
                    "inline-shell-agent": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.shell",
                            "ProgramArguments": ["/bin/sh", "-c", "echo hi"],
                        }
                    },
                }
            },
            "daemons": {
                "root-daemon": {
                    "serviceConfig": {
                        "Label": "com.example.synthetic.root-daemon",
                        "ProgramArguments": ["/usr/local/bin/root-daemon"],
                    }
                }
            },
            "unknownLaunchdSection": {"foo": 1},
        },
        "homebrew": {
            "casks": ["synthetic-browser"],
            "brews": ["synthetic-cli"],
            "mysteryBrewKey": True,
        },
        "boot": {
            "loader": {"systemd-boot": {"enable": True}},
            "postBootCommands": "echo boot",
        },
        "system": {
            "activationScripts": {"postActivation": "echo activate"},
            "stateVersion": 5,
        },
        "networking": {
            "firewall": {
                "enable": True,
                "extraCommands": "iptables -L",
            }
        },
        "users": {
            "users": {
                "alice": {
                    "hashedPassword": secret_hash_sentinel,
                    "hashedPasswordFile": "/run/secrets/alice-pw",
                    "description": "Alice",
                }
            }
        },
        "nixpkgs": {
            "overlays": ["«lambda»"],
        },
        "sops": {
            "secrets": {"api_key": {"path": "/run/secrets/api_key"}},
        },
        "unrecognizedTopLevel": {"nested": "value"},
    }

    result = import_nix_snapshot(snapshot, platform="darwin", scope="user", user="alice")
    _validate_result_against_schemas(result, schemas)

    # Only `good-agent` is carried; every other option MUST appear in `not_carried`.
    assert [s["name"] for s in result.services_doc["services"]] == ["good-agent"]

    nc_by_path = {e.option_path: e.reason for e in result.not_carried}
    assert all(e.reason in NOT_CARRIED_REASONS for e in result.not_carried)
    # Deterministic sort order check.
    assert list(result.not_carried) == sorted(
        result.not_carried, key=lambda e: (e.option_path, e.reason, e.detail)
    )

    assert nc_by_path["homebrew.casks"] == "unsupported_family"
    assert nc_by_path["homebrew.brews"] == "unsupported_family"
    assert nc_by_path["homebrew.mysteryBrewKey"] == "unknown_option"
    assert nc_by_path["boot.loader.systemd-boot.enable"] == "unsupported_family"
    assert nc_by_path["boot.postBootCommands"] == "impure_or_script_option"
    assert nc_by_path["system.activationScripts.postActivation"] == "impure_or_script_option"
    assert nc_by_path["system.stateVersion"] == "unsupported_family"
    assert nc_by_path["networking.firewall.extraCommands"] == "impure_or_script_option"
    assert nc_by_path["networking.firewall.enable"] == "privileged_scope_refused"
    assert nc_by_path["launchd.daemons.root-daemon"] == "privileged_scope_refused"
    assert nc_by_path["launchd.unknownLaunchdSection.foo"] == "unknown_option"
    assert nc_by_path["launchd.user.agents.good-agent.extraUnknownFlag"] == "unknown_option"
    assert (
        nc_by_path["launchd.user.agents.good-agent.serviceConfig.StandardOutPath"]
        == "unsupported_family"
    )
    assert nc_by_path["launchd.user.agents.good-agent.serviceConfig.KeepAlive"] == "unsupported_family"
    assert (
        nc_by_path["launchd.user.agents.good-agent.serviceConfig.MysteryServiceKey"]
        == "unknown_option"
    )
    assert nc_by_path["launchd.user.agents.impure-script-agent.script"] == "impure_or_script_option"
    assert (
        nc_by_path["launchd.user.agents.impure-script-agent.serviceConfig.ProgramArguments"]
        == "impure_or_script_option"
    )
    assert (
        nc_by_path["launchd.user.agents.inline-shell-agent.serviceConfig.ProgramArguments"]
        == "impure_or_script_option"
    )
    assert nc_by_path["users.users.alice.hashedPassword"] == "secret_field_refused"
    assert nc_by_path["users.users.alice.hashedPasswordFile"] == "secret_field_refused"
    assert nc_by_path["users.users.alice.description"] == "privileged_scope_refused"
    assert nc_by_path["nixpkgs.overlays"] == "impure_or_script_option"
    assert nc_by_path["sops"] == "secret_field_refused"
    assert nc_by_path["unrecognizedTopLevel.nested"] == "unknown_option"

    # L6 opacity: secret password hash never leaks into JSON, YAML, or Nix outputs.
    assert secret_hash_sentinel not in result.to_json()
    assert secret_hash_sentinel not in result.to_yaml()
    assert result.nix_module is not None
    assert secret_hash_sentinel not in result.nix_module


def test_impure_derivation_objects_and_nix_store_sources_are_recorded_not_carried() -> None:
    snapshot = {
        "systemd": {
            "user": {
                "services": {
                    "scripted": {
                        "script": "echo run",
                        "serviceConfig": {
                            "ExecStartPre": "/usr/bin/true",
                        },
                    },
                    "shell-exec": {
                        "serviceConfig": {
                            "ExecStart": "/usr/local/bin/worker && echo done",
                        }
                    },
                    "drv-exec": {
                        "serviceConfig": {
                            "ExecStart": {"type": "derivation", "drvPath": "/nix/store/x.drv", "outPath": "/nix/store/x"},
                        }
                    },
                }
            }
        },
        "home": {
            "file": {
                ".config/synthetic/from-store.conf": {
                    "source": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-cfg/app.conf",
                }
            }
        },
    }
    result = import_nix_snapshot(snapshot, platform="linux", scope="user")
    assert result.services_doc["services"] == []
    assert result.user_scope_doc is None
    nc = {e.option_path: e.reason for e in result.not_carried}
    assert nc["systemd.user.services.scripted.script"] == "impure_or_script_option"
    assert nc["systemd.user.services.scripted.serviceConfig.ExecStartPre"] == "impure_or_script_option"
    assert nc["systemd.user.services.shell-exec.serviceConfig.ExecStart"] == "impure_or_script_option"
    assert nc["systemd.user.services.drv-exec.serviceConfig.ExecStart"] == "impure_or_script_option"
    assert nc["home.file..config/synthetic/from-store.conf.source"] == "impure_or_script_option"


# ---------------------------------------------------------------------------
# Security negative tests: strict JSON parsing, floats, depth
# ---------------------------------------------------------------------------


def test_reject_duplicate_json_keys_top_level_and_nested() -> None:
    dup_top = '{"launchd": {}, "launchd": {}}'
    with pytest.raises(SnapshotParseError) as exc_top:
        parse_snapshot_json(dup_top)
    assert exc_top.value.code == "duplicate_json_key"

    dup_nested = '{"launchd": {"user": {"agents": {"a": {}, "a": {}}}}}'
    with pytest.raises(SnapshotParseError) as exc_nested:
        import_nix_json(dup_nested, platform="darwin")
    assert exc_nested.value.code == "duplicate_json_key"


@pytest.mark.parametrize("bad_const", ["NaN", "Infinity", "-Infinity"])
def test_reject_non_standard_json_constants(bad_const: str) -> None:
    raw = (
        '{"launchd": {"user": {"agents": {"a": {"serviceConfig": '
        f'{{"Label": "com.example.a", "ProgramArguments": ["/usr/bin/true"], "StartInterval": {bad_const}}}}}}}}}'
    )
    with pytest.raises(SnapshotParseError) as exc:
        import_nix_json(raw, platform="darwin")
    assert exc.value.code == "non_standard_json_constant"


@pytest.mark.parametrize(
    "bad_interval",
    [60.0, 60.5, True, False, 0, -5, "60"],
)
def test_reject_floats_bools_and_invalid_ints_for_start_interval(bad_interval: Any) -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "agent": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.agent",
                            "ProgramArguments": ["/usr/local/bin/agent"],
                            "StartInterval": bad_interval,
                        }
                    }
                }
            }
        }
    }
    with pytest.raises(SnapshotParseError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "invalid_integer_field"


@pytest.mark.parametrize(
    "bad_cal",
    [
        {"Hour": 12.0},
        {"Minute": True},
        {"Minute": 60},
        {"Hour": 24},
        {"Month": 0},
        {"BogusField": 1},
    ],
)
def test_reject_invalid_start_calendar_interval_values(bad_cal: dict[str, Any]) -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "agent": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.agent",
                            "ProgramArguments": ["/usr/local/bin/agent"],
                            "StartCalendarInterval": bad_cal,
                        }
                    }
                }
            }
        }
    }
    with pytest.raises(SnapshotParseError):
        import_nix_snapshot(snapshot, platform="darwin", scope="user")


def test_reject_excessive_nesting_depth_and_recursion_error() -> None:
    # Above MAX_JSON_DEPTH (64), below Python's recursion limit.
    depth_over = MAX_JSON_DEPTH + 10
    nested_json = '{"a":' * depth_over + "1" + "}" * depth_over
    with pytest.raises(SnapshotParseError) as exc1:
        parse_snapshot_json(nested_json)
    assert exc1.value.code == "excessive_nesting_depth"

    # Deep enough to trigger C/Python RecursionError during json.loads.
    deep_depth = 2000
    deep_json = "[" * deep_depth + "0" + "]" * deep_depth
    with pytest.raises(SnapshotParseError) as exc2:
        parse_snapshot_json(deep_json)
    assert exc2.value.code == "excessive_nesting_depth"


# ---------------------------------------------------------------------------
# Security negative tests: E9 privileged home paths, traversals, symlinks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "priv_relpath",
    [
        ".ssh/authorized_keys",
        ".SSH/config",
        ".zshrc",
        ".ZSHRC",
        ".bashrc",
        ".claude/settings.json",
        ".claude/hooks/pre-tool.py",
        ".claude/skills/custom/SKILL.md",
        "Library/LaunchAgents/com.example.evil.plist",
        ".config/systemd/user/evil.service",
        ".config/git/config",
        ".config/gh/hosts.yml",
        ".aws/credentials",
        ".gnupg/gpg.conf",
        ".local/bin/helper",
        ".local",  # proper ancestor of .local/bin and .local/state/tendcf
        ".config",  # proper ancestor of .config/fish, .config/git, etc.
        ".local/state/tendcf/goal.json",
        "CLAUDE.md",
        "AGENTS.md",
    ],
)
def test_e9_privileged_home_paths_refused_fail_closed(priv_relpath: str) -> None:
    snapshot = {
        "home": {
            "file": {
                priv_relpath: {"text": "synthetic content\n"},
            }
        }
    }
    with pytest.raises(PrivilegedPathError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "privileged_home_path_refused"


def test_e9_privileged_home_path_via_target_override_refused() -> None:
    snapshot = {
        "home": {
            "file": {
                ".config/synthetic-safe/alias": {
                    "target": ".zshrc",
                    "text": "export FOO=bar\n",
                }
            }
        }
    }
    with pytest.raises(PrivilegedPathError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "privileged_home_path_refused"


def test_validator_etc_state_path_refused_in_host_scope() -> None:
    snapshot = {
        "environment": {
            "etc": {
                "tendcf/state.json": {"text": "{}\n"},
            }
        }
    }
    with pytest.raises(PrivilegedPathError) as exc:
        import_nix_snapshot(snapshot, platform="linux", scope="host")
    assert exc.value.code == "validator_state_path_refused"


@pytest.mark.parametrize(
    "bad_relpath",
    [
        "../escape.txt",
        "a/../../escape.txt",
        "/etc/shadow",
        "~/dotfile",
        "dir/./file.txt",
        "dir//file.txt",
        "dir\\file.txt",
        "bad\x00name.txt",
        "trailing/",
    ],
)
def test_path_traversal_and_unsafe_relpaths_refused(bad_relpath: str) -> None:
    snapshot = {"home": {"file": {bad_relpath: {"text": "ok\n"}}}}
    with pytest.raises(UnsafePathError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "unsafe_path"


@pytest.mark.parametrize(
    "bad_workdir",
    [
        "relative/dir",
        "/var/../etc",
        "/tmp/foo\x00bar",
        "/System/Volumes/Data/Users/alice",
        "/Volumes/External/work",
        "/.vol/123/456",
    ],
)
def test_unsafe_working_directory_refused(bad_workdir: str) -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "worker": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.worker",
                            "ProgramArguments": ["/usr/local/bin/worker"],
                            "WorkingDirectory": bad_workdir,
                        }
                    }
                }
            }
        }
    }
    with pytest.raises(UnsafePathError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "unsafe_path"


@pytest.mark.parametrize(
    "symlink_entry",
    [
        {"symlink": "/etc/hosts"},
        {"type": "symlink", "text": "ignored"},
        {"mode": "symlink", "text": "ignored"},
        {"source": "/etc/hosts"},
        {"source": "./local-file.conf"},
    ],
)
def test_symlink_file_entries_refused(symlink_entry: dict[str, Any]) -> None:
    snapshot = {"home": {"file": {".config/synthetic-app/cfg": symlink_entry}}}
    with pytest.raises(UnsafePathError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "symlink_refused"


def test_symlink_input_file_refused(tmp_path: Path) -> None:
    real_file = tmp_path / "real.json"
    real_file.write_text("{}\n", encoding="utf-8")
    link_file = tmp_path / "link.json"
    link_file.symlink_to(real_file)

    with pytest.raises(UnsafePathError) as exc:
        import_nix_file(link_file, platform="darwin", scope="user")
    assert exc.value.code == "symlink_refused"


# ---------------------------------------------------------------------------
# Security negative tests: L6 secret refusal with ZERO raw-value echo
# ---------------------------------------------------------------------------


def test_l6_secret_env_value_refused_without_raw_echo() -> None:
    sentinel = "synthetic-secret-sentinel-9911-never-echo"
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "api-worker": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.api-worker",
                            "ProgramArguments": ["/usr/local/bin/api-worker"],
                            "EnvironmentVariables": {
                                "UPSTREAM_API_TOKEN": sentinel,
                            },
                        }
                    }
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "secret_field_refused"
    assert sentinel not in str(exc.value)
    assert "UPSTREAM_API_TOKEN" in str(exc.value)


def test_l6_secret_shaped_value_under_benign_key_refused_without_echo() -> None:
    bearer_sentinel = "synthetic-bearer-sentinel-7744-never-echo"
    cred_url_sentinel = "synthetic-db-pass-5566-never-echo"

    snap_bearer = {
        "systemd": {
            "user": {
                "services": {
                    "fetcher": {
                        "serviceConfig": {
                            "ExecStart": "/usr/local/bin/fetcher",
                            "Environment": [f"CUSTOM_HEADER=Bearer {bearer_sentinel}"],
                        }
                    }
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc1:
        import_nix_snapshot(snap_bearer, platform="linux", scope="user")
    assert bearer_sentinel not in str(exc1.value)

    snap_url = {
        "systemd": {
            "user": {
                "services": {
                    "fetcher": {
                        "serviceConfig": {
                            "ExecStart": "/usr/local/bin/fetcher",
                            "Environment": [
                                f"TARGET_URI=https://alice:{cred_url_sentinel}@db.example.invalid/app"
                            ],
                        }
                    }
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc2:
        import_nix_snapshot(snap_url, platform="linux", scope="user")
    assert cred_url_sentinel not in str(exc2.value)


def test_l6_secret_in_home_file_text_refused_without_raw_echo() -> None:
    sentinel = "synthetic-file-password-sentinel-3311-never-echo"
    snapshot = {
        "home": {
            "file": {
                ".config/synthetic-app/app.conf": {
                    "text": f"host = app.example.invalid\npassword = {sentinel}\n",
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "secret_field_refused"
    assert sentinel not in str(exc.value)


def test_l6_secret_policy_not_carried_excludes_without_raw_echo(schemas: Schemas) -> None:
    sentinel = "synthetic-dropped-secret-sentinel-6622-never-echo"
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "worker": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.worker",
                            "ProgramArguments": ["/usr/local/bin/worker"],
                            "EnvironmentVariables": {
                                "LOG_LEVEL": "debug",
                                "UPSTREAM_REF": "UPSTREAM_REF",
                                "SERVICE_SECRET_KEY": sentinel,
                            },
                        }
                    }
                }
            }
        }
    }
    result = import_nix_snapshot(
        snapshot,
        options=ImportOptions(platform="darwin", scope="user", secret_policy="not_carried"),
    )
    _validate_result_against_schemas(result, schemas)
    svc = result.services_doc["services"][0]
    assert svc["env"] == {"UPSTREAM_REF": "UPSTREAM_REF"}
    nc = {e.option_path: e.reason for e in result.not_carried}
    assert (
        nc["launchd.user.agents.worker.serviceConfig.EnvironmentVariables.SERVICE_SECRET_KEY"]
        == "secret_field_refused"
    )
    assert (
        nc["launchd.user.agents.worker.serviceConfig.EnvironmentVariables.LOG_LEVEL"]
        == "unsupported_family"
    )
    assert sentinel not in result.to_json()
    assert sentinel not in result.to_yaml()
    assert result.nix_module is not None
    assert sentinel not in result.nix_module


# ---------------------------------------------------------------------------
# Determinism across key orderings & Nix escaping
# ---------------------------------------------------------------------------


def test_determinism_across_shuffled_json_key_orderings() -> None:
    json_a = """
    {
      "homebrew": {"casks": ["z-app", "a-app"], "brews": ["tool"]},
      "home": {
        "file": {
          ".config/synthetic/b.toml": {"text": "b = 2\\n", "mode": "0644"},
          ".config/synthetic/a.toml": {"text": "a = 1\\n", "mode": "0600"}
        }
      },
      "launchd": {
        "daemons": {"sys-b": {}, "sys-a": {}},
        "user": {
          "agents": {
            "beta": {
              "serviceConfig": {
                "Label": "com.example.synthetic.beta",
                "ProgramArguments": ["/usr/local/bin/beta"],
                "EnvironmentVariables": {"Z_VAR": "1", "A_VAR": "2"},
                "StartCalendarInterval": [{"Hour": 18, "Minute": 0}, {"Minute": 30, "Hour": 6}]
              }
            },
            "alpha": {
              "serviceConfig": {
                "KeepAlive": true,
                "RunAtLoad": false,
                "ProgramArguments": ["/usr/local/bin/alpha"],
                "Label": "com.example.synthetic.alpha",
                "StartInterval": 60
              }
            }
          }
        }
      }
    }
    """

    json_b = """
    {
      "launchd": {
        "user": {
          "agents": {
            "alpha": {
              "serviceConfig": {
                "StartInterval": 60,
                "Label": "com.example.synthetic.alpha",
                "ProgramArguments": ["/usr/local/bin/alpha"],
                "RunAtLoad": false,
                "KeepAlive": true
              }
            },
            "beta": {
              "serviceConfig": {
                "StartCalendarInterval": [{"Hour": 6, "Minute": 30}, {"Minute": 0, "Hour": 18}],
                "EnvironmentVariables": {"A_VAR": "2", "Z_VAR": "1"},
                "ProgramArguments": ["/usr/local/bin/beta"],
                "Label": "com.example.synthetic.beta"
              }
            }
          }
        },
        "daemons": {"sys-a": {}, "sys-b": {}}
      },
      "home": {
        "file": {
          ".config/synthetic/a.toml": {"mode": "0600", "text": "a = 1\\n"},
          ".config/synthetic/b.toml": {"mode": "0644", "text": "b = 2\\n"}
        }
      },
      "homebrew": {"brews": ["tool"], "casks": ["z-app", "a-app"]}
    }
    """

    res_a = import_nix_json(json_a, platform="darwin", scope="user")
    res_b = import_nix_json(json_b, platform="darwin", scope="user")

    assert res_a.to_json() == res_b.to_json()
    assert res_a.to_canonical_json_bytes() == res_b.to_canonical_json_bytes()
    assert res_a.to_yaml() == res_b.to_yaml()
    assert res_a.nix_module == res_b.nix_module


def test_nix_module_escapes_antiquotation_safely() -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "quoted": {
                        "description": 'Literal ${not_interpolated} and "quotes"',
                        "serviceConfig": {
                            "Label": "com.example.synthetic.quoted",
                            "ProgramArguments": ["/usr/local/bin/quoted"],
                        },
                    }
                }
            }
        }
    }
    result = import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert result.nix_module is not None
    assert r'\${not_interpolated}' in result.nix_module
    assert r'\"quotes\"' in result.nix_module
    _validate_nix_subset(result.nix_module)


# ---------------------------------------------------------------------------
# CLI & file-output round-trip tests
# ---------------------------------------------------------------------------


def test_cli_round_trip_stdout_and_output_dir(tmp_path: Path, schemas: Schemas) -> None:
    snap_path = tmp_path / "snapshot.json"
    snap_data = {
        "launchd": {
            "user": {
                "agents": {
                    "cli-demo": {
                        "description": "Synthetic CLI round-trip agent",
                        "serviceConfig": {
                            "Label": "com.example.synthetic.cli-demo",
                            "ProgramArguments": ["/usr/local/bin/cli-demo", "--serve"],
                            "RunAtLoad": True,
                            "StartInterval": 120,
                        },
                    }
                }
            },
            "daemons": {"ignored-root": {}},
        },
        "home": {
            "file": {
                ".config/synthetic-cli/config.toml": {
                    "text": "enabled = true\n",
                }
            }
        },
    }
    snap_path.write_text(json.dumps(snap_data), encoding="utf-8")

    # 1. Subprocess CLI invocation (`python -B -m tendcf.nix_importer import ...`) to stdout JSON.
    sub_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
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
            "mac-cli.example.invalid",
            "--user",
            "alice",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=sub_env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["platform"] == "darwin"
    assert payload["scope"] == "user"
    assert payload["site_model"]["services"]["services"][0]["name"] == "cli-demo"
    assert payload["not_carried"] == [
        {
            "detail": "root system LaunchDaemon refused in user-scope import",
            "option_path": "launchd.daemons.ignored-root",
            "reason": "privileged_scope_refused",
        },
        {
            "detail": (
                "launchd StartInterval schedule is not modeled in services.schema.json "
                "and does not survive compilation into a launchd plist"
            ),
            "option_path": "launchd.user.agents.cli-demo.serviceConfig.StartInterval",
            "reason": "unsupported_family",
        },
    ]

    # 2. Subprocess CLI invocation writing `--output-dir` in YAML format + site.nix.
    out_dir = tmp_path / "out"
    proc_dir = subprocess.run(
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
        env=sub_env,
        timeout=30,
    )
    assert proc_dir.returncode == 0, proc_dir.stderr
    summary = json.loads(proc_dir.stdout)
    assert summary["services_imported"] == 1
    assert summary["files_imported"] == 1
    assert summary["not_carried_count"] == 2

    # Schema-validate every emitted YAML file on disk.
    model = SiteModel(
        services=Document(
            path=out_dir / "services.yml",
            data=yaml.safe_load((out_dir / "services.yml").read_text(encoding="utf-8")),
        ),
        roles=Document(
            path=out_dir / "roles.yml",
            data=yaml.safe_load((out_dir / "roles.yml").read_text(encoding="utf-8")),
        ),
        launchd_writers=Document(
            path=out_dir / "launchd-writers.yml",
            data=yaml.safe_load((out_dir / "launchd-writers.yml").read_text(encoding="utf-8")),
        ),
        user_scope=Document(
            path=out_dir / "user-scope.yml",
            data=yaml.safe_load((out_dir / "user-scope.yml").read_text(encoding="utf-8")),
        ),
    )
    assert validate_site_model(model, schemas) == []
    assert (out_dir / "site.nix").is_file()
    _validate_nix_subset((out_dir / "site.nix").read_text(encoding="utf-8"))
    assert (out_dir / "files/home/.config/synthetic-cli/config.toml").read_text(
        encoding="utf-8"
    ) == "enabled = true\n"
    nc_disk = json.loads((out_dir / "not-carried.json").read_text(encoding="utf-8"))
    assert "Mode 1 single-writer" in nc_disk["single_writer_disclosure"]
    assert len(nc_disk["not_carried"]) == 2
    assert (out_dir / nix_importer.OUTPUT_OWNERSHIP_MARKER).is_file()


def test_cli_refuses_secret_with_exit_2_and_zero_echo(tmp_path: Path) -> None:
    sentinel = "synthetic-cli-secret-sentinel-4242-never-echo"
    snap_path = tmp_path / "secret.json"
    snap_path.write_text(
        json.dumps(
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "leaky": {
                                "serviceConfig": {
                                    "Label": "com.example.synthetic.leaky",
                                    "ProgramArguments": ["/usr/local/bin/leaky"],
                                    "EnvironmentVariables": {"CLIENT_SECRET": sentinel},
                                }
                            }
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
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
            "--user",
            "alice",
        ],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        timeout=30,
    )
    assert proc.returncode == 2
    assert proc.stdout == ""
    assert "secret_field_refused" in proc.stderr
    assert sentinel not in proc.stderr


def test_cli_main_in_process_and_write_import_output_symlink_refusal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snap_path = tmp_path / "mini.json"
    snap_path.write_text('{"homebrew": {"casks": ["synthetic-app"]}}\n', encoding="utf-8")

    rc = cli_main(
        [
            "import",
            "--input",
            str(snap_path),
            "--platform",
            "darwin",
            "--scope",
            "user",
            "--user",
            "alice",
            "--format",
            "yaml",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    parsed = yaml.safe_load(captured.out)
    assert parsed["not_carried"][0]["option_path"] == "homebrew.casks"

    # Symlink output directory is refused fail-closed.
    real_out = tmp_path / "real-out"
    real_out.mkdir()
    sym_out = tmp_path / "sym-out"
    sym_out.symlink_to(real_out)
    res = import_nix_file(snap_path, platform="darwin", scope="user")
    with pytest.raises(UnsafePathError) as exc:
        write_import_output(res, sym_out)
    assert exc.value.code == "symlink_refused"

    # Invalid platform fails closed.
    with pytest.raises(NixImportError) as exc_plat:
        import_nix_snapshot({}, platform="windows")
    assert exc_plat.value.code == "invalid_option"


# ---------------------------------------------------------------------------
# Regression tests: PR #259 hardening (quoted-key secrets, launchd schedules,
# and repeated --output-dir reconciliation)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rel_path", "template"),
    [
        (".config/synthetic-app/creds.json", '{{"password": "{secret}"}}'),
        (".config/synthetic-app/nested.json", '{{"auth": {{"apiKey": "{secret}"}}}}'),
        (".config/synthetic-app/hyphen.json", '{{"auth": {{"client-secret": "{secret}"}}}}'),
        (".config/synthetic-app/unicode.json", '{{"\\u0070assword": "{secret}"}}'),
        (
            ".config/synthetic-app/dupkey.json",
            '{{"password": "{secret}", "password": ""}}',
        ),
        (".config/synthetic-app/container.json", '{{"secrets": {{"upstream": "{secret}"}}}}'),
        (".config/synthetic-app/list.json", '{{"tokens": ["{secret}"]}}'),
        (".config/synthetic-app/dq.toml", '"password" = "{secret}"\n'),
        (".config/synthetic-app/sq.toml", "'api_token' = '{secret}'\n"),
        (".config/synthetic-app/dotted.toml", 'auth."client-secret" = "{secret}"\n'),
        (".config/synthetic-app/inline.toml", 'auth = {{ "password" = "{secret}" }}\n'),
        (".config/synthetic-app/dq.yml", '"password": "{secret}"\n'),
        (".config/synthetic-app/sq.yml", "'client-secret': '{secret}'\n"),
        (".config/synthetic-app/flow.yml", '{{ "api_key": "{secret}" }}\n'),
        (".config/synthetic-app/block.yml", '"password": |\n  {secret}\n'),
        (".config/synthetic-app/seq.yml", '- "password": "{secret}"\n'),
        (".config/synthetic-app/jsonc.jsonc", '// synthetic comment\n{{"password": "{secret}",}}\n'),
    ],
)
def test_l6_secret_in_structured_and_quoted_key_files_refused_without_raw_echo(
    rel_path: str,
    template: str,
) -> None:
    sentinel = "synthetic-quoted-secret-sentinel-8811-never-echo"
    file_text = template.format(secret=sentinel)
    snapshot = {"home": {"file": {rel_path: {"text": file_text}}}}

    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "secret_field_refused"
    assert sentinel not in str(exc.value)


def test_l6_secret_quoted_json_not_carried_policy_excludes_without_echo(schemas: Schemas) -> None:
    sentinel = "synthetic-json-not-carried-sentinel-9922-never-echo"
    snapshot = {
        "home": {
            "file": {
                ".config/synthetic-app/creds.json": {
                    "text": json.dumps({"password": sentinel}),
                },
                ".config/synthetic-app/safe.json": {
                    "text": json.dumps(
                        {
                            "host": "app.example.invalid",
                            "password_required": False,
                            "password_min_length": 12,
                            "password": "",
                            "password_policy": {"hash_algo": "argon2"},
                        }
                    ),
                },
            }
        }
    }

    result = import_nix_snapshot(
        snapshot,
        options=ImportOptions(platform="darwin", scope="user", secret_policy="not_carried"),
    )
    _validate_result_against_schemas(result, schemas)
    assert sorted(result.staged_files.keys()) == ["files/home/.config/synthetic-app/safe.json"]
    assert [(e.option_path, e.reason) for e in result.not_carried] == [
        ("home.file..config/synthetic-app/creds.json.text", "secret_field_refused")
    ]
    assert sentinel not in result.to_json()
    assert sentinel not in result.to_yaml()
    assert result.nix_module is not None
    assert sentinel not in result.nix_module


def test_l6_yaml_alias_payload_does_not_expand_and_still_catches_quoted_secret() -> None:
    sentinel = "synthetic-yaml-alias-secret-sentinel-7733-never-echo"
    yaml_with_alias = (
        "a: &a [x, x, x, x]\n"
        "b: &b [*a, *a, *a, *a]\n"
        f'"password": "{sentinel}"\n'
    )
    snapshot = {"home": {"file": {".config/synthetic-app/alias.yml": {"text": yaml_with_alias}}}}

    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "secret_field_refused"
    assert sentinel not in str(exc.value)


def test_launchd_periodic_only_schedules_reported_not_carried_and_compile_truthfully(
    schemas: Schemas,
) -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "interval-only": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.interval-only",
                            "ProgramArguments": ["/usr/local/bin/interval-job"],
                            "StartInterval": 600,
                        }
                    },
                    "calendar-only": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.calendar-only",
                            "ProgramArguments": ["/usr/local/bin/calendar-job"],
                            "StartCalendarInterval": {"Hour": 4, "Minute": 30},
                        }
                    },
                }
            }
        }
    }

    result = import_nix_snapshot(
        snapshot,
        platform="darwin",
        scope="user",
        host="mac-sched.example.invalid",
        user="alice",
    )
    _validate_result_against_schemas(result, schemas)

    assert [(e.option_path, e.reason) for e in result.not_carried] == [
        (
            "launchd.user.agents.calendar-only.serviceConfig.StartCalendarInterval",
            "unsupported_family",
        ),
        (
            "launchd.user.agents.interval-only.serviceConfig.StartInterval",
            "unsupported_family",
        ),
    ]
    assert result.schedules == {
        "calendar-only": {"start_calendar_interval": [{"Hour": 4, "Minute": 30}]},
        "interval-only": {"start_interval": 600},
    }

    # Confirm the launchd supervisor renderer indeed omits schedule fields (leaving
    # both run_at_load and keep_alive false), proving why not_carried reporting is mandatory.
    launchd_plugin = load_plugin("supervisor", "launchd", tendcf_root=REPO_ROOT)
    for svc in result.services_doc["services"]:
        entry_id, entry_doc, errors = launchd_plugin.render_service_entry(
            svc,
            bundle=svc["bundle"],
            where="services.yml",
            schema_version=9,
        )
        assert errors == []
        assert entry_id == svc["launchd"]["label"]
        assert entry_doc is not None
        assert entry_doc["unit"]["launchd"]["run_at_load"] is False
        assert entry_doc["unit"]["launchd"]["keep_alive"] is False


def test_write_import_output_reconciles_stale_user_scope_and_staged_files_on_repeat(
    tmp_path: Path,
    schemas: Schemas,
) -> None:
    out_dir = tmp_path / "reused-out"
    out_dir.mkdir()

    # Run 1: fresh empty directory -> creates ownership marker + managed files.
    snap_with_files = {
        "launchd": {
            "user": {
                "agents": {
                    "demo": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.demo",
                            "ProgramArguments": ["/usr/local/bin/demo"],
                            "RunAtLoad": True,
                        }
                    }
                }
            }
        },
        "home": {
            "file": {
                ".config/synthetic/a.toml": {"text": "a = 1\n"},
                ".config/synthetic/b.toml": {"text": "b = 2\n"},
            }
        },
    }
    res1 = import_nix_snapshot(snap_with_files, platform="darwin", scope="user")
    _validate_result_against_schemas(res1, schemas)
    write_import_output(res1, out_dir, output_format="yaml", write_nix=True)

    # Add operator-authored files AFTER Run 1 (outside ownership marker) — must survive all repeats!
    unrelated = out_dir / "README.txt"
    unrelated.write_text("operator-note\n", encoding="utf-8")
    handwritten_file = out_dir / "files" / "handwritten.conf"
    handwritten_file.write_text("manual = true\n", encoding="utf-8")

    user_scope_file = out_dir / OPTIONAL_SITE_FILES["user_scope"]
    assert user_scope_file.is_file()
    assert (out_dir / "site.nix").is_file()
    assert (out_dir / "files/home/.config/synthetic/a.toml").is_file()
    assert (out_dir / "files/home/.config/synthetic/b.toml").is_file()

    # Run 2: repeat into the same --output-dir with ZERO managed files -> stale
    # marker-owned user-scope.yml and staged files/home/* MUST be removed while
    # hand-written README.txt and files/handwritten.conf remain untouched.
    snap_no_files = {
        "launchd": {
            "user": {
                "agents": {
                    "demo": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.demo",
                            "ProgramArguments": ["/usr/local/bin/demo"],
                            "RunAtLoad": True,
                        }
                    }
                }
            }
        }
    }
    res2 = import_nix_snapshot(snap_no_files, platform="darwin", scope="user")
    _validate_result_against_schemas(res2, schemas)
    write_import_output(res2, out_dir, output_format="yaml", write_nix=True)

    assert not user_scope_file.exists()
    assert not (out_dir / "files/home").exists()
    assert handwritten_file.read_text(encoding="utf-8") == "manual = true\n"
    assert unrelated.read_text(encoding="utf-8") == "operator-note\n"

    # Run 3: repeat with ONE replacement file and write_nix=False -> stale site.nix
    # is removed and only the replacement staged file exists.
    snap_one_file = {
        "home": {
            "file": {
                ".config/synthetic/c.toml": {"text": "c = 3\n"},
            }
        }
    }
    res3 = import_nix_snapshot(snap_one_file, platform="darwin", scope="user")
    _validate_result_against_schemas(res3, schemas)
    write_import_output(res3, out_dir, output_format="yaml", write_nix=False)

    assert user_scope_file.is_file()
    assert not (out_dir / "site.nix").exists()
    assert not (out_dir / "files/home/.config/synthetic/a.toml").exists()
    assert not (out_dir / "files/home/.config/synthetic/b.toml").exists()
    assert (out_dir / "files/home/.config/synthetic/c.toml").read_text(encoding="utf-8") == "c = 3\n"
    assert handwritten_file.read_text(encoding="utf-8") == "manual = true\n"

    # Run 4: switch format from YAML to JSON with zero files -> stale .yml Site Model
    # files (including user-scope.yml) and staged files/home/* are removed cleanly,
    # while hand-written files survive untouched.
    write_import_output(res2, out_dir, output_format="json", write_nix=False)
    for stem in ("services", "roles", "launchd-writers", "user-scope"):
        assert not (out_dir / f"{stem}.yml").exists()
    assert (out_dir / "services.json").is_file()
    assert (out_dir / "roles.json").is_file()
    assert (out_dir / "launchd-writers.json").is_file()
    assert not (out_dir / "user-scope.json").exists()
    assert not (out_dir / "files/home").exists()
    assert handwritten_file.read_text(encoding="utf-8") == "manual = true\n"
    assert unrelated.read_text(encoding="utf-8") == "operator-note\n"


def test_write_import_output_refuses_symlinked_stale_artifacts_before_mutation(
    tmp_path: Path,
) -> None:
    sentinel_target = tmp_path / "outside-target.txt"
    sentinel_target.write_text("do-not-delete\n", encoding="utf-8")

    # 1. Symlinked stale user-scope.yml listed in marker is refused without unlinking target.
    out_a = tmp_path / "out-symlink-us"
    out_a.mkdir()
    (out_a / nix_importer.OUTPUT_OWNERSHIP_MARKER).write_text(
        json.dumps({"importer_version": 1, "managed_files": ["user-scope.yml"]}),
        encoding="utf-8",
    )
    (out_a / "user-scope.yml").symlink_to(sentinel_target)
    res_empty = import_nix_snapshot({}, platform="darwin", scope="user")
    with pytest.raises(UnsafePathError) as exc_us:
        write_import_output(res_empty, out_a, output_format="yaml")
    assert exc_us.value.code == "symlink_refused"
    assert sentinel_target.read_text(encoding="utf-8") == "do-not-delete\n"
    assert not (out_a / "services.yml").exists()

    # 2. Symlinked staged file inside files/ listed in marker is refused without unlinking target.
    out_b = tmp_path / "out-symlink-staged"
    nested = out_b / "files" / "home"
    nested.mkdir(parents=True)
    (out_b / nix_importer.OUTPUT_OWNERSHIP_MARKER).write_text(
        json.dumps({"importer_version": 1, "managed_files": ["files/home/evil.conf"]}),
        encoding="utf-8",
    )
    (nested / "evil.conf").symlink_to(sentinel_target)
    with pytest.raises(UnsafePathError) as exc_staged:
        write_import_output(res_empty, out_b, output_format="yaml")
    assert exc_staged.value.code == "symlink_refused"
    assert sentinel_target.read_text(encoding="utf-8") == "do-not-delete\n"
    assert not (out_b / "services.yml").exists()


# ---------------------------------------------------------------------------
# Regression tests: R1 review findings (H1, M1–M5, L1–L3, N2)
# ---------------------------------------------------------------------------


# Dynamic synthetic token builders so static secret scanners (Gitleaks / GitGuardian)
# never trigger on test fixtures while the runtime strings tested are exact.
_SYNTH_GH_TOKEN = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWX" + "0123"
_SYNTH_VAULT_TOKEN = "hvs." + "syntheticvaulttoken12345"
_SYNTH_GIT_CRED_URL = "https://alice:" + "synthetic-git-cred" + "@git.example.invalid\n"
_SYNTH_DOCKER_B64 = "YWxpY2U6" + "c3ludGhldGljLXB3"


@pytest.mark.parametrize(
    ("label", "snapshot", "sentinel"),
    [
        (
            "launchd-bearer-header",
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "curl-agent": {
                                "serviceConfig": {
                                    "Label": "com.example.synthetic.curl-agent",
                                    "ProgramArguments": [
                                        "/usr/bin/curl",
                                        "-H",
                                        "Authorization: Bearer " + "abcdefghijklmnop" + "1234",
                                    ],
                                }
                            }
                        }
                    }
                }
            },
            "abcdefghijklmnop" + "1234",
        ),
        (
            "launchd-token-flag-pair",
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "tok-agent": {
                                "serviceConfig": {
                                    "Label": "com.example.synthetic.tok-agent",
                                    "ProgramArguments": [
                                        "/usr/local/bin/x",
                                        "--token",
                                        _SYNTH_GH_TOKEN,
                                    ],
                                }
                            }
                        }
                    }
                }
            },
            _SYNTH_GH_TOKEN,
        ),
        (
            "launchd-equals-secret-flag",
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "eq-agent": {
                                "serviceConfig": {
                                    "Label": "com.example.synthetic.eq-agent",
                                    "ProgramArguments": [
                                        "/usr/local/bin/x",
                                        "--api-key=" + "synthetic-inline-apikey-9901",
                                    ],
                                }
                            }
                        }
                    }
                }
            },
            "synthetic-inline-apikey-9901",
        ),
        (
            "launchd-description-secret",
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "desc-agent": {
                                "description": "Sync with " + _SYNTH_GH_TOKEN,
                                "serviceConfig": {
                                    "Label": "com.example.synthetic.desc-agent",
                                    "ProgramArguments": ["/usr/local/bin/x"],
                                },
                            }
                        }
                    }
                }
            },
            _SYNTH_GH_TOKEN,
        ),
        (
            "launchd-workdir-secret",
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "wd-agent": {
                                "serviceConfig": {
                                    "Label": "com.example.synthetic.wd-agent",
                                    "ProgramArguments": ["/usr/local/bin/x"],
                                    "WorkingDirectory": "/tmp/" + _SYNTH_GH_TOKEN,
                                }
                            }
                        }
                    }
                }
            },
            _SYNTH_GH_TOKEN,
        ),
    ],
)
def test_h1_secrets_in_launchd_argv_and_metadata_refused_and_redacted(
    label: str,
    snapshot: dict[str, Any],
    sentinel: str,
) -> None:
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "secret_field_refused", label
    assert sentinel not in str(exc.value)

    res_nc = import_nix_snapshot(
        snapshot,
        options=ImportOptions(platform="darwin", scope="user", secret_policy="not_carried"),
    )
    assert sentinel not in res_nc.to_json()
    assert any(e.reason == "secret_field_refused" for e in res_nc.not_carried)


def test_h1_secrets_in_systemd_execstart_and_unit_tokens_refused() -> None:
    pw_sentinel = "hunter2hunter2"
    snap_pw = {
        "systemd": {
            "user": {
                "services": {
                    "worker": {
                        "serviceConfig": {
                            "ExecStart": f"/usr/bin/x --password {pw_sentinel}",
                        }
                    }
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc1:
        import_nix_snapshot(snap_pw, platform="linux", scope="user")
    assert exc1.value.code == "secret_field_refused"
    assert pw_sentinel not in str(exc1.value)

    res_nc = import_nix_snapshot(
        snap_pw,
        options=ImportOptions(platform="linux", scope="user", secret_policy="not_carried"),
    )
    assert res_nc.services_doc["services"] == []
    assert pw_sentinel not in res_nc.to_json()

    tok_sentinel = _SYNTH_GH_TOKEN
    snap_after = {
        "systemd": {
            "user": {
                "services": {
                    "worker": {
                        "after": [f"{tok_sentinel}.service"],
                        "serviceConfig": {"ExecStart": "/usr/bin/x"},
                    }
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc2:
        import_nix_snapshot(snap_after, platform="linux", scope="user")
    assert exc2.value.code == "secret_field_refused"
    assert tok_sentinel not in str(exc2.value)


@pytest.mark.parametrize(
    ("relpath", "content", "sentinel"),
    [
        (".netrc", "machine api.example.invalid login alice password synthetic-netrc-pw\n", "synthetic-netrc-pw"),
        (".pgpass", "db.example.invalid:5432:app:alice:synthetic-pgpass-pw\n", "synthetic-pgpass-pw"),
        (
            ".docker/config.json",
            json.dumps({"auths": {"https://registry.example.invalid": {"auth": _SYNTH_DOCKER_B64}}}),
            _SYNTH_DOCKER_B64,
        ),
        (".kube/config", "apiVersion: v1\nclusters: []\n", "apiVersion"),
        (".git-credentials", _SYNTH_GIT_CRED_URL, "synthetic-git-cred"),
        (".pypirc", "[pypi]\nusername = __token__\n", "__token__"),
        (".vault-token", _SYNTH_VAULT_TOKEN + "\n", _SYNTH_VAULT_TOKEN),
        (".config/hub", "github.com:\n- user: alice\n", "github.com"),
        (".m2/settings.xml", "<settings><servers/></settings>\n", "<settings>"),
        (".terraformrc", 'credentials "app.terraform.io" { token = "synthetic-tf-token-9911" }\n', "synthetic-tf-token-9911"),
    ],
)
def test_m1_credential_home_files_refused_without_echo(
    relpath: str,
    content: str,
    sentinel: str,
) -> None:
    snapshot = {"home": {"file": {relpath: {"text": content}}}}
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "secret_field_refused"
    assert sentinel not in str(exc.value)

    res_nc = import_nix_snapshot(
        snapshot,
        options=ImportOptions(platform="darwin", scope="user", secret_policy="not_carried"),
    )
    assert res_nc.staged_files == {}
    assert any(e.reason == "secret_field_refused" for e in res_nc.not_carried)
    assert content not in res_nc.to_json()


def test_m1_docker_auth_key_and_high_entropy_key_assignment_in_arbitrary_file_refused() -> None:
    b64_sentinel = "YWxpY2U6" + "c3ludGhldGljLWRvY2tlci1hdXRo"
    snap_auth = {
        "home": {
            "file": {
                ".config/synthetic/registry.json": {
                    "text": json.dumps({"auths": {"https://reg.example.invalid": {"auth": b64_sentinel}}})
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc1:
        import_nix_snapshot(snap_auth, platform="darwin", scope="user")
    assert exc1.value.code == "secret_field_refused"
    assert b64_sentinel not in str(exc1.value)

    hex_sentinel = "0123456789abcdef" * 2
    snap_hex = {
        "home": {
            "file": {
                ".config/synthetic/app.conf": {
                    "text": f"key = {hex_sentinel}\n",
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc2:
        import_nix_snapshot(snap_hex, platform="darwin", scope="user")
    assert exc2.value.code == "secret_field_refused"
    assert hex_sentinel not in str(exc2.value)


def test_m2_write_import_output_refuses_non_empty_unmanaged_directory(tmp_path: Path) -> None:
    site_dir = tmp_path / "existing-site"
    (site_dir / "files").mkdir(parents=True)
    handwritten = site_dir / "files" / "handwritten.conf"
    handwritten.write_text("keep-me = true\n", encoding="utf-8")
    user_scope = site_dir / "user-scope.yml"
    user_scope.write_text("hand-authored-user-scope: true\n", encoding="utf-8")
    services_json = site_dir / "services.json"
    services_json.write_text('{"hand_authored": true}\n', encoding="utf-8")

    res = import_nix_snapshot({}, platform="darwin", scope="user")
    with pytest.raises(NixImportError) as exc:
        write_import_output(res, site_dir, output_format="yaml")
    assert exc.value.code == "unmanaged_output_dir"

    # Zero destruction: all three pre-existing files remain byte-for-byte intact.
    assert handwritten.read_text(encoding="utf-8") == "keep-me = true\n"
    assert user_scope.read_text(encoding="utf-8") == "hand-authored-user-scope: true\n"
    assert services_json.read_text(encoding="utf-8") == '{"hand_authored": true}\n'
    assert not (site_dir / "services.yml").exists()
    assert not (site_dir / nix_importer.OUTPUT_OWNERSHIP_MARKER).exists()


def test_m3_literal_env_values_go_to_not_carried_without_inventing_secret_deps(
    schemas: Schemas,
) -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "env-demo": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.env-demo",
                            "ProgramArguments": ["/usr/local/bin/env-demo"],
                            "EnvironmentVariables": {
                                "LANG": "en_US.UTF-8",
                                "FOO": "bar",
                                "REAL_SECRET_REF": "REAL_SECRET_REF",
                            },
                        }
                    }
                }
            }
        }
    }
    res = import_nix_snapshot(snapshot, platform="darwin", scope="user")
    _validate_result_against_schemas(res, schemas)
    svc = res.services_doc["services"][0]
    assert svc["env"] == {"REAL_SECRET_REF": "REAL_SECRET_REF"}
    assert svc["requires"] == ["secret:REAL_SECRET_REF"]
    nc = {e.option_path: e.reason for e in res.not_carried}
    assert nc["launchd.user.agents.env-demo.serviceConfig.EnvironmentVariables.LANG"] == "unsupported_family"
    assert nc["launchd.user.agents.env-demo.serviceConfig.EnvironmentVariables.FOO"] == "unsupported_family"
    assert "en_US.UTF-8" not in res.to_json()


def test_m4_homebrew_not_carried_cites_stage10_and_262_rulings() -> None:
    res = import_nix_snapshot(
        {"homebrew": {"casks": ["synthetic-app"], "onActivation": {"autoUpdate": True}}},
        platform="darwin",
        scope="user",
    )
    assert len(res.not_carried) == 2
    for entry in res.not_carried:
        assert entry.reason == "unsupported_family"
        assert "Stage 10" in entry.detail
        assert "Unattested external installs" in entry.detail


def test_m5_user_scope_rejects_mismatched_username_on_launchd_and_systemd() -> None:
    snap_darwin = {
        "launchd": {
            "user": {
                "agents": {
                    "cross-user": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.cross-user",
                            "ProgramArguments": ["/usr/local/bin/cross-user"],
                            "UserName": "bob",
                        }
                    }
                }
            }
        }
    }
    res_d = import_nix_snapshot(snap_darwin, platform="darwin", scope="user", user="alice")
    assert res_d.services_doc["services"] == []
    assert [(e.option_path, e.reason) for e in res_d.not_carried] == [
        ("launchd.user.agents.cross-user.serviceConfig.UserName", "privileged_scope_refused")
    ]

    snap_linux = {
        "systemd": {
            "user": {
                "services": {
                    "cross-user": {
                        "serviceConfig": {
                            "ExecStart": "/usr/local/bin/cross-user",
                            "User": "bob",
                        }
                    }
                }
            }
        }
    }
    res_l = import_nix_snapshot(snap_linux, platform="linux", scope="user", user="alice")
    assert res_l.services_doc["services"] == []
    assert [(e.option_path, e.reason) for e in res_l.not_carried] == [
        ("systemd.user.services.cross-user.serviceConfig.User", "privileged_scope_refused")
    ]


@pytest.mark.parametrize("reserved", ["device-trust", "supervision"])
def test_l1_reserved_privileged_domains_and_roles_refused(reserved: str) -> None:
    with pytest.raises(NixImportError) as exc1:
        import_nix_snapshot({}, platform="darwin", scope="user", domain=reserved)
    assert exc1.value.code == "reserved_privileged_name"

    with pytest.raises(NixImportError) as exc2:
        import_nix_snapshot({}, platform="darwin", scope="user", user_scope_domain=reserved)
    assert exc2.value.code == "reserved_privileged_name"

    with pytest.raises(NixImportError) as exc3:
        import_nix_snapshot({}, platform="darwin", scope="user", role=reserved)
    assert exc3.value.code == "reserved_privileged_name"


@pytest.mark.parametrize(
    "etc_rel",
    [
        "sudoers",
        "sudoers.d/alice",
        "pam.d/sudo",
        "ssh/sshd_config",
        "shadow",
        "nix/nix.conf",
        "launchd.conf",
        "paths.d/custom",
        "ssl/private/server.key",
    ],
)
def test_l2_host_scope_privileged_etc_paths_refused_to_not_carried(etc_rel: str) -> None:
    snapshot = {"environment": {"etc": {etc_rel: {"text": "synthetic\n"}}}}
    res = import_nix_snapshot(snapshot, platform="linux", scope="host")
    assert res.user_scope_doc is None
    assert res.staged_files == {}
    assert [(e.option_path, e.reason) for e in res.not_carried] == [
        (f"environment.etc.{etc_rel}", "privileged_scope_refused")
    ]


def test_l3_secret_shaped_attribute_key_redacted_in_option_path() -> None:
    tok = _SYNTH_GH_TOKEN
    snapshot = {"programs": {tok: {"enable": True}}}
    res = import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert tok not in res.to_json()
    assert res.not_carried[0].option_path == "programs.<redacted-segment>.enable"


def test_n2_cli_requires_user_and_exposes_secret_policy_and_user_scope_flags(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    snap_path = tmp_path / "flags.json"
    snap_path.write_text(
        json.dumps(
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "agent": {
                                "serviceConfig": {
                                    "Label": "com.example.synthetic.agent",
                                    "ProgramArguments": ["/usr/local/bin/agent"],
                                    "EnvironmentVariables": {"API_SECRET": "synthetic-secret-9988"},
                                }
                            }
                        }
                    }
                },
                "home": {
                    "file": {
                        ".config/synthetic/demo.toml": {"text": "ok = true\n"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc_missing_user:
        cli_main(["import", "--input", str(snap_path), "--platform", "darwin"])
    assert exc_missing_user.value.code == 2

    rc = cli_main(
        [
            "import",
            "--input",
            str(snap_path),
            "--platform",
            "darwin",
            "--scope",
            "user",
            "--user",
            "bob",
            "--secret-policy",
            "not_carried",
            "--user-scope-domain",
            "custom-files",
            "--user-scope-bundle",
            "custom-bundle",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "synthetic-secret-9988" not in json.dumps(payload)
    assert "custom-files" in payload["site_model"]["user_scope"]["domains"]
    assert "custom-bundle" in payload["site_model"]["user_scope"]["bundles"]
    assert payload["site_model"]["user_scope"]["files"][0]["user"] == "bob"


# ---------------------------------------------------------------------------
# Regression tests: R2 Opus Low/Nit follow-ups (R2-L1..L5, R2-N1, R2-N2)
# ---------------------------------------------------------------------------

_SYNTH_GHS_TOKEN = "ghs_" + "ZYXWVUTSRQPONMLK" + "9876"
_SYNTH_SK_TOKEN = "sk-" + "proj-" + "synthkey" + "1234567890"
_SYNTH_SK_RAW = "sk-" + "synth0123456789ab"
_SYNTH_AWS_KEY = "AKIA" + "SYNTH012" + "3456789A"
_SYNTH_SLACK_TOKEN = "xoxb-" + "12345678" + "-synth99"
_SYNTH_JWT_TOKEN = (
    "eyJ" + "syntheticHDR" + "."
    + "eyJ" + "syntheticPLD" + "."
    + "sig" + "syntheticSIG99"
)
_SYNTH_HEX_PUBKEY = "0123456789abcdef" * 4
_SYNTH_PRIV_PEM = (
    "-----" + "BEGIN ED25519 PRIVATE KEY" + "-----\n"
    "SYNTHETIC\n"
    "-----" + "END ED25519 PRIVATE KEY" + "-----\n"
)


@pytest.mark.parametrize(
    ("raw_path", "must_not_contain"),
    [
        ("programs.prefix_" + _SYNTH_GH_TOKEN + ".enable", _SYNTH_GH_TOKEN),
        ("programs.prefix" + _SYNTH_GH_TOKEN + ".enable", _SYNTH_GH_TOKEN),
        ("programs.svc" + _SYNTH_GHS_TOKEN + ".enable", _SYNTH_GHS_TOKEN),
        ("programs.prefix_" + _SYNTH_SK_RAW + ".enable", _SYNTH_SK_RAW),
        ("programs.prefix" + _SYNTH_SK_TOKEN + ".enable", _SYNTH_SK_TOKEN),
        ("programs.prefix" + _SYNTH_AWS_KEY + "_suf.enable", _SYNTH_AWS_KEY),
        ("programs.prefix" + _SYNTH_SLACK_TOKEN + ".enable", _SYNTH_SLACK_TOKEN),
        ("programs.prefix_" + _SYNTH_JWT_TOKEN + ".enable", "syntheticPLD"),
    ],
)
def test_r2_l1_opaque_option_path_redacts_glued_secret_tokens(
    raw_path: str,
    must_not_contain: str,
) -> None:
    redacted = nix_importer._opaque_option_path(raw_path)
    assert must_not_contain not in redacted
    assert "<redacted-segment>" in redacted


def test_r2_l1_opaque_option_path_preserves_benign_disk_and_task_names() -> None:
    assert (
        nix_importer._opaque_option_path("systemd.services.disk-full-guard-monitor.serviceConfig")
        == "systemd.services.disk-full-guard-monitor.serviceConfig"
    )
    assert (
        nix_importer._opaque_option_path("home.file..config/task-configuration/app.toml")
        == "home.file..config/task-configuration/app.toml"
    )


@pytest.mark.parametrize(
    ("platform", "scope", "snapshot", "sentinel"),
    [
        (
            "linux",
            "user",
            {
                "systemd": {
                    "user": {
                        "services": {
                            "svc_" + _SYNTH_GH_TOKEN: {
                                "serviceConfig": {"ExecStart": "/usr/local/bin/worker"}
                            }
                        }
                    }
                }
            },
            _SYNTH_GH_TOKEN,
        ),
        (
            "linux",
            "user",
            {
                "systemd": {
                    "user": {
                        "services": {
                            "svc" + _SYNTH_AWS_KEY: {
                                "serviceConfig": {"ExecStart": "/usr/local/bin/worker"}
                            }
                        }
                    }
                }
            },
            _SYNTH_AWS_KEY,
        ),
        (
            "darwin",
            "user",
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "agent_" + _SYNTH_SK_RAW: {
                                "serviceConfig": {"ProgramArguments": ["/usr/local/bin/worker"]}
                            }
                        }
                    }
                }
            },
            _SYNTH_SK_RAW,
        ),
        (
            "darwin",
            "user",
            {
                "home": {
                    "file": {
                        ".config/safe/cfg.toml": {
                            "target": ".config/dir_" + _SYNTH_GH_TOKEN + "/cfg.toml",
                            "text": "ok = true\n",
                        }
                    }
                }
            },
            _SYNTH_GH_TOKEN,
        ),
        (
            "darwin",
            "user",
            {
                "home": {
                    "file": {
                        ".config/dir_" + _SYNTH_SLACK_TOKEN + "/cfg.toml": {
                            "text": "ok = true\n",
                        }
                    }
                }
            },
            _SYNTH_SLACK_TOKEN,
        ),
        (
            "linux",
            "host",
            {
                "environment": {
                    "etc": {
                        "synth/file_" + _SYNTH_GH_TOKEN + ".conf": {
                            "text": "ok = true\n",
                        }
                    }
                }
            },
            _SYNTH_GH_TOKEN,
        ),
    ],
)
def test_r2_l1_secret_shaped_derived_names_and_paths_routed_through_secret_policy(
    platform: str,
    scope: str,
    snapshot: dict[str, Any],
    sentinel: str,
) -> None:
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform=platform, scope=scope)
    assert exc.value.code == "secret_field_refused"
    assert sentinel not in str(exc.value)

    res_nc = import_nix_snapshot(
        snapshot,
        options=ImportOptions(platform=platform, scope=scope, secret_policy="not_carried"),
    )
    assert res_nc.services_doc["services"] == []
    assert res_nc.systemd_metadata == {}
    assert res_nc.staged_files == {}
    assert res_nc.user_scope_doc is None
    assert any(e.reason == "secret_field_refused" for e in res_nc.not_carried)
    assert sentinel not in res_nc.to_json()
    assert sentinel not in res_nc.to_yaml()
    assert res_nc.nix_module is not None
    assert sentinel not in res_nc.nix_module


_SYNTH_PW_PART = "synthpw" + "8842"


@pytest.mark.parametrize(
    ("label", "argv"),
    [
        ("curl-dash-u-sep", ["/usr/bin/curl", "-u", "alice:" + _SYNTH_PW_PART]),
        ("curl-dash-u-glued", ["/usr/bin/curl", "-ualice:" + _SYNTH_PW_PART]),
        ("curl-dash-u-eq", ["/usr/bin/curl", "-u=alice:" + _SYNTH_PW_PART]),
        ("curl-dash-u-empty-user", ["/usr/bin/curl", "-u", ":" + _SYNTH_PW_PART]),
        ("curl-user-sep", ["/usr/bin/curl", "--user", "alice:" + _SYNTH_PW_PART]),
        ("curl-user-eq", ["/usr/bin/curl", "--user=alice:" + _SYNTH_PW_PART]),
        ("curl-proxy-user-sep", ["/usr/bin/curl", "--proxy-user", "bob:" + _SYNTH_PW_PART]),
        ("curl-proxy-user-eq", ["/usr/bin/curl", "--proxy-user=bob:" + _SYNTH_PW_PART]),
        ("mysql-dash-p-glued", ["/usr/bin/mysql", "-u", "alice", "-p" + _SYNTH_PW_PART]),
        ("mysql-dash-p-sep", ["/usr/bin/mysql", "-u", "alice", "-p", _SYNTH_PW_PART]),
        ("mysql-dash-p-eq", ["/usr/bin/mysql", "-p=" + _SYNTH_PW_PART]),
        ("mariadb-dash-p-glued", ["/usr/bin/mariadb", "-p" + _SYNTH_PW_PART]),
        ("sshpass-dash-p-sep", ["/usr/bin/sshpass", "-p", _SYNTH_PW_PART, "ssh", "alice@host"]),
        ("redis-cli-dash-a-sep", ["/usr/bin/redis-cli", "-a", _SYNTH_PW_PART]),
        ("redis-cli-dash-a-glued", ["/usr/bin/redis-cli", "-a" + _SYNTH_PW_PART]),
        ("redis-cli-dash-a-eq", ["/usr/bin/redis-cli", "-a=" + _SYNTH_PW_PART]),
        (
            "pg-dump-pgpassword-env",
            ["/usr/bin/env", "PG" + "PASSWORD=" + _SYNTH_PW_PART, "/usr/bin/pg_dump", "-p", "5432", "-a", "mydb"],
        ),
        (
            "pg-isready-pgpassword-env",
            ["/usr/bin/env", "PG" + "PASSWORD=" + _SYNTH_PW_PART, "/usr/bin/pg_isready", "-p5432"],
        ),
    ],
)
def test_r2_l2_argv_short_flag_and_user_pass_creds_refused_without_echo(
    label: str,
    argv: list[str],
) -> None:
    snapshot = {
        "systemd": {
            "user": {
                "services": {
                    "client": {
                        "serviceConfig": {"ExecStart": argv},
                    }
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="linux", scope="user")
    assert exc.value.code == "secret_field_refused", label
    assert _SYNTH_PW_PART not in str(exc.value), label

    res_nc = import_nix_snapshot(
        snapshot,
        options=ImportOptions(platform="linux", scope="user", secret_policy="not_carried"),
    )
    assert res_nc.services_doc["services"] == [], label
    assert _SYNTH_PW_PART not in res_nc.to_json(), label
    assert any(e.reason == "secret_field_refused" for e in res_nc.not_carried), label


@pytest.mark.parametrize(
    "argv",
    [
        ["/usr/bin/curl", "-u", "alice"],
        ["/usr/bin/curl", "--user", "alice"],
        ["/usr/bin/curl", "-u", "alice:"],
        ["/usr/bin/mysql", "-u", "alice", "-p"],
        ["/usr/bin/mysql", "-u", "alice", "-p", ""],
        ["/usr/bin/mysql", "-u", "alice", "-p", "-h", "db.example.invalid"],
        ["/usr/bin/mysql", "--port=3306"],
        ["/usr/bin/mysql", "-ualice", "-hdb.alpha.invalid", "-P3306"],
        ["/usr/bin/pg_isready", "-h", "127.0.0.1", "-p", "5432"],
        ["/usr/bin/pg_isready", "-p5432"],
        ["/usr/bin/pg_dump", "-p", "5432", "-a", "mydb"],
        ["/usr/bin/custom-server", "-p", "8080"],
        ["/usr/bin/custom-server", "-a", "mode"],
    ],
)
def test_r2_l2_non_secret_short_flags_allowed(argv: list[str]) -> None:
    snapshot = {
        "systemd": {
            "user": {
                "services": {
                    "client": {"serviceConfig": {"ExecStart": argv}},
                }
            }
        }
    }
    res = import_nix_snapshot(snapshot, platform="linux", scope="user")
    assert [s["name"] for s in res.services_doc["services"]] == ["client"]


@pytest.mark.parametrize(
    "argv",
    [
        ["/usr/local/bin/app", "--password-file", "/run/secrets/db-pass"],
        ["/usr/local/bin/app", "--token-file=/run/secrets/api-tok"],
        ["/usr/local/bin/app", "--api_path", "/run/secrets/api"],
        ["/usr/local/bin/app", "--auth-path=/run/secrets/auth"],
        ["/usr/local/bin/app", "--credential_dir", "/var/lib/creds"],
        ["/usr/local/bin/app", "--secret-dir=/run/secrets"],
        ["/usr/local/bin/app", "--ssh-key", "/etc/ssh/id_ed25519"],
        ["/usr/local/bin/app", "--ssh-key=/etc/ssh/id_ed25519"],
        ["/usr/local/bin/app", "--public-key", _SYNTH_HEX_PUBKEY],
    ],
)
def test_r2_l3_path_reference_flags_and_public_key_allowed(
    argv: list[str],
    schemas: Schemas,
) -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "runner": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.runner",
                            "ProgramArguments": argv,
                        }
                    }
                }
            }
        }
    }
    res = import_nix_snapshot(snapshot, platform="darwin", scope="user")
    _validate_result_against_schemas(res, schemas)
    assert [s["name"] for s in res.services_doc["services"]] == ["runner"]


@pytest.mark.parametrize(
    ("argv", "sentinel"),
    [
        (["/usr/local/bin/app", "--password-file", "rel/secret-val"], "secret-val"),
        (["/usr/local/bin/app", "--ssh-key", "inline-key-value"], "inline-key-value"),
        (["/usr/local/bin/app", "--password-file", "/run/secrets/" + _SYNTH_GH_TOKEN], _SYNTH_GH_TOKEN),
    ],
)
def test_r2_l3_non_path_or_secret_bearing_path_flags_still_refused(
    argv: list[str],
    sentinel: str,
) -> None:
    snapshot = {
        "launchd": {
            "user": {
                "agents": {
                    "runner": {
                        "serviceConfig": {
                            "Label": "com.example.synthetic.runner",
                            "ProgramArguments": argv,
                        }
                    }
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="darwin", scope="user")
    assert exc.value.code == "secret_field_refused"
    assert sentinel not in str(exc.value)


def test_r2_l3_public_key_material_allowed_but_private_or_secret_key_refused(
    schemas: Schemas,
) -> None:
    safe_snapshot = {
        "home": {
            "file": {
                ".config/synthetic/trust.toml": {
                    "text": (
                        f'public_key = "{_SYNTH_HEX_PUBKEY}"\n'
                        f'ssh_public_key = "{_SYNTH_HEX_PUBKEY}"\n'
                        f'auth_public_key = "{_SYNTH_HEX_PUBKEY}"\n'
                    ),
                },
                ".config/synthetic/trust.json": {
                    "text": json.dumps({"publicKey": _SYNTH_HEX_PUBKEY}),
                },
            }
        },
        "systemd": {
            "user": {
                "services": {
                    "verifier": {
                        "serviceConfig": {
                            "ExecStart": "/usr/local/bin/verifier",
                            "Environment": [f"PUBLIC_KEY={_SYNTH_HEX_PUBKEY}"],
                        }
                    }
                }
            }
        },
    }
    res = import_nix_snapshot(safe_snapshot, platform="linux", scope="user")
    _validate_result_against_schemas(res, schemas)
    assert len(res.staged_files) == 2

    priv_in_pubkey = {
        "home": {
            "file": {
                ".config/synthetic/bad.json": {
                    "text": json.dumps({"public_key": _SYNTH_PRIV_PEM}),
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc1:
        import_nix_snapshot(priv_in_pubkey, platform="linux", scope="user")
    assert "SYNTHETIC" not in str(exc1.value)

    secret_suffix = {
        "home": {
            "file": {
                ".config/synthetic/bad2.toml": {
                    "text": 'public_key_secret = "' + _SYNTH_PW_PART + '"\n',
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc2:
        import_nix_snapshot(secret_suffix, platform="linux", scope="user")
    assert _SYNTH_PW_PART not in str(exc2.value)


def test_r2_l4_single_writer_disclosure_covers_darwin_host_etc_and_linux_user_systemd(
    schemas: Schemas,
) -> None:
    darwin_etc = import_nix_snapshot(
        {"environment": {"etc": {"synthetic/app.conf": {"text": "mode = ok\n"}}}},
        platform="darwin",
        scope="host",
    )
    _validate_result_against_schemas(darwin_etc, schemas)
    assert darwin_etc.single_writer_disclosure is not None
    assert "Mode 1 single-writer" in darwin_etc.single_writer_disclosure

    darwin_etc_refused = import_nix_snapshot(
        {"environment": {"etc": {"sudoers.d/alice": {"text": "synthetic\n"}}}},
        platform="darwin",
        scope="host",
    )
    assert darwin_etc_refused.single_writer_disclosure is None

    linux_user_svc = import_nix_snapshot(
        {
            "systemd": {
                "user": {
                    "services": {
                        "hm-agent": {"serviceConfig": {"ExecStart": "/usr/local/bin/hm-agent"}}
                    }
                }
            }
        },
        platform="linux",
        scope="user",
    )
    _validate_result_against_schemas(linux_user_svc, schemas)
    assert linux_user_svc.single_writer_disclosure is not None
    assert "Mode 1 single-writer" in linux_user_svc.single_writer_disclosure

    linux_host_only = import_nix_snapshot(
        {
            "systemd": {
                "services": {
                    "sys-svc": {"serviceConfig": {"ExecStart": "/usr/local/bin/sys-svc"}}
                }
            },
            "environment": {"etc": {"synthetic/sys.conf": {"text": "ok = true\n"}}},
        },
        platform="linux",
        scope="host",
    )
    _validate_result_against_schemas(linux_host_only, schemas)
    assert linux_host_only.single_writer_disclosure is None


@pytest.mark.parametrize(
    "etc_rel",
    [
        "ld.so.preload",
        "ld.so.conf",
        "ld.so.conf.d/custom.conf",
        "sudo.conf",
        "doas.conf",
        "polkit-1/rules.d/10-admin.rules",
        "POLKIT-1/rules.d/20-upper.rules",
        "security/limits.conf",
        "systemd/system/evil.service",
        "crontab",
        "cron.d/job",
        "profile",
        "profile.d/env.sh",
        "zshenv",
        "zprofile",
        "bashrc",
        "BASHRC",
        "krb5.keytab",
    ],
)
def test_r2_l5_expanded_host_etc_refusal_floor(etc_rel: str) -> None:
    snapshot = {"environment": {"etc": {etc_rel: {"text": "synthetic\n"}}}}
    res = import_nix_snapshot(snapshot, platform="linux", scope="host")
    assert res.user_scope_doc is None
    assert res.staged_files == {}
    assert [(e.option_path, e.reason) for e in res.not_carried] == [
        (f"environment.etc.{etc_rel}", "privileged_scope_refused")
    ]


@pytest.mark.parametrize("reserved", ["device-trust", "supervision"])
def test_r2_n1_reserved_privileged_names_refused_on_bundles(reserved: str) -> None:
    with pytest.raises(NixImportError) as exc1:
        import_nix_snapshot({}, platform="darwin", scope="user", bundle=reserved)
    assert exc1.value.code == "reserved_privileged_name"

    with pytest.raises(NixImportError) as exc2:
        import_nix_snapshot({}, platform="darwin", scope="user", user_scope_bundle=reserved)
    assert exc2.value.code == "reserved_privileged_name"


def test_r2_n2_ownership_marker_sha256_refuses_hand_edited_managed_files(
    tmp_path: Path,
) -> None:
    import hashlib

    out_dir = tmp_path / "hashed-out"
    snap1 = {
        "home": {
            "file": {
                ".config/synthetic/a.toml": {"text": "a = 1\n"},
            }
        }
    }
    res1 = import_nix_snapshot(snap1, platform="darwin", scope="user")
    write_import_output(res1, out_dir, output_format="yaml", write_nix=True)

    marker = json.loads((out_dir / nix_importer.OUTPUT_OWNERSHIP_MARKER).read_text(encoding="utf-8"))
    assert set(marker["managed_file_hashes"].keys()) == set(marker["managed_files"])
    staged = out_dir / "files/home/.config/synthetic/a.toml"
    expected_sha = hashlib.sha256(b"a = 1\n").hexdigest()
    assert marker["managed_file_hashes"]["files/home/.config/synthetic/a.toml"] == expected_sha

    # 1. Hand-edit a managed file that would be overwritten -> refused before any mutation.
    staged.write_text("a = 999 # hand-edited\n", encoding="utf-8")
    snap2 = {"home": {"file": {".config/synthetic/a.toml": {"text": "a = 2\n"}}}}
    res2 = import_nix_snapshot(snap2, platform="darwin", scope="user")
    with pytest.raises(NixImportError) as exc_overwrite:
        write_import_output(res2, out_dir, output_format="yaml", write_nix=True)
    assert exc_overwrite.value.code == "managed_file_modified"
    assert staged.read_text(encoding="utf-8") == "a = 999 # hand-edited\n"

    # 2. Hand-edit a stale managed file that would be removed -> refused before removal/write.
    res_empty = import_nix_snapshot({}, platform="darwin", scope="user")
    with pytest.raises(NixImportError) as exc_stale:
        write_import_output(res_empty, out_dir, output_format="json", write_nix=False)
    assert exc_stale.value.code == "managed_file_modified"
    assert staged.read_text(encoding="utf-8") == "a = 999 # hand-edited\n"
    assert not (out_dir / "services.json").exists()

    # 3. Corrupted marker hash table fails closed with invalid_ownership_marker.
    bad_out = tmp_path / "bad-marker"
    bad_out.mkdir()
    (bad_out / nix_importer.OUTPUT_OWNERSHIP_MARKER).write_text(
        json.dumps(
            {
                "importer_version": 1,
                "managed_files": ["services.yml"],
                "managed_file_hashes": {},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(NixImportError) as exc_marker:
        write_import_output(res_empty, bad_out, output_format="yaml")
    assert exc_marker.value.code == "invalid_ownership_marker"


def test_r2_n2_lone_regular_ds_store_allowed_without_clobbering_real_files(
    tmp_path: Path,
) -> None:
    res = import_nix_snapshot({}, platform="darwin", scope="user")

    # 1. Lone regular .DS_Store succeeds and remains untouched and unmanaged.
    lone_dir = tmp_path / "lone-ds"
    lone_dir.mkdir()
    ds = lone_dir / ".DS_Store"
    ds.write_bytes(b"synthetic-ds-store")
    write_import_output(res, lone_dir, output_format="yaml")
    assert ds.read_bytes() == b"synthetic-ds-store"
    marker = json.loads((lone_dir / nix_importer.OUTPUT_OWNERSHIP_MARKER).read_text(encoding="utf-8"))
    assert ".DS_Store" not in marker["managed_files"]
    assert ".DS_Store" not in marker["managed_file_hashes"]
    assert (lone_dir / "services.yml").is_file()

    # 2. .DS_Store alongside a real file without marker still refuses.
    mixed_dir = tmp_path / "mixed-ds"
    mixed_dir.mkdir()
    (mixed_dir / ".DS_Store").write_bytes(b"ds")
    real = mixed_dir / "notes.txt"
    real.write_text("keep\n", encoding="utf-8")
    with pytest.raises(NixImportError) as exc_mixed:
        write_import_output(res, mixed_dir, output_format="yaml")
    assert exc_mixed.value.code == "unmanaged_output_dir"
    assert real.read_text(encoding="utf-8") == "keep\n"
    assert not (mixed_dir / "services.yml").exists()

    # 3. Symlinked lone .DS_Store still refuses.
    sym_target = tmp_path / "ds-target"
    sym_target.write_bytes(b"target")
    sym_dir = tmp_path / "sym-ds"
    sym_dir.mkdir()
    (sym_dir / ".DS_Store").symlink_to(sym_target)
    with pytest.raises(NixImportError) as exc_sym:
        write_import_output(res, sym_dir, output_format="yaml")
    assert exc_sym.value.code == "unmanaged_output_dir"
    assert sym_target.read_bytes() == b"target"
    assert not (sym_dir / "services.yml").exists()


# ---------------------------------------------------------------------------
# Regression tests: R3 [F-01] L6 inline assignment redaction & [F-02] CLI scan
# ---------------------------------------------------------------------------

_SYNTH_DOTTED_A = "Alpha" + "7711"
_SYNTH_DOTTED_B = "Bravo" + "8822"
_SYNTH_DOTTED_SECRET = _SYNTH_DOTTED_A + "." + _SYNTH_DOTTED_B
_SYNTH_B64_LIKE = "AlphaBravo" + "CharlieDelta" + "0123456"


@pytest.mark.parametrize(
    ("raw_path", "forbidden_parts"),
    [
        (
            "launchd.user.agents." + "pass" + "word=" + _SYNTH_PW_PART,
            (_SYNTH_PW_PART,),
        ),
        (
            "launchd.user.agents." + "pass" + "word=" + _SYNTH_DOTTED_SECRET,
            (_SYNTH_DOTTED_A, _SYNTH_DOTTED_B),
        ),
        (
            "home.file.app.conf;" + "api_" + "key=" + _SYNTH_DOTTED_SECRET,
            (_SYNTH_DOTTED_A, _SYNTH_DOTTED_B),
        ),
        (
            "home.file..config/sub/" + "pass" + "word=" + _SYNTH_DOTTED_SECRET,
            (_SYNTH_DOTTED_A, _SYNTH_DOTTED_B),
        ),
        (
            "systemd.user.services.svc\n" + "pass" + "word=" + _SYNTH_DOTTED_SECRET,
            (_SYNTH_DOTTED_A, _SYNTH_DOTTED_B),
        ),
        (
            "launchd.user.agents.key=" + _SYNTH_B64_LIKE + "." + _SYNTH_DOTTED_B,
            (_SYNTH_B64_LIKE, _SYNTH_DOTTED_B),
        ),
    ],
)
def test_f01_opaque_option_path_redacts_inline_key_secret_assignments(
    raw_path: str,
    forbidden_parts: tuple[str, ...],
) -> None:
    redacted = nix_importer._opaque_option_path(raw_path)
    for part in forbidden_parts:
        assert part not in redacted
    assert "<redacted-segment>" in redacted


@pytest.mark.parametrize(
    ("platform", "scope", "snapshot", "forbidden_parts"),
    [
        (
            "darwin",
            "user",
            {
                "launchd": {
                    "user": {
                        "agents": {
                            "pass" + "word=" + _SYNTH_DOTTED_SECRET: {
                                "serviceConfig": {"ProgramArguments": ["/usr/local/bin/worker"]}
                            }
                        }
                    }
                }
            },
            (_SYNTH_DOTTED_A, _SYNTH_DOTTED_B),
        ),
        (
            "linux",
            "user",
            {
                "systemd": {
                    "user": {
                        "services": {
                            "api_" + "key=" + _SYNTH_DOTTED_SECRET: {
                                "serviceConfig": {"ExecStart": "/usr/local/bin/worker"}
                            }
                        }
                    }
                }
            },
            (_SYNTH_DOTTED_A, _SYNTH_DOTTED_B),
        ),
        (
            "darwin",
            "user",
            {
                "home": {
                    "file": {
                        "app.conf;" + "api_" + "key=" + _SYNTH_DOTTED_SECRET: {
                            "text": "ok = true\n",
                        }
                    }
                }
            },
            (_SYNTH_DOTTED_A, _SYNTH_DOTTED_B),
        ),
        (
            "linux",
            "host",
            {
                "environment": {
                    "etc": {
                        "synth/app.conf;" + "sec" + "ret=" + _SYNTH_DOTTED_SECRET: {
                            "text": "ok = true\n",
                        }
                    }
                }
            },
            (_SYNTH_DOTTED_A, _SYNTH_DOTTED_B),
        ),
    ],
)
def test_f01_secret_assignment_in_service_or_file_key_never_echoed(
    platform: str,
    scope: str,
    snapshot: dict[str, Any],
    forbidden_parts: tuple[str, ...],
) -> None:
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform=platform, scope=scope)
    assert exc.value.code == "secret_field_refused"
    for part in forbidden_parts:
        assert part not in str(exc.value)

    res_nc = import_nix_snapshot(
        snapshot,
        options=ImportOptions(platform=platform, scope=scope, secret_policy="not_carried"),
    )
    assert any(e.reason == "secret_field_refused" for e in res_nc.not_carried)
    json_out = res_nc.to_json()
    yaml_out = res_nc.to_yaml()
    for part in forbidden_parts:
        assert part not in json_out
        assert part not in yaml_out
        if res_nc.nix_module is not None:
            assert part not in res_nc.nix_module


@pytest.mark.parametrize(
    ("label", "argv", "sentinel"),
    [
        (
            "env-mysql-dash-p",
            ["/usr/bin/env", "mysql", "-u", "root", "-p" + _SYNTH_PW_PART],
            _SYNTH_PW_PART,
        ),
        (
            "env-flags-vars-mysql",
            ["/usr/bin/env", "-i", "-u", "OLDVAR", "TZ=UTC", "--", "/usr/bin/mysql", "-p", _SYNTH_PW_PART],
            _SYNTH_PW_PART,
        ),
        (
            "timeout-redis-dash-a",
            ["/usr/bin/timeout", "10", "/usr/bin/redis-cli", "-a", _SYNTH_PW_PART],
            _SYNTH_PW_PART,
        ),
        (
            "timeout-flags-mariadb",
            ["/usr/bin/timeout", "-k", "5s", "--signal=TERM", "30s", "mariadb", "-p" + _SYNTH_PW_PART],
            _SYNTH_PW_PART,
        ),
        (
            "chained-wrappers-sshpass",
            [
                "/usr/bin/nice",
                "-n",
                "10",
                "/usr/bin/nohup",
                "/usr/bin/stdbuf",
                "-oL",
                "/usr/bin/ionice",
                "-c",
                "2",
                "-n",
                "7",
                "sshpass",
                "-p",
                _SYNTH_PW_PART,
                "ssh",
                "alice@host.example.invalid",
            ],
            _SYNTH_PW_PART,
        ),
        (
            "curl-bundled-fsslu-sep",
            ["/usr/bin/curl", "-fsSLu", "alice:" + _SYNTH_PW_PART, "https://example.invalid"],
            _SYNTH_PW_PART,
        ),
        (
            "curl-bundled-ku-sep",
            ["/usr/bin/curl", "-ku", "alice:" + _SYNTH_PW_PART, "https://example.invalid"],
            _SYNTH_PW_PART,
        ),
        (
            "curl-bundled-fsslu-glued",
            ["/usr/bin/curl", "-fsSLualice:" + _SYNTH_PW_PART, "https://example.invalid"],
            _SYNTH_PW_PART,
        ),
        (
            "curl-bundled-ku-eq",
            ["/usr/bin/curl", "-ku=alice:" + _SYNTH_PW_PART, "https://example.invalid"],
            _SYNTH_PW_PART,
        ),
        (
            "curl-double-dash-u-sep",
            ["/usr/bin/curl", "--u", "alice:" + _SYNTH_PW_PART, "https://example.invalid"],
            _SYNTH_PW_PART,
        ),
        (
            "mysql-bundled-bnp-glued",
            ["/usr/bin/mysql", "-BNp" + _SYNTH_PW_PART, "mydb"],
            _SYNTH_PW_PART,
        ),
        (
            "mysql-bundled-snp-sep",
            ["/usr/bin/mysql", "-sNp", _SYNTH_PW_PART, "mydb"],
            _SYNTH_PW_PART,
        ),
        (
            "mysql-bundled-abnp-eq",
            ["/usr/bin/mysql", "-ABNp=" + _SYNTH_PW_PART, "mydb"],
            _SYNTH_PW_PART,
        ),
        (
            "flag-pass",
            ["/usr/local/bin/app", "--pass", _SYNTH_PW_PART],
            _SYNTH_PW_PART,
        ),
        (
            "flag-pwd",
            ["/usr/local/bin/app", "--pwd", _SYNTH_PW_PART],
            _SYNTH_PW_PART,
        ),
        (
            "openssl-passin",
            ["/usr/bin/openssl", "rsa", "-in", "/etc/ssl/key.pem", "-passin", "pass:" + _SYNTH_PW_PART],
            _SYNTH_PW_PART,
        ),
        (
            "flag-cookie",
            ["/usr/bin/curl", "--cookie", "session=" + _SYNTH_PW_PART, "https://example.invalid"],
            _SYNTH_PW_PART,
        ),
        (
            "env-sshpass",
            ["/usr/bin/env", "SSH" + "PASS=" + _SYNTH_PW_PART, "/usr/bin/ssh", "alice@host.example.invalid"],
            _SYNTH_PW_PART,
        ),
        (
            "env-dbpassword",
            ["/usr/bin/env", "DB" + "PASSWORD=" + _SYNTH_PW_PART, "/usr/local/bin/worker"],
            _SYNTH_PW_PART,
        ),
        (
            "ssh-key-slash-prefixed-b64-padded",
            ["/usr/local/bin/app", "--ssh-key", "/" + _SYNTH_B64_LIKE + "=="],
            _SYNTH_B64_LIKE,
        ),
        (
            "ssh-key-slash-prefixed-high-entropy",
            ["/usr/local/bin/app", "--ssh-key", "/" + _SYNTH_B64_LIKE],
            _SYNTH_B64_LIKE,
        ),
        (
            "password-file-whitespace-smuggled-flag",
            ["/usr/local/bin/app", "--password-file=/run/secrets/db --api-key=" + _SYNTH_PW_PART],
            _SYNTH_PW_PART,
        ),
        (
            "password-file-trailing-whitespace",
            ["/usr/local/bin/app", "--password-file", "/run/secrets/db "],
            "/run/secrets/db",
        ),
        (
            "password-file-traversal",
            ["/usr/local/bin/app", "--password-file", "/run/secrets/../db"],
            "/run/secrets/../db",
        ),
    ],
)
def test_f02_cli_wrappers_clusters_tokens_and_strict_path_refs_refused(
    label: str,
    argv: list[str],
    sentinel: str,
) -> None:
    snapshot = {
        "systemd": {
            "user": {
                "services": {
                    "client": {"serviceConfig": {"ExecStart": argv}},
                }
            }
        }
    }
    with pytest.raises(SecretFieldRefusedError) as exc:
        import_nix_snapshot(snapshot, platform="linux", scope="user")
    assert exc.value.code == "secret_field_refused", label
    assert sentinel not in str(exc.value), label

