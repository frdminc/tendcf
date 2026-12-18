"""Unit & adversarial tests for Phase 4 State 3 redacted key-name adopt emitter (Refs #1).

Covers:
  - Exact parity with `tools/v11_contract.py` (`HOME_PRIVILEGED_RELPATHS_FOLDED`,
    validator state dirs, Darwin aliases, forbidden home users, trust kinds).
  - Default mode redacts ALL values (only key names, types, safe paths, and
    structural skeleton survive; raw host values NEVER appear in JSON or YAML).
  - Explicit `include_value_paths` includes benign leaf values while hard-refusing
    secret/private-path values (all test secrets assembled via concatenation so
    Gitleaks never false-positives) and NEVER echoing secret bytes in errors.
  - Private-overlay-only target rule: `tendcf-public-*`, non-private dirs,
    wrong casing, `-wt` worktrees, symlinks, and traversals fail closed.
  - Hard refusal of E9 privileged home paths (including macOS case-folded
    variants `.AWS/credentials`, `agents.md`, `.SSH/config`), `device-trust`,
    root/setuid/privileged escalations, `link-writer`, `conflict_policy: overwrite`,
    and the forbidden `--allow-privileged` CLI argument.
  - Mandatory provenance (`"host-originated, unreviewed"`, `"not-yet-migrated"`,
    `unsigned: True`, `owner_consent_required: True`) and byte-identical
    deterministic canonical output regardless of input ordering.
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import os
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

import pytest
import yaml

from tendcf import adopt_redacted
from tendcf.adopt_redacted import (
    BRIEFING_MARK,
    CANDIDATE_COVERAGE,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_USAGE_ERROR,
    AdoptCandidateResult,
    PrivilegedAdoptionRefusedError,
    PublicTargetRefusedError,
    SecretValueRefusedError,
    SnapshotValidationError,
    emit_redacted_adopt_candidate,
    emit_redacted_adopt_file,
    is_privileged_home_path,
    load_snapshot_file,
    main,
    validate_private_overlay_target,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_v11_contract() -> Any:
    contract_path = REPO_ROOT / "tools" / "v11_contract.py"
    spec = importlib.util.spec_from_file_location("_test_v11_contract", contract_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_private_site(tmp_path: Path, slug: str = "acme") -> Path:
    site = tmp_path / f"tendcf-private-{slug}"
    site.mkdir(parents=True, exist_ok=True)
    return site


def _make_public_site(tmp_path: Path, slug: str = "acme") -> Path:
    site = tmp_path / f"tendcf-public-{slug}"
    site.mkdir(parents=True, exist_ok=True)
    return site


def _sample_snapshot() -> dict[str, Any]:
    return {
        "host": "host-private-sentinel-99",
        "collected_at": "2026-12-18T12:00:00Z",
        "services": {
            "caddy-local": {
                "state": "present",
                "run_as": "alice",
                "working_dir": "/srv/caddy-local",
                "command": ["/usr/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile"],
                "env": {
                    "LOG_LEVEL": "info",
                    "APP_ENV_SECRET": "RAW_ENV_SENTINEL_ALPHA_771",
                },
                "unit": {
                    "launchd": {
                        "domain": "user-background",
                        "run_at_load": True,
                        "keep_alive": False,
                    }
                },
            }
        },
        "user_scope": {
            "files": {
                "/Users/alice/.config/myapp/settings.toml": {
                    "state": "present",
                    "owner": "alice",
                    "mode": "0644",
                    "content": "RAW_FILE_CONTENT_SENTINEL_BETA_882",
                }
            },
            "symlinks": {
                "/Users/alice/.config/myapp/active-profile": {
                    "state": "present",
                    "owner": "alice",
                    "target": "profiles/RAW_SYMLINK_TARGET_GAMMA_993.toml",
                }
            },
        },
        "config": {
            "editor": {
                "theme": "solarized-raw-sentinel-delta",
                "tab_width": 4,
                "line_height": 1.25,
                "wrap": True,
                "custom_font": None,
            }
        },
        "families": {
            "system.defaults": [
                {
                    "id": "dock.autohide",
                    "status": "drifted",
                    "reason": "value-differs",
                    "observed": True,
                }
            ]
        },
    }


def _collect_all_leaf_dicts(node: Any) -> list[dict[str, Any]]:
    leaves: list[dict[str, Any]] = []
    if isinstance(node, dict):
        if "redacted" in node and "value_type" in node:
            leaves.append(node)
        else:
            for v in node.values():
                leaves.extend(_collect_all_leaf_dicts(v))
    elif isinstance(node, list):
        for item in node:
            leaves.extend(_collect_all_leaf_dicts(item))
    return leaves


# ---------------------------------------------------------------------------
# 1. Parity with tools/v11_contract.py
# ---------------------------------------------------------------------------


def test_exact_parity_with_v11_contract_constants() -> None:
    v11 = _load_v11_contract()
    assert adopt_redacted.HOME_PRIVILEGED_RELPATHS_FOLDED == v11.HOME_PRIVILEGED_RELPATHS_FOLDED
    assert adopt_redacted.SYSTEM_VALIDATOR_STATE_PATHS_FOLDED == v11.SYSTEM_VALIDATOR_STATE_PATHS_FOLDED
    assert adopt_redacted.VALIDATOR_STATE_RELPATHS_FOLDED == v11.VALIDATOR_STATE_RELPATHS_FOLDED
    assert adopt_redacted.FORBIDDEN_HOME_USER_NAMES_FOLDED == v11.FORBIDDEN_HOME_USER_NAMES_FOLDED
    assert adopt_redacted.DARWIN_UNRESOLVED_ALIAS_PREFIXES == v11.DARWIN_UNRESOLVED_ALIAS_PREFIXES
    assert adopt_redacted.TRUST_DOMAIN_KINDS == v11.V11_TRUST_KINDS


def test_every_v11_e9_path_is_refused_in_all_forms() -> None:
    v11 = _load_v11_contract()
    for rel in v11.HOME_PRIVILEGED_RELPATHS_FOLDED:
        for variant in (
            rel,
            rel.upper(),
            f"~/{rel}",
            f"~/{rel.upper()}",
            f"/Users/alice/{rel}",
            f"/Users/alice/{rel.upper()}",
            f"/home/alice/{rel}",
            f"/Users/alice/{rel}/child.txt",
        ):
            assert is_privileged_home_path(variant), f"E9 path was NOT refused: {variant!r}"


# ---------------------------------------------------------------------------
# 2. Default mode redacts ALL values (key names & structural skeleton only)
# ---------------------------------------------------------------------------


def test_default_mode_redacts_all_values_in_json_and_yaml(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)
    snap = _sample_snapshot()

    res = emit_redacted_adopt_candidate(snap, target_site_path=site)

    assert res.briefing_mark == "host-originated, unreviewed"
    assert res.coverage == "not-yet-migrated"
    assert res.unsigned is True
    assert res.owner_consent_required is True
    assert res.redaction_mode == "key-names-only"
    assert res.included_value_paths == ()
    assert res.target_site_slug == "acme"

    json_text = res.to_json()
    yaml_text = res.to_yaml()

    # Key names, structural paths, and provenance markers MUST survive.
    for expected_structural in (
        "host-originated, unreviewed",
        "not-yet-migrated",
        "caddy-local",
        "APP_ENV_SECRET",
        "LOG_LEVEL",
        "/Users/alice/.config/myapp/settings.toml",
        "/Users/alice/.config/myapp/active-profile",
        "tab_width",
        "dock.autohide",
        "<REDACTED:sha256-",
    ):
        assert expected_structural in json_text
        assert expected_structural in yaml_text

    # Raw host values MUST NEVER appear anywhere in emitted JSON or YAML.
    for raw_value in (
        "host-private-sentinel-99",
        "2026-12-18T12:00:00Z",
        "RAW_ENV_SENTINEL_ALPHA_771",
        "RAW_FILE_CONTENT_SENTINEL_BETA_882",
        "RAW_SYMLINK_TARGET_GAMMA_993",
        "solarized-raw-sentinel-delta",
        "/srv/caddy-local",
        "/etc/caddy/Caddyfile",
        "/usr/bin/caddy",
        "user-background",
        "value-differs",
        "0644",
    ):
        assert raw_value not in json_text, f"Raw host value leaked in JSON: {raw_value!r}"
        assert raw_value not in yaml_text, f"Raw host value leaked in YAML: {raw_value!r}"

    # Every leaf inside candidate must be redacted with type & deterministic placeholder.
    leaves = _collect_all_leaf_dicts(res.document["candidate"])
    assert len(leaves) >= 15
    for leaf in leaves:
        assert leaf["redacted"] is True
        assert "value" not in leaf
        assert leaf["placeholder"].startswith("<REDACTED:sha256-")
        assert leaf["placeholder"].endswith(">")
        assert leaf["value_type"] in ("string", "integer", "number", "boolean", "null")

    # Verify JSON type classification fidelity.
    editor = res.document["candidate"]["config"]["editor"]
    assert editor["theme"]["value_type"] == "string"
    assert editor["tab_width"]["value_type"] == "integer"
    assert editor["line_height"]["value_type"] == "number"
    assert editor["wrap"]["value_type"] == "boolean"
    assert editor["custom_font"]["value_type"] == "null"

    # Both YAML and JSON round-trip to the exact same dict.
    assert yaml.safe_load(yaml_text) == json.loads(json_text) == res.document


# ---------------------------------------------------------------------------
# 3. Explicit human-picked value inclusion behind strict secret & path scan
# ---------------------------------------------------------------------------


def test_explicit_include_value_paths_includes_benign_and_redacts_rest(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)
    snap = _sample_snapshot()

    res = emit_redacted_adopt_candidate(
        snap,
        target_site_path=site,
        include_value_paths=[
            "config.editor.theme",
            "config.editor.tab_width",
            "services.caddy-local.env.LOG_LEVEL",
            "/user_scope/files/~1Users~1alice~1.config~1myapp~1settings.toml/mode",
        ],
    )

    assert res.redaction_mode == "selective-allowlist"
    assert res.included_value_paths == (
        "/config/editor/tab_width",
        "/config/editor/theme",
        "/services/caddy-local/env/LOG_LEVEL",
        "/user_scope/files/~1Users~1alice~1.config~1myapp~1settings.toml/mode",
    )

    editor = res.document["candidate"]["config"]["editor"]
    assert editor["theme"] == {
        "explicitly_included": True,
        "redacted": False,
        "value": "solarized-raw-sentinel-delta",
        "value_type": "string",
    }
    assert editor["tab_width"] == {
        "explicitly_included": True,
        "redacted": False,
        "value": 4,
        "value_type": "integer",
    }
    # Non-allowlisted sibling stays redacted.
    assert editor["wrap"]["redacted"] is True
    assert "value" not in editor["wrap"]

    env = res.document["candidate"]["services"]["caddy-local"]["env"]
    assert env["LOG_LEVEL"]["redacted"] is False
    assert env["LOG_LEVEL"]["value"] == "info"
    assert env["APP_ENV_SECRET"]["redacted"] is True
    assert "RAW_ENV_SENTINEL_ALPHA_771" not in res.to_json()
    assert "RAW_FILE_CONTENT_SENTINEL_BETA_882" not in res.to_yaml()

    file_entry = res.document["candidate"]["user_scope"]["files"][
        "/Users/alice/.config/myapp/settings.toml"
    ]
    assert file_entry["mode"]["redacted"] is False
    assert file_entry["mode"]["value"] == "0644"
    assert file_entry["content"]["redacted"] is True


def _synthetic_secret_cases() -> list[tuple[str, str]]:
    """Construct synthetic secret/sensitive-path fixtures via concatenation (Gitleaks-safe)."""
    return [
        ("pem_generic", "-----BEGIN " + "PRIVATE KEY-----\nMIIB_SYNTHETIC\n-----END PRIVATE KEY-----"),
        ("pem_openssh", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAAAA_SYNTHETIC"),
        ("pem_pgp", "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nSYNTHETIC"),
        ("ghp_token", "ghp_" + "A1b2C3d4" * 4),
        ("github_pat", "github_" + "pat_" + "z9y8x7w6" * 4),
        ("sk_api_key", "sk-" + "proj-" + "AbCdEfGh" * 4),
        ("sk_ant_key", "sk-" + "ant-" + "ZyXwVuTs" * 4),
        ("aws_akia", "AKIA" + "0123456789ABCDEF"),
        ("google_aiza", "AIza" + "Sy" + "0123456789abcdef0123456789abcdef0"),
        ("slack_xoxb", "xoxb-" + "1234567890-" + "abcdef123456"),
        ("age_secret", "AGE-SECRET-" + "KEY-1" + "QQQQQQQQQQQQQQQQQQQQQQQQ"),
        ("bearer_tok", "Bearer " + "SyntheticTok" * 3),
        ("basic_auth", "Basic " + "dXNlcjpwYXNz" * 2),
        ("jwt_token", "eyJ" + "a" * 16 + "." + "b" * 16 + "." + "c" * 16),
        ("url_creds", "https://alice:" + "SyntheticPass99" + "@example.invalid/repo"),
        ("password_assign", "db_password=" + "SyntheticHunter2"),
        ("token_assign", "auth_token: " + "SyntheticTokenVal"),
        ("argv_secret_flag", "--api-key=" + "SyntheticFlagSecret"),
        ("etc_shadow", "/etc/" + "shadow"),
        ("private_etc_shadow", "/private/etc/" + "shadow"),
        ("etc_sudoers", "/etc/" + "sudoers"),
        ("sudo_ask_dir", "/var/db/" + "sudo-ask"),
        ("sudo_ask_grant", "/var/db/" + "sudo-ask/grant"),
        ("private_sudo_ask", "/private/var/db/" + "sudo-ask/grant"),
        ("creds_path", "/srv/app/" + "credentials"),
        ("creds_json", "/srv/app/" + "credentials.json"),
        ("dotenv_file", "/srv/app/" + ".env.production"),
        ("ssh_key_file", "/srv/keys/" + "id_ed25519"),
        ("pem_filename", "/srv/tls/" + "server.key"),
        ("aws_dir_path", "/Users/alice/.aws/" + "config"),
    ]


@pytest.mark.parametrize(("case_name", "secret_val"), _synthetic_secret_cases())
def test_include_value_paths_hard_refuses_secrets_without_echoing(
    tmp_path: Path,
    case_name: str,
    secret_val: str,
) -> None:
    site = _make_private_site(tmp_path)
    snap = {"config": {"app": {"note": secret_val}}}

    # Default mode succeeds and redacts the value cleanly.
    default_res = emit_redacted_adopt_candidate(snap, target_site_path=site)
    assert secret_val not in default_res.to_json()
    assert secret_val not in default_res.to_yaml()

    # Explicit inclusion MUST hard-refuse and NEVER echo the secret value in the error.
    with pytest.raises(SecretValueRefusedError) as exc_info:
        emit_redacted_adopt_candidate(
            snap,
            target_site_path=site,
            include_value_paths=["config.app.note"],
        )
    assert exc_info.value.code in ("secret_value_refused", "sensitive_path_value_refused"), case_name
    assert secret_val not in str(exc_info.value), f"Secret value echoed in error for {case_name}!"


@pytest.mark.parametrize(
    "secret_key_path",
    [
        "config.db.password",
        "config.auth.client_secret",
        "config.api.api_key",
        "config.tls.private_key",
        "config.session.auth_token",
        "config.cloud.credentials",
    ],
)
def test_include_value_paths_refuses_secret_key_names_even_for_plain_values(
    tmp_path: Path,
    secret_key_path: str,
) -> None:
    site = _make_private_site(tmp_path)
    section, sub, leaf = secret_key_path.split(".")
    sentinel = "opaque-plain-value-8472"
    snap = {section: {sub: {leaf: sentinel}}}

    with pytest.raises(SecretValueRefusedError) as exc_info:
        emit_redacted_adopt_candidate(
            snap,
            target_site_path=site,
            include_value_paths=[secret_key_path],
        )
    assert exc_info.value.code == "secret_value_refused"
    assert sentinel not in str(exc_info.value)


def test_include_value_paths_refuses_e9_path_inside_value(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)
    for bad_val in (
        "/Users/alice/AGENTS.md",
        "~/CLAUDE.md",
        "agents.md",
        "/private/Users/alice/AGENTS.md",
    ):
        snap = {"config": {"app": {"doc_ref": bad_val}}}
        with pytest.raises(PrivilegedAdoptionRefusedError) as exc_info:
            emit_redacted_adopt_candidate(
                snap,
                target_site_path=site,
                include_value_paths=["config.app.doc_ref"],
            )
        assert exc_info.value.code == "e9_privileged_path_refused"
        assert bad_val not in str(exc_info.value)


def test_include_value_paths_refuses_wildcards_containers_and_unknown_paths(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)
    snap = _sample_snapshot()

    with pytest.raises(SnapshotValidationError) as exc_wc:
        emit_redacted_adopt_candidate(snap, target_site_path=site, include_value_paths=["config.*"])
    assert exc_wc.value.code == "include_path_invalid"

    with pytest.raises(SnapshotValidationError) as exc_obj:
        emit_redacted_adopt_candidate(snap, target_site_path=site, include_value_paths=["config.editor"])
    assert exc_obj.value.code == "include_path_container_refused"

    with pytest.raises(SnapshotValidationError) as exc_arr:
        emit_redacted_adopt_candidate(
            snap, target_site_path=site, include_value_paths=["services.caddy-local.command"]
        )
    assert exc_arr.value.code == "include_path_container_refused"

    with pytest.raises(SnapshotValidationError) as exc_missing:
        emit_redacted_adopt_candidate(
            snap, target_site_path=site, include_value_paths=["config.editor.nonexistent"]
        )
    assert exc_missing.value.code == "include_path_not_found"


def test_secret_embedded_in_key_name_is_refused_even_in_default_mode(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)
    bad_key = "ghp_" + "Z9y8X7w6" * 4
    snap = {"config": {"env": {bad_key: "harmless"}}}

    with pytest.raises(SecretValueRefusedError) as exc_info:
        emit_redacted_adopt_candidate(snap, target_site_path=site)
    assert exc_info.value.code == "secret_in_key_or_path_refused"
    assert bad_key not in str(exc_info.value)


# ---------------------------------------------------------------------------
# 4. Private-overlay-only target rule (fail-closed)
# ---------------------------------------------------------------------------


def test_public_and_non_private_targets_refused_fail_closed(tmp_path: Path) -> None:
    pub = _make_public_site(tmp_path, "acme")
    priv = _make_private_site(tmp_path, "acme")
    snap = {"config": {"app": {"port": 8080}}}

    # Direct public repo and file inside it
    for bad in (
        pub,
        pub / "adopt.yml",
        tmp_path / "TENDCF-PUBLIC-acme" / "adopt.yml",
        tmp_path / "tendcf-public" / "adopt.yml",
        pub / "tendcf-private-nested" / "adopt.yml",
    ):
        with pytest.raises(PublicTargetRefusedError) as exc_info:
            emit_redacted_adopt_candidate(snap, target_site_path=bad)
        assert exc_info.value.code == "public_target_refused"

    # Non-private directories, wrong casing, worktree suffix, traversal, .git
    for bad in (
        tmp_path / "plain-dir" / "adopt.yml",
        tmp_path / "tendcf" / "adopt.yml",
        tmp_path / "TENDCF-PRIVATE-acme" / "adopt.yml",
        tmp_path / "tendcf-private-acme-wt" / "adopt.yml",
        tmp_path / "tendcf-private-BAD_SLUG" / "adopt.yml",
        priv / ".." / "tendcf-public-acme" / "adopt.yml",
        priv / ".git" / "adopt.yml",
    ):
        with pytest.raises(PublicTargetRefusedError):
            emit_redacted_adopt_candidate(snap, target_site_path=bad)


def test_symlink_to_public_repo_is_refused(tmp_path: Path) -> None:
    pub = _make_public_site(tmp_path, "acme")
    priv = _make_private_site(tmp_path, "acme")

    # Symlink masquerading as tendcf-private-sneaky -> tendcf-public-acme
    sneaky_root = tmp_path / "tendcf-private-sneaky"
    sneaky_root.symlink_to(pub)
    with pytest.raises(PublicTargetRefusedError):
        validate_private_overlay_target(sneaky_root / "adopt.yml")

    # Symlink file inside real private repo pointing into public repo
    sneaky_file = priv / "adopt.yml"
    sneaky_file.symlink_to(pub / "leak.yml")
    with pytest.raises(PublicTargetRefusedError):
        validate_private_overlay_target(sneaky_file)

    # Symlink directory inside real private repo pointing outside
    sneaky_dir = priv / "overlays"
    sneaky_dir.symlink_to(pub)
    with pytest.raises(PublicTargetRefusedError):
        validate_private_overlay_target(sneaky_dir / "adopt.yml")


def test_relative_target_inside_public_cwd_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pub = _make_public_site(tmp_path, "acme")
    monkeypatch.chdir(pub)
    with pytest.raises(PublicTargetRefusedError) as exc_info:
        validate_private_overlay_target(Path("tendcf-private-sneaky/adopt.yml"))
    assert exc_info.value.code == "public_target_refused"


# ---------------------------------------------------------------------------
# 5. E9 privileged home paths, device-trust, privilege escalation, --allow-privileged
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_path",
    [
        ".AWS/credentials",
        "/Users/alice/.AWS/credentials",
        "~/.aws/config",
        "agents.md",
        "AGENTS.md",
        "/Users/alice/Agents.MD",
        unicodedata.normalize("NFD", "/Users/alice/AGENTS.md"),
        "~/CLAUDE.md",
        "/Users/alice/claude.md",
        ".SSH/config",
        "/Users/alice/.SSH/authorized_keys",
        "~/.ssh/id_ed25519",
        "/Users/alice/.config/GH/hosts.yml",
        "~/.config/gh/config.yml",
        "/Users/alice/.NPMRC",
        "/Users/alice/.GNUPG/pubring.kbx",
        "/Users/alice/.CARGO/credentials.toml",
        "/Users/alice/.CLAUDE/settings.json",
        "/Users/alice/.claude/hooks/gate.py",
        "/Users/alice/.paseo/config.json",
        "/Users/alice/Library/LaunchAgents/com.example.agent.plist",
        "/Users/alice/.config/systemd/user/app.service",
        "/Users/alice/.local/bin/helper",
        "/Users/alice/.local/state/tendcf/state.json",
        "/Users/alice/.local/state/fiefd/state.json",
        "/Users/alice/.zshrc",
        "/Users/alice/.gitconfig",
        # Proper ancestors of E9 paths
        "/Users/alice/.config",
        "/Users/alice/.claude",
        "/Users/alice/.local",
        # Unresolved Darwin aliases & system/validator/root paths
        "/System/Volumes/Data/Users/alice/.config/myapp/a.conf",
        "/Volumes/MacHD/Users/alice/.config/myapp/a.conf",
        "/.vol/12345/67890",
        "/opt/tendcf/config.json",
        "/private/etc/tendcf/config.json",
        "/etc/hosts",
        "/Users/root/.config/myapp/a.conf",
        "/Users/Shared/.config/myapp/a.conf",
        "/Users/_daemon/.config/myapp/a.conf",
    ],
)
def test_e9_and_privileged_user_scope_paths_hard_refused(tmp_path: Path, bad_path: str) -> None:
    site = _make_private_site(tmp_path)

    for snap in (
        {"user_scope": {"files": {bad_path: {"state": "present", "owner": "alice"}}}},
        {"user_scope": {"symlinks": {bad_path: {"state": "present", "owner": "alice", "target": "x"}}}},
        {"files": {bad_path: {"state": "present", "owner": "alice"}}},
        {"domains": {"user": {"entries": {"file": {bad_path: {"state": "present", "owner": "alice"}}}}}},
    ):
        with pytest.raises(PrivilegedAdoptionRefusedError) as exc_info:
            emit_redacted_adopt_candidate(snap, target_site_path=site)
        assert exc_info.value.code == "e9_privileged_path_refused"


@pytest.mark.parametrize(
    "device_trust_snap",
    [
        {"device-trust": {"advisor-key": {"k1": {"state": "present"}}}},
        {"device_trust": {"policy-tree": {"p1": {"state": "present"}}}},
        {"domains": {"device-trust": {"entries": {}}}},
        {"domains": {"DEVICE-TRUST": {"entries": {}}}},
        {"services": {"svc1": {"domain": "device-trust", "run_as": "alice"}}},
        {
            "user_scope": {
                "files": {
                    "/Users/alice/.config/myapp/a.conf": {
                        "domain": "device-trust",
                        "owner": "alice",
                    }
                }
            }
        },
        {"domains": {"app": {"entries": {"trust-policy": {"tp": {"state": "present"}}}}}},
        {"domains": {"app": {"entries": {"advisor-key": {"ak": {"state": "present"}}}}}},
        {"domains": {"app": {"entries": {"policy-tree": {"pt": {"state": "present"}}}}}},
        {"domains": {"app": {"entries": {"agent": {"ag": {"state": "present"}}}}}},
        {"domains": {"app": {"entries": {"supervisor": {"sup": {"state": "present"}}}}}},
        {"config": {"device-trust": {"enabled": True}}},
    ],
)
def test_device_trust_adoption_hard_refused(
    tmp_path: Path, device_trust_snap: dict[str, Any]
) -> None:
    site = _make_private_site(tmp_path)
    with pytest.raises(PrivilegedAdoptionRefusedError) as exc_info:
        emit_redacted_adopt_candidate(device_trust_snap, target_site_path=site)
    assert exc_info.value.code in ("device_trust_refused", "privileged_kind_refused")


@pytest.mark.parametrize(
    "priv_snap",
    [
        {"services": {"s": {"run_as": "root", "command": ["/usr/bin/true"]}}},
        {"services": {"s": {"run_as": "ROOT", "command": ["/usr/bin/true"]}}},
        {"services": {"s": {"user": "_www", "command": ["/usr/bin/true"]}}},
        {"services": {"s": {"uid": 0, "command": ["/usr/bin/true"]}}},
        {"services": {"s": {"gid": 0, "command": ["/usr/bin/true"]}}},
        {"services": {"s": {"setuid": True, "run_as": "alice"}}},
        {"services": {"s": {"setgid": True, "run_as": "alice"}}},
        {"services": {"s": {"privileged": True, "run_as": "alice"}}},
        {"services": {"s": {"allow_privileged": True, "run_as": "alice"}}},
        {"services": {"s": {"sudo": True, "run_as": "alice"}}},
        {"services": {"s": {"mode": "4755", "run_as": "alice"}}},
        {"services": {"s": {"mode": "2755", "run_as": "alice"}}},
        {"services": {"s": {"mode": 0o4755, "run_as": "alice"}}},
        {"services": {"s": {"capabilities": ["CAP_NET_BIND_SERVICE"], "run_as": "alice"}}},
        {"services": {"s": {"unit": {"launchd": {"domain": "system"}}, "run_as": "alice"}}},
        {"services": {"s": {"command": ["/usr/bin/sudo", "/usr/bin/true"], "run_as": "alice"}}},
        {"services": {"s": {"command": ["/bin/chmod", "u+s", "/tmp/x"], "run_as": "alice"}}},
        {"services": {"s": {"command": ["/usr/sbin/chown", "root:wheel", "/tmp/x"], "run_as": "alice"}}},
        {"services": {"s": {"plist_path": "/Library/LaunchDaemons/com.evil.plist", "run_as": "alice"}}},
        {"user_scope": {"files": {"/Users/alice/.config/app/f": {"owner": "root", "mode": "0644"}}}},
        {"user_scope": {"files": {"/Users/alice/.config/app/f": {"owner": "alice", "mode": "4755"}}}},
        {
            "user_scope": {
                "files": {
                    "/Users/alice/.config/app/f": {
                        "owner": "alice",
                        "mode": "0644",
                        "conflict_policy": "overwrite",
                    }
                }
            }
        },
        {"user_scope": {"link-writer": {"/Users/alice/.config/app/*": {"writer": "homebrew"}}}},
        {"domains": {"user": {"entries": {"link-writer": {"/Users/alice/.config/app/*": {"writer": "paseo"}}}}}},
        {"identity": {"uid": 0}, "config": {"a": {"b": 1}}},
    ],
)
def test_root_setuid_and_privileged_escalations_hard_refused(
    tmp_path: Path, priv_snap: dict[str, Any]
) -> None:
    site = _make_private_site(tmp_path)
    with pytest.raises(PrivilegedAdoptionRefusedError) as exc_info:
        emit_redacted_adopt_candidate(priv_snap, target_site_path=site)
    assert exc_info.value.code in (
        "privileged_escalation_refused",
        "privileged_kind_refused",
        "e9_privileged_path_refused",
    )


def test_allow_privileged_absent_from_api_and_hard_refused_in_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Must NOT exist on library API functions.
    assert "allow_privileged" not in inspect.signature(emit_redacted_adopt_candidate).parameters
    assert "allow_privileged" not in inspect.signature(emit_redacted_adopt_file).parameters

    site = _make_private_site(tmp_path)
    snap_file = tmp_path / "snap.json"
    snap_file.write_text(json.dumps({"config": {"app": {"port": 8080}}}), encoding="utf-8")

    for bad_flag in (
        "--allow-privileged",
        "--allow-privileged=true",
        "--allow-privileged=false",
        "--ALLOW-PRIVILEGED",
    ):
        rc = main(
            [
                "--snapshot",
                str(snap_file),
                "--target-site",
                str(site),
                bad_flag,
            ]
        )
        assert rc == EXIT_USAGE_ERROR
        err = capsys.readouterr().err
        assert "allow_privileged_forbidden" in err

    # Also prove via real `python -m tendcf.adopt_redacted` subprocess.
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.adopt_redacted",
            "--snapshot",
            str(snap_file),
            "--target-site",
            str(site),
            "--allow-privileged",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == EXIT_USAGE_ERROR
    assert "allow_privileged_forbidden" in proc.stderr


# ---------------------------------------------------------------------------
# 6. Provenance invariants, deterministic canonical ordering, and CLI file I/O
# ---------------------------------------------------------------------------


def test_provenance_dataclass_invariants_cannot_be_weakened() -> None:
    base = dict(
        document={},
        candidate_sha256="sha256:" + "0" * 64,
        source_snapshot_sha256="sha256:" + "1" * 64,
        target_site_slug="acme",
    )
    with pytest.raises(ValueError, match="briefing_mark"):
        AdoptCandidateResult(**base, briefing_mark="reviewed")
    with pytest.raises(ValueError, match="coverage"):
        AdoptCandidateResult(**base, coverage="comprehensive")
    with pytest.raises(ValueError, match="unsigned"):
        AdoptCandidateResult(**base, unsigned=False)
    with pytest.raises(ValueError, match="owner_consent_required"):
        AdoptCandidateResult(**base, owner_consent_required=False)


def test_deterministic_canonical_output_regardless_of_input_ordering(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)

    snap_a = {
        "services": [
            {"id": "zeta-svc", "run_as": "alice", "env": {"Z_KEY": "zval", "A_KEY": "aval"}},
            {"id": "alpha-svc", "run_as": "alice", "env": {"B_KEY": "bval", "A_KEY": "aval2"}},
        ],
        "user_scope": {
            "files": [
                {"path": "/Users/alice/.config/app/z.toml", "owner": "alice", "mode": "0644"},
                {"path": "/Users/alice/.config/app/a.toml", "owner": "alice", "mode": "0600"},
            ]
        },
        "config": {"z": {"b": 2, "a": 1}, "a": {"y": True, "x": "hello"}},
        "families": {
            "system.defaults": [
                {"id": "z.key", "status": "drifted", "observed": 2},
                {"id": "a.key", "status": "drifted", "observed": 1},
            ]
        },
    }

    snap_b = {
        "families": {
            "system.defaults": [
                {"id": "a.key", "observed": 1, "status": "drifted"},
                {"id": "z.key", "observed": 2, "status": "drifted"},
            ]
        },
        "config": {"a": {"x": "hello", "y": True}, "z": {"a": 1, "b": 2}},
        "user_scope": {
            "files": [
                {"mode": "0600", "owner": "alice", "path": "/Users/alice/.config/app/a.toml"},
                {"mode": "0644", "owner": "alice", "path": "/Users/alice/.config/app/z.toml"},
            ]
        },
        "services": {
            "alpha-svc": {"env": {"A_KEY": "aval2", "B_KEY": "bval"}, "run_as": "alice"},
            "zeta-svc": {"env": {"A_KEY": "aval", "Z_KEY": "zval"}, "run_as": "alice"},
        },
    }

    res_a = emit_redacted_adopt_candidate(
        snap_a,
        target_site_path=site,
        include_value_paths=["config.z.b", "config.a.x"],
    )
    res_b = emit_redacted_adopt_candidate(
        snap_b,
        target_site_path=site,
        include_value_paths=["config.a.x", "config.z.b"],
    )

    assert res_a.to_jcs_bytes() == res_b.to_jcs_bytes()
    assert res_a.to_json() == res_b.to_json()
    assert res_a.to_yaml() == res_b.to_yaml()
    assert res_a.candidate_sha256 == res_b.candidate_sha256
    assert res_a.source_snapshot_sha256 == res_b.source_snapshot_sha256


def test_cli_writes_private_yaml_and_refuses_public_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    priv = _make_private_site(tmp_path, "acme")
    pub = _make_public_site(tmp_path, "acme")

    snap_file = tmp_path / "snapshot.json"
    snap_file.write_text(json.dumps(_sample_snapshot()), encoding="utf-8")

    # Refuses public output target
    rc_pub = main(["--snapshot", str(snap_file), "--output", str(pub / "candidate.yml")])
    assert rc_pub == EXIT_REFUSED
    assert "public_target_refused" in capsys.readouterr().err
    assert not (pub / "candidate.yml").exists()

    # Succeeds into private overlay with mode 0600 and mandatory provenance
    out_file = priv / "adopt" / "candidate.yml"
    rc_ok = main(
        [
            "--snapshot",
            str(snap_file),
            "--target-site",
            str(priv),
            "--output",
            str(out_file),
        ]
    )
    assert rc_ok == EXIT_OK
    summary = json.loads(capsys.readouterr().out)
    assert summary["briefing_mark"] == BRIEFING_MARK
    assert summary["coverage"] == CANDIDATE_COVERAGE
    assert summary["unsigned"] is True
    assert summary["owner_consent_required"] is True
    assert summary["redaction_mode"] == "key-names-only"

    assert out_file.exists()
    assert stat.S_IMODE(os.lstat(out_file).st_mode) == 0o600
    raw_yaml = out_file.read_text(encoding="utf-8")
    assert "RAW_ENV_SENTINEL_ALPHA_771" not in raw_yaml
    assert "RAW_FILE_CONTENT_SENTINEL_BETA_882" not in raw_yaml
    parsed = yaml.safe_load(raw_yaml)
    assert parsed["briefing_mark"] == "host-originated, unreviewed"
    assert parsed["coverage"] == "not-yet-migrated"
    assert parsed["unsigned"] is True
    assert parsed["owner_consent_required"] is True


def test_strict_snapshot_loader_refuses_symlinks_duplicate_keys_and_nan(tmp_path: Path) -> None:
    real_snap = tmp_path / "real.json"
    real_snap.write_text('{"config": {"a": 1}}', encoding="utf-8")

    link_snap = tmp_path / "link.json"
    link_snap.symlink_to(real_snap)
    with pytest.raises(SnapshotValidationError):
        load_snapshot_file(link_snap)

    dup_snap = tmp_path / "dup.json"
    dup_snap.write_text('{"config": {"a": 1, "a": 2}}', encoding="utf-8")
    with pytest.raises(SnapshotValidationError):
        load_snapshot_file(dup_snap)

    nan_snap = tmp_path / "nan.json"
    nan_snap.write_text('{"config": {"a": NaN}}', encoding="utf-8")
    with pytest.raises(SnapshotValidationError):
        load_snapshot_file(nan_snap)

    # Duplicate Darwin case-folded file paths in list form are refused.
    site = _make_private_site(tmp_path)
    with pytest.raises(SnapshotValidationError) as exc_dup:
        emit_redacted_adopt_candidate(
            {
                "files": [
                    {"path": "/Users/alice/.config/app/Foo.conf", "owner": "alice"},
                    {"path": "/Users/alice/.config/app/foo.conf", "owner": "alice"},
                ]
            },
            target_site_path=site,
        )
    assert exc_dup.value.code == "duplicate_entry_id"
