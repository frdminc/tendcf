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
    ):
        assert expected_structural in json_text
        assert expected_structural in yaml_text

    # No unkeyed value-oracle digest or unredacted source snapshot hash.
    assert "source_snapshot_sha256" not in res.document
    assert "<REDACTED:sha256-" not in json_text
    assert "<REDACTED:sha256-" not in yaml_text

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

    # Every leaf inside candidate must be strictly {redacted: True, value_type} (zero-oracle).
    leaves = _collect_all_leaf_dicts(res.document["candidate"])
    assert len(leaves) >= 15
    for leaf in leaves:
        assert set(leaf.keys()) == {"redacted", "value_type"}
        assert leaf["redacted"] is True
        assert "value" not in leaf
        assert "placeholder" not in leaf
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

    # Also prove via real `python -B -m tendcf.adopt_redacted` subprocess (zero .pyc writes).
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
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
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert proc.returncode == EXIT_USAGE_ERROR
    assert "allow_privileged_forbidden" in proc.stderr


# ---------------------------------------------------------------------------
# 6. Provenance invariants, deterministic canonical ordering, and CLI file I/O
# ---------------------------------------------------------------------------


def test_provenance_dataclass_invariants_cannot_be_weakened() -> None:
    base = dict(
        document={
            "briefing_mark": BRIEFING_MARK,
            "coverage": CANDIDATE_COVERAGE,
            "unsigned": True,
            "owner_consent_required": True,
        },
        candidate_sha256="sha256:" + "0" * 64,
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

    # Mutating document provenance after construction must fail serialization.
    res = AdoptCandidateResult(**base)
    res.document["unsigned"] = False
    with pytest.raises(ValueError, match="unsigned"):
        res.to_json()
    with pytest.raises(ValueError, match="unsigned"):
        res.to_yaml()
    with pytest.raises(ValueError, match="unsigned"):
        res.to_jcs_bytes()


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


def test_cli_writes_private_yaml_and_refuses_public_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    priv = _make_private_site(tmp_path, "acme")
    pub = _make_public_site(tmp_path, "acme")

    snap_file = tmp_path / "snapshot.json"
    snap_file.write_text(json.dumps(_sample_snapshot()), encoding="utf-8")

    # Refuses public output target
    rc_pub = main(["--snapshot", str(snap_file), "--output", str(pub / "adopt-candidates" / "candidate.yml")])
    assert rc_pub == EXIT_REFUSED
    assert "public_target_refused" in capsys.readouterr().err
    assert not (pub / "adopt-candidates" / "candidate.yml").exists()

    # Succeeds into private overlay adopt-candidates/ with mode 0600 and mandatory provenance
    out_file = priv / "adopt-candidates" / "candidate.yml"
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


# ---------------------------------------------------------------------------
# 7. Hardening regressions (L6 opaque diagnostics, drift families, unanchored E9)
# ---------------------------------------------------------------------------


def test_l6_duplicate_json_key_and_parser_errors_never_echo_secrets_or_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _make_private_site(tmp_path)
    secret_key = "ghp_" + "DupKeySec9" * 3
    private_sentinel = "PRIVATE_PATH_SENTINEL_1034"
    secret_dir = tmp_path / private_sentinel
    secret_dir.mkdir(parents=True, exist_ok=True)

    # Duplicate key carrying secret material must NEVER leak in exception, cause, or CLI stderr.
    dup_file = secret_dir / "dup-secret.json"
    dup_file.write_text(
        '{"config": {"' + secret_key + '": 1, "' + secret_key + '": 2}}',
        encoding="utf-8",
    )
    with pytest.raises(SnapshotValidationError) as exc_dup:
        load_snapshot_file(dup_file)
    assert exc_dup.value.code == "snapshot_invalid"
    assert secret_key not in str(exc_dup.value)
    assert private_sentinel not in str(exc_dup.value)
    assert exc_dup.value.__cause__ is None

    rc = main(["--snapshot", str(dup_file), "--target-site", str(site)])
    assert rc == EXIT_REFUSED
    stderr_out = capsys.readouterr().err
    assert "snapshot_invalid" in stderr_out
    assert secret_key not in stderr_out
    assert private_sentinel not in stderr_out

    # Missing file and symlink file inside a private-named dir must NEVER leak path components.
    missing_file = secret_dir / "missing.json"
    with pytest.raises(SnapshotValidationError) as exc_missing:
        load_snapshot_file(missing_file)
    assert private_sentinel not in str(exc_missing.value)
    assert exc_missing.value.__cause__ is None

    sym_file = secret_dir / "link.json"
    sym_file.symlink_to(dup_file)
    with pytest.raises(SnapshotValidationError) as exc_sym:
        load_snapshot_file(sym_file)
    assert private_sentinel not in str(exc_sym.value)
    assert exc_sym.value.__cause__ is None

    # Malformed JSON containing a sentinel must NEVER leak sentinel bytes.
    bad_json = secret_dir / "bad.json"
    bad_json.write_text('{"config": {"' + private_sentinel + '": }}', encoding="utf-8")
    with pytest.raises(SnapshotValidationError) as exc_bad:
        load_snapshot_file(bad_json)
    assert private_sentinel not in str(exc_bad.value)
    assert exc_bad.value.__cause__ is None


def test_l6_validation_diagnostics_never_echo_untrusted_keys_or_target_paths(
    tmp_path: Path,
) -> None:
    site = _make_private_site(tmp_path)
    sentinel = "OPAQUE_KEY_SENTINEL_L6_9912"

    # Unsupported top-level key, user_scope key, non-object entry, domain kind, privileged service id.
    bad_snapshots: list[dict[str, Any]] = [
        {sentinel: {"a": 1}},
        {"user_scope": {sentinel: {}}},
        {"services": {sentinel: "not-an-object"}},
        {"services": {sentinel: {"run_as": "root"}}},
        {"families": {sentinel: "not-a-collection"}},
        {"domains": {sentinel: "not-an-object"}},
        {"domains": {sentinel: {"entries": "not-an-object"}}},
        {"domains": {sentinel: {"entries": {sentinel: {}}}}},
    ]
    for snap in bad_snapshots:
        with pytest.raises((SnapshotValidationError, PrivilegedAdoptionRefusedError)) as exc_info:
            emit_redacted_adopt_candidate(snap, target_site_path=site)
        assert sentinel not in str(exc_info.value)

    # include_value_paths errors (malformed, container, missing, secret scan) never echo sentinel.
    base_snap = {"config": {sentinel: {"nested": "val", "tok": "ghp_" + "A1b2C3d4" * 4}}}
    for bad_inc in (
        f"/{sentinel}//nested",
        f"{sentinel}..nested",
        f"config.{sentinel}",
        f"config.{sentinel}.nonexistent",
        f"config.{sentinel}.tok",
    ):
        with pytest.raises((SnapshotValidationError, SecretValueRefusedError)) as exc_inc:
            emit_redacted_adopt_candidate(
                base_snap, target_site_path=site, include_value_paths=[bad_inc]
            )
        assert sentinel not in str(exc_inc.value)

    # Invalid private target slug and dangling symlink never echo sentinel/path.
    with pytest.raises(PublicTargetRefusedError) as exc_slug:
        validate_private_overlay_target(tmp_path / f"tendcf-private-{sentinel}")
    assert sentinel not in str(exc_slug.value)

    dangling = site / f"dangling-{sentinel}"
    dangling.symlink_to(tmp_path / f"nonexistent-{sentinel}")
    with pytest.raises(PublicTargetRefusedError) as exc_dangle:
        validate_private_overlay_target(dangling)
    assert sentinel not in str(exc_dangle.value)


@pytest.mark.parametrize(
    "priv_family_snap",
    [
        # Codex P2 exact reproducer (dict & list forms)
        {"families": {"launchd.agents": {"com.example.svc": {"run_as": "root"}}}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "run_as": "root"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "UserName": "root"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "user": "_www"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "group": "wheel"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "uid": 0}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "gid": 0}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "privileged": True}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "allow_privileged": True}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "setuid": True}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "setgid": True}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "sudo": True}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "mode": "4755"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "capabilities": ["CAP_NET_BIND_SERVICE"]}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "cap_add": ["SYS_ADMIN"]}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "domain": "system"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "launchd_domain": "system"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "scope": "system-agent"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "scope": "system-daemon"}]}},
        {"families": {"launchd.agents": [{"id": "launchd.agents:system-agent:com.example.svc", "status": "drifted"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "unit": {"launchd": {"domain": "system"}}}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "program_arguments": ["/usr/bin/sudo", "/bin/sh"]}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "plist_path": "/Library/LaunchDaemons/com.evil.plist"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "plist_path": "Library/LaunchDaemons/com.evil.plist"}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "observed": {"run_as": "root"}}]}},
        {"families": {"launchd.agents": [{"id": "com.example.svc", "conflict_policy": "overwrite"}]}},
        # Privileged family names
        {"families": {"launchd.daemons": [{"id": "com.example.daemon", "status": "drifted"}]}},
        {"families": {"systemd.system": [{"id": "evil.service", "status": "drifted"}]}},
        {"families": {"link-writer": [{"id": "w1", "writer": "paseo"}]}},
        {"families": {"advisor-key": [{"id": "k1", "state": "present"}]}},
        # File-like drift family safety
        {"families": {"files": {"Users/alice/.ssh/config": {"owner": "alice"}}}},
        {"families": {"files": {"/etc/hosts": {"owner": "alice"}}}},
        {"families": {"files": {"/Users/alice/.config/app/f": {"conflict_policy": "overwrite"}}}},
        # Artifact-tree / domain non-service entries also enforce full privilege checks
        {"user_scope": {"artifact_trees": {"t1": {"run_as": "root"}}}},
        {"domains": {"app": {"entries": {"artifact-tree": {"t1": {"capabilities": ["CAP_SYS_ADMIN"]}}}}}},
    ],
)
def test_drift_family_and_nested_entry_privilege_checks_hard_refused(
    tmp_path: Path, priv_family_snap: dict[str, Any]
) -> None:
    site = _make_private_site(tmp_path)
    with pytest.raises(PrivilegedAdoptionRefusedError) as exc_info:
        emit_redacted_adopt_candidate(priv_family_snap, target_site_path=site)
    assert exc_info.value.code in (
        "privileged_escalation_refused",
        "privileged_kind_refused",
        "e9_privileged_path_refused",
        "device_trust_refused",
    )


def test_benign_user_launchd_agent_family_is_accepted_and_redacted(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)
    snap = {
        "families": {
            "launchd.agents": [
                {
                    "id": "launchd.agents:user-agent:com.example.sync",
                    "scope": "user-agent",
                    "run_as": "alice",
                    "status": "drifted",
                    "program_arguments": ["/usr/bin/true", "--flag"],
                }
            ]
        }
    }
    res = emit_redacted_adopt_candidate(snap, target_site_path=site)
    assert "user-agent" not in res.to_json().replace("launchd.agents:user-agent:com.example.sync", "")
    assert "--flag" not in res.to_json()


@pytest.mark.parametrize(
    "unanchored_path",
    [
        "Users/alice/.ssh/config",
        "Users/alice/.aws/credentials",
        "Users/alice/Library/LaunchAgents/com.evil.plist",
        "Users/alice/AGENTS.md",
        "USERS/alice/.SSH/id_ed25519",
        unicodedata.normalize("NFD", "Users/alice/.SSH/config"),
        "home/alice/.ssh/config",
        "home/alice/.aws/credentials",
        "home/alice/.config/systemd/user/app.service",
        "home/alice/CLAUDE.md",
        "Users/alice/.config/myapp/settings.toml",
        "home/alice/.config/myapp/settings.toml",
        "Users/root/.config/myapp/settings.toml",
        "private/Users/alice/.ssh/config",
        "System/Volumes/Data/Users/alice/.ssh/config",
        "Volumes/MacHD/Users/alice/.config/myapp/a.conf",
        ".vol/12345/67890",
        "etc/shadow",
        "var/db/sudo-ask/grant",
        "opt/tendcf/config.json",
        "Library/LaunchDaemons/com.evil.plist",
    ],
)
def test_unanchored_darwin_linux_home_and_system_paths_hard_refused(
    tmp_path: Path, unanchored_path: str
) -> None:
    assert is_privileged_home_path(unanchored_path), f"Not refused: {unanchored_path!r}"
    site = _make_private_site(tmp_path)
    for snap in (
        {"user_scope": {"files": {unanchored_path: {"state": "present", "owner": "alice"}}}},
        {"user_scope": {"symlinks": {unanchored_path: {"state": "present", "owner": "alice", "target": "x"}}}},
        {"files": {unanchored_path: {"state": "present", "owner": "alice"}}},
        {"domains": {"user": {"entries": {"file": {unanchored_path: {"state": "present", "owner": "alice"}}}}}},
    ):
        with pytest.raises(PrivilegedAdoptionRefusedError) as exc_info:
            emit_redacted_adopt_candidate(snap, target_site_path=site)
        assert exc_info.value.code == "e9_privileged_path_refused"


@pytest.mark.parametrize(
    "bad_token",
    [
        "Users/alice/.ssh/config",
        "Users/alice/Library/LaunchAgents/com.evil.plist",
        "Users/alice/AGENTS.md",
        "home/alice/CLAUDE.md",
        "private/Users/alice/AGENTS.md",
        "System/Volumes/Data/Users/alice/AGENTS.md",
        "./.ssh/config",
        "./.zshrc",
        "./.claude/settings.json",
        "../.ssh/config",
    ],
)
def test_unanchored_and_dot_slash_e9_paths_refused_in_config_and_values(
    tmp_path: Path, bad_token: str
) -> None:
    site = _make_private_site(tmp_path)

    # Refused as a config key (even in default mode).
    with pytest.raises((PrivilegedAdoptionRefusedError, SecretValueRefusedError)):
        emit_redacted_adopt_candidate({"config": {bad_token: "x"}}, target_site_path=site)

    # Refused as an explicitly included scalar value without echoing.
    with pytest.raises((PrivilegedAdoptionRefusedError, SecretValueRefusedError)) as exc_val:
        emit_redacted_adopt_candidate(
            {"config": {"app": {"ref": bad_token}}},
            target_site_path=site,
            include_value_paths=["config.app.ref"],
        )
    assert bad_token not in str(exc_val.value)

    # Refused as a symlink target.
    with pytest.raises(PrivilegedAdoptionRefusedError):
        emit_redacted_adopt_candidate(
            {
                "user_scope": {
                    "symlinks": {
                        "/Users/alice/.config/myapp/link": {
                            "owner": "alice",
                            "target": bad_token,
                        }
                    }
                }
            },
            target_site_path=site,
        )


def test_private_user_data_paths_and_safe_home_relative_paths(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)

    # Private user-data paths (Documents/, /credentials) are refused even under /Users/alice/.
    for private_path in (
        "/Users/alice/Documents/notes.txt",
        "/Users/alice/.config/myapp/credentials",
    ):
        with pytest.raises(SecretValueRefusedError) as exc_priv:
            emit_redacted_adopt_candidate(
                {"user_scope": {"files": {private_path: {"owner": "alice", "mode": "0644"}}}},
                target_site_path=site,
            )
        assert exc_priv.value.code == "secret_in_key_or_path_refused"

    # True home-relative safe path and benign two-segment config values remain accepted.
    res = emit_redacted_adopt_candidate(
        {
            "user_scope": {
                "files": {
                    ".config/myapp/settings.toml": {"owner": "alice", "mode": "0644"},
                }
            },
            "config": {
                "routes": {
                    "landing": "home/dashboard",
                    "profile": "users/profile",
                }
            },
        },
        target_site_path=site,
        include_value_paths=["config.routes.landing", "config.routes.profile"],
    )
    assert res.document["candidate"]["config"]["routes"]["landing"]["value"] == "home/dashboard"
    assert res.document["candidate"]["config"]["routes"]["profile"]["value"] == "users/profile"


# ---------------------------------------------------------------------------
# 8. R1 Review Regressions (F1 zero-oracle, F2 numeric/OSError/catch-all,
#    F3 nested privilege & account/mode normalization, F4 no-clobber &
#    adopt-candidates/, F5 C1/BiDi controls, F7 extra credential/env paths)
# ---------------------------------------------------------------------------


def test_f1_redacted_placeholders_are_zero_oracle_indistinguishable(tmp_path: Path) -> None:
    site = _make_private_site(tmp_path)
    snap_a = {"config": {"auth": {"debug": True, "pin": "4821", "user": "alice", "port": 8080}}}
    snap_b = {"config": {"auth": {"debug": False, "pin": "0000", "user": "bob", "port": 9999}}}

    res_a = emit_redacted_adopt_candidate(snap_a, target_site_path=site)
    res_b = emit_redacted_adopt_candidate(snap_b, target_site_path=site)

    # Identical types + keys MUST produce byte-identical output and digest
    # so offline brute-force guessing of booleans, PINs, usernames, or ports is impossible.
    assert res_a.to_jcs_bytes() == res_b.to_jcs_bytes()
    assert res_a.to_json() == res_b.to_json()
    assert res_a.to_yaml() == res_b.to_yaml()
    assert res_a.candidate_sha256 == res_b.candidate_sha256
    assert "source_snapshot_sha256" not in res_a.document


def test_f2_big_integers_nonfinite_floats_and_oserror_fail_closed_without_echo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _make_private_site(tmp_path)

    # P2a / P2b: integers exceeding 2^53 - 1 (large IDs & nanosecond timestamps)
    for raw_num in ("9876543210" + "9876543210", "1734567890" + "123456789", "-9876543210" + "9876543210"):
        snap_file = tmp_path / f"bigint-{raw_num.lstrip('-')}.json"
        snap_file.write_text('{"config": {"x": {"large_id": ' + raw_num + "}}}", encoding="utf-8")

        with pytest.raises(SnapshotValidationError) as exc_load:
            load_snapshot_file(snap_file)
        assert exc_load.value.code == "snapshot_invalid"
        assert raw_num not in str(exc_load.value)

        with pytest.raises(SnapshotValidationError) as exc_api:
            emit_redacted_adopt_candidate({"config": {"x": {"large_id": int(raw_num)}}}, target_site_path=site)
        assert exc_api.value.code == "snapshot_invalid"
        assert raw_num not in str(exc_api.value)

        rc = main(["--snapshot", str(snap_file), "--target-site", str(site)])
        assert rc == EXIT_REFUSED
        err = capsys.readouterr().err
        assert "error [snapshot_invalid]:" in err
        assert raw_num not in err
        assert "Traceback" not in err

    # P2c: overflowing float literal (1e999 -> inf)
    inf_file = tmp_path / "overflow-float.json"
    inf_file.write_text('{"config": {"x": {"huge": 1e999}}}', encoding="utf-8")
    rc_inf = main(["--snapshot", str(inf_file), "--target-site", str(site)])
    assert rc_inf == EXIT_REFUSED
    err_inf = capsys.readouterr().err
    assert "error [snapshot_invalid]:" in err_inf
    assert "Traceback" not in err_inf

    # P14: --output pointing at an existing directory inside adopt-candidates/ fails closed (no traceback)
    valid_snap = tmp_path / "valid.json"
    valid_snap.write_text('{"config": {"app": {"port": 8080}}}', encoding="utf-8")
    existing_dir = site / "adopt-candidates" / "already-a-dir"
    existing_dir.mkdir(parents=True, exist_ok=True)
    rc_dir = main(["--snapshot", str(valid_snap), "--output", str(existing_dir)])
    assert rc_dir == EXIT_REFUSED
    err_dir = capsys.readouterr().err
    assert "error [output_write_failed]:" in err_dir
    assert "already-a-dir" not in err_dir
    assert "Traceback" not in err_dir

    # Catch-all in main() never prints str(exc) or a traceback on unexpected errors
    sentinel_marker = "UNEXPECTED_CRASH_" + "MARKER_7741"

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(f"boom {sentinel_marker}")

    monkeypatch.setattr(adopt_redacted, "emit_redacted_adopt_candidate", _boom)
    rc_boom = main(["--snapshot", str(valid_snap), "--target-site", str(site)])
    assert rc_boom == EXIT_REFUSED
    err_boom = capsys.readouterr().err
    assert "error [internal_error]:" in err_boom
    assert sentinel_marker not in err_boom
    assert "Traceback" not in err_boom


@pytest.mark.parametrize(
    "nested_or_bypass_snap",
    [
        # P3: nested privilege fields inside services and user-scope entries
        {"services": {"x": {"launchd": {"UserName": "root"}}}},
        {"services": {"x": {"plist": {"UserName": "root", "ProgramArguments": ["/usr/bin/true"]}}}},
        {"services": {"x": {"plist": {"ProgramArguments": ["/usr/bin/sudo", "/bin/sh"]}}}},
        {"user_scope": {"files": {"/Users/alice/.config/a/b": {"meta": {"owner": "root", "mode": "0644"}}}}},
        {"user_scope": {"files": {"/Users/alice/.config/a/b": {"meta": {"owner": "alice", "mode": "4755"}}}}},
        # P4: account normalization bypasses (zero-width, float 0.0, leading zero, +0, wheel)
        {"services": {"x": {"run_as": "root\u200b"}}},
        {"services": {"x": {"run_as": 0.0}}},
        {"services": {"x": {"run_as": "00"}}},
        {"services": {"x": {"run_as": "+0"}}},
        {"services": {"x": {"run_as": "wheel"}}},
        {"services": {"x": {"run_as": "alice;root"}}},
        {"services": {"x": {"uid": -1}}},
        # P4: symbolic ls -l setuid / setgid / world-writable modes
        {"services": {"x": {"run_as": "alice", "mode": "-rwsr-xr-x"}}},
        {"services": {"x": {"run_as": "alice", "mode": "-rwSr-xr-x"}}},
        {"services": {"x": {"run_as": "alice", "mode": "drwxrwsr-x"}}},
        {"services": {"x": {"run_as": "alice", "mode": "-rwxr-xrwx"}}},
        {"user_scope": {"files": {"/Users/alice/.config/a/b": {"owner": "alice", "mode": "-rwsr-xr-x"}}}},
    ],
)
def test_f3_nested_privilege_and_account_mode_bypasses_refused(
    tmp_path: Path, nested_or_bypass_snap: dict[str, Any]
) -> None:
    site = _make_private_site(tmp_path)
    with pytest.raises(PrivilegedAdoptionRefusedError) as exc_info:
        emit_redacted_adopt_candidate(nested_or_bypass_snap, target_site_path=site)
    assert exc_info.value.code == "privileged_escalation_refused"


def test_f4_output_restricted_to_adopt_candidates_and_no_clobber_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    priv = _make_private_site(tmp_path, "acme")
    snap_file = tmp_path / "snap.json"
    snap_file.write_text('{"config": {"app": {"port": 8080}}}', encoding="utf-8")

    # P7: Site Model files, site.lock, site/, and non-adopt-candidates paths are hard-refused
    owner_sentinel = "# owner-authored content must never be clobbered\n"
    for protected_rel in (
        "services.yml",
        "roles.yml",
        "launchd-writers.yml",
        "site.lock",
        "site/candidate.yml",
        "adopt/candidate.yml",
        "adopt-candidates/services.yml",
        "adopt-candidates/site.lock",
    ):
        protected = priv / protected_rel
        protected.parent.mkdir(parents=True, exist_ok=True)
        protected.write_text(owner_sentinel, encoding="utf-8")
        with pytest.raises(PublicTargetRefusedError) as exc_prot:
            emit_redacted_adopt_file(snap_file, output_path=protected)
        assert exc_prot.value.code == "target_path_invalid"
        assert protected.read_text(encoding="utf-8") == owner_sentinel

    # First write inside adopt-candidates/ succeeds; second write without --replace refuses (O_EXCL)
    cand = priv / "adopt-candidates" / "host-a.yml"
    emit_redacted_adopt_file(snap_file, output_path=cand)
    first_content = cand.read_text(encoding="utf-8")

    with pytest.raises(SnapshotValidationError) as exc_exists:
        emit_redacted_adopt_file(snap_file, output_path=cand)
    assert exc_exists.value.code == "output_exists_refused"
    assert cand.read_text(encoding="utf-8") == first_content

    # CLI refuses without --replace, succeeds with --replace on existing regular candidate file
    rc_no = main(["--snapshot", str(snap_file), "--output", str(cand)])
    assert rc_no == EXIT_REFUSED
    assert "output_exists_refused" in capsys.readouterr().err

    rc_yes = main(["--snapshot", str(snap_file), "--output", str(cand), "--replace"])
    assert rc_yes == EXIT_OK
    capsys.readouterr()


@pytest.mark.parametrize(
    "bad_char",
    [
        "\u009b",  # C1 CSI
        "\u0085",  # C1 NEL
        "\u202e",  # BiDi RLO
        "\u2066",  # BiDi LRI
        "\u200b",  # zero-width space
        "\u2028",  # line separator
    ],
)
def test_f5_c1_bidi_and_format_controls_refused_in_keys_and_included_values(
    tmp_path: Path, bad_char: str
) -> None:
    site = _make_private_site(tmp_path)

    # Refused in key names even in default mode
    with pytest.raises(SnapshotValidationError) as exc_key:
        emit_redacted_adopt_candidate({"config": {f"k{bad_char}name": "ok"}}, target_site_path=site)
    assert exc_key.value.code == "snapshot_invalid"

    # Refused in explicitly included scalar values without echoing
    val = f"safe{bad_char}text"
    with pytest.raises(SnapshotValidationError) as exc_val:
        emit_redacted_adopt_candidate(
            {"config": {"app": {"label": val}}},
            target_site_path=site,
            include_value_paths=["config.app.label"],
        )
    assert exc_val.value.code == "snapshot_invalid"
    assert val not in str(exc_val.value)


@pytest.mark.parametrize(
    "extra_bad_path",
    [
        "$XDG_CONFIG_HOME/gh/hosts.yml",
        "${XDG_CONFIG_HOME}/git/config",
        "~/.zshrc.d/00-env.zsh",
        "~/.config/gcloud/credentials.db",
        "~/.config/op/config",
    ],
)
def test_f7_extra_env_anchor_and_credential_paths_refused(
    tmp_path: Path, extra_bad_path: str
) -> None:
    assert is_privileged_home_path(extra_bad_path)
    site = _make_private_site(tmp_path)
    with pytest.raises(PrivilegedAdoptionRefusedError) as exc_info:
        emit_redacted_adopt_candidate(
            {"user_scope": {"files": {extra_bad_path: {"owner": "alice", "mode": "0600"}}}},
            target_site_path=site,
        )
    assert exc_info.value.code == "e9_privileged_path_refused"
