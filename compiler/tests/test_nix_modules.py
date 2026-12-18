# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for Stage 3 minimal Nix module options (`services`, `interlocks`, `roles`) and YAML twins (Issue #218)."""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tendcf.compile import GOAL_FILE_SCHEMA_VERSION, HostSpec, compile_host
from tendcf.nix_subset import NixSubsetError, validate_closure
from tendcf.plugins import load_plugin
from tendcf.sitemodel import Document, Schemas, SiteModel, load_site_model, validate_site_model

COMPILER = Path(__file__).resolve().parent.parent
REPO_ROOT = COMPILER.parent
MOD_FIXTURES = REPO_ROOT / "tests" / "nix" / "fixtures" / "modules"
POS_FIXTURES = MOD_FIXTURES / "positive"
NEG_FIXTURES = MOD_FIXTURES / "negative"

HOST_KEY = "ed25519:" + "a1" * 32

# Paired positive fixtures -> host compile target proving byte-identical Schema v11 output.
TWIN_COMPILE_CASES: tuple[tuple[str, str, str, str], ...] = (
    ("site-example", "mac", "macos", "launchd"),
    ("darwin-and-composition", "mac", "macos", "launchd"),
    ("linux-systemd-roles", "vps-2", "linux", "systemd"),
)

_NIX_AVAILABLE = shutil.which("nix-instantiate") is not None
_REQUIRE_NIX = os.environ.get("TENDCF_REQUIRE_NIX", "").strip() == "1"


def _load_run_nix_eval() -> Any:
    script = REPO_ROOT / "tests" / "nix" / "run_nix_eval.py"
    spec = importlib.util.spec_from_file_location("tendcf_test_run_nix_eval", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _site_model_from_dict(label: str, data: dict[str, Any]) -> SiteModel:
    return SiteModel(
        services=Document(path=Path(f"{label}#services"), data=data["services"]),
        roles=Document(path=Path(f"{label}#roles"), data=data["roles"]),
        launchd_writers=Document(
            path=Path(f"{label}#launchd_writers"), data=data["launchd_writers"]
        ),
    )


def _host_spec(case_dir: Path, host_name: str, platform: str, supervisor: str) -> HostSpec:
    trust = json.loads((case_dir / "yaml" / "device-trust.json").read_text(encoding="utf-8"))
    return HostSpec(
        name=host_name,
        platform=platform,
        supervisor=supervisor,
        key=HOST_KEY,
        device_trust=trust,
    )


def _compile_cli(
    site_dir: Path,
    *,
    host_name: str,
    platform: str,
    supervisor: str,
    device_trust: Path,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.cli",
            "compile",
            "--host",
            host_name,
            "--platform",
            platform,
            "--supervisor",
            supervisor,
            "--host-key",
            HOST_KEY,
            "--device-trust",
            str(device_trust),
            "--site",
            str(site_dir),
            "--tendcf",
            str(REPO_ROOT),
        ],
        capture_output=True,
        check=False,
        timeout=60,
    )


def _require_or_skip_nix() -> None:
    if not _NIX_AVAILABLE:
        if _REQUIRE_NIX:
            pytest.fail("TENDCF_REQUIRE_NIX=1 is set but nix-instantiate is not on PATH")
        pytest.skip("nix-instantiate not installed in this environment")


# --- Hermetic tests (run with or without a local Nix installation) ---


def test_nix_module_library_files_are_confined_and_valid_subset() -> None:
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    lib_dir = nix_plugin.nix_module_lib_dir()
    assert lib_dir == (REPO_ROOT / "plugins" / "frontends" / "nix").resolve()

    for rel in nix_plugin.NIX_MODULE_LIB_FILES:
        path = lib_dir / rel
        assert path.is_file() and not path.is_symlink(), rel
        text = path.read_text(encoding="utf-8")
        assert ("SPDX-License-" + "Identifier:") in text, rel

    closure = validate_closure(
        "default.nix",
        lambda rel: (lib_dir / rel).read_bytes(),
        lambda rel: (lib_dir / rel).is_dir(),
    )
    assert set(closure) == set(nix_plugin.NIX_MODULE_LIB_FILES)


def test_stage_nix_module_tree_hardening_and_single_include_argv(tmp_path: Path) -> None:
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    case_nix = POS_FIXTURES / "site-example" / "nix"

    # Reject unknown output target.
    stage_bad_out = tmp_path / "stage-bad-out"
    stage_bad_out.mkdir()
    with pytest.raises(nix_plugin.NixEvalError, match="unknown Nix module output target"):
        nix_plugin.stage_nix_module_tree(
            case_nix / "site.nix",
            recipe_dir=case_nix,
            output="bogus",
            staging_root=stage_bad_out,
        )

    # Reject symlinked staging root.
    real_stage = tmp_path / "real-stage"
    real_stage.mkdir()
    sym_stage = tmp_path / "sym-stage"
    sym_stage.symlink_to(real_stage)
    with pytest.raises(nix_plugin.NixEvalError, match="real non-symlink directory"):
        nix_plugin.stage_nix_module_tree(
            case_nix / "site.nix",
            recipe_dir=case_nix,
            output="site",
            staging_root=sym_stage,
        )

    # Reject `=` / `:` in staging root (prevents `-I` injection).
    colon_stage = tmp_path / "bad:stage"
    colon_stage.mkdir()
    with pytest.raises(nix_plugin.NixEvalError, match="forbidden in -I"):
        nix_plugin.stage_nix_module_tree(
            case_nix / "site.nix",
            recipe_dir=case_nix,
            output="site",
            staging_root=colon_stage,
        )

    # Reject symlink inside recipe directory.
    bad_recipe_dir = tmp_path / "bad-recipe"
    bad_recipe_dir.mkdir()
    (bad_recipe_dir / "site.nix").write_text("{ }\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    (bad_recipe_dir / "escape.nix").symlink_to(outside)
    stage_sym_recipe = tmp_path / "stage-sym-recipe"
    stage_sym_recipe.mkdir()
    with pytest.raises(nix_plugin.NixEvalError, match="symlink forbidden"):
        nix_plugin.stage_nix_module_tree(
            bad_recipe_dir / "site.nix",
            recipe_dir=bad_recipe_dir,
            output="site",
            staging_root=stage_sym_recipe,
        )

    # Valid staging produces a single confined tree passing nix_subset.validate_closure.
    good_stage = tmp_path / "good-stage"
    good_stage.mkdir()
    staged_root, entry_nix = nix_plugin.stage_nix_module_tree(
        case_nix / "site.nix",
        recipe_dir=case_nix,
        output="site",
        staging_root=good_stage,
    )
    assert staged_root == good_stage.resolve()
    assert entry_nix == staged_root / "entry.nix"
    closure = validate_closure(
        entry_nix.name,
        lambda rel: (staged_root / rel).read_bytes(),
        lambda rel: (staged_root / rel).is_dir(),
    )
    assert "entry.nix" in closure
    assert "tendcf-nix/default.nix" in closure
    assert "recipe/site.nix" in closure


def test_eval_nix_module_file_uses_exact_restricted_argv_and_single_include(
    tmp_path: Path,
) -> None:
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    case_dir = POS_FIXTURES / "site-example"
    expected = json.loads((case_dir / "expected.json").read_text(encoding="utf-8"))

    # Fake nix-instantiate that verifies argv & staged layout and emits expected.json.
    expected_path = case_dir / "expected.json"
    probe = (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "argv = sys.argv[1:]\n"
        "assert argv[:15] == [\n"
        "    '--eval', '--strict', '--json',\n"
        "    '--option', 'restrict-eval', 'true',\n"
        "    '--option', 'allow-import-from-derivation', 'false',\n"
        "    '--option', 'allowed-uris', '',\n"
        "    '--option', 'allow-unsafe-native-code-during-evaluation', 'false',\n"
        "], argv\n"
        "assert argv[15] == '-I' and len(argv) == 18, argv\n"
        "assert argv.count('-I') == 1, argv\n"
        "assert '--impure' not in argv and '--read-write-mode' not in argv, argv\n"
        "assert os.environ.get('NIX_PATH') == ''\n"
        "inc_dir = Path(argv[16])\n"
        "entry = Path(argv[17])\n"
        "assert entry == inc_dir / 'entry.nix'\n"
        "assert (inc_dir / 'tendcf-nix' / 'default.nix').is_file()\n"
        "assert (inc_dir / 'recipe' / 'site.nix').is_file()\n"
        f"sys.stdout.write(Path({str(expected_path)!r}).read_text(encoding='utf-8'))\n"
    )
    fake_nix = tmp_path / "nix-instantiate"
    fake_nix.write_text(
        f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -c {shlex.quote(probe)} \"$@\"\n",
        encoding="utf-8",
    )
    fake_nix.chmod(stat.S_IRWXU)

    seen_argv: list[str] = []

    def validator(argv: list[str], env: dict[str, str]) -> None:
        seen_argv.extend(argv)
        assert env["NIX_PATH"] == ""

    result = nix_plugin.eval_nix_module_file(
        case_dir / "nix" / "site.nix",
        recipe_dir=case_dir / "nix",
        output="site",
        nix_instantiate=fake_nix,
        argv_validator=validator,
    )
    assert result == expected
    assert seen_argv.count("-I") == 1
    assert "--impure" not in seen_argv


@pytest.mark.parametrize(("case_name", "host_name", "platform", "supervisor"), TWIN_COMPILE_CASES)
def test_yaml_twins_match_expected_json_and_compile_to_byte_identical_v11_goals(
    case_name: str,
    host_name: str,
    platform: str,
    supervisor: str,
    tmp_path: Path,
) -> None:
    case_dir = POS_FIXTURES / case_name
    yaml_dir = case_dir / "yaml"
    schemas = Schemas(REPO_ROOT / "schema")

    # 1. YAML twin validates cleanly against Site Model schemas and matches expected.json.
    yaml_model = load_site_model(
        yaml_dir / "services.yml",
        yaml_dir / "roles.yml",
        yaml_dir / "launchd-writers.yml",
        tendcf_root=REPO_ROOT,
    )
    assert validate_site_model(yaml_model, schemas) == []

    expected = json.loads((case_dir / "expected.json").read_text(encoding="utf-8"))
    assert expected == {
        "services": yaml_model.services.data,
        "roles": yaml_model.roles.data,
        "launchd_writers": yaml_model.launchd_writers.data,
    }

    # 2. Staged Nix module closure passes static pilot subset validation.
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    stage_dir = tmp_path / f"stage-{case_name}"
    stage_dir.mkdir()
    staged_root, entry_nix = nix_plugin.stage_nix_module_tree(
        case_dir / "nix" / "site.nix",
        recipe_dir=case_dir / "nix",
        output="site",
        staging_root=stage_dir,
    )
    validate_closure(
        entry_nix.name,
        lambda rel: (staged_root / rel).read_bytes(),
        lambda rel: (staged_root / rel).is_dir(),
    )

    # 3. Compile both YAML twin and evaluated Site Model JSON to Schema v11 goal bytes.
    host = _host_spec(case_dir, host_name, platform, supervisor)
    yaml_res = compile_host(yaml_model, host, schemas, tendcf_root=REPO_ROOT)
    nix_json_model = _site_model_from_dict(f"{case_name}/site.nix", expected)
    nix_res = compile_host(nix_json_model, host, schemas, tendcf_root=REPO_ROOT)

    assert yaml_res.goal_file["schema_version"] == GOAL_FILE_SCHEMA_VERSION == 11
    assert yaml_res.canonical == nix_res.canonical

    # 4. Also verify CLI `tendcf compile` emits identical bytes when fed JSON site files.
    json_site = tmp_path / f"json-site-{case_name}"
    json_site.mkdir()
    (json_site / "services.yml").write_text(
        json.dumps(expected["services"], sort_keys=True), encoding="utf-8"
    )
    (json_site / "roles.yml").write_text(
        json.dumps(expected["roles"], sort_keys=True), encoding="utf-8"
    )
    (json_site / "launchd-writers.yml").write_text(
        json.dumps(expected["launchd_writers"], sort_keys=True), encoding="utf-8"
    )
    proc_yaml = _compile_cli(
        yaml_dir,
        host_name=host_name,
        platform=platform,
        supervisor=supervisor,
        device_trust=yaml_dir / "device-trust.json",
    )
    proc_json = _compile_cli(
        json_site,
        host_name=host_name,
        platform=platform,
        supervisor=supervisor,
        device_trust=yaml_dir / "device-trust.json",
    )
    assert proc_yaml.returncode == 0, proc_yaml.stderr.decode()
    assert proc_json.returncode == 0, proc_json.stderr.decode()
    assert proc_yaml.stdout == proc_json.stdout == yaml_res.canonical


def test_darwin_composition_goal_file_contents() -> None:
    case_dir = POS_FIXTURES / "darwin-and-composition"
    yaml_dir = case_dir / "yaml"
    schemas = Schemas(REPO_ROOT / "schema")
    model = load_site_model(
        yaml_dir / "services.yml",
        yaml_dir / "roles.yml",
        yaml_dir / "launchd-writers.yml",
        tendcf_root=REPO_ROOT,
    )
    res = compile_host(model, _host_spec(case_dir, "mac", "macos", "launchd"), schemas, tendcf_root=REPO_ROOT)
    entries = res.goal_file["domains"]["supervision"]["entries"]
    assert set(entries["service"]) == {
        "com.tendcf.example.caddy-edge",
        "com.tendcf.example.ade-helper",
    }
    caddy = entries["service"]["com.tendcf.example.caddy-edge"]
    assert caddy["working_dir"] == "/var/lib/caddy"
    assert caddy["unit"]["launchd"] == {
        "domain": "system",
        "run_at_load": True,
        "keep_alive": True,
    }
    helper = entries["service"]["com.tendcf.example.ade-helper"]
    assert helper["unit"]["launchd"] == {
        "domain": "user-background",
        "run_at_load": True,
        "keep_alive": False,
    }
    assert set(entries["interlock"]) == {"edge-tls-ready"}
    assert entries["interlock"]["edge-tls-ready"]["defines_class"] == "edge_tls_ready"


def test_negative_module_fixtures_inventory_and_subset_checks(tmp_path: Path) -> None:
    runner = _load_run_nix_eval()
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)

    disk_files = sorted(p.name for p in NEG_FIXTURES.glob("*.nix") if p.name != "_base.nix")
    assert set(disk_files) == set(runner.MODULE_NEGATIVES)
    assert len(disk_files) >= 20

    for fname in disk_files:
        stage = tmp_path / fname.removesuffix(".nix")
        stage.mkdir()
        staged_root, entry_nix = nix_plugin.stage_nix_module_tree(
            NEG_FIXTURES / fname,
            recipe_dir=NEG_FIXTURES,
            output="site",
            staging_root=stage,
        )
        if fname.startswith("escape-"):
            with pytest.raises(NixSubsetError):
                validate_closure(
                    entry_nix.name,
                    lambda rel, root=staged_root: (root / rel).read_bytes(),
                    lambda rel, root=staged_root: (root / rel).is_dir(),
                )
        else:
            validate_closure(
                entry_nix.name,
                lambda rel, root=staged_root: (root / rel).read_bytes(),
                lambda rel, root=staged_root: (root / rel).is_dir(),
            )


def test_stage_and_eval_reject_overlapping_staging_and_recipe_trees(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject staging_root or TMPDIR overlapping recipe_dir before copying or creating files."""
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    recipe_dir = tmp_path / "recipe"
    recipe_dir.mkdir()
    mod = recipe_dir / "site.nix"
    mod.write_text("{ services = {}; }\n", encoding="utf-8")

    # 1. staging_root inside recipe_dir must fail closed with zero writes inside stage.
    nested_stage = recipe_dir / "stage"
    nested_stage.mkdir()
    with pytest.raises(nix_plugin.NixEvalError, match="overlap"):
        nix_plugin.stage_nix_module_tree(mod, recipe_dir=recipe_dir, staging_root=nested_stage)
    assert list(nested_stage.iterdir()) == []

    # 2. staging_root equal to or ancestor of recipe_dir must also fail closed.
    with pytest.raises(nix_plugin.NixEvalError, match="overlap"):
        nix_plugin.stage_nix_module_tree(mod, recipe_dir=recipe_dir, staging_root=recipe_dir)
    with pytest.raises(nix_plugin.NixEvalError, match="overlap"):
        nix_plugin.stage_nix_module_tree(mod, recipe_dir=recipe_dir, staging_root=tmp_path)

    # 3. eval_nix_module_file when TMPDIR points inside recipe_dir must fail before creating a subdir.
    monkeypatch.setenv("TMPDIR", str(nested_stage))
    with pytest.raises(nix_plugin.NixEvalError, match="overlaps recipe directory"):
        nix_plugin.eval_nix_module_file(mod, recipe_dir=recipe_dir)
    assert list(nested_stage.iterdir()) == []


# --- Real-Nix end-to-end tests (execute when nix-instantiate is available) ---


@pytest.mark.parametrize(("case_name", "host_name", "platform", "supervisor"), TWIN_COMPILE_CASES)
def test_real_nix_modules_compile_byte_identical_to_yaml_twins(
    case_name: str,
    host_name: str,
    platform: str,
    supervisor: str,
) -> None:
    _require_or_skip_nix()
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    schemas = Schemas(REPO_ROOT / "schema")
    case_dir = POS_FIXTURES / case_name
    yaml_dir = case_dir / "yaml"

    evaluated = nix_plugin.eval_nix_module_file(
        case_dir / "nix" / "site.nix",
        recipe_dir=case_dir / "nix",
        output="site",
    )
    yaml_model = load_site_model(
        yaml_dir / "services.yml",
        yaml_dir / "roles.yml",
        yaml_dir / "launchd-writers.yml",
        tendcf_root=REPO_ROOT,
    )
    assert evaluated == {
        "services": yaml_model.services.data,
        "roles": yaml_model.roles.data,
        "launchd_writers": yaml_model.launchd_writers.data,
    }

    host = _host_spec(case_dir, host_name, platform, supervisor)
    nix_model = _site_model_from_dict(f"{case_name}/site.nix", evaluated)
    assert validate_site_model(nix_model, schemas) == []
    nix_res = compile_host(nix_model, host, schemas, tendcf_root=REPO_ROOT)
    yaml_res = compile_host(yaml_model, host, schemas, tendcf_root=REPO_ROOT)
    assert nix_res.canonical == yaml_res.canonical


def test_real_nix_module_negative_fixtures_fail_closed() -> None:
    _require_or_skip_nix()
    runner = _load_run_nix_eval()
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    for fname in sorted(runner.MODULE_NEGATIVES):
        with pytest.raises(nix_plugin.NixEvalError) as caught:
            nix_plugin.eval_nix_module_file(
                NEG_FIXTURES / fname,
                recipe_dir=NEG_FIXTURES,
                output="site",
            )
        assert caught.value.code == "nix_eval_failed", fname
