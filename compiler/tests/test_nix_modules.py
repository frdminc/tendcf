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
import tempfile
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


def _mkdir_private(path: Path) -> Path:
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path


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
    stage_bad_out = _mkdir_private(tmp_path / "stage-bad-out")
    with pytest.raises(nix_plugin.NixEvalError, match="unknown Nix module output target"):
        nix_plugin.stage_nix_module_tree(
            case_nix / "site.nix",
            recipe_dir=case_nix,
            output="bogus",
            staging_root=stage_bad_out,
        )

    # Reject symlinked staging root.
    real_stage = _mkdir_private(tmp_path / "real-stage")
    sym_stage = tmp_path / "sym-stage"
    sym_stage.symlink_to(real_stage)
    with pytest.raises(nix_plugin.NixEvalError, match="real non-symlink directory"):
        nix_plugin.stage_nix_module_tree(
            case_nix / "site.nix",
            recipe_dir=case_nix,
            output="site",
            staging_root=sym_stage,
        )

    # Reject permissive (non-0700) staging root (Finding #3).
    permissive_stage = tmp_path / "permissive-stage"
    permissive_stage.mkdir()
    os.chmod(permissive_stage, 0o755)
    with pytest.raises(nix_plugin.NixEvalError, match="private 0700"):
        nix_plugin.stage_nix_module_tree(
            case_nix / "site.nix",
            recipe_dir=case_nix,
            output="site",
            staging_root=permissive_stage,
        )

    # Reject non-empty / pre-populated staging root (Finding #3).
    populated_stage = _mkdir_private(tmp_path / "populated-stage")
    (populated_stage / "preexisting.nix").write_text("{ }\n", encoding="utf-8")
    with pytest.raises(nix_plugin.NixEvalError, match="must be empty"):
        nix_plugin.stage_nix_module_tree(
            case_nix / "site.nix",
            recipe_dir=case_nix,
            output="site",
            staging_root=populated_stage,
        )

    # Reject `=` / `:` in staging root (prevents `-I` injection).
    colon_stage = _mkdir_private(tmp_path / "bad:stage")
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
    stage_sym_recipe = _mkdir_private(tmp_path / "stage-sym-recipe")
    with pytest.raises(nix_plugin.NixEvalError, match="symlink forbidden"):
        nix_plugin.stage_nix_module_tree(
            bad_recipe_dir / "site.nix",
            recipe_dir=bad_recipe_dir,
            output="site",
            staging_root=stage_sym_recipe,
        )

    # Valid staging produces a single confined tree passing nix_subset.validate_closure.
    good_stage = _mkdir_private(tmp_path / "good-stage")
    staged_root, entry_nix = nix_plugin.stage_nix_module_tree(
        case_nix / "site.nix",
        recipe_dir=case_nix,
        output="site",
        staging_root=good_stage,
    )
    assert staged_root == good_stage.resolve()
    assert entry_nix == staged_root / "entry.nix"
    assert stat.S_IMODE(os.lstat(entry_nix).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(staged_root / "tendcf-nix").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(staged_root / "recipe").st_mode) == 0o700
    closure = validate_closure(
        entry_nix.name,
        lambda rel: (staged_root / rel).read_bytes(),
        lambda rel: (staged_root / rel).is_dir(),
    )
    assert "entry.nix" in closure
    assert "tendcf-nix/default.nix" in closure
    assert "recipe/site.nix" in closure


def test_stage_snapshot_digest_binding_identity_and_tamper_detection(tmp_path: Path) -> None:
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    case_nix = POS_FIXTURES / "site-example" / "nix"

    stage_a = _mkdir_private(tmp_path / "stage-a")
    stage_b = _mkdir_private(tmp_path / "stage-b")
    snap_a = nix_plugin.stage_nix_module_snapshot(
        case_nix / "site.nix",
        recipe_dir=case_nix,
        output="site",
        staging_root=stage_a,
    )
    snap_b = nix_plugin.stage_nix_module_snapshot(
        case_nix / "site.nix",
        recipe_dir=case_nix,
        output="site",
        staging_root=stage_b,
    )
    assert snap_a.tree_sha256.startswith("sha256:")
    assert snap_a.tree_sha256 == snap_b.tree_sha256
    assert snap_a.files == snap_b.files
    assert snap_a.dirs == snap_b.dirs
    assert "entry.nix" in snap_a.files
    assert "tendcf-nix/default.nix" in snap_a.files
    assert "recipe/site.nix" in snap_a.files

    # Snapshot verifies cleanly with D46(9b) static scan enabled.
    scanned = nix_plugin.verify_staged_nix_module_snapshot(snap_a, scan_subset=True)
    assert "entry.nix" in scanned
    assert "tendcf-nix/default.nix" in scanned
    assert "recipe/site.nix" in scanned

    # Tampering with a staged file breaks digest verification.
    (snap_a.staging_root / "recipe" / "site.nix").write_text("{ }\n", encoding="utf-8")
    with pytest.raises(nix_plugin.NixEvalError, match="digest mismatch"):
        nix_plugin.verify_staged_nix_module_snapshot(snap_a, scan_subset=False)

    # Adding an unexpected top-level file breaks verification.
    extra = snap_b.staging_root / "injected.nix"
    extra.write_text("{ }\n", encoding="utf-8")
    os.chmod(extra, 0o600)
    with pytest.raises(nix_plugin.NixEvalError, match="unexpected top-level entries"):
        nix_plugin.verify_staged_nix_module_snapshot(snap_b, scan_subset=False)
    extra.unlink()
    nix_plugin.verify_staged_nix_module_snapshot(snap_b, scan_subset=False)

    # Swapping staging_root with a different directory inode breaks identity verification.
    moved = tmp_path / "stage-b-moved"
    snap_b.staging_root.rename(moved)
    replacement = _mkdir_private(snap_b.staging_root)
    assert replacement == snap_b.staging_root
    with pytest.raises(nix_plugin.NixEvalError, match="root directory identity changed"):
        nix_plugin.verify_staged_nix_module_snapshot(snap_b, scan_subset=False)


def test_stage_refuses_non_regular_files_and_symlinked_library(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)

    # 1. FIFO (non-regular file) inside recipe tree must be refused without blocking.
    fifo_recipe = tmp_path / "fifo-recipe"
    fifo_recipe.mkdir()
    (fifo_recipe / "site.nix").write_text("{ }\n", encoding="utf-8")
    os.mkfifo(fifo_recipe / "pipe.nix")
    stage_fifo = _mkdir_private(tmp_path / "stage-fifo")
    with pytest.raises(nix_plugin.NixEvalError, match="non-regular file forbidden"):
        nix_plugin.stage_nix_module_snapshot(
            fifo_recipe / "site.nix",
            recipe_dir=fifo_recipe,
            output="site",
            staging_root=stage_fifo,
        )

    # 2. Symlinked subdirectory inside recipe tree must be refused.
    symdir_recipe = tmp_path / "symdir-recipe"
    symdir_recipe.mkdir()
    (symdir_recipe / "site.nix").write_text("{ }\n", encoding="utf-8")
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    (outside_dir / "secret.nix").write_text("{ }\n", encoding="utf-8")
    (symdir_recipe / "sub").symlink_to(outside_dir)
    stage_symdir = _mkdir_private(tmp_path / "stage-symdir")
    with pytest.raises(nix_plugin.NixEvalError, match="symlink forbidden"):
        nix_plugin.stage_nix_module_snapshot(
            symdir_recipe / "site.nix",
            recipe_dir=symdir_recipe,
            output="site",
            staging_root=stage_symdir,
        )

    # 3. Symlinked file inside module library directory must be refused via pinned dir_fd.
    fake_lib = tmp_path / "fake-lib"
    shutil.copytree(REPO_ROOT / "plugins" / "frontends" / "nix", fake_lib)
    target_lib_file = fake_lib / "lib" / "types.nix"
    moved_types = tmp_path / "external-types.nix"
    target_lib_file.rename(moved_types)
    target_lib_file.symlink_to(moved_types)
    monkeypatch.setattr(nix_plugin, "__file__", str(fake_lib / "eval.py"))
    with pytest.raises(nix_plugin.NixEvalError, match="without following symlinks"):
        nix_plugin.nix_module_lib_dir()

    # 4. Non-regular file (FIFO) inside module library directory must be refused without blocking.
    target_lib_file.unlink()
    os.mkfifo(target_lib_file)
    with pytest.raises(nix_plugin.NixEvalError, match="regular non-symlink file"):
        nix_plugin.nix_module_lib_dir()


def test_eval_nix_module_file_d46_scan_and_post_eval_tamper_binding(tmp_path: Path) -> None:
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)

    # 1. Escape fixtures are refused by the D46(9b) static scan BEFORE nix-instantiate spawns.
    ran_sentinel = tmp_path / "nix-ran.flag"
    sentinel_nix = tmp_path / "sentinel-nix-instantiate"
    sentinel_nix.write_text(
        f"#!/bin/sh\ntouch {shlex.quote(str(ran_sentinel))}\necho '{{}}'\n",
        encoding="utf-8",
    )
    sentinel_nix.chmod(stat.S_IRWXU)

    for fname in (
        "escape-fetchurl.nix",
        "escape-ifd.nix",
        "escape-nixpkgs-lookup.nix",
        "escape-read-outside.nix",
        "escape-read-relative.nix",
    ):
        with pytest.raises(nix_plugin.NixEvalError, match=r"D46\(9b\)") as caught:
            nix_plugin.eval_nix_module_file(
                NEG_FIXTURES / fname,
                recipe_dir=NEG_FIXTURES,
                output="site",
                nix_instantiate=sentinel_nix,
            )
        assert caught.value.code == "nix_recipe_invalid", fname
    assert not ran_sentinel.exists()

    # 2. Tampering with the staged snapshot during evaluation fails post-eval digest verification.
    case_dir = POS_FIXTURES / "site-example"
    tamper_probe = (
        "import sys\n"
        "from pathlib import Path\n"
        "inc_dir = Path(sys.argv[-2])\n"
        "(inc_dir / 'recipe' / 'site.nix').write_text('{ }\\n', encoding='utf-8')\n"
        "sys.stdout.write('{}')\n"
    )
    tamper_nix = tmp_path / "tamper-nix-instantiate"
    tamper_nix.write_text(
        f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -c {shlex.quote(tamper_probe)} \"$@\"\n",
        encoding="utf-8",
    )
    tamper_nix.chmod(stat.S_IRWXU)
    with pytest.raises(nix_plugin.NixEvalError, match="digest mismatch"):
        nix_plugin.eval_nix_module_file(
            case_dir / "nix" / "site.nix",
            recipe_dir=case_dir / "nix",
            output="site",
            nix_instantiate=tamper_nix,
        )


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
    stage_dir = _mkdir_private(tmp_path / f"stage-{case_name}")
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
        stage = _mkdir_private(tmp_path / fname.removesuffix(".nix"))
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
    """Reject overlapping staging_root / TMPDIR inside recipe_dir while allowing TMPDIR/src checkouts."""
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    temp_parent = tmp_path / "tmpdir"
    temp_parent.mkdir()
    recipe_dir = temp_parent / "src"
    recipe_dir.mkdir()
    mod = recipe_dir / "site.nix"
    mod.write_text("{ services = {}; }\n", encoding="utf-8")

    # 1. staging_root inside recipe_dir must fail closed with zero writes inside stage.
    nested_stage = _mkdir_private(recipe_dir / "stage")
    with pytest.raises(nix_plugin.NixEvalError, match="overlap"):
        nix_plugin.stage_nix_module_tree(mod, recipe_dir=recipe_dir, staging_root=nested_stage)
    assert list(nested_stage.iterdir()) == []

    # 2. staging_root equal to or ancestor of recipe_dir must also fail closed.
    empty_parent_check = _mkdir_private(tmp_path / "empty-parent")
    nested_recipe = empty_parent_check / "nested-recipe"
    nested_recipe.mkdir()
    nested_mod = nested_recipe / "site.nix"
    nested_mod.write_text("{ services = {}; }\n", encoding="utf-8")
    # Note: non-empty ancestor fails empty-check or overlap check (both fail closed).
    with pytest.raises(nix_plugin.NixEvalError):
        nix_plugin.stage_nix_module_tree(mod, recipe_dir=recipe_dir, staging_root=recipe_dir)
    with pytest.raises(nix_plugin.NixEvalError):
        nix_plugin.stage_nix_module_tree(
            nested_mod, recipe_dir=nested_recipe, staging_root=empty_parent_check
        )

    # 3. eval_nix_module_file when TMPDIR equals or lies under recipe_dir OR lib_dir MUST fail
    # closed with ZERO O_CREAT and ZERO mkdir syscalls (no tempfile.gettempdir() probe writes!).
    lib_dir = nix_plugin.nix_module_lib_dir()
    lib_subdir = lib_dir / "lib"
    assert lib_subdir.is_dir()

    orig_open = os.open
    orig_mkdir = os.mkdir
    creations: list[tuple[str, Any]] = []

    def _tracking_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if flags & os.O_CREAT:
            creations.append(("O_CREAT", os.fsdecode(path)))
        return orig_open(path, flags, *args, **kwargs)

    def _tracking_mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
        creations.append(("mkdir", os.fsdecode(path)))
        return orig_mkdir(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", _tracking_open)
    monkeypatch.setattr(os, "mkdir", _tracking_mkdir)
    try:
        for bad_tmp, expected_msg in (
            (nested_stage, "overlaps recipe directory"),
            (recipe_dir, "overlaps recipe directory"),
            (lib_dir, "overlaps Nix module library directory"),
            (lib_subdir, "overlaps Nix module library directory"),
        ):
            creations.clear()
            monkeypatch.setenv("TMPDIR", str(bad_tmp))
            monkeypatch.setattr(tempfile, "tempdir", None)
            with pytest.raises(nix_plugin.NixEvalError, match=expected_msg):
                nix_plugin.eval_nix_module_file(mod, recipe_dir=recipe_dir)
            assert creations == [], f"unexpected filesystem creations for TMPDIR={bad_tmp}: {creations}"
    finally:
        monkeypatch.setattr(os, "open", orig_open)
        monkeypatch.setattr(os, "mkdir", orig_mkdir)
    assert list(nested_stage.iterdir()) == []

    # 4. Valid temporary checkout inside TMPDIR/src MUST SUCCEED because TemporaryDirectory
    # creates a sibling TMPDIR/tendcf-nix-mod.* outside TMPDIR/src (Finding #4).
    fake_nix = tmp_path / "ok-nix-instantiate"
    fake_nix.write_text("#!/bin/sh\necho '{\"ok\": true}'\n", encoding="utf-8")
    fake_nix.chmod(stat.S_IRWXU)
    monkeypatch.setenv("TMPDIR", str(temp_parent))
    monkeypatch.setattr(tempfile, "tempdir", None)
    seen_stage: list[Path] = []

    def capture_stage(argv: list[str], _env: dict[str, str]) -> None:
        seen_stage.append(Path(argv[-2]))

    res = nix_plugin.eval_nix_module_file(
        mod,
        recipe_dir=recipe_dir,
        nix_instantiate=fake_nix,
        argv_validator=capture_stage,
    )
    assert res == {"ok": True}
    assert len(seen_stage) == 1
    assert seen_stage[0].parent == temp_parent.resolve()
    assert not seen_stage[0].is_relative_to(recipe_dir.resolve())
    assert not recipe_dir.resolve().is_relative_to(seen_stage[0])

    # 5. Valid absolute TMPDIR/src MUST ALSO succeed when the process working directory has
    # been unlinked (PR #227 Astra R3 Low #6: defer os.getcwd() fallback and ignore OSError).
    orig_cwd = os.getcwd()
    vanished_cwd = tmp_path / "vanished-cwd"
    vanished_cwd.mkdir()
    try:
        os.chdir(vanished_cwd)
        vanished_cwd.rmdir()
        monkeypatch.setenv("TMPDIR", str(temp_parent.resolve()))
        monkeypatch.setattr(tempfile, "tempdir", None)
        res_vanished = nix_plugin.eval_nix_module_file(
            mod.resolve(),
            recipe_dir=recipe_dir.resolve(),
            nix_instantiate=fake_nix.resolve(),
        )
        assert res_vanished == {"ok": True}
    finally:
        os.chdir(orig_cwd)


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
        expected_code = "nix_recipe_invalid" if fname.startswith("escape-") else "nix_eval_failed"
        assert caught.value.code == expected_code, fname


def test_real_nix_atomic_command_coalescing_override_and_darwin_conflict(tmp_path: Path) -> None:
    """Atomic argv coalesces identical imports, allows mkForce override, and rejects unequal vectors."""
    _require_or_skip_nix()
    nix_plugin = load_plugin("frontend", "nix", tendcf_root=REPO_ROOT)
    schemas = Schemas(REPO_ROOT / "schema")

    # 1. Identical command vectors imported twice coalesce cleanly (never concatenated/doubled).
    coalesce_dir = tmp_path / "coalesce"
    coalesce_dir.mkdir()
    shutil.copy2(NEG_FIXTURES / "_base.nix", coalesce_dir / "_base.nix")
    (coalesce_dir / "shared.nix").write_text(
        "{\n"
        "  services.demo = {\n"
        "    domain = \"main-domain\";\n"
        "    bundle = \"main-bundle\";\n"
        "    platform = \"linux\";\n"
        "    role = \"base-role\";\n"
        "    user = \"demo\";\n"
        "    command = [ \"/usr/bin/demo\" \"--serve\" ];\n"
        "    systemd.unit = \"demo.service\";\n"
        "  };\n"
        "  launchd.daemons.edge = {\n"
        "    domain = \"main-domain\";\n"
        "    bundle = \"main-bundle\";\n"
        "    role = \"base-role\";\n"
        "    serviceConfig = {\n"
        "      Label = \"com.tendcf.example.edge\";\n"
        "      ProgramArguments = [ \"/opt/homebrew/bin/caddy\" \"run\" ];\n"
        "      UserName = \"djbclark\";\n"
        "    };\n"
        "  };\n"
        "  interlocks.vpn-check = {\n"
        "    bundle = \"main-bundle\";\n"
        "    description = \"Check VPN\";\n"
        "    preAction.command = [ \"/usr/bin/true\" \"--ok\" ];\n"
        "  };\n"
        "}\n",
        encoding="utf-8",
    )
    (coalesce_dir / "site.nix").write_text(
        "{\n"
        "  imports = [\n"
        "    (import ./_base.nix)\n"
        "    (import ./shared.nix)\n"
        "    (import ./shared.nix)\n"
        "  ];\n"
        "}\n",
        encoding="utf-8",
    )
    coalesced = nix_plugin.eval_nix_module_file(
        coalesce_dir / "site.nix", recipe_dir=coalesce_dir, output="site"
    )
    assert validate_site_model(_site_model_from_dict("coalesce", coalesced), schemas) == []
    svcs_by_name = {s["name"]: s for s in coalesced["services"]["services"]}
    assert svcs_by_name["demo"]["command"] == ["/usr/bin/demo", "--serve"]
    assert svcs_by_name["edge"]["command"] == ["/opt/homebrew/bin/caddy", "run"]
    interlocks = coalesced["services"]["bundles"]["main-bundle"]["interlocks"]
    assert interlocks[0]["pre_action"]["command"] == ["/usr/bin/true", "--ok"]

    # 2. Explicit `lib.mkForce` overrides command vectors cleanly across all three command options.
    (coalesce_dir / "override.nix").write_text(
        "{ lib, ... }:\n"
        "{\n"
        "  imports = [ (import ./_base.nix) (import ./shared.nix) ];\n"
        "  services.demo.command = lib.mkForce [ \"/usr/bin/demo-v2\" \"--strict\" ];\n"
        "  launchd.daemons.edge.serviceConfig.ProgramArguments = lib.mkForce [ \"/opt/homebrew/bin/caddy\" \"validate\" ];\n"
        "  interlocks.vpn-check.preAction.command = lib.mkForce [ \"/usr/bin/check-vpn-v2\" ];\n"
        "}\n",
        encoding="utf-8",
    )
    overridden = nix_plugin.eval_nix_module_file(
        coalesce_dir / "override.nix", recipe_dir=coalesce_dir, output="site"
    )
    assert validate_site_model(_site_model_from_dict("override", overridden), schemas) == []
    ov_svcs = {s["name"]: s for s in overridden["services"]["services"]}
    assert ov_svcs["demo"]["command"] == ["/usr/bin/demo-v2", "--strict"]
    assert ov_svcs["edge"]["command"] == ["/opt/homebrew/bin/caddy", "validate"]
    ov_il = overridden["services"]["bundles"]["main-bundle"]["interlocks"]
    assert ov_il[0]["pre_action"]["command"] == ["/usr/bin/check-vpn-v2"]

    # 3. Conflicting equal-priority `ProgramArguments` fails closed.
    (coalesce_dir / "conflict-darwin.nix").write_text(
        "{\n"
        "  imports = [ (import ./_base.nix) (import ./shared.nix) ];\n"
        "  launchd.daemons.edge.serviceConfig.ProgramArguments = [ \"/opt/homebrew/bin/other\" ];\n"
        "}\n",
        encoding="utf-8",
    )
    with pytest.raises(nix_plugin.NixEvalError) as caught:
        nix_plugin.eval_nix_module_file(
            coalesce_dir / "conflict-darwin.nix", recipe_dir=coalesce_dir, output="site"
        )
    assert caught.value.code == "nix_eval_failed"
    stage_conflict = _mkdir_private(tmp_path / "stage-conflict-darwin")
    staged_root, entry_nix = nix_plugin.stage_nix_module_tree(
        coalesce_dir / "conflict-darwin.nix",
        recipe_dir=coalesce_dir,
        output="site",
        staging_root=stage_conflict,
    )
    proc = subprocess.run(
        nix_plugin.build_nix_eval_argv("nix-instantiate", staged_root, entry_nix),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode != 0
    assert (
        "conflicting definitions for option 'launchd.daemons.edge.serviceConfig.ProgramArguments'"
        in proc.stderr
    )


def test_real_nix_run_nix_eval_check_modules_passes(tmp_path: Path) -> None:
    """Verify `tests/nix/run_nix_eval.py::check_modules` passes all positive and negative fixtures."""
    _require_or_skip_nix()
    runner = _load_run_nix_eval()
    empty_conf = tmp_path / "empty.conf"
    empty_conf.write_text("", encoding="utf-8")
    conf_dir = tmp_path / "conf"
    conf_dir.mkdir()
    env = dict(
        os.environ,
        NIX_PATH="",
        NIX_USER_CONF_FILES=str(empty_conf),
        NIX_CONF_DIR=str(conf_dir),
    )
    env.pop("NIX_CONFIG", None)
    bad: list[tuple[str, str]] = []
    runner.check_modules(env, runner.VARIANTS[runner.DOCUMENTED], bad)
    assert bad == []
