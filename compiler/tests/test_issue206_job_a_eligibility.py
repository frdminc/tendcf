"""Issue #206 (`E7`/`E8`/`E11`/`L6`): Job A pre-evaluation recipe eligibility, executable identity,
no-network provenance and a uniform opaque diagnostic boundary.

Stub `nix-instantiate` executables here record whether they ran, so every
"refused before evaluation" claim is checked by the absence of that marker.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import pytest
import yaml

from tendcf import release_job_a
from tendcf.cli import main as cli_main
from tendcf.release_job_a import ReleaseJobAError, compile_fleet_job_a, public_diagnostic

SENTINEL = "SECRET_TOKEN_206_NEVER_LEAK"
COMPILER = Path(__file__).resolve().parent.parent
REPO = COMPILER.parent
EXAMPLE_SITE = COMPILER / "examples" / "site"
SITE_LOCK = REPO / "examples" / "site-lock.json"
HOST_KEY = "ed25519:" + "0" * 64
MODEL_FILES = {"services": "services.yml", "roles": "roles.yml", "launchd_writers": "launchd-writers.yml"}


@pytest.fixture(autouse=True)
def _no_tendcf_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TENDCF_DIR", raising=False)


class _FakeResult:
    canonical = b'{"fake":"goal"}'
    blobs: dict[str, bytes] = {}
    trees: dict[str, bytes] = {}

    def assert_releasable(self) -> None:
        return None


@pytest.fixture
def fake_compile(monkeypatch: pytest.MonkeyPatch) -> None:
    """Per-host compilation is covered elsewhere; these tests exercise the Job A entry wrapper."""
    monkeypatch.setattr(release_job_a, "compile_host", lambda *_a, **_k: _FakeResult())


def _model() -> dict[str, object]:
    return {k: yaml.safe_load((EXAMPLE_SITE / f).read_bytes()) for k, f in MODEL_FILES.items()}


def _sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _stub(tmp_path: Path, model: object, *, extra: str = "") -> tuple[Path, Path]:
    ran = tmp_path / "ran-nix"
    stub = tmp_path / "nix-instantiate"
    stub.write_text(
        f"#!{sys.executable}\nimport pathlib, sys\npathlib.Path({str(ran)!r}).touch()\n{extra}\n"
        f"sys.stdout.write({json.dumps(model)!r})\n",
        encoding="utf-8",
    )
    stub.chmod(0o700)
    return stub, ran


def _site(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    site.mkdir()
    (site / "site.nix").write_text("{}\n", encoding="utf-8")
    (site / "trust.json").write_text("{}", encoding="utf-8")
    (site / "fleet.yml").write_text(
        "hosts:\n  - host: private-host-name\n    platform: macos\n    supervisor: launchd\n"
        f"    host_key: {HOST_KEY}\n    device_trust: trust.json\n    target_slug: mac\n",
        encoding="utf-8",
    )
    return site


def _kwargs(site: Path, out: Path, **extra: object) -> dict[str, object]:
    return {
        "site_dir": site, "fleet_manifest_path": site / "fleet.yml", "site_lock_path": SITE_LOCK,
        "output_dir": out, "site_repo": "https://github.com/example/tendcf-private-home",
        "head_commit": "a" * 40, "head_tree": "b" * 40, "job_a_run_id": "gha-206-1", **extra,
    }


def _nix_kwargs(tmp_path: Path, site: Path, stub: Path, **extra: object) -> dict[str, object]:
    return _kwargs(site, tmp_path / "out", frontend="nix", nix_instantiate=stub, **extra)


def _refused(kwargs: dict[str, object]) -> str:
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**kwargs)
    assert err.value.__cause__ is None
    return str(err.value)


# --- E7/E8: refusals happen before any Nix subprocess exists ---------------------------------------


def _symlink(site: Path) -> None:
    (site / "real.txt").write_text("x", encoding="utf-8")
    (site / "link").symlink_to("real.txt")


def _symlink_dir(site: Path) -> None:
    (site / "real").mkdir()
    (site / "dirlink").symlink_to("real", target_is_directory=True)


def _fifo(site: Path) -> None:
    os.mkfifo(site / "pipe")


def _flake(site: Path) -> None:
    (site / "flake.nix").write_text("{}\n", encoding="utf-8")


def _flake_lock(site: Path) -> None:
    (site / "flake.lock").write_text("{}\n", encoding="utf-8")


def _foreign(content: str):
    def make(site: Path) -> None:
        (site / "helper.nix").write_text(content, encoding="utf-8")
    return make


def _foreign_entry(site: Path) -> None:
    (site / "site.nix").write_text("builtins.fetchTarball { url = \"x\"; }\n", encoding="utf-8")


def _non_utf8(site: Path) -> None:
    (site / "helper.nix").write_bytes(b"\xff\xfe{}")


def _nul(site: Path) -> None:
    (site / "helper.nix").write_bytes(b"{}\x00")


def _big_recipe(site: Path) -> None:
    (site / "helper.nix").write_bytes(b"#" * (release_job_a.MAX_RECIPE_FILE_BYTES + 1))


@pytest.mark.parametrize(("mutate", "reason"), [
    (_symlink, "recipe_set_symlink"),
    (_symlink_dir, "recipe_set_symlink"),
    (_fifo, "recipe_set_special_file"),
    (_flake, "foreign_recipe_flake"),
    (_flake_lock, "foreign_recipe_flake"),
    (_foreign('builtins.fetchurl "x"\n'), "foreign_recipe_source"),
    (_foreign("import <nixpkgs> {}\n"), "foreign_recipe_source"),
    (_foreign('"https://example.invalid/x"\n'), "foreign_recipe_source"),
    (_foreign("builtins.getFlake \"x\"\n"), "foreign_recipe_source"),
    (_foreign("builtins.storePath /nix/store/x\n"), "foreign_recipe_source"),
    (_foreign_entry, "foreign_recipe_source"),
    (_non_utf8, "recipe_not_utf8"),
    (_nul, "recipe_not_utf8"),
    (_big_recipe, "recipe_file_too_large"),
])
def test_ineligible_recipe_set_is_refused_before_nix_runs(tmp_path: Path, mutate, reason: str) -> None:
    site = _site(tmp_path)
    mutate(site)
    stub, ran = _stub(tmp_path, _model())
    text = _refused(_nix_kwargs(tmp_path, site, stub))
    assert text == f"REFUSED: nix_recipe_invalid ({reason})"
    assert not ran.exists(), "Nix must not be spawned for an ineligible recipe set"
    assert not (tmp_path / "out").exists()


def test_missing_entry_is_refused_before_nix_runs(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / "site.nix").unlink()
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (entry_missing)"
    assert not ran.exists()


def test_symlink_nested_in_a_subdirectory_is_refused(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / "sub").mkdir()
    (site / "sub" / "escape.nix").symlink_to(tmp_path / "outside.nix")
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (recipe_set_symlink)"
    assert not ran.exists()


def test_root_dot_git_is_not_part_of_the_recipe_set(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / ".git").mkdir()
    (site / ".git" / "x").symlink_to("nowhere")
    snap = release_job_a._snapshot_site_tree(os.open(site, os.O_RDONLY | os.O_DIRECTORY), entry_relpath="site.nix")
    assert set(snap.recipe_files) == {"site.nix"}


def test_tree_bound_overflow_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _site(tmp_path)
    monkeypatch.setattr(release_job_a, "MAX_SITE_TREE_ENTRIES", 2)
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (recipe_set_too_large)"
    assert not ran.exists()


def test_recipe_tree_pin_mismatch_is_refused_before_nix_runs(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    text = _refused(_nix_kwargs(tmp_path, site, stub, recipe_tree_sha256="sha256:" + "0" * 64))
    assert text == "REFUSED: recipe_tree_digest_mismatch"
    assert not ran.exists()


def test_tree_mutated_during_evaluation_is_refused(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model(), extra=f"pathlib.Path({str(site / 'late.txt')!r}).write_text('x')")
    text = _refused(_nix_kwargs(tmp_path, site, stub))
    assert text == "REFUSED: recipe_tree_changed_during_evaluation"
    assert ran.exists()
    assert not (tmp_path / "out").exists()


def test_yaml_symlinked_input_is_refused_before_load(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    real = tmp_path / "real-services.yml"
    shutil.copy(EXAMPLE_SITE / "services.yml", real)
    (site / "services.yml").symlink_to(real)
    for name in ("roles.yml", "launchd-writers.yml"):
        shutil.copy(EXAMPLE_SITE / name, site / name)
    text = _refused(_kwargs(site, tmp_path / "out", fleet_manifest_path=site / "fleet.yml"))
    assert text == "REFUSED: yaml_site_model_load_failed (input_not_regular)"


# --- E11: executable identity -----------------------------------------------------------------------


def test_executable_digest_pin_mismatch_is_refused_before_nix_runs(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    text = _refused(_nix_kwargs(tmp_path, site, stub, nix_executable_sha256="sha256:" + "1" * 64))
    assert text == "REFUSED: nix_executable_digest_mismatch"
    assert not ran.exists()


@pytest.mark.parametrize(("kw", "code"), [
    ({"nix_executable_sha256": "deadbeef"}, "nix_executable_pin_invalid"),
    ({"recipe_tree_sha256": "SHA256:" + "A" * 64}, "recipe_tree_pin_invalid"),
])
def test_malformed_pins_are_refused(tmp_path: Path, kw: dict[str, str], code: str) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub, **kw)) == f"REFUSED: {code}"
    assert not ran.exists()


def test_pins_require_the_nix_frontend(tmp_path: Path) -> None:
    site = _site(tmp_path)
    text = _refused(_kwargs(site, tmp_path / "out", nix_executable_sha256="sha256:" + "1" * 64))
    assert text == "REFUSED: Nix digest pins require --frontend nix"


def test_relative_and_traversal_executable_paths_are_refused(tmp_path: Path) -> None:
    for bad, reason in (("nix-instantiate", "not_absolute"), (str(tmp_path / "a" / ".." / "b"), "traversal")):
        with pytest.raises(ReleaseJobAError) as err:
            release_job_a._authenticate_nix_executable(bad, None)
        assert str(err.value) == f"REFUSED: nix_executable_invalid ({reason})"


def test_executable_must_be_a_non_writable_executable_regular_file(tmp_path: Path) -> None:
    stub, _ = _stub(tmp_path, {})
    stub.chmod(0o722)
    with pytest.raises(ReleaseJobAError, match=r"writable_by_others"):
        release_job_a._authenticate_nix_executable(stub, None)
    stub.chmod(0o600)
    with pytest.raises(ReleaseJobAError, match=r"not_executable_regular_file"):
        release_job_a._authenticate_nix_executable(stub, None)
    with pytest.raises(ReleaseJobAError, match=r"not_executable_regular_file"):
        release_job_a._authenticate_nix_executable(tmp_path, None)
    with pytest.raises(ReleaseJobAError, match=r"unreadable"):
        release_job_a._authenticate_nix_executable(tmp_path / f"{SENTINEL}-missing", None)


def test_symlinked_executable_hashes_the_resolved_target_bytes(tmp_path: Path) -> None:
    stub, _ = _stub(tmp_path, {})
    link_dir = tmp_path / "bin"
    link_dir.mkdir()
    link = link_dir / "nix-instantiate"
    link.symlink_to(stub)
    assert release_job_a._authenticate_nix_executable(link, None) == _sha(stub)
    assert release_job_a._authenticate_nix_executable(stub, _sha(stub)) == _sha(stub)


# --- E11: no-network policy -------------------------------------------------------------------------


def test_no_network_policy_is_read_from_the_plugin_argv() -> None:
    tendcf_root = release_job_a.in_tree_tendcf_for_file(release_job_a.__file__)
    plugin = release_job_a.load_plugin("frontend", "nix", tendcf_root=tendcf_root)
    policy = release_job_a._verify_no_network_policy(plugin)
    assert policy["id"] == release_job_a.NO_NETWORK_POLICY_ID
    assert policy["eval_only"] is True
    for name, value in release_job_a.REQUIRED_NO_NETWORK_OPTIONS.items():
        assert policy["options"][name] == value


@pytest.mark.parametrize("drop", sorted(release_job_a.REQUIRED_NO_NETWORK_OPTIONS))
def test_a_weakened_plugin_argv_fails_closed(drop: str) -> None:
    class Weak:
        @staticmethod
        def build_nix_eval_argv(exe: str, allowed: Path, recipe: Path) -> list[str]:
            argv = [exe, "--eval", "--json"]
            for name, value in release_job_a.REQUIRED_NO_NETWORK_OPTIONS.items():
                argv += ["--option", name, "true" if name == drop and value == "false" else ("false" if name == drop else value)]
            return argv

    with pytest.raises(ReleaseJobAError, match="nix_no_network_policy_violated"):
        release_job_a._verify_no_network_policy(Weak)

    class Impure:
        @staticmethod
        def build_nix_eval_argv(exe: str, allowed: Path, recipe: Path) -> list[str]:
            argv = [exe, "--eval", "--impure"]
            for name, value in release_job_a.REQUIRED_NO_NETWORK_OPTIONS.items():
                argv += ["--option", name, value]
            return argv

    with pytest.raises(ReleaseJobAError, match="nix_no_network_policy_violated"):
        release_job_a._verify_no_network_policy(Impure)


def test_unverifiable_policy_fails_closed() -> None:
    class Broken:
        @staticmethod
        def build_nix_eval_argv(*_a: object) -> list[str]:
            raise RuntimeError(SENTINEL)

    with pytest.raises(ReleaseJobAError) as err:
        release_job_a._verify_no_network_policy(Broken)
    assert str(err.value) == "REFUSED: nix_no_network_policy_unverified"
    assert SENTINEL not in str(err.value)


# --- Success path: provenance, manifest compatibility ----------------------------------------------


def _full_nix_site(tmp_path: Path) -> Path:
    site = _site(tmp_path)
    (site / "nix").mkdir()
    (site / "nix" / "extra.nix").write_text("import ../site.nix\n", encoding="utf-8")
    return site


def _manifest_keys() -> set[str]:
    return {"schema_version", "artifact_kind", "site_repo", "head_commit", "head_tree", "job_a_run_id",
            "site_lock_sha256", "tendcf_rev", "tendcf_tree", "artifacts"}


def test_nix_job_a_records_verified_provenance_without_changing_the_manifest(tmp_path: Path, fake_compile: None) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    provenance: dict[str, object] = {}
    tree = release_job_a._snapshot_site_tree(os.open(site, os.O_RDONLY | os.O_DIRECTORY), entry_relpath="site.nix")
    manifest = compile_fleet_job_a(
        **_nix_kwargs(tmp_path, site, stub, nix_executable_sha256=_sha(stub),
                      recipe_tree_sha256=tree.tree_sha256, provenance_out=provenance)
    )
    assert ran.exists()
    assert set(manifest) == _manifest_keys()
    assert provenance["nix_executable_sha256"] == _sha(stub)
    assert provenance["recipe_tree_sha256"] == tree.tree_sha256
    assert provenance["nix_entry_sha256"] == _sha(site / "site.nix")
    assert set(provenance["recipe_files"]) == {"site.nix", "nix/extra.nix"}
    assert provenance["no_network_policy"]["id"] == release_job_a.NO_NETWORK_POLICY_ID
    out_files = {p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*") if p.is_file()}
    assert "job-a-manifest.json" in out_files
    assert not any("provenance" in name for name in out_files), "provenance stays out of the Job B input tree"


def test_yaml_job_a_produces_no_nix_provenance(tmp_path: Path, fake_compile: None) -> None:
    site = tmp_path / "site"
    site.mkdir()
    for name in MODEL_FILES.values():
        shutil.copy(EXAMPLE_SITE / name, site / name)
    (site / "trust.json").write_text("{}", encoding="utf-8")
    (site / "fleet.yml").write_text(_host(), encoding="utf-8")
    provenance: dict[str, object] = {}
    compile_fleet_job_a(**_kwargs(site, tmp_path / "out", provenance_out=provenance))
    assert provenance == {}


def _cli_argv(site: Path, stub: Path, out: Path, *extra: str) -> list[str]:
    return [
        "release-job-a", "--frontend", "nix", "--nix-instantiate", str(stub),
        "--site", str(site), "--fleet", str(site / "fleet.yml"), "--site-lock", str(SITE_LOCK),
        "--output-dir", str(out), "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-206-2", *extra,
    ]


def test_cli_writes_provenance_bound_to_the_manifest(tmp_path: Path, fake_compile: None, capsys: pytest.CaptureFixture[str]) -> None:
    site = _full_nix_site(tmp_path)
    stub, _ = _stub(tmp_path, _model())
    prov = tmp_path / "provenance" / "job-a-provenance.json"
    prov.parent.mkdir()
    rc = cli_main(_cli_argv(site, stub, tmp_path / "out", "--nix-instantiate-sha256", _sha(stub),
                            "--provenance-out", str(prov)))
    assert rc == 0, capsys.readouterr().err
    record = json.loads(prov.read_bytes())
    assert record["artifact_kind"] == "job-a-provenance"
    assert record["nix_executable_sha256"] == _sha(stub)
    manifest = json.loads((tmp_path / "out" / "job-a-manifest.json").read_bytes())
    import rfc8785
    assert record["job_a_manifest_sha256"] == "sha256:" + hashlib.sha256(rfc8785.dumps(manifest)).hexdigest()
    assert prov.read_bytes() == rfc8785.dumps(record)


def test_cli_provenance_out_requires_nix_frontend(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = _site(tmp_path)
    rc = cli_main([
        "release-job-a", "--site", str(site), "--fleet", str(site / "fleet.yml"), "--site-lock", str(SITE_LOCK),
        "--output-dir", str(tmp_path / "out"), "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-206-3",
        "--provenance-out", str(tmp_path / "p.json"),
    ])
    assert rc == 1
    assert capsys.readouterr().err == "REFUSED: --provenance-out requires --frontend nix\n"


# --- L6: one opaque diagnostic boundary across the whole entry point -------------------------------


def _assert_opaque(text: str, tmp_path: Path) -> None:
    assert SENTINEL not in text
    assert str(tmp_path) not in text
    assert "private-host-name" not in text
    assert "\n" not in text.rstrip("\n")


def _leak_site(tmp_path: Path, fleet: str) -> Path:
    site = tmp_path / f"{SENTINEL}-site"
    site.mkdir()
    for name in MODEL_FILES.values():
        shutil.copy(EXAMPLE_SITE / name, site / name)
    (site / "trust.json").write_text("{}", encoding="utf-8")
    (site / "fleet.yml").write_text(fleet, encoding="utf-8")
    return site


def _host(**over: str) -> str:
    fields = {"host": "private-host-name", "platform": "macos", "supervisor": "launchd",
              "host_key": HOST_KEY, "device_trust": "trust.json", "target_slug": "mac", **over}
    first, *rest = [f"{k}: {v}" for k, v in fields.items()]
    return "hosts:\n  - " + first + "\n" + "".join(f"    {line}\n" for line in rest)


@pytest.mark.parametrize(("fleet", "expected"), [
    (f"hosts: [{SENTINEL}: : :\n", "REFUSED: fleet_manifest_invalid (unparseable)"),
    (_host(supervisor=SENTINEL), "REFUSED: fleet.hosts[0].supervisor unsupported"),
    (_host(target_slug=f"{SENTINEL}/bad"), "REFUSED: fleet.hosts[0] invalid target_slug"),
    (_host(device_trust=f"../{SENTINEL}"), "REFUSED: fleet.hosts[0].device_trust contains forbidden path traversal segment"),
    (_host(device_trust=f"/{SENTINEL}"), "REFUSED: fleet.hosts[0].device_trust must be a relative POSIX path confined inside site_dir"),
    (_host() + _host().replace("hosts:\n", ""), "REFUSED: fleet_manifest_invalid (duplicate_host_key_or_slug)"),
    (f"hosts: {SENTINEL}\n", "REFUSED: fleet_manifest_invalid (hosts_missing)"),
    (_host() + f"    users: {SENTINEL}\n", "REFUSED: fleet.hosts[0].users invalid (user_scope_error)"),
])
def test_fleet_manifest_failures_are_opaque(tmp_path: Path, fleet: str, expected: str) -> None:
    site = _leak_site(tmp_path, fleet)
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == expected
    _assert_opaque(text, tmp_path)


def test_fleet_manifest_missing_is_opaque(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    text = _refused(_kwargs(site, tmp_path / "out", fleet_manifest_path=site / f"{SENTINEL}-absent.yml"))
    assert text == "REFUSED: fleet_manifest_invalid (unreadable)"


def test_lockfile_failures_are_opaque(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    bad = tmp_path / f"{SENTINEL}-site.lock"
    bad.write_text(f'{{"{SENTINEL}": "{SENTINEL}"', encoding="utf-8")
    for lock, expected in (
        (bad, "REFUSED: site_lock_load_failed (lockfile_error)"),
        (tmp_path / f"{SENTINEL}-missing.lock", "REFUSED: site_lock_load_failed (os_error)"),
    ):
        text = _refused(_kwargs(site, tmp_path / "out", site_lock_path=lock))
        assert text == expected
        _assert_opaque(text, tmp_path)


def test_site_lock_with_valid_json_but_wrong_shape_is_opaque(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    bad = tmp_path / "shape.lock"
    bad.write_text(json.dumps({SENTINEL: [SENTINEL]}), encoding="utf-8")
    text = _refused(_kwargs(site, tmp_path / "out", site_lock_path=bad))
    assert text.startswith("REFUSED: site_lock_load_failed")
    _assert_opaque(text, tmp_path)


def test_caller_supplied_identifiers_are_never_echoed(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    for key, value in (("site_repo", f"http://{SENTINEL}"), ("job_a_run_id", f"{SENTINEL}\n bad"),
                       ("frontend", SENTINEL)):
        text = _refused(_kwargs(site, tmp_path / "out", **{key: value}))
        _assert_opaque(text, tmp_path)


def test_input_cache_failure_is_opaque(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    text = _refused(_kwargs(site, tmp_path / "out", input_cache_dir=Path(f"../{SENTINEL}")))
    assert text == "REFUSED: invalid --input-cache"


def test_nix_entry_recipe_path_is_opaque(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    for entry, expected in ((f"../{SENTINEL}.nix", "REFUSED: nix_entry_invalid"),
                            (f"{SENTINEL}-absent.nix", "REFUSED: nix_recipe_invalid (entry_missing)")):
        text = _refused(_nix_kwargs(tmp_path, site, stub, nix_entry=entry))
        assert text == expected
        _assert_opaque(text, tmp_path)
    assert not ran.exists()


def test_evaluator_failure_with_sentinel_stderr_is_opaque(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, _ = _stub(tmp_path, _model(), extra=f"sys.stderr.write({SENTINEL!r}); sys.exit(3)")
    text = _refused(_nix_kwargs(tmp_path, site, stub))
    assert text == "REFUSED: nix_eval_failed (exit 3)"


def test_unexpected_exceptions_become_a_fixed_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _leak_site(tmp_path, _host())

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError(f"{tmp_path}/{SENTINEL}")

    monkeypatch.setattr(release_job_a, "_load_yaml_site_model", boom)
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == "REFUSED: job_a_unexpected_error"


def test_unparseable_recipe_yaml_does_not_leak(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    (site / "services.yml").write_text(f"{SENTINEL}: [unclosed\n", encoding="utf-8")
    text = _refused(_kwargs(site, tmp_path / "out"))
    _assert_opaque(text, tmp_path)
    assert text.startswith("REFUSED: ")


def test_cli_never_prints_raw_exceptions_or_unsafe_messages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _leak_site(tmp_path, _host())
    argv = [
        "release-job-a", "--site", str(site), "--fleet", str(site / "fleet.yml"), "--site-lock", str(SITE_LOCK),
        "--output-dir", str(tmp_path / "out"), "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-206-4",
    ]
    for raised, expected in (
        (KeyError(f"{tmp_path}/{SENTINEL}"), "REFUSED: job_a_unexpected_error\n"),
        (OSError(2, SENTINEL, f"{tmp_path}/{SENTINEL}"), "REFUSED: job_a_unexpected_error\n"),
        (ReleaseJobAError(f"REFUSED: {SENTINEL}\n{tmp_path}\x1b[31m"), "REFUSED: job_a_diagnostic_suppressed\n"),
        (ReleaseJobAError("something else entirely"), "REFUSED: job_a_diagnostic_suppressed\n"),
    ):
        def boom(**_k: object) -> None:
            raise raised

        monkeypatch.setattr(release_job_a, "compile_fleet_job_a", boom)
        assert cli_main(argv) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == expected
        _assert_opaque(captured.err, tmp_path)


def test_public_diagnostic_vocabulary() -> None:
    assert public_diagnostic(ReleaseJobAError("REFUSED: fixed_code (a_b)")) == "REFUSED: fixed_code (a_b)"
    assert public_diagnostic(ReleaseJobAError("REFUSED: " + "x" * (release_job_a.DIAGNOSTIC_MAX_CHARS + 1))) == (
        "REFUSED: job_a_diagnostic_suppressed"
    )
    assert public_diagnostic(ValueError(SENTINEL)) == "REFUSED: job_a_unexpected_error"


def test_device_trust_and_compile_stage_diagnostics_stay_opaque_via_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _leak_site(tmp_path, _host())
    (site / "trust.json").write_bytes(b"\xff" + SENTINEL.encode())
    rc = cli_main([
        "release-job-a", "--site", str(site), "--fleet", str(site / "fleet.yml"), "--site-lock", str(SITE_LOCK),
        "--output-dir", str(tmp_path / "out"), "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-206-5",
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == "REFUSED: device_trust_invalid (host=mac)\n"
    _assert_opaque(captured.out + captured.err, tmp_path)
