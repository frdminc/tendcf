"""Issue #192: `L6` diagnostic opacity for shared schema/compile refusals and Job A load failures.

A private-file sentinel is injected through every recipe-derived channel (values,
mapping keys, file and directory names, exception text) and must never reach a
raised message, stdout or stderr.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from tendcf import release_job_a
from tendcf.cli import main as cli_main
from tendcf.compile import CompileError
from tendcf.input_cache import InputCacheError
from tendcf.lockfile import LockfileError
from tendcf.release_job_a import ReleaseJobAError, compile_fleet_job_a
from tendcf.sitemodel import (
    Document,
    Schemas,
    SiteModel,
    SiteModelError,
    opaque_schema_finding,
    validate_site_model,
)


@pytest.fixture(autouse=True)
def _user_owned_stub_evaluator_double(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    """Linux runs the REAL kernel-sealed memfd path for the user-owned temp stub evaluators below.

    Where sealing is unavailable (macOS) Job A refuses a current-user-owned executable by design
    (`untrusted_owner`; asserted strictly in `test_issue206_job_a_eligibility.py`). These tests cover
    schema, L6 and compiler behaviour, not that policy, so there a double lets exactly that one refusal
    through to a path-based identity. Set `TENDCF_TEST_SIMULATE_NO_MEMFD=1` to exercise this branch on Linux.
    """
    if getattr(request.function, "_strict_executable_policy", False):
        return
    from tendcf import release_job_a as rja  # noqa: PLC0415

    if os.environ.get("TENDCF_TEST_SIMULATE_NO_MEMFD"):
        monkeypatch.setattr(rja, "_memfd_exec_supported", lambda: False)
    elif rja._memfd_exec_supported():
        return
    real = rja._authenticate_nix_executable

    def double(path: Any, expected_sha256: str | None, *, keep_fd: bool = False) -> Any:
        try:
            return real(path, expected_sha256, keep_fd=keep_fd)
        except rja.ReleaseJobAError as exc:
            if str(exc) != "REFUSED: nix_executable_invalid (untrusted_owner)":
                raise
        resolved = os.path.realpath(path)
        digest = "sha256:" + hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise rja.ReleaseJobAError("REFUSED: nix_executable_digest_mismatch")
        return rja.NixExecutableIdentity(sha256=digest, real_path=resolved, fd=-1)

    monkeypatch.setattr(rja, "_authenticate_nix_executable", double)

SENTINEL = "SECRET_TOKEN_192_NEVER_LEAK"
COMPILER = Path(__file__).resolve().parent.parent
REPO = COMPILER.parent
EXAMPLE_SITE = COMPILER / "examples" / "site"
SITE_LOCK = REPO / "examples" / "site-lock.json"
HOST_KEY = "ed25519:" + "0" * 64


@pytest.fixture(scope="module")
def schemas() -> Schemas:
    return Schemas(REPO / "schema")


def _doc(label: str, data: object) -> Document:
    return Document(path=Path(label), data=data)


def _hostile_model() -> SiteModel:
    """Every section is wrong, and the sentinel sits in values, keys and the file path."""
    hostile_path = f"/private/{SENTINEL}/site.nix"
    return SiteModel(
        services=_doc(f"{hostile_path}#services", {SENTINEL: {"contract_version": SENTINEL}}),
        roles=_doc(f"{hostile_path}#roles", {SENTINEL: SENTINEL}),
        launchd_writers=_doc(f"{hostile_path}#launchd_writers", [SENTINEL]),
        user_scope=_doc(f"{hostile_path}#user_scope", {"contract_version": SENTINEL, SENTINEL: 1}),
    )


def test_opaque_findings_never_echo_values_keys_or_paths(schemas: Schemas) -> None:
    findings = validate_site_model(_hostile_model(), schemas, opaque=True)
    assert findings
    joined = "\n".join(findings)
    assert SENTINEL not in joined
    assert "/private" not in joined
    for finding in findings:
        assert len(finding) <= 240 + 64  # bounded: label + capped finding
        assert "schema_violation (" in finding
        assert finding.isprintable()
    # Typed, schema-derived detail only.
    assert any("(type)" in f and "expected=" in f for f in findings)
    assert any("(required)" in f and "missing=" in f for f in findings)
    # The label is the logical section, never the file, directory or --nix-entry name.
    assert all(f.startswith("site-model#") for f in findings)
    assert {f.split(":", 1)[0] for f in findings} == {
        "site-model#services", "site-model#roles", "site-model#launchd_writers", "site-model#user_scope",
    }


def test_non_opaque_mode_is_unchanged_for_local_cli(schemas: Schemas) -> None:
    findings = validate_site_model(_hostile_model(), schemas)
    assert any(SENTINEL in f for f in findings), "default (local operator) output must stay verbose"


def test_opaque_finding_ignores_instance_and_message(schemas: Schemas) -> None:
    validator = schemas.validator("services.schema.json")
    errs = list(validator.iter_errors({SENTINEL: SENTINEL}))
    assert errs
    for err in errs:
        assert SENTINEL not in opaque_schema_finding(err)


def test_opaque_finding_is_bounded_for_hostile_schema_shapes() -> None:
    class FakeErr:
        absolute_path = [f"{SENTINEL}\x1b[31m" * 50, 7]
        absolute_schema_path = ["properties", "x" * 500, "type"]
        validator = "type"
        validator_value = ["object"] * 10
        instance = SENTINEL
        message = SENTINEL

    text = opaque_schema_finding(FakeErr())
    assert SENTINEL not in text
    assert "\x1b" not in text
    assert len(text) <= 240


# --- Job A: YAML and Nix frontends, schema-validation stage ---------------------------------------


def _job_a_kwargs(site: Path, output: Path, **extra: object) -> dict[str, object]:
    return {
        "site_dir": site,
        "fleet_manifest_path": site / "fleet.yml",
        "site_lock_path": SITE_LOCK,
        "output_dir": output,
        "site_repo": "https://github.com/example/tendcf-private-home",
        "head_commit": "a" * 40,
        "head_tree": "b" * 40,
        "job_a_run_id": "gha-192-1",
        **extra,
    }


def _hostile_yaml_site(tmp_path: Path) -> Path:
    site = tmp_path / f"{SENTINEL}-site-dir"
    site.mkdir()
    (site / "services.yml").write_text(
        f"{SENTINEL}:\n  contract_version: {SENTINEL}\n", encoding="utf-8"
    )
    (site / "roles.yml").write_text(f"{SENTINEL}: {SENTINEL}\n", encoding="utf-8")
    (site / "launchd-writers.yml").write_text(f"- {SENTINEL}\n", encoding="utf-8")
    return site


def test_yaml_job_a_schema_refusal_is_opaque(tmp_path: Path) -> None:
    site = _hostile_yaml_site(tmp_path)
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**_job_a_kwargs(site, tmp_path / "out"))
    text = str(err.value)
    assert "Site Model schema validation failed:" in text
    assert "site-model#services:" in text
    assert SENTINEL not in text
    assert str(tmp_path) not in text
    assert err.value.__cause__ is None
    assert not (tmp_path / "out").exists()


def _stub_nix(tmp_path: Path, model: object) -> Path:
    stub = tmp_path / "nix-instantiate"
    stub.write_text(f"#!{sys.executable}\nprint({json.dumps(model)!r})\n", encoding="utf-8")
    stub.chmod(0o500)
    return stub


def _nix_site(tmp_path: Path) -> Path:
    site = tmp_path / f"{SENTINEL}-nix-site"
    site.mkdir()
    (site / "site.nix").write_text("{}\n", encoding="utf-8")
    return site


def test_nix_job_a_schema_refusal_is_opaque(tmp_path: Path) -> None:
    site = _nix_site(tmp_path)
    model = {
        "services": {SENTINEL: {"contract_version": SENTINEL}},
        "roles": {SENTINEL: SENTINEL},
        "launchd_writers": {SENTINEL: [SENTINEL]},
    }
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(
            **_job_a_kwargs(site, tmp_path / "out", frontend="nix", nix_instantiate=_stub_nix(tmp_path, model))
        )
    text = str(err.value)
    assert "Site Model schema validation failed: site-model#services:" in text
    assert SENTINEL not in text
    assert str(tmp_path) not in text


def test_nix_job_a_schema_refusal_via_cli_leaks_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _nix_site(tmp_path)
    model = {"services": {"contract_version": SENTINEL}, "roles": {}, "launchd_writers": {}}
    stub = _stub_nix(tmp_path, model)
    assert cli_main([
        "release-job-a", "--frontend", "nix", "--nix-instantiate", str(stub),
        "--site", str(site), "--fleet", str(site / "fleet.yml"),
        "--site-lock", str(SITE_LOCK), "--output-dir", str(tmp_path / "out"),
        "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-192-2",
    ]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Site Model schema validation failed:" in captured.err
    assert SENTINEL not in captured.out + captured.err
    assert str(tmp_path) not in captured.out + captured.err


# --- Job A: opaque load-failure sub-reasons -------------------------------------------------------


def _load_failure(tmp_path: Path, site: Path, *, frontend: str, **extra: object) -> str:
    kwargs = _job_a_kwargs(site, tmp_path / "out", frontend=frontend, **extra)
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**kwargs)
    text = str(err.value)
    assert SENTINEL not in text
    assert str(tmp_path) not in text
    assert err.value.__cause__ is None
    assert not (tmp_path / "out").exists()
    return text


def test_nix_load_failure_sub_reason_symlink_site_dir(tmp_path: Path) -> None:
    real = _nix_site(tmp_path)
    link = tmp_path / f"{SENTINEL}-link"
    link.symlink_to(real, target_is_directory=True)
    stub = _stub_nix(tmp_path, {})
    text = _load_failure(tmp_path, link, frontend="nix", nix_instantiate=stub)
    assert text == "REFUSED: nix_site_model_load_failed (symlink_site_dir)"


def test_nix_load_failure_sub_reason_missing_site_dir(tmp_path: Path) -> None:
    stub = _stub_nix(tmp_path, {})
    text = _load_failure(tmp_path, tmp_path / f"{SENTINEL}-absent", frontend="nix", nix_instantiate=stub)
    assert text == "REFUSED: nix_site_model_load_failed (missing_site_dir)"


def test_nix_load_failure_sub_reason_site_dir_is_a_file(tmp_path: Path) -> None:
    not_a_dir = tmp_path / f"{SENTINEL}-file"
    not_a_dir.write_text("x", encoding="utf-8")
    stub = _stub_nix(tmp_path, {})
    text = _load_failure(tmp_path, not_a_dir, frontend="nix", nix_instantiate=stub)
    assert text == "REFUSED: nix_site_model_load_failed (site_dir_not_directory)"


@pytest.mark.parametrize(
    ("exc", "reason"),
    [
        (release_job_a.PluginError(f"/x/{SENTINEL}"), "plugin_load_failed"),
        (LockfileError(f"/x/{SENTINEL}"), "lockfile_error"),
        (SiteModelError(f"/x/{SENTINEL}"), "site_model_error"),
        (PermissionError(13, SENTINEL, f"/x/{SENTINEL}"), "os_error"),
        (OSError(5, SENTINEL, f"/x/{SENTINEL}"), "os_error"),
    ],
)
def test_nix_load_failure_sub_reason_from_loader_exceptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception, reason: str
) -> None:
    site = _nix_site(tmp_path)

    def boom(*_a: object, **_k: object) -> SiteModel:
        raise exc

    monkeypatch.setattr(release_job_a, "_load_nix_site_model", boom)
    text = _load_failure(tmp_path, site, frontend="nix", nix_instantiate=_stub_nix(tmp_path, {}))
    assert text == f"REFUSED: nix_site_model_load_failed ({reason})"


def test_yaml_load_failure_is_opaque_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _hostile_yaml_site(tmp_path)

    def boom(*_a: object, **_k: object) -> SiteModel:
        raise SiteModelError(f"{site}/services.yml: could not parse: {SENTINEL}")

    monkeypatch.setattr(release_job_a, "_load_yaml_site_model", boom)
    text = _load_failure(tmp_path, site, frontend="yaml")
    assert text == "REFUSED: yaml_site_model_load_failed (site_model_error)"


def test_load_failure_reason_codes_are_a_fixed_vocabulary() -> None:
    assert release_job_a._load_failure_reason(ValueError(SENTINEL)) == "load_failed"
    for exc in (release_job_a.PluginError(SENTINEL), LockfileError(SENTINEL), SiteModelError(SENTINEL), OSError(SENTINEL)):
        assert SENTINEL not in release_job_a._load_failure_reason(exc)


# --- Job A: compile-stage refusals ----------------------------------------------------------------


def _valid_yaml_site(tmp_path: Path, *, trust_bytes: bytes | None = None) -> Path:
    site = tmp_path / "site"
    site.mkdir()
    for name in ("services.yml", "roles.yml", "launchd-writers.yml"):
        shutil.copy(EXAMPLE_SITE / name, site / name)
    (site / "trust.json").write_bytes(trust_bytes if trust_bytes is not None else b"{}")
    (site / "fleet.yml").write_text(
        "hosts:\n  - host: private-host-name\n    platform: macos\n    supervisor: launchd\n"
        f"    host_key: {HOST_KEY}\n    device_trust: trust.json\n    target_slug: mac\n",
        encoding="utf-8",
    )
    return site


@pytest.mark.parametrize(
    ("exc", "reason"),
    [
        (CompileError(f"service {SENTINEL!r} at /priv/{SENTINEL}: bad value {SENTINEL}"), "compile_error"),
        (SiteModelError(f"{SENTINEL}"), "site_model_error"),
        (LockfileError(f"/priv/{SENTINEL}"), "lockfile_error"),
        (InputCacheError(f"/priv/{SENTINEL}"), "input_cache_error"),
        (release_job_a.UserScopeError(f"user {SENTINEL}"), "user_scope_error"),
        (ValueError(f"{SENTINEL}"), "value_error"),
    ],
)
def test_job_a_compile_stage_refusal_is_typed_and_opaque(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    exc: Exception, reason: str,
) -> None:
    site = _valid_yaml_site(tmp_path)

    def boom(*_a: object, **_k: object) -> object:
        raise exc

    monkeypatch.setattr(release_job_a, "compile_host", boom)
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**_job_a_kwargs(site, tmp_path / "out"))
    assert str(err.value) == f"REFUSED: job_a_compile_failed ({reason}) target_index=0"
    assert err.value.__cause__ is None
    assert SENTINEL not in str(err.value)
    assert "private-host-name" not in str(err.value)

    # CLI surface: nothing leaks on stdout or stderr either.
    monkeypatch.setattr(release_job_a, "compile_host", boom)
    rc = cli_main([
        "release-job-a", "--site", str(site), "--fleet", str(site / "fleet.yml"),
        "--site-lock", str(SITE_LOCK), "--output-dir", str(tmp_path / "out2"),
        "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-192-3",
    ])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert captured.err == f"REFUSED: job_a_compile_failed ({reason}) target_index=0\n"


def test_job_a_device_trust_decode_failure_is_opaque(tmp_path: Path) -> None:
    site = _valid_yaml_site(tmp_path, trust_bytes=b"\xff\xfe" + SENTINEL.encode())
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**_job_a_kwargs(site, tmp_path / "out"))
    assert str(err.value) == "REFUSED: device_trust_invalid target_index=0"
    assert SENTINEL not in str(err.value)
    assert err.value.__cause__ is None


def test_job_a_device_trust_json_error_is_opaque(tmp_path: Path) -> None:
    site = _valid_yaml_site(tmp_path, trust_bytes=f"{{{SENTINEL}: nope".encode())
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**_job_a_kwargs(site, tmp_path / "out"))
    assert str(err.value) == "REFUSED: device_trust_invalid target_index=0"


def test_job_a_device_trust_read_failures_are_opaque(tmp_path: Path) -> None:
    """Missing, symlinked and non-regular device_trust files never echo host, site_dir or OSError text."""
    for variant in ("missing", "symlink", "directory"):
        work = tmp_path / variant
        work.mkdir()
        site = _valid_yaml_site(work)
        trust = site / "trust.json"
        trust.unlink()
        if variant == "symlink":
            outside = work / f"{SENTINEL}-outside.json"
            outside.write_text("{}", encoding="utf-8")
            trust.symlink_to(outside)
        elif variant == "directory":
            trust.mkdir()
        with pytest.raises(ReleaseJobAError) as err:
            compile_fleet_job_a(**_job_a_kwargs(site, work / "out"))
        assert str(err.value) == "REFUSED: device_trust_invalid target_index=0", variant
        assert err.value.__cause__ is None
        assert "private-host-name" not in str(err.value)


def test_yaml_user_scope_wrong_casing_refusal_is_opaque(tmp_path: Path) -> None:
    site = _valid_yaml_site(tmp_path)
    (site / "User-Scope.yml").write_text("contract_version: 1\n", encoding="utf-8")
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**_job_a_kwargs(site, tmp_path / "out"))
    assert str(err.value) == "REFUSED: yaml_site_model_load_failed (user_scope_wrong_casing)"
    assert str(tmp_path) not in str(err.value)
    assert "User-Scope" not in str(err.value)


@pytest.mark.skipif(
    not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0,
    reason="needs a non-root user to make a directory unreadable",
)
def test_nix_load_failure_sub_reason_permission_denied(tmp_path: Path) -> None:
    site = _nix_site(tmp_path)
    site.chmod(0)
    try:
        text = _load_failure(tmp_path, site, frontend="nix", nix_instantiate=_stub_nix(tmp_path, {}))
    finally:
        site.chmod(0o700)
    assert text == "REFUSED: nix_site_model_load_failed (permission_denied)"


def test_v11_budget_reason_is_found_through_compile_error_cause() -> None:
    inner = release_job_a.UserScopeError(f"{SENTINEL}: aggregate v11 content size 9 bytes exceeds 1")
    outer = CompileError(f"wrapped {SENTINEL}")
    outer.__cause__ = inner
    assert release_job_a._compile_failure_reason(outer) == "v11_budget_exceeded"
    other = CompileError(SENTINEL)
    other.__cause__ = release_job_a.UserScopeError(SENTINEL)
    assert release_job_a._compile_failure_reason(other) == "user_scope_error"
    assert release_job_a._compile_failure_reason(CompileError(SENTINEL)) == "compile_error"


# --- YAML int/bool mapping keys and mixed-key ordering --------------------------------------------


def test_opaque_findings_redact_yaml_int_and_bool_keys_and_survive_mixed_keys(schemas: Schemas) -> None:
    secret_int = 987654321098765
    data = {
        "contract_version": 1,
        "domains": {secret_int: "bad", True: "bad", SENTINEL: "bad", 12: "bad"},
        "bundles": {},
        "services": {},
    }
    findings = schemas.opaque_errors("services.schema.json", data)  # must not raise TypeError
    assert findings
    joined = "\n".join(findings)
    assert str(secret_int) not in joined
    assert SENTINEL not in joined
    assert "/domains/*" in joined
    assert "/domains/987654321098765" not in joined and "/domains/True" not in joined
    # The verbose mode must not crash on mixed keys either.
    assert schemas.errors("services.schema.json", data)


def test_opaque_findings_keep_array_indices_and_hide_mapping_ints(schemas: Schemas) -> None:
    class Err:
        validator = "type"
        validator_value = "string"

        def __init__(self, path: list[object], schema_path: list[str]) -> None:
            self.absolute_path = path
            self.absolute_schema_path = schema_path
            self.instance = SENTINEL

    root = {"list": [1, 2], "map": {5: 1}}
    list_schema = ["properties", "list", "items", "type"]
    map_schema = ["properties", "map", "additionalProperties", "type"]
    assert "/list/1:" in opaque_schema_finding(Err(["list", 1], list_schema), root)
    assert "/map/*:" in opaque_schema_finding(Err(["map", 5], map_schema), root)
    assert "/list/*:" in opaque_schema_finding(Err(["list", True], list_schema), root)
    assert "/list/*:" in opaque_schema_finding(Err(["list", 1], list_schema))  # no root: nothing numeric is trusted


def test_job_a_mixed_key_schema_refusal_fails_closed_not_with_typeerror(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    (site / "services.yml").write_text(
        f"contract_version: 1\ndomains:\n  12345: bad\n  true: bad\n  {SENTINEL}: bad\nbundles: {{}}\nservices: {{}}\n",
        encoding="utf-8",
    )
    (site / "roles.yml").write_text("{}\n", encoding="utf-8")
    (site / "launchd-writers.yml").write_text("{}\n", encoding="utf-8")
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**_job_a_kwargs(site, tmp_path / "out"))
    assert "Site Model schema validation failed:" in str(err.value)
    assert SENTINEL not in str(err.value)
    assert "12345" not in str(err.value)


def test_custom_nix_entry_name_is_not_echoed_in_schema_refusal(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    entry_name = "AlphaSecret192.nix"
    (site / entry_name).write_text("{}\n", encoding="utf-8")
    model = {"services": {}, "roles": {}, "launchd_writers": {}}
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(
            **_job_a_kwargs(
                site, tmp_path / "out", frontend="nix", nix_entry=entry_name,
                nix_instantiate=_stub_nix(tmp_path, model),
            )
        )
    assert "Site Model schema validation failed: site-model#services:" in str(err.value)
    assert "AlphaSecret192" not in str(err.value)


def test_recipe_key_equal_to_a_declared_name_is_still_redacted(schemas: Schemas) -> None:
    """A bundle id `description` must not show: that step came from additionalProperties."""
    data = {
        "contract_version": 2,
        "domains": {},
        "bundles": {"description": {"description": 5}, "domain": {"domain": 5}},
        "services": [],
    }
    findings = schemas.opaque_errors("services.schema.json", data)
    pointers = {f.split(":", 1)[0] for f in findings}
    assert "/bundles/*/description" in pointers
    assert "/bundles/*/domain" in pointers
    assert not any(p.startswith(("/bundles/description", "/bundles/domain")) for p in pointers)
    # Declared names at declared steps are still shown.
    assert "/contract_version" in pointers
