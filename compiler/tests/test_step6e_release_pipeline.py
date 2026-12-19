"""End-to-end integration tests for Step 6e: Job A -> Job B' -> Job B -> TUF verify, H7/M2 parity, M2 confinement, C1/H1-H9/M1-M3 YAML."""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785
import yaml

from tendcf.cli import main as cli_main
from tendcf.plugin_manifest import (
    KeyRevocation,
    PluginFloor,
    PluginManifestError,
    PluginPin,
    SitePluginsConfig,
    TrustAnchor,
    TrustPolicy,
    WheelDependencyPin,
    parse_site_plugins_toml,
    render_site_plugins_toml,
)
from tendcf.release_job_a import (
    ReleaseJobAError,
    build_deterministic_policy_tar,
    compile_fleet_job_a,
    load_fleet_manifest,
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

REPO = Path(__file__).resolve().parent.parent.parent
TENDCF_URL = "https://github.com/frdminc/tendcf"


def _load_tool(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _gen_ed25519_pem(openssl_bin: str, pem_path: Path, tuf_mod) -> tuple[Path, str]:
    subprocess.run([openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", str(pem_path)], check=True)
    os.chmod(pem_path, 0o600)
    signer = tuf_mod.OpenSSLEd25519Signer(pem_path, openssl_bin=openssl_bin)
    return pem_path, signer.keyid


def _sign_jcs_with_pem(doc: dict, pem_path: Path, tuf_mod, openssl_bin: str) -> bytes:
    signer = tuf_mod.OpenSSLEd25519Signer(pem_path, openssl_bin=openssl_bin)
    body = {k: v for k, v in doc.items() if k != "signature"}
    body["signer"] = signer.keyid
    body["sig_alg"] = "ed25519"
    body["signature"] = signer.sign(tuf_mod.jcs_bytes(body))
    return tuf_mod.jcs_bytes(body)


@pytest.fixture(autouse=True)
def _allow_test_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """These CLI flows pass `--now` to `job-b-prime` / `job-b`; production signing refuses that override unless
    `TENDCF_ALLOW_TEST_CLOCK=1` (the refusal itself is covered in `tests/release/test_issue205_verify_patch_handoff.py`)."""
    monkeypatch.setenv("TENDCF_ALLOW_TEST_CLOCK", "1")


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "tendcf-test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "tendcf-test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "GIT_AUTHOR_DATE": "2026-11-29T12:00:00Z",
        "GIT_COMMITTER_DATE": "2026-11-29T12:00:00Z",
    }
    res = subprocess.run(["git", "-C", os.fspath(repo), *args], capture_output=True, text=True, env=env, check=True)
    return res.stdout.strip()


def test_deterministic_policy_tar_reproducibility_and_m2_confinement(tmp_path: Path) -> None:
    pdir = tmp_path / "policy"
    (pdir / "sub").mkdir(parents=True)
    (pdir / "a.cf").write_text("bundle agent a {}\n", encoding="utf-8")
    (pdir / "sub" / "b.cf").write_text("bundle agent b {}\n", encoding="utf-8")

    t1 = tmp_path / "p1.tar"
    t2 = tmp_path / "p2.tar"
    len1, sha1 = build_deterministic_policy_tar(pdir, t1)
    os.utime(pdir / "a.cf", (1234567890, 1234567890))
    len2, sha2 = build_deterministic_policy_tar(pdir, t2)
    assert (len1, sha1) == (len2, sha2)
    assert t1.read_bytes() == t2.read_bytes()

    os.symlink(pdir / "a.cf", pdir / "link.cf")
    with pytest.raises(ReleaseJobAError, match=r"policy_tree_unreadable \(symlink\)"):
        build_deterministic_policy_tar(pdir, tmp_path / "p3.tar")

    sample_goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    for bad_path in ("/etc/passwd", "../outside.json", "sub/../escape.json"):
        bad_fleet = tmp_path / "bad-fleet.yml"
        bad_fleet.write_text(
            "hosts:\n"
            "  - host: mac\n"
            "    platform: macos\n"
            "    supervisor: launchd\n"
            f"    host_key: {sample_goal['host']}\n"
            f"    device_trust: {bad_path}\n",
            encoding="utf-8",
        )
        with pytest.raises(ReleaseJobAError, match=r"fleet_manifest_invalid \(device_trust_path_invalid\) fleet_index=0"):
            load_fleet_manifest(bad_fleet)

    site_dir = tmp_path / "site-sym"
    site_dir.mkdir()
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml"):
        shutil.copy2(REPO / "examples" / fname, site_dir / fname)
    outside = tmp_path / "outside-trust.json"
    outside.write_text(json.dumps(sample_goal["domains"]["device-trust"]), encoding="utf-8")
    os.symlink(outside, site_dir / "mac-trust.json")
    lock_doc = json.loads((REPO / "examples" / "site-lock.json").read_text(encoding="utf-8"))
    lock_doc["inputs"] = {"tendcf": lock_doc["inputs"]["tendcf"]}
    (site_dir / "site.lock").write_bytes(rfc8785.dumps(lock_doc))
    fleet_sym = site_dir / "fleet.yml"
    fleet_sym.write_text(
        "hosts:\n"
        "  - host: mac\n"
        "    platform: macos\n"
        "    supervisor: launchd\n"
        f"    host_key: {sample_goal['host']}\n"
        "    device_trust: mac-trust.json\n",
        encoding="utf-8",
    )
    with pytest.raises(ReleaseJobAError, match="device_trust"):
        compile_fleet_job_a(
            site_dir=site_dir,
            fleet_manifest_path=fleet_sym,
            site_lock_path=site_dir / "site.lock",
            output_dir=tmp_path / "sym-out",
            site_repo="https://github.com/example/site",
            head_commit="a" * 40,
            head_tree="b" * 40,
            job_a_run_id="gha-sym-1",
        )


def test_h7_m2_plugin_set_digest_canonical_noncanonical_and_rejection_parity(tmp_path: Path) -> None:
    """Prove exact canonical, legal non-canonical, AND rejection parity between compiler and pure-stdlib tool (H7, M2)."""
    rp = _load_tool("_it_rp_h7", REPO / "tools" / "release_pipeline.py")
    site_dir = tmp_path / "site"
    keyring_dir = site_dir / "plugins" / "keyring"
    keyring_dir.mkdir(parents=True)
    (keyring_dir / "root-a.asc").write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\nFAKE-A\n", encoding="utf-8")
    (keyring_dir / "rev-b.rev").write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\nREV-B\n", encoding="utf-8")

    fp_root = "A" * 40
    fp_sub = "B" * 40
    fp_rev = "C" * 40
    cfg = SitePluginsConfig(
        schema_version=1,
        without_ai="refuse",
        trust=TrustPolicy(
            keyring_dir="plugins/keyring",
            max_depth=2,
            marginal_threshold=3,
            full_threshold=1,
            max_validity_days=180,
            backend="sequoia",
            anchors=(TrustAnchor(fingerprint=fp_root, label="Root", role="root", key_file="root-a.asc"),),
            revocations=(
                KeyRevocation(
                    fingerprint=fp_rev,
                    mode="hard",
                    revoked_at="2026-11-29T00:00:00Z",
                    reason="Compromised",
                    cert_file="rev-b.rev",
                ),
            ),
        ),
        plugins=(
            PluginPin(name="yaml", kind="frontend", source="in-tree"),
            PluginPin(name="custom_contrib", kind="importer", source="contrib", relpath="contrib/custom_contrib.py"),
            PluginPin(
                name="acme_fe",
                kind="frontend",
                source="out-of-tree",
                distribution="tendcf-acme",
                version="0.4.1",
                entry_point="tendcf_acme.loader:load",
                wheel_filename="tendcf_acme-0.4.1-py3-none-any.whl",
                wheel_sha256="1" * 64,
                release_seq=7,
                issued_at="2026-11-28T00:00:00Z",
                expires_at="2027-05-01T00:00:00Z",
                manifest_sha256="2" * 64,
                signer_fingerprint=fp_root,
                signing_subkey_fingerprint=fp_sub,
                verified_at="2026-11-29T00:00:00Z",
                dependencies=(
                    WheelDependencyPin(
                        distribution="acme-helper",
                        version="1.0.0",
                        filename="acme_helper-1.0.0-py3-none-any.whl",
                        sha256="3" * 64,
                    ),
                ),
            ),
        ),
        plugin_floors=(
            PluginFloor(
                name="acme_fe",
                kind="frontend",
                distribution="tendcf-acme",
                min_release_seq=7,
                signer_fingerprint=fp_root,
            ),
        ),
    )

    toml_path = site_dir / "plugins.toml"
    toml_path.write_text(render_site_plugins_toml(cfg), encoding="utf-8")

    compiler_digest = "sha256:" + cfg.plugin_set_digest(site_root=site_dir)
    pset, tool_digest = rp.derive_plugin_set_plugin_free(toml_path, site_root=site_dir)
    assert tool_digest == compiler_digest
    assert pset["canonical_digest"] == compiler_digest

    # M2: Legal NON-CANONICAL input (lowercase fingerprints, omitted anchor role -> defaults to 'root',
    # padded label & reason whitespace) -> BOTH parse and produce IDENTICAL byte-for-byte digest!
    noncanon_toml = site_dir / "noncanon.toml"
    noncanon_text = (
        'schema_version = 1\n'
        '[trust]\n'
        '[[trust.anchors]]\n'
        f'fingerprint = "  {"a" * 40}  "\n'
        'label = "  Root Anchor  "\n'
        'key_file = "root-a.asc"\n'
        '[[trust.revocations]]\n'
        f'fingerprint = "{"c" * 40}"\n'
        'mode = "soft"\n'
        'revoked_at = "2026-11-29T00:00:00Z"\n'
        'reason = "  Rotated  "\n'
        '[[plugins]]\n'
        'name = "yaml"\n'
        'kind = "frontend"\n'
        'source = "in-tree"\n'
    )
    noncanon_toml.write_text(noncanon_text, encoding="utf-8")
    parsed_compiler = parse_site_plugins_toml(noncanon_text.encode("utf-8"), source_label="noncanon.toml")
    _, parsed_tool_digest = rp.derive_plugin_set_plugin_free(noncanon_toml, site_root=site_dir)
    assert parsed_tool_digest == "sha256:" + parsed_compiler.plugin_set_digest(site_root=site_dir)

    # M5: PEP 440 epoch ('!') wheel filenames MUST be accepted with byte-for-byte parity!
    epoch_cfg = SitePluginsConfig(
        schema_version=1,
        without_ai="refuse",
        trust=cfg.trust,
        plugins=(
            PluginPin(
                name="acme_epoch",
                kind="frontend",
                source="out-of-tree",
                distribution="tendcf-acme",
                version="1!0.4.1",
                entry_point="tendcf_acme.loader:load",
                wheel_filename="tendcf_acme-1!0.4.1-py3-none-any.whl",
                wheel_sha256="1" * 64,
                release_seq=8,
                issued_at="2026-11-28T00:00:00Z",
                expires_at="2027-05-01T00:00:00Z",
                manifest_sha256="2" * 64,
                signer_fingerprint=fp_root,
                signing_subkey_fingerprint=fp_sub,
                verified_at="2026-11-29T00:00:00Z",
                dependencies=(
                    WheelDependencyPin(
                        distribution="acme-helper",
                        version="2!1.0.0",
                        filename="acme_helper-2!1.0.0-py3-none-any.whl",
                        sha256="3" * 64,
                    ),
                ),
            ),
        ),
    )
    epoch_toml = site_dir / "epoch.toml"
    epoch_text = render_site_plugins_toml(epoch_cfg)
    epoch_toml.write_text(epoch_text, encoding="utf-8")
    parsed_epoch = parse_site_plugins_toml(epoch_text.encode("utf-8"), source_label="epoch.toml")
    _, epoch_tool_digest = rp.derive_plugin_set_plugin_free(epoch_toml, site_root=site_dir)
    assert epoch_tool_digest == "sha256:" + parsed_epoch.plugin_set_digest(site_root=site_dir)

    # M2: Illegal inputs MUST be rejected by BOTH compiler and pure-stdlib tool!
    bad_cases = [
        'schema_version = 1\nunknown_top = 123\n',
        'schema_version = 1\n[trust]\nunknown_trust_opt = true\n',
        'schema_version = 1\n[trust]\nmax_depth = 9\n',
        'schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n',  # missing kind
        'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\nextra = 1\n',
        'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "contrib"\nrelpath = "contrib/y.py"\n',  # reserved name
    ]
    for i, bad_text in enumerate(bad_cases):
        bad_p = site_dir / f"bad-{i}.toml"
        bad_p.write_text(bad_text, encoding="utf-8")
        with pytest.raises(PluginManifestError):
            parse_site_plugins_toml(bad_text.encode("utf-8"), source_label=f"bad-{i}.toml")
        with pytest.raises(rp.ReleasePipelineError):
            rp.derive_plugin_set_plugin_free(bad_p, site_root=site_dir)


def test_c1_h1_to_h9_m1_m3_workflow_templates_parsed_yaml_security_invariants() -> None:
    """Parse both split CI templates with yaml.safe_load and enforce ALL workflow security invariants."""
    import re

    job_a_path = REPO / "deploy" / "ci" / "site-private-job-a.yml"
    rel_path = REPO / "deploy" / "ci" / "site-private-release.yml"
    job_a_raw = job_a_path.read_text(encoding="utf-8")
    rel_raw = rel_path.read_text(encoding="utf-8")
    job_a_doc = yaml.safe_load(job_a_raw)
    rel_doc = yaml.safe_load(rel_raw)

    ja_on = job_a_doc.get(True, job_a_doc.get("on"))
    rel_on = rel_doc.get(True, rel_doc.get("on"))

    # H1 (R3/R4): Every shell step passes `bash -n` and every embedded `python3 -I -S -c '...'` snippet compiles verbatim!
    for doc_name, doc_obj, doc_raw in (
        ("site-private-job-a.yml", job_a_doc, job_a_raw),
        ("site-private-release.yml", rel_doc, rel_raw),
    ):
        compiled_count = 0
        for job_name, job_cfg in doc_obj["jobs"].items():
            for step in job_cfg["steps"]:
                run_cmd = str(step.get("run", ""))
                if run_cmd:
                    sh_chk = subprocess.run(["bash", "-n"], input=run_cmd, text=True, capture_output=True, check=False)
                    assert sh_chk.returncode == 0, f"bash -n failed in {doc_name}:{job_name}:{step.get('name')}: {sh_chk.stderr}"
                snippets = re.findall(r"python3(?:\s+-[IS])*\s+-c\s+'(.*?)'", run_cmd, re.DOTALL)
                assert len(snippets) == run_cmd.count("python3 -I -S -c '"), (
                    f"unmatched python3 -I -S -c snippet in {doc_name}:{job_name}:{step.get('name')}"
                )
                for idx, snippet in enumerate(snippets):
                    compile(snippet, f"{doc_name}:{job_name}:{step.get('name')}#{idx}", "exec")
                    compiled_count += 1
        assert compiled_count > 0 and compiled_count == doc_raw.count("python3 -I -S -c '")

    # H1 + H2 + H8 + M1 + M3: Job A runs ONLY via workflow_dispatch (NEVER pull_request!), zero secrets, zero environments,
    # correlated run-name, authenticated gh api binding poll (NEVER unauthenticated git fetch!), bounded offline input-cache, persist-credentials: false!
    assert set(ja_on.keys()) == {"workflow_dispatch"}
    assert "pull_request" not in ja_on
    assert "dispatch_nonce" in ja_on["workflow_dispatch"]["inputs"]
    assert "preflight_run_id" in str(job_a_doc.get("run-name", ""))
    assert "dispatch_nonce" in str(job_a_doc.get("run-name", ""))
    assert "secrets." not in job_a_raw
    assert "--filter=blob:none" not in job_a_raw
    assert "--blob-limit\", \"4194305\"" in job_a_raw
    assert "fetch-mirror" in job_a_raw
    assert "BATCH_MAX_BYTES" in job_a_raw  # M2: shared mirror batch byte cap!
    assert "BATCH_DEADLINE" in job_a_raw  # M2: shared mirror batch wall-clock deadline!
    assert "--foreign-limits" in job_a_raw
    assert "git -C release-store fetch" not in job_a_raw
    assert "contents/preflight/${PREFLIGHT_RUN_ID}.bound.json?ref=tendcf-releases" in job_a_raw
    assert "--input-cache input-cache" in job_a_raw
    assert job_a_doc.get("permissions") == {"contents": "read", "actions": "read", "pull-requests": "read"}
    assert "ref: ${{ steps.inputs.outputs.head_commit }}" in job_a_raw
    assert '"release-store", "preflight"' in job_a_raw
    assert "preflight-ref.json" in job_a_raw
    for _job_name, job_cfg in job_a_doc["jobs"].items():
        assert "environment" not in job_cfg
        assert job_cfg.get("permissions") == {"contents": "read", "actions": "read", "pull-requests": "read"}
        for step in job_cfg["steps"]:
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                assert step.get("with", {}).get("persist-credentials") is False

    # C1 + H1..H9 + M1..M6: Protected workflow triggers ONLY on
    # pull_request_target, workflow_run, push(master), schedule — NEVER pull_request!
    assert set(rel_on.keys()) == {"pull_request_target", "workflow_run", "push", "schedule"}
    assert "pull_request" not in rel_on
    assert rel_on["push"]["branches"] == ["master"]
    assert "--filter=blob:none" not in rel_raw
    assert 'git clone --bare "https://x-access-token:' not in rel_raw  # H1/H2: canonical origin URL + ephemeral extraheader only!
    assert "fetch-mirror" in rel_raw
    assert '"4194305"' in rel_raw  # M2: inclusive 4 MiB + 1 Git blob filter!
    assert '"16777217"' in rel_raw  # M2: inclusive 16 MiB + 1 tendcf blob filter!
    assert "RUNS_JSON=" not in rel_raw  # H2: never pass large Actions run lists via env var (>128 KiB ARG_MAX)!
    assert "display_title" in rel_raw  # M1: exact per-dispatch correlation via run-name!
    assert "JOB_B_PRIME_ATTESTATION_KEY_PEM" not in rel_raw
    assert "review-foreign-recipes" not in rel_raw  # H4: combined CLI removed!
    assert "job-b-prime-preflight" in rel_doc["jobs"]
    assert "job-b-prime-review-foreign" in rel_doc["jobs"]
    assert "job-b-prime-verify" in rel_doc["jobs"]
    assert "job-b-sign-release" in rel_doc["jobs"]
    assert "job-b-refresh-timestamp" in rel_doc["jobs"]
    # H2 + H3: Keyless reviewer runs in a SEPARATE disposable job with ZERO environment, ZERO secrets,
    # resolves exact same gate-tools via resolve-gate-tools, AND scrubs all private site/token data before review!
    rev_job = rel_doc["jobs"]["job-b-prime-review-foreign"]
    rev_job_dump = yaml.safe_dump(rev_job)
    assert "environment" not in rev_job
    assert "secrets." not in rev_job_dump
    assert "resolve-gate-tools" in rev_job_dump
    assert "rm -rf site-mirror.git" in rev_job_dump
    assert "--gate-tools-tendcf-rev" in rev_job_dump
    assert rev_job.get("permissions") == {"contents": "read", "actions": "read", "pull-requests": "read"}
    assert rel_doc["jobs"]["job-b-prime-verify"].get("needs") == ["job-b-prime-review-foreign"]
    assert "run-foreign-reviewers" not in yaml.safe_dump(rel_doc["jobs"]["job-b-prime-verify"])
    assert "--expected-gate-tools-tendcf-rev" in rel_raw
    assert "size_in_bytes" in rel_raw  # M4: pre-download 1 MiB artifact budget!
    assert "extract-raw-reviews" in rel_raw  # M4: bounded streaming zip extractor!
    assert "actions/download-artifact" not in rel_raw  # M4: no unbounded download-artifact extraction!
    assert "BATCH_MAX_BYTES" in rel_raw  # M2: shared mirror batch byte cap!
    assert "BATCH_DEADLINE" in rel_raw  # M2: shared mirror batch wall-clock deadline!
    assert rel_doc["jobs"]["job-b-sign-release"]["environment"] == "tendcf-release-signer"
    assert rel_doc["jobs"]["job-b-refresh-timestamp"]["environment"] == "tendcf-timestamp-refresher"
    assert rel_doc["jobs"]["job-b-sign-release"]["concurrency"]["cancel-in-progress"] is False

    # Verify R2–R8 hardening: pre-execution gate-tools auth, H1/H2 write-preflight-auth + bind-preflight-dispatch +
    # verify-preflight-auth (--bound-record), H3 separate disposable job-b-prime-review-foreign -> sign-recipe-verdicts,
    # H4/M2 materialize-tree, H5 verify-refresh-admission full deployment identity, H6 verify-signer-admission,
    # M4 --expected-bootstrap-run-id, H7 --migration, M1 private values.
    assert "bootstrap-verifier/tools/release_pipeline.py resolve-gate-tools" in rel_raw
    assert '"gate-tools/tools/release_pipeline.py", "write-preflight-auth"' in rel_raw
    assert "gate-tools/tools/release_pipeline.py bind-preflight-dispatch" in rel_raw
    assert '"bootstrap-verifier/tools/release_pipeline.py", "verify-preflight-auth"' in rel_raw
    assert '"--bound-record"' in rel_raw
    assert "bootstrap-verifier/tools/release_pipeline.py verify-signer-admission" in rel_raw
    assert "bootstrap-verifier/tools/release_pipeline.py verify-refresh-admission" in rel_raw
    assert "--deployment-sha" in rel_raw
    assert "--verifier-tendcf-rev" in rel_raw
    assert '"gate-tools/tools/release_pipeline.py", "run-foreign-reviewers"' in rel_raw
    assert '"gate-tools/tools/release_pipeline.py", "sign-recipe-verdicts"' in rel_raw
    assert "gh workflow run tendcf-job-a.yml --repo \"$GH_REPO\" --ref master" in rel_raw
    assert "materialize-tree" in rel_raw
    assert "release-store/preflight/" in rel_raw
    assert "release-store/reviewed-previews/" in rel_raw
    assert "--human-review" in rel_raw
    assert "--expected-bootstrap-run-id" in rel_raw
    assert "--migration" in rel_raw
    assert "--host-private-values" in rel_raw
    assert "--expected-base-commit" in rel_raw
    assert "--previous-hwm" in rel_raw
    assert "tuf_release.py refresh-timestamp" in rel_raw

    for job_name, job_cfg in rel_doc["jobs"].items():
        for step in job_cfg["steps"]:
            uses = str(step.get("uses", ""))
            if uses.startswith("actions/checkout@"):
                assert step.get("with", {}).get("persist-credentials") is False, f"M3 violation in {job_name}: {step}"
            run_cmd = str(step.get("run", ""))
            assert "git archive" not in run_cmd, f"H4 violation: git archive in {job_name}: {step.get('name')}"
            assert "published-inputs" not in run_cmd, f"M2 violation: published-inputs in {job_name}: {step.get('name')}"
            env_vals = " ".join(str(v) for v in (step.get("env") or {}).values())
            has_secret = "secrets." in env_vals
            if "run-foreign-reviewers" in run_cmd or "verify-refresh-admission" in run_cmd:
                assert not has_secret, f"H3/H5 violation: admission/reviewer step holds secrets ({job_name}: {step.get('name')})"
            if "uv " in run_cmd or "schema_lint.py" in run_cmd:
                assert not has_secret, f"H9 violation: step with uv/schema_lint holds secrets ({job_name}: {step.get('name')})"
                if "uv pip install" in run_cmd:
                    assert "--require-hashes" in run_cmd
            if has_secret:
                assert "uv " not in run_cmd and "pip " not in run_cmd
                assert "python3 -I -S" in run_cmd


@pytest.mark.parametrize(("problem", "match"), [
    ("top-level-list", r"nix_site_model_invalid \(expected_object\)"),
    ("unknown-section", r"nix_site_model_invalid \(unknown_sections\)"),
    ("missing-section", r"nix_site_model_invalid \(missing_sections\)"),
    ("wrong-section-type", r"nix_site_model_invalid \(expected_section_object\)"),
    ("bad-schema", "Site Model schema validation failed: site-model#services:"),
    ("symlink-site-dir", "nix_site_model_load_failed"),
    ("symlink-entry", "nix_recipe_invalid"),
    ("symlink-entry-parent", "nix_recipe_invalid"),
    ("entry-escape", "nix_entry_invalid"),
    ("absolute-entry", "nix_entry_invalid"),
    ("tendcf-dir", r"forbids \$TENDCF_DIR"),
    ("tendcf-dir-empty", r"forbids \$TENDCF_DIR"),
    ("missing-pin", "requires an explicit --nix-instantiate"),
    ("eval-error", r"^REFUSED: nix_eval_failed \(exit 1\)$"),
])
def test_nix_job_a_refuses_bad_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: str, match: str
) -> None:
    monkeypatch.delenv("TENDCF_DIR", raising=False)
    site = tmp_path / "site"
    site.mkdir()
    entry = site / "site.nix"
    entry.write_text("{}\n", encoding="utf-8")
    stub = tmp_path / "nix-instantiate"
    model = {"services": {}, "roles": {}, "launchd_writers": {}}
    entry_arg = "site.nix"
    pin: Path | None = stub
    ran = tmp_path / "ran-nix"
    sentinel = "SECRET_HOST_TOKEN=job-a-sentinel"

    if problem == "top-level-list":
        model = []
    elif problem == "unknown-section":
        model["unexpected"] = {}
    elif problem == "missing-section":
        del model["roles"]
    elif problem == "wrong-section-type":
        model["user_scope"] = None
    elif problem == "symlink-site-dir":
        link = tmp_path / "site-link"
        link.symlink_to(site, target_is_directory=True)
        site = link
    elif problem == "symlink-entry":
        entry.rename(site / "real.nix")
        entry.symlink_to("real.nix")
    elif problem == "symlink-entry-parent":
        subdir = site / "real"
        subdir.mkdir()
        entry.rename(subdir / "site.nix")
        (site / "link").symlink_to(subdir)
        entry_arg = "link/site.nix"
    elif problem == "entry-escape":
        entry_arg = "../site.nix"
    elif problem == "absolute-entry":
        entry_arg = str(entry)
    elif problem == "tendcf-dir":
        monkeypatch.setenv("TENDCF_DIR", str(REPO))
    elif problem == "tendcf-dir-empty":
        monkeypatch.setenv("TENDCF_DIR", "")
    elif problem == "missing-pin":
        monkeypatch.setenv("PATH", str(tmp_path))
        pin = None

    script = (
        "import pathlib, sys\n"
        f"pathlib.Path({str(ran)!r}).touch()\n"
        f"sys.stdout.write({json.dumps(model)!r})\n"
    )
    if problem == "eval-error":
        script = f"import sys\nsys.exit({f'{entry}: {sentinel}'!r})\n"
    stub.write_text(f"#!{sys.executable}\n{script}", encoding="utf-8")
    stub.chmod(0o500)
    if problem == "missing-pin":
        assert shutil.which("nix-instantiate") == str(stub)

    output = tmp_path / "output"
    with pytest.raises(ReleaseJobAError, match=match) as error:
        compile_fleet_job_a(
            site_dir=site, fleet_manifest_path=site / "unused-fleet.yml",
            site_lock_path=REPO / "examples" / "site-lock.json", output_dir=output,
            site_repo="https://github.com/example/tendcf-private-home",
            head_commit="a" * 40, head_tree="b" * 40, job_a_run_id="gha-1-1",
            frontend="nix", nix_entry=entry_arg, nix_instantiate=pin,
        )
    assert not output.exists()
    assert str(site) not in str(error.value)
    if problem == "missing-pin":
        assert not ran.exists()
    if problem == "eval-error":
        assert sentinel not in str(error.value)


@pytest.mark.parametrize("nix_mode", ["real", "stub"])
def test_nix_job_a_refuses_evaluator_stdout_without_leaking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    nix_mode: str,
) -> None:
    monkeypatch.delenv("TENDCF_DIR", raising=False)
    site = tmp_path / "site"
    site.mkdir()
    sentinel = "SECRET_HOST_TOKEN=job-a-stdout-sentinel"
    private_text = f"{sentinel}\n\x1b[31mforged log line\x1b[0m"
    (site / "private.txt").write_text(private_text, encoding="utf-8")
    (site / "site.nix").write_text(
        '{ services = {}; roles = {}; launchd_writers = {}; "${builtins.readFile ./private.txt}" = {}; }\n',
        encoding="utf-8",
    )
    if nix_mode == "real":
        pin = shutil.which("nix-instantiate")
        if pin is None:
            pytest.skip("nix-instantiate is unavailable")
    else:
        stub = tmp_path / "nix-instantiate"
        model = {"services": {}, "roles": {}, "launchd_writers": {}, private_text: {}}
        stub.write_text(f"#!{sys.executable}\nprint({json.dumps(model)!r})\n", encoding="utf-8")
        stub.chmod(0o500)
        pin = str(stub)

    output = tmp_path / "output"
    assert cli_main([
        "release-job-a", "--frontend", "nix", "--nix-instantiate", pin,
        "--site", str(site), "--fleet", str(site / "unused-fleet.yml"),
        "--site-lock", str(REPO / "examples" / "site-lock.json"), "--output-dir", str(output),
        "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-1-1",
    ]) != 0
    captured = capsys.readouterr()
    assert not output.exists()
    assert sentinel not in captured.out + captured.err
    assert str(site) not in captured.out + captured.err
    assert captured.out == ""
    assert captured.err == "REFUSED: nix_site_model_invalid (unknown_sections)\n"


def _strict_executable_policy(fn: Any) -> Any:
    fn._strict_executable_policy = True  # never replaced by the user-owned stub double (see the autouse fixture)
    return fn


@_strict_executable_policy
def test_nix_job_a_user_owned_stub_is_refused_where_memfd_sealing_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The platform refusal (macOS): a current-user-owned evaluator is never executed, only a root-owned one is."""
    from tendcf import release_job_a as rja  # noqa: PLC0415

    monkeypatch.delenv("TENDCF_DIR", raising=False)
    monkeypatch.setattr(rja, "_memfd_exec_supported", lambda: False)
    site = tmp_path / "site"
    site.mkdir()
    (site / "site.nix").write_text("{ services = {}; roles = {}; launchd_writers = {}; }\n", encoding="utf-8")
    ran = tmp_path / "ran"
    stub = tmp_path / "nix-instantiate"
    stub.write_text(f"#!{sys.executable}\nimport pathlib\npathlib.Path({str(ran)!r}).touch()\nprint('{{}}')\n", encoding="utf-8")
    stub.chmod(0o500)
    output = tmp_path / "output"
    rc = cli_main([
        "release-job-a", "--frontend", "nix", "--nix-instantiate", str(stub),
        "--site", str(site), "--fleet", str(site / "unused-fleet.yml"),
        "--site-lock", str(REPO / "examples" / "site-lock.json"), "--output-dir", str(output),
        "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-1-1",
    ])
    assert rc != 0
    assert capsys.readouterr().err == "REFUSED: nix_executable_invalid (untrusted_owner)\n"
    assert not ran.exists() and not output.exists()


@pytest.mark.parametrize("command", [("release-job-a",), ("release", "compile-fleet")])
@pytest.mark.parametrize(("extra", "override", "match"), [
    (("--nix-instantiate", "/bin/false"), None, "require --frontend nix"),
    (("--nix-entry", "custom.nix"), None, "require --frontend nix"),
    ((), "", "forbids $TENDCF_DIR"),
])
def test_yaml_job_a_rejects_misconfiguration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
    command: tuple[str, ...], extra: tuple[str, ...], override: str | None, match: str,
) -> None:
    if override is None:
        monkeypatch.delenv("TENDCF_DIR", raising=False)
    else:
        monkeypatch.setenv("TENDCF_DIR", override)
    output = tmp_path / "output"
    assert cli_main([
        *command, *extra, "--site", str(tmp_path), "--fleet", str(tmp_path / "unused-fleet.yml"),
        "--site-lock", str(REPO / "examples" / "site-lock.json"), "--output-dir", str(output),
        "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-1-1",
    ]) == 1
    assert match in capsys.readouterr().err
    assert not output.exists()


def _release_files(directory: Path) -> dict[Path, bytes]:
    return {path.relative_to(directory): path.read_bytes()
            for path in directory.rglob("*") if path.is_file()}


def _job_b_projection(goal_path: Path, pipeline) -> bytes:
    goal = json.loads(goal_path.read_bytes())
    blobs, trees = pipeline._get_v11_stage4()._collect_goal_v11_refs(goal)
    staged_blobs, staged_trees = pipeline._build_dry_run_v11_staged_maps(blobs, trees)
    return pipeline._PROJECTOR.project(
        goal, staged_blobs=staged_blobs, staged_trees=staged_trees,
        staged_root=pipeline._V11_DRY_RUN_STAGED_ROOT,
    )


@pytest.mark.parametrize("nix_mode", [None, "stub", "real"], ids=["yaml", "nix-stub", "real-nix"])
def test_end_to_end_two_releases_cli_resolve_gate_tools_and_refresh_timestamp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    nix_mode: str | None,
) -> None:
    nix_exe = shutil.which("nix-instantiate") if nix_mode == "real" else None
    if nix_mode == "real" and nix_exe is None:
        pytest.skip("nix-instantiate is unavailable")
    tuf = _load_tool("_it_tuf", REPO / "tools" / "tuf_release.py")
    openssl_bin = tuf._find_openssl_ed25519()

    tendcf_mirror = tmp_path / "tendcf-mirror"
    tendcf_mirror.mkdir()
    _git(tendcf_mirror, "init", "-b", "master")
    _git(tendcf_mirror, "remote", "add", "origin", TENDCF_URL + ".git")
    (tendcf_mirror / "tools").mkdir()
    (tendcf_mirror / "tools" / "projector.py").write_text("# v1\n", encoding="utf-8")
    _git(tendcf_mirror, "add", ".")
    _git(tendcf_mirror, "commit", "-m", "tendcf v1")
    tendcf_rev = _git(tendcf_mirror, "rev-parse", "HEAD")
    tendcf_tree = _git(tendcf_mirror, "rev-parse", "HEAD^{tree}")

    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    r1_p, r1_k = _gen_ed25519_pem(openssl_bin, keys_dir / "root1.pem", tuf)
    r2_p, r2_k = _gen_ed25519_pem(openssl_bin, keys_dir / "root2.pem", tuf)
    _, r3_k = _gen_ed25519_pem(openssl_bin, keys_dir / "root3.pem", tuf)
    tgt_p, tgt_k = _gen_ed25519_pem(openssl_bin, keys_dir / "targets.pem", tuf)
    snap_p, snap_k = _gen_ed25519_pem(openssl_bin, keys_dir / "snapshot.pem", tuf)
    ts_p, ts_k = _gen_ed25519_pem(openssl_bin, keys_dir / "timestamp.pem", tuf)
    att_p, att_k = _gen_ed25519_pem(openssl_bin, keys_dir / "att.pem", tuf)
    cer_p, cer_k = _gen_ed25519_pem(openssl_bin, keys_dir / "cer.pem", tuf)

    now = datetime.datetime(2026, 11, 29, 15, 0, 0, tzinfo=datetime.timezone.utc)
    now_str = tuf.format_utc_timestamp(now)
    day_later_str = tuf.format_utc_timestamp(now + datetime.timedelta(hours=24))

    tuf_root_p = tmp_path / "tuf-root.json"
    tuf_root_p.write_bytes(
        tuf.build_root_metadata(
            version=1,
            expires=now + datetime.timedelta(days=365),
            roles={
                "root": tuf.TufRoleSpec(keyids=(r1_k, r2_k, r3_k), threshold=2),
                "targets": tuf.TufRoleSpec(keyids=(tgt_k,), threshold=1),
                "snapshot": tuf.TufRoleSpec(keyids=(snap_k,), threshold=1),
                "timestamp": tuf.TufRoleSpec(keyids=(ts_k,), threshold=1),
            },
            signers=(
                tuf.OpenSSLEd25519Signer(r1_p, openssl_bin=openssl_bin),
                tuf.OpenSSLEd25519Signer(r2_p, openssl_bin=openssl_bin),
            ),
        )
    )

    site_dir = tmp_path / "site-private"
    site_dir.mkdir()
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml"):
        shutil.copy2(REPO / "examples" / fname, site_dir / fname)

    if nix_mode:
        shutil.copy2(REPO / "examples" / "user-scope.yml", site_dir / "user-scope.yml")
        shutil.copytree(REPO / "examples" / "blobs", site_dir / "blobs")
        shutil.copytree(REPO / "examples" / "trees", site_dir / "trees")

    base_tr_p = site_dir / "site-trust-root.json"
    base_tr_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "tendcf": {"url": TENDCF_URL, "branches": ["master"]},
                "external_import": {"without_ai": "require-human-ack"},
                "ceremony_keys": [cer_k],
                "attestation_keys": [att_k],
            }
        )
    )
    lock_doc = {
        "schema_version": 1,
        "inputs": {
            "tendcf": {
                "type": "git",
                "url": TENDCF_URL,
                "ref": "master",
                "rev": tendcf_rev,
                "tree": tendcf_tree,
            }
        },
    }
    lock_p = site_dir / "site.lock"
    lock_p.write_bytes(rfc8785.dumps(lock_doc))
    plugins_p = site_dir / "plugins.toml"
    plugins_p.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n', encoding="utf-8")

    sample_goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    _, real_policy_sha = build_deterministic_policy_tar(REPO / "policy", tmp_path / "_pin_policy.tar")
    sample_trust = json.loads(json.dumps(sample_goal["domains"]["device-trust"]))
    sample_trust["entries"]["policy-tree"]["tree"]["sha256"] = real_policy_sha
    trust_p = site_dir / "mac-trust.json"
    trust_p.write_text(json.dumps(sample_trust), encoding="utf-8")
    ceilings_p = tmp_path / "host-ceilings.json"
    ceilings_p.write_text(json.dumps({sample_goal["host"]: 11}), encoding="utf-8")
    priv_vals_p = tmp_path / "host-private-values.json"
    priv_vals_p.write_text(json.dumps({sample_goal["host"]: ["mac-only-val"]}), encoding="utf-8")

    fleet_p = site_dir / "fleet.yml"
    fleet_p.write_text(
        "hosts:\n"
        "  - host: mac\n"
        "    platform: macos\n"
        "    supervisor: launchd\n"
        f"    host_key: {sample_goal['host']}\n"
        "    device_trust: mac-trust.json\n",
        encoding="utf-8",
    )

    if nix_mode:
        fleet = yaml.safe_load(fleet_p.read_bytes())
        fleet["hosts"][0]["users"] = {
            "primary": {"owner": "example", "group": "staff", "home": "/Users/example"},
        }
        fleet_p.write_text(yaml.safe_dump(fleet), encoding="utf-8")

    site_repo = "https://github.com/example/tendcf-private-home"
    pr1_base = "0" * 40
    pr1_head = "a" * 40
    pr1_merge = "c" * 40
    pr1_tree = "b" * 40
    job_a_out_1 = tmp_path / "job-a-out-1"

    monkeypatch.setenv("TENDCF_DIR", str(REPO))
    assert (
        cli_main(
            [
                "release", "compile-fleet",
                "--site", str(site_dir), "--fleet", str(fleet_p), "--site-lock", str(lock_p),
                "--output-dir", str(job_a_out_1), "--site-repo", site_repo,
                "--head-commit", pr1_head, "--head-tree", pr1_tree, "--job-a-run-id", "gha-1-1",
            ]
        )
        == 1
    )
    assert "forbids $TENDCF_DIR" in capsys.readouterr().err
    monkeypatch.delenv("TENDCF_DIR", raising=False)

    bootstrap_p = tmp_path / "first-release-bootstrap.json"
    bootstrap_p.write_bytes(
        _sign_jcs_with_pem(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-first-release-bootstrap",
                "site_repo": site_repo,
                "head_commit": pr1_head,
                "job_b_prime_run_id": "gha-bp-1",
                "tendcf_url": TENDCF_URL,
                "tendcf_branch": "master",
                "resolved_tendcf_rev": tendcf_rev,
                "resolved_tendcf_tree": tendcf_tree,
                "resolved_at": tuf.format_utc_timestamp(now - datetime.timedelta(minutes=2)),
            },
            att_p,
            tuf,
            openssl_bin,
        )
    )

    # C1: Authenticate gate-tools via resolve-gate-tools CLI BEFORE running Job A / Job B'!
    res_rg1 = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "resolve-gate-tools",
            "--site-repo", site_repo, "--head-commit", pr1_head,
            "--base-trust-root", str(base_tr_p), "--tuf-root", str(tuf_root_p),
            "--first-release-bootstrap", str(bootstrap_p), "--expected-bootstrap-run-id", "gha-bp-1",
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_rg1.returncode == 0, f"stdout={res_rg1.stdout}\nstderr={res_rg1.stderr}"
    assert json.loads(res_rg1.stdout)["gate_tools_tendcf_rev"] == tendcf_rev

    # 1. Release v1: preflight -> Job A -> Job B' -> Job B!
    res_pf1 = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "preflight",
            "--site-repo", site_repo, "--head-commit", pr1_head,
            "--base-trust-root", str(base_tr_p), "--head-trust-root", str(base_tr_p),
            "--head-site-lock", str(lock_p),
            "--base-plugins-toml", str(plugins_p), "--head-plugins-toml", str(plugins_p),
            "--base-site-root", str(site_dir), "--head-site-root", str(site_dir),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_pf1.returncode == 0, f"stdout={res_pf1.stdout}\nstderr={res_pf1.stderr}"

    assert (
        cli_main(
            [
                "release", "compile-fleet",
                "--site", str(site_dir), "--fleet", str(fleet_p), "--site-lock", str(lock_p),
                "--output-dir", str(job_a_out_1), "--site-repo", site_repo,
                "--head-commit", pr1_head, "--head-tree", pr1_tree, "--job-a-run-id", "gha-1-1", "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    jbp1_out = tmp_path / "jbp-1"
    bp1_argv = [
        sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "job-b-prime",
        "--site-repo", site_repo, "--base-commit", pr1_base, "--head-commit", pr1_head, "--head-tree", pr1_tree,
        "--job-b-prime-run-id", "gha-bp-1", "--expected-job-a-run-id", "gha-1-1",
        "--gate-tools-tendcf-rev", tendcf_rev, "--expected-gate-tools-tree", tendcf_tree,
        "--base-trust-root", str(base_tr_p), "--tuf-root", str(tuf_root_p), "--site-lock", str(lock_p),
        "--manifest", str(job_a_out_1 / "job-a-manifest.json"), "--artifacts-dir", str(job_a_out_1),
        "--output-dir", str(jbp1_out), "--attestation-key-pem", str(att_p),
        "--first-release-bootstrap", str(bootstrap_p), "--expected-bootstrap-run-id", "gha-bp-1",
        "--plugins-toml", str(plugins_p), "--site-root", str(site_dir),
        "--pin-repo", f"tendcf={tendcf_mirror}",
        "--host-ceilings", str(ceilings_p), "--require-host-ceilings",
        "--host-private-values", str(priv_vals_p),
        "--schema-lint-bin", str(REPO / "tools" / "schema_lint.py"),
        "--schema-lint-python", sys.executable,
        "--now", now_str, "--json",
    ]
    res_bp1 = subprocess.run(bp1_argv, capture_output=True, text=True, check=False)
    assert res_bp1.returncode == 0, f"stdout={res_bp1.stdout}\nstderr={res_bp1.stderr}"
    bp1_preview_sha = json.loads(res_bp1.stdout)["preview_sha256"]

    # Exercise materialize-tree CLI (H4/M2) against tendcf_mirror!
    mat_dir = tmp_path / "mat-tendcf"
    res_mat = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "materialize-tree",
            "--repo", str(tendcf_mirror), "--commit", tendcf_rev, "--expected-tree", tendcf_tree,
            "--output-dir", str(mat_dir), "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_mat.returncode == 0, f"stdout={res_mat.stdout}\nstderr={res_mat.stderr}"
    assert json.loads(res_mat.stdout)["tree"] == tendcf_tree
    assert (mat_dir / "tools" / "projector.py").read_text(encoding="utf-8") == "# v1\n"

    # H3: Sign human preview approval under base ceremony_keys!
    hr1_p = tmp_path / "human-review-v1.json"
    hr1_p.write_bytes(
        _sign_jcs_with_pem(
            {
                "schema_version": 1,
                "attestation_kind": "human-preview-approval",
                "site_repo": site_repo,
                "head_commit": pr1_head,
                "head_tree": pr1_tree,
                "job_a_run_id": "gha-1-1",
                "job_b_prime_run_id": "gha-bp-1",
                "preview_sha256": bp1_preview_sha,
                "approved_at": tuf.format_utc_timestamp(now - datetime.timedelta(minutes=1)),
                "expires_at": tuf.format_utc_timestamp(now + datetime.timedelta(hours=12)),
            },
            cer_p,
            tuf,
            openssl_bin,
        )
    )

    rel1_dir = tmp_path / "signed-release-v1"
    hwm_p = tmp_path / "hwm.json"
    b1_argv = [
        sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "job-b",
        "--site-repo", site_repo, "--expected-base-commit", pr1_base,
        "--approved-head-commit", pr1_head, "--merge-commit", pr1_merge, "--merged-tree", pr1_tree,
        "--expected-job-a-run-id", "gha-1-1", "--expected-job-b-prime-run-id", "gha-bp-1",
        "--human-review", str(hr1_p),
        "--gate-tools-tendcf-rev", tendcf_rev, "--expected-gate-tools-tree", tendcf_tree,
        "--base-trust-root", str(base_tr_p), "--tuf-root", str(tuf_root_p), "--site-lock", str(lock_p),
        "--manifest", str(job_a_out_1 / "job-a-manifest.json"), "--artifacts-dir", str(job_a_out_1),
        "--approval", str(jbp1_out / "job-b-prime-approval.json"),
        "--output-release-dir", str(rel1_dir),
        "--targets-key-pem", str(tgt_p), "--snapshot-key-pem", str(snap_p), "--timestamp-key-pem", str(ts_p),
        "--first-release-bootstrap", str(bootstrap_p), "--expected-bootstrap-run-id", "gha-bp-1",
        "--plugins-toml", str(plugins_p), "--site-root", str(site_dir),
        "--pin-repo", f"tendcf={tendcf_mirror}",
        "--host-ceilings", str(ceilings_p), "--require-host-ceilings",
        "--host-private-values", str(priv_vals_p),
        "--schema-lint-bin", str(REPO / "tools" / "schema_lint.py"),
        "--schema-lint-python", sys.executable,
        "--write-hwm", str(hwm_p), "--now", now_str, "--json",
    ]
    res_b1 = subprocess.run(b1_argv, capture_output=True, text=True, check=False)
    assert res_b1.returncode == 0, f"stdout={res_b1.stdout}\nstderr={res_b1.stderr}"
    assert json.loads(res_b1.stdout)["release_version"] == 1

    if nix_mode:
        # Exercise Nix with no YAML model files present. The nested entry imports
        # JSON from site_dir, and v11 content paths also remain rooted at site_dir.
        nix_site = tmp_path / "nix-site"
        shutil.copytree(site_dir, nix_site)
        model_files = {
            "services": "services.yml", "roles": "roles.yml",
            "launchd_writers": "launchd-writers.yml", "user_scope": "user-scope.yml",
        }
        model = {key: yaml.safe_load((site_dir / name).read_bytes())
                 for key, name in model_files.items()}
        for name in model_files.values():
            (nix_site / name).unlink()
        (nix_site / "model.json").write_bytes(rfc8785.dumps(model))
        (nix_site / "site.nix").write_text(
            "builtins.fromJSON (builtins.readFile ./model.json)\n", encoding="utf-8"
        )
        (nix_site / "nix").mkdir()
        (nix_site / "nix" / "custom.nix").write_text("import ../site.nix\n", encoding="utf-8")
        if nix_mode == "stub":
            stub = tmp_path / "nix-instantiate"
            stub.write_text(
                f"#!{sys.executable}\n"
                "import pathlib, sys\n"
                "root = pathlib.Path(sys.argv[sys.argv.index('-I') + 1])\n"
                "sys.stdout.buffer.write((root / 'model.json').read_bytes())\n",
                encoding="utf-8",
            )
            stub.chmod(0o500)
            nix_exe = str(stub)
        assert nix_exe is not None

        pipeline = _load_tool("_it_nix_pipeline", REPO / "tools" / "release_pipeline.py")
        goal_target = "targets/mac.goal.json"
        yaml_artifacts = _release_files(job_a_out_1)
        assert any(p.parts[:2] == ("targets", "blobs") for p in yaml_artifacts)
        assert any(p.parts[:2] == ("targets", "trees") for p in yaml_artifacts)
        yaml_projection = _job_b_projection(job_a_out_1 / goal_target, pipeline)
        preview = json.loads((jbp1_out / "preview.json").read_bytes())
        assert preview["hosts"][goal_target]["projection_sha256"] == tuf.sha256_prefixed(yaml_projection)
        yaml_prime = _release_files(jbp1_out)
        yaml_release = _release_files(rel1_dir)
        yaml_hwm = hwm_p.read_bytes()
        for attempt, entry_args in enumerate(([], ["--nix-entry", "nix/custom.nix"])):
            nix_a = tmp_path / f"nix-job-a-{attempt}"
            assert cli_main([
                "release-job-a", "--frontend", "nix", "--nix-instantiate", nix_exe, *entry_args,
                "--site", str(nix_site), "--fleet", str(fleet_p), "--site-lock", str(lock_p),
                "--output-dir", str(nix_a), "--site-repo", site_repo,
                "--head-commit", pr1_head, "--head-tree", pr1_tree, "--job-a-run-id", "gha-1-1",
            ]) == 0, capsys.readouterr().err
            assert _release_files(nix_a) == yaml_artifacts
            assert _job_b_projection(nix_a / goal_target, pipeline) == yaml_projection

            nix_prime = tmp_path / f"nix-job-b-prime-{attempt}"
            nix_release = tmp_path / f"nix-job-b-{attempt}"
            nix_hwm = tmp_path / f"nix-hwm-{attempt}.json"
            substitutions = {
                str(job_a_out_1): str(nix_a),
                str(job_a_out_1 / "job-a-manifest.json"): str(nix_a / "job-a-manifest.json"),
                str(site_dir): str(nix_site),
                str(jbp1_out): str(nix_prime),
                str(jbp1_out / "job-b-prime-approval.json"): str(nix_prime / "job-b-prime-approval.json"),
                str(rel1_dir): str(nix_release),
                str(hwm_p): str(nix_hwm),
            }
            for argv in (bp1_argv, b1_argv):
                res = subprocess.run(
                    [substitutions.get(arg, arg) for arg in argv],
                    capture_output=True, text=True, check=False,
                )
                assert res.returncode == 0, res.stderr
            assert _release_files(nix_prime) == yaml_prime
            assert _release_files(nix_release) == yaml_release
            assert nix_hwm.read_bytes() == yaml_hwm
            verify = subprocess.run(
                [sys.executable, "-I", "-S", str(REPO / "tools" / "tuf_release.py"),
                 "verify", "--root", str(tuf_root_p), "--release-dir", str(nix_release),
                 "--hwm", str(nix_hwm), "--now", now_str, "--json"],
                capture_output=True, text=True, check=False,
            )
            assert verify.returncode == 0, verify.stderr
            assert json.loads(verify.stdout)["release_version"] == 1
        return

    # 2. Release v2 24 hours later (H6): resolve-gate-tools authenticates HWM-pinned v1, compiles real services.yml change, signs v2!
    res_rg2 = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "resolve-gate-tools",
            "--site-repo", site_repo, "--head-commit", "d" * 40,
            "--base-trust-root", str(base_tr_p), "--tuf-root", str(tuf_root_p),
            "--previous-release-dir", str(rel1_dir), "--previous-hwm", str(hwm_p),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--now", day_later_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_rg2.returncode == 0, f"stdout={res_rg2.stdout}\nstderr={res_rg2.stderr}"
    assert json.loads(res_rg2.stdout)["previous_release_version"] == 1

    svc_doc = yaml.safe_load((site_dir / "services.yml").read_text(encoding="utf-8"))
    svcs = svc_doc["services"].values() if isinstance(svc_doc["services"], dict) else svc_doc["services"]
    for svc in svcs:
        if isinstance(svc, dict) and isinstance(svc.get("command"), list) and svc["command"]:
            svc["command"] = [*svc["command"], "--v2"]
            break
    (site_dir / "services.yml").write_text(yaml.safe_dump(svc_doc, sort_keys=False), encoding="utf-8")

    pr2_head = "d" * 40
    pr2_merge = "e" * 40
    pr2_tree = "f" * 40
    job_a_out_2 = tmp_path / "job-a-out-2"
    assert (
        cli_main(
            [
                "release", "compile-fleet",
                "--site", str(site_dir), "--fleet", str(fleet_p), "--site-lock", str(lock_p),
                "--output-dir", str(job_a_out_2), "--site-repo", site_repo,
                "--head-commit", pr2_head, "--head-tree", pr2_tree, "--job-a-run-id", "gha-2-1", "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    jbp2_out = tmp_path / "jbp-2"
    res_bp2 = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "job-b-prime",
            "--site-repo", site_repo, "--base-commit", pr1_merge, "--head-commit", pr2_head, "--head-tree", pr2_tree,
            "--job-b-prime-run-id", "gha-bp-2", "--expected-job-a-run-id", "gha-2-1",
            "--gate-tools-tendcf-rev", tendcf_rev, "--expected-gate-tools-tree", tendcf_tree,
            "--base-trust-root", str(base_tr_p), "--tuf-root", str(tuf_root_p),
            "--site-lock", str(lock_p), "--previous-site-lock", str(lock_p),
            "--manifest", str(job_a_out_2 / "job-a-manifest.json"), "--artifacts-dir", str(job_a_out_2),
            "--output-dir", str(jbp2_out), "--attestation-key-pem", str(att_p),
            "--previous-release-version", "1", "--previous-release-dir", str(rel1_dir), "--previous-hwm", str(hwm_p),
            "--plugins-toml", str(plugins_p), "--previous-plugins-toml", str(plugins_p),
            "--site-root", str(site_dir), "--previous-site-root", str(site_dir),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--host-ceilings", str(ceilings_p), "--require-host-ceilings",
            "--host-private-values", str(priv_vals_p),
            "--schema-lint-bin", str(REPO / "tools" / "schema_lint.py"),
            "--schema-lint-python", sys.executable,
            "--now", day_later_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_bp2.returncode == 0, f"stdout={res_bp2.stdout}\nstderr={res_bp2.stderr}"
    bp2_preview_sha = json.loads(res_bp2.stdout)["preview_sha256"]

    hr2_p = tmp_path / "human-review-v2.json"
    hr2_p.write_bytes(
        _sign_jcs_with_pem(
            {
                "schema_version": 1,
                "attestation_kind": "human-preview-approval",
                "site_repo": site_repo,
                "head_commit": pr2_head,
                "head_tree": pr2_tree,
                "job_a_run_id": "gha-2-1",
                "job_b_prime_run_id": "gha-bp-2",
                "preview_sha256": bp2_preview_sha,
                "approved_at": tuf.format_utc_timestamp(now + datetime.timedelta(hours=23, minutes=59)),
                "expires_at": tuf.format_utc_timestamp(now + datetime.timedelta(hours=36)),
            },
            cer_p,
            tuf,
            openssl_bin,
        )
    )

    rel2_dir = tmp_path / "signed-release-v2"
    res_b2 = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "job-b",
            "--site-repo", site_repo, "--expected-base-commit", pr1_merge,
            "--approved-head-commit", pr2_head, "--merge-commit", pr2_merge, "--merged-tree", pr2_tree,
            "--expected-job-a-run-id", "gha-2-1", "--expected-job-b-prime-run-id", "gha-bp-2",
            "--human-review", str(hr2_p),
            "--gate-tools-tendcf-rev", tendcf_rev, "--expected-gate-tools-tree", tendcf_tree,
            "--base-trust-root", str(base_tr_p), "--tuf-root", str(tuf_root_p),
            "--site-lock", str(lock_p), "--previous-site-lock", str(lock_p),
            "--manifest", str(job_a_out_2 / "job-a-manifest.json"), "--artifacts-dir", str(job_a_out_2),
            "--approval", str(jbp2_out / "job-b-prime-approval.json"),
            "--output-release-dir", str(rel2_dir),
            "--targets-key-pem", str(tgt_p), "--snapshot-key-pem", str(snap_p), "--timestamp-key-pem", str(ts_p),
            "--previous-release-version", "1", "--previous-release-dir", str(rel1_dir),
            "--previous-hwm", str(hwm_p), "--write-hwm", str(hwm_p),
            "--plugins-toml", str(plugins_p), "--previous-plugins-toml", str(plugins_p),
            "--site-root", str(site_dir), "--previous-site-root", str(site_dir),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--host-ceilings", str(ceilings_p), "--require-host-ceilings",
            "--host-private-values", str(priv_vals_p),
            "--schema-lint-bin", str(REPO / "tools" / "schema_lint.py"),
            "--schema-lint-python", sys.executable,
            "--now", day_later_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_b2.returncode == 0, f"stdout={res_b2.stdout}\nstderr={res_b2.stderr}"
    assert json.loads(res_b2.stdout)["release_version"] == 2

    # 3. CLI refresh-timestamp works another 12h later and strict client verifies!
    later_36h = tuf.format_utc_timestamp(now + datetime.timedelta(hours=36))
    res_rf = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "tuf_release.py"), "refresh-timestamp",
            "--root", str(tuf_root_p), "--release-dir", str(rel2_dir), "--hwm", str(hwm_p),
            "--timestamp-key-pem", str(ts_p), "--snapshot-key-pem", str(snap_p),
            "--now", later_36h, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_rf.returncode == 0, f"stdout={res_rf.stdout}\nstderr={res_rf.stderr}"

    client_hwm = tmp_path / "client-hwm.json"
    res_v2 = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "tuf_release.py"), "verify",
            "--root", str(tuf_root_p), "--release-dir", str(rel2_dir),
            "--hwm", str(client_hwm), "--update-hwm", "--now", later_36h, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_v2.returncode == 0, f"stdout={res_v2.stdout}\nstderr={res_v2.stderr}"
    assert json.loads(res_v2.stdout)["release_version"] == 2


def test_r5_h4_shared_static_scanner_corpus_parity(tmp_path: Path) -> None:
    """Prove exact static-scanner byte-identity (M1) AND corpus parity between compiler (`import_verdict.py`) and release gates (`release_pipeline.py`, H4)."""
    from tendcf.import_verdict import scan_recipe_tree_dir

    # M1: Bundled compiler copy `_nix_static_scan.py` MUST stay byte-identical to `tools/nix_static_scan.py`!
    assert (REPO / "tools" / "nix_static_scan.py").read_bytes() == (
        REPO / "compiler" / "tendcf" / "_nix_static_scan.py"
    ).read_bytes()

    rp = _load_tool("_it_rp_h4_parity", REPO / "tools" / "release_pipeline.py")
    corpus: list[tuple[str, dict[str, str], str | None, str]] = [
        ("clean_pure", {"recipe.nix": '{ x = builtins.map (n: n + 1) [ 1 2 ]; helper = import ./helper.nix; }\n', "helper.nix": "{ ok = true; }\n"}, None, "pass"),
        ("clean_non_nix_entry", {"entry.expr": "{ ok = builtins.length [ 1 2 3 ]; }\n"}, "entry.expr", "pass"),
        ("refuse_non_nix_entry_exec", {"entry.expr": '{ bad = builtins.exec [ "id" ]; }\n'}, "entry.expr", "fail"),
        ("refuse_transitive_non_nix_import", {"recipe.nix": "{ x = import ./payload.txt; }\n", "payload.txt": "{ bad = with builtins; readFile /etc/passwd; }\n"}, None, "fail"),
        ("refuse_with_builtins", {"recipe.nix": "{ bad = with builtins; 1; }\n"}, None, "fail"),
        ("refuse_bare_builtins", {"recipe.nix": "{ bad = builtins; }\n"}, None, "fail"),
        ("refuse_dynamic_builtins", {"recipe.nix": '{ bad = builtins."exec"; }\n'}, None, "fail"),
        ("refuse_fetchurl", {"recipe.nix": '{ bad = fetchurl { url = "https://example.invalid/x"; }; }\n'}, None, "fail"),
        ("refuse_abs_path", {"recipe.nix": "{ bad = builtins.readFile /etc/passwd; }\n"}, None, "fail"),
        ("refuse_parent_escape", {"recipe.nix": "{ bad = builtins.readFile ../secret.txt; }\n"}, None, "fail"),
        ("refuse_list_first_class_import", {"recipe.nix": "{ bad = [ import ./helper.nix ]; }\n", "helper.nix": "{ ok = true; }\n"}, None, "fail"),
        ("refuse_string_uri", {"recipe.nix": '{ bad = "https://evil.invalid/payload"; }\n'}, None, "fail"),
        ("refuse_nix_store_str", {"recipe.nix": '{ bad = "/nix/store/aaaa-foo"; }\n'}, None, "fail"),
        ("refuse_empty_tree", {"README.md": "# no nix files\n"}, None, "fail"),
    ]
    for case_name, files, entry_rel, expected_status in corpus:
        repo = tmp_path / f"corpus-{case_name}"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        for rel, body in files.items():
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", case_name)
        tree_sha = _git(repo, "rev-parse", "HEAD^{tree}")

        # Materialize clean directory without .git for compiler's scan_recipe_tree_dir!
        clean_dir = tmp_path / f"clean-{case_name}"
        rp.materialize_git_tree_exact(repo, tree_sha, clean_dir)

        comp_res = scan_recipe_tree_dir(clean_dir, entry_relpath=entry_rel)
        gate_status, gate_findings = rp.scan_foreign_git_tree_plugin_free(repo, tree_sha, entry_relpath=entry_rel)

        assert comp_res.status == expected_status, f"{case_name}: compiler got {comp_res.status}"
        assert gate_status == expected_status, f"{case_name}: gate got {gate_status}"
        comp_rules = sorted(f.rule for f in comp_res.findings)
        gate_rules = sorted(f.split(":", 1)[0] for f in gate_findings)
        assert comp_rules == gate_rules, f"{case_name}: rule mismatch compiler={comp_rules} vs gate={gate_rules}"


def test_r5_h3_ordinary_foreign_recipe_review_through_promotion_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exercise FULL ordinary foreign-input path: preflight -> write/bind/verify preflight auth -> offline input-cache compile (Nix + data-only) -> split keyless reviewer + isolated signer -> job-b-prime -> human review -> job-b (H1-H3, H8, M4-M6)."""
    tuf = _load_tool("_it_tuf_h3", REPO / "tools" / "tuf_release.py")
    openssl_bin = tuf._find_openssl_ed25519()

    tendcf_mirror = tmp_path / "tendcf-mirror"
    tendcf_mirror.mkdir()
    _git(tendcf_mirror, "init", "-b", "master")
    _git(tendcf_mirror, "remote", "add", "origin", TENDCF_URL + ".git")
    (tendcf_mirror / "tools").mkdir()
    (tendcf_mirror / "tools" / "projector.py").write_text("# v1\n", encoding="utf-8")
    _git(tendcf_mirror, "add", ".")
    _git(tendcf_mirror, "commit", "-m", "tendcf v1")
    t_rev = _git(tendcf_mirror, "rev-parse", "HEAD")
    t_tree = _git(tendcf_mirror, "rev-parse", "HEAD^{tree}")

    def _foreign_services_yml(svc_name: str, label: str, *, role: str | None = None) -> str:
        placement = f"    role: {role}\n" if role is not None else "    hosts: [mac]\n"
        return (
            "contract_version: 4\n"
            "domains:\n"
            "  macos-launchd-services:\n"
            "    description: Foreign supervision\n"
            "    comprehensive: true\n"
            "bundles:\n"
            "  foreign:\n"
            "    description: Foreign bundle\n"
            "    domain: macos-launchd-services\n"
            "services:\n"
            f"  - name: {svc_name}\n"
            "    description: Foreign service\n"
            "    domain: macos-launchd-services\n"
            "    bundle: foreign\n"
            "    platform: macos\n"
            f"{placement}"
            "    runs_as: _www\n"
            f"    command: [/usr/local/bin/{svc_name}]\n"
            f"    working_dir: /var/lib/{svc_name}\n"
            "    managed_by: cfengine\n"
            "    launchd:\n"
            f"      label: {label}\n"
            "      domain: system\n"
            "      run_at_load: true\n"
            "      keep_alive: true\n"
        )

    acme_url = "https://github.com/acme/recipes"
    acme_mirror = tmp_path / "acme-mirror"
    acme_mirror.mkdir()
    _git(acme_mirror, "init", "-b", "main")
    _git(acme_mirror, "remote", "add", "origin", acme_url + ".git")
    (acme_mirror / "recipe.nix").write_text("{ ok = builtins.length [ 1 2 3 ]; }\n", encoding="utf-8")
    (acme_mirror / "services.yml").write_text(
        _foreign_services_yml("acme-svc", "com.tendcf.example.acme-svc"),
        encoding="utf-8",
    )
    _git(acme_mirror, "add", ".")
    _git(acme_mirror, "commit", "-m", "clean nix recipe + services.yml")
    a_rev = _git(acme_mirror, "rev-parse", "HEAD")
    a_tree = _git(acme_mirror, "rev-parse", "HEAD^{tree}")

    # H8: Pure YAML data-only namespaced foreign input (ZERO .nix files) MUST pass without AI review or ceremony!
    dataonly_url = "https://github.com/example/dataonly-services"
    dataonly_mirror = tmp_path / "dataonly-mirror"
    dataonly_mirror.mkdir()
    _git(dataonly_mirror, "init", "-b", "main")
    _git(dataonly_mirror, "remote", "add", "origin", dataonly_url + ".git")
    (dataonly_mirror / "services.yml").write_text(
        _foreign_services_yml("data-svc", "com.tendcf.example.data-svc", role="llm-gateway"),
        encoding="utf-8",
    )
    _git(dataonly_mirror, "add", ".")
    _git(dataonly_mirror, "commit", "-m", "pure yaml data-only foreign services")
    d_rev = _git(dataonly_mirror, "rev-parse", "HEAD")
    d_tree = _git(dataonly_mirror, "rev-parse", "HEAD^{tree}")

    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    r1_p, r1_k = _gen_ed25519_pem(openssl_bin, keys_dir / "r1.pem", tuf)
    r2_p, r2_k = _gen_ed25519_pem(openssl_bin, keys_dir / "r2.pem", tuf)
    tgt_p, tgt_k = _gen_ed25519_pem(openssl_bin, keys_dir / "tgt.pem", tuf)
    snap_p, snap_k = _gen_ed25519_pem(openssl_bin, keys_dir / "snap.pem", tuf)
    ts_p, ts_k = _gen_ed25519_pem(openssl_bin, keys_dir / "ts.pem", tuf)
    att_p, att_k = _gen_ed25519_pem(openssl_bin, keys_dir / "att.pem", tuf)
    cer_p, cer_k = _gen_ed25519_pem(openssl_bin, keys_dir / "cer.pem", tuf)

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    now_str = tuf.format_utc_timestamp(now)
    tuf_root_p = tmp_path / "tuf-root.json"
    tuf_root_p.write_bytes(
        tuf.build_root_metadata(
            version=1,
            expires=now + datetime.timedelta(days=365),
            roles={
                "root": tuf.TufRoleSpec(keyids=(r1_k, r2_k), threshold=2),
                "targets": tuf.TufRoleSpec(keyids=(tgt_k,), threshold=1),
                "snapshot": tuf.TufRoleSpec(keyids=(snap_k,), threshold=1),
                "timestamp": tuf.TufRoleSpec(keyids=(ts_k,), threshold=1),
            },
            signers=(
                tuf.OpenSSLEd25519Signer(r1_p, openssl_bin=openssl_bin),
                tuf.OpenSSLEd25519Signer(r2_p, openssl_bin=openssl_bin),
            ),
        )
    )

    site_dir = tmp_path / "site"
    site_dir.mkdir()
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml"):
        shutil.copy2(REPO / "examples" / fname, site_dir / fname)
    base_tr_p = site_dir / "site-trust-root.json"
    base_tr_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "tendcf": {"url": TENDCF_URL, "branches": ["master"]},
                "external_import": {"without_ai": "refuse"},
                "ceremony_keys": [cer_k],
                "attestation_keys": [att_k],
            }
        )
    )
    lock_doc = {
        "schema_version": 1,
        "inputs": {
            "tendcf": {"type": "git", "url": TENDCF_URL, "ref": "master", "rev": t_rev, "tree": t_tree},
            "acme": {"type": "git", "url": acme_url, "ref": "main", "rev": a_rev, "tree": a_tree, "namespace": "acme"},
            "dataonly": {"type": "git", "url": dataonly_url, "ref": "main", "rev": d_rev, "tree": d_tree, "namespace": "dataonly"},
        },
    }
    lock_p = site_dir / "site.lock"
    lock_p.write_bytes(rfc8785.dumps(lock_doc))
    plugins_p = site_dir / "plugins.toml"
    plugins_p.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n', encoding="utf-8")

    sample_goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    _, real_policy_sha = build_deterministic_policy_tar(REPO / "policy", tmp_path / "_pin_policy_h3.tar")
    sample_trust = json.loads(json.dumps(sample_goal["domains"]["device-trust"]))
    sample_trust["entries"]["policy-tree"]["tree"]["sha256"] = real_policy_sha
    (site_dir / "mac-trust.json").write_text(json.dumps(sample_trust), encoding="utf-8")
    fleet_p = site_dir / "fleet.yml"
    fleet_p.write_text(
        "hosts:\n  - host: mac\n    platform: macos\n    supervisor: launchd\n"
        f"    host_key: {sample_goal['host']}\n    device_trust: mac-trust.json\n",
        encoding="utf-8",
    )

    site_repo = "https://github.com/example/site-foreign"
    pr_base, pr_head, pr_merge, pr_tree = "0" * 40, "a" * 40, "c" * 40, "b" * 40
    bootstrap_p = tmp_path / "bs.json"
    bootstrap_p.write_bytes(
        _sign_jcs_with_pem(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-first-release-bootstrap",
                "site_repo": site_repo,
                "head_commit": pr_head,
                "job_b_prime_run_id": "gha-bp-h3-1",
                "tendcf_url": TENDCF_URL,
                "tendcf_branch": "master",
                "resolved_tendcf_rev": t_rev,
                "resolved_tendcf_tree": t_tree,
                "resolved_at": tuf.format_utc_timestamp(now - datetime.timedelta(minutes=2)),
            },
            att_p,
            tuf,
            openssl_bin,
        )
    )

    # 1. Preflight passes on BOTH clean foreign Nix input AND pure data-only YAML foreign input (H4, H8)!
    res_pf = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "preflight",
            "--site-repo", site_repo, "--head-commit", pr_head,
            "--base-trust-root", str(base_tr_p), "--head-trust-root", str(base_tr_p),
            "--base-site-lock", str(lock_p), "--head-site-lock", str(lock_p),
            "--base-plugins-toml", str(plugins_p), "--head-plugins-toml", str(plugins_p),
            "--base-site-root", str(site_dir), "--head-site-root", str(site_dir),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--pin-repo", f"dataonly={dataonly_mirror}",
            "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_pf.returncode == 0, res_pf.stderr

    # 1b. H1/H2 CLI preflight writer -> pre-compile attempt binder -> verifier roundtrip!
    pf_auth_p = tmp_path / "pf-1.json"
    pf_bound_p = tmp_path / "pf-1.bound.json"
    res_wpa = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "write-preflight-auth",
            "--output", str(pf_auth_p), "--preflight-run-id", "gha-100-1", "--pr-number", "133",
            "--base-commit", pr_base, "--head-commit", pr_head, "--head-tree", pr_tree,
            "--tendcf-rev", t_rev, "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_wpa.returncode == 0, res_wpa.stderr
    dispatch_nonce = json.loads(res_wpa.stdout)["dispatch_nonce"]
    res_bpd = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "bind-preflight-dispatch",
            "--auth-record", str(pf_auth_p), "--bound-record", str(pf_bound_p),
            "--expected-preflight-run-id", "gha-100-1", "--authorized-job-a-run-id", "gha-ja-h3-1",
            "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_bpd.returncode == 0, res_bpd.stderr
    res_vpa = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "verify-preflight-auth",
            "--auth-record", str(pf_auth_p), "--bound-record", str(pf_bound_p),
            "--stage", "job-b-prime", "--expected-preflight-run-id", "gha-100-1",
            "--preflight-workflow-name", "tendcf Protected Release Pipeline",
            "--preflight-event", "pull_request_target", "--preflight-status", "completed",
            "--preflight-conclusion", "success", "--pr-state", "open",
            "--pr-head-sha", pr_head, "--pr-base-sha", pr_base,
            "--job-a-run-id", "gha-ja-h3-1", "--job-a-event", "workflow_dispatch",
            "--job-a-triggering-actor", "github-actions[bot]",
            "--job-a-created-at", tuf.format_utc_timestamp(now + datetime.timedelta(seconds=5)),
            "--job-a-conclusion", "success",
            "--expected-head-commit", pr_head, "--expected-base-commit", pr_base,
            "--expected-tendcf-rev", t_rev, "--expected-dispatch-nonce", dispatch_nonce,
            "--now", tuf.format_utc_timestamp(now + datetime.timedelta(seconds=10)), "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_vpa.returncode == 0, res_vpa.stderr

    # 2. H8: Materialize pinned foreign inputs into verified offline input-cache, compile fleet, verify foreign services appear in goal!
    input_cache = tmp_path / "input-cache"
    input_cache.mkdir(mode=0o700)
    os.chmod(input_cache, 0o700)
    for mirror_p, rev_h, tree_h in ((acme_mirror, a_rev, a_tree), (dataonly_mirror, d_rev, d_tree)):
        res_m = subprocess.run(
            [
                sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "materialize-tree",
                "--repo", str(mirror_p), "--commit", rev_h, "--expected-tree", tree_h,
                "--output-dir", str(input_cache / tree_h), "--json",
            ],
            capture_output=True, text=True, check=False,
        )
        assert res_m.returncode == 0, res_m.stderr

    ja_out = tmp_path / "ja-out"
    assert cli_main([
        "release", "compile-fleet", "--site", str(site_dir), "--fleet", str(fleet_p),
        "--site-lock", str(lock_p), "--input-cache", str(input_cache),
        "--output-dir", str(ja_out), "--site-repo", site_repo,
        "--head-commit", pr_head, "--head-tree", pr_tree, "--job-a-run-id", "gha-ja-h3-1", "--json",
    ]) == 0
    compiled_goal = json.loads((ja_out / "targets" / "mac.goal.json").read_text(encoding="utf-8"))
    compiled_svcs = set(compiled_goal["domains"]["supervision"]["entries"]["service"].keys())
    assert "com.tendcf.example.acme-svc" in compiled_svcs
    assert "com.tendcf.example.data-svc" in compiled_svcs

    # 3. H3: Split keyless `run-foreign-reviewers` (scrubbed env, asserts secret absent) -> isolated `sign-recipe-verdicts`!
    reviewer_py = tmp_path / "ai_reviewer.py"
    reviewer_py.write_text(
        "import argparse, json, os\n"
        "assert 'TENDCF_ATTESTATION_KEY_PEM' not in os.environ, 'secret leaked to keyless reviewer!'\n"
        "p = argparse.ArgumentParser()\n"
        "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
        "    p.add_argument(a, required=True)\n"
        "args = p.parse_args()\n"
        "assert args.static_scan_status == 'pass'\n"
        "with open(args.output, 'w', encoding='utf-8') as fh:\n"
        "    json.dump({'frontend': 'nix', 'ai_status': 'accept', 'reviewer': 'frontier-live', 'summary': 'Accepted clean Nix.'}, fh)\n",
        encoding="utf-8",
    )
    jbp_out = tmp_path / "jbp-out"
    raw_rv_path = jbp_out / "raw-recipe-reviews.json"
    rv_path = jbp_out / "recipe-verdicts.json"
    scrub_env = {**os.environ, "TENDCF_ATTESTATION_KEY_PEM": "MUST-BE-SCRUBBED"}
    res_raw = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "run-foreign-reviewers",
            "--site-lock", str(lock_p), "--site-root", str(site_dir),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--pin-repo", f"dataonly={dataonly_mirror}",
            "--job-b-prime-run-id", "gha-bp-h3-1",
            "--gate-tools-tendcf-rev", t_rev,
            "--ai-review-cmd", f"{sys.executable} -I -S {reviewer_py}",
            "--output", str(raw_rv_path), "--now", now_str, "--json",
        ],
        capture_output=True, text=True, env=scrub_env, check=False,
    )
    assert res_raw.returncode == 0, res_raw.stderr
    # Only executable `acme` is reviewed; pure data-only `dataonly` is skipped!
    assert json.loads(res_raw.stdout)["reviews"] == 1

    # H6: Compiler `eval-nix --site --input-name` binds exact (input_name, locked_tree, entrypoint) with a POPULATED valid verdict store!
    from tendcf.import_verdict import scan_recipe_tree_dir

    ep_site = tmp_path / "ep-contract-site"
    ep_site.mkdir()
    shutil.copy2(lock_p, ep_site / "site.lock")
    shutil.copy2(base_tr_p, ep_site / "site-trust-root.json")
    (ep_site / "recipe-entrypoints.json").write_text(json.dumps({"acme": "custom.expr"}), encoding="utf-8")
    ep_recipe_dir = tmp_path / "ep-recipe"
    ep_recipe_dir.mkdir()
    (ep_recipe_dir / "other.expr").write_text("{ ok = 1; }\n", encoding="utf-8")
    (ep_recipe_dir / "custom.expr").write_text("{ ok = 1; }\n", encoding="utf-8")
    (ep_recipe_dir / "recipe.nix").write_text("{ ok = 1; }\n", encoding="utf-8")
    ep_tree = scan_recipe_tree_dir(ep_recipe_dir, entry_relpath="custom.expr").tree
    # Populate a VALID passing verdict for ep_tree so refusal proves our binding check (not empty verdicts)!
    verdicts_populated = tmp_path / "populated-verdicts.json"
    verdicts_populated.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "verdicts": {
                    ep_tree: {
                        "tree": ep_tree,
                        "frontend": "nix",
                        "input_name": "acme",
                        "namespace": "acme",
                        "recorded_at": now_str,
                        "static_scan": {"findings": [], "scanner_version": 1, "status": "pass"},
                        "ai_review": {
                            "human_ack": False,
                            "reviewer": "frontier-test",
                            "status": "accept",
                            "summary": "Accepted",
                            "without_ai_mode": None,
                        },
                    }
                },
            }
        )
    )
    capsys.readouterr()
    # 1. Wrong entrypoint for named input -> REFUSED with exact entrypoint mismatch error!
    assert cli_main([
        "eval-nix", str(ep_recipe_dir / "other.expr"),
        "--recipe-dir", str(ep_recipe_dir),
        "--site", str(ep_site), "--input-name", "acme",
        "--verdicts", str(verdicts_populated), "--require-verdict",
    ]) == 1
    assert "does not match committed recipe-entrypoints.json" in capsys.readouterr().err
    # 2. Unknown --input-name (even on a .nix file!) -> REFUSED with exact unknown foreign input error!
    assert cli_main([
        "eval-nix", str(ep_recipe_dir / "recipe.nix"),
        "--recipe-dir", str(ep_recipe_dir),
        "--site", str(ep_site), "--input-name", "ghost",
        "--verdicts", str(verdicts_populated), "--require-verdict",
    ]) == 1
    assert "unknown foreign input 'ghost'" in capsys.readouterr().err
    # 3. Valid mapped entrypoint + valid populated verdict store, but recipe tree != site.lock['acme']['tree'] -> REFUSED!
    assert cli_main([
        "eval-nix", str(ep_recipe_dir / "custom.expr"),
        "--recipe-dir", str(ep_recipe_dir),
        "--site", str(ep_site), "--input-name", "acme",
        "--verdicts", str(verdicts_populated), "--require-verdict",
    ]) == 1
    assert "does not match locked tree" in capsys.readouterr().err

    res_sign = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "sign-recipe-verdicts",
            "--site-lock", str(lock_p), "--site-root", str(site_dir),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--pin-repo", f"dataonly={dataonly_mirror}",
            "--raw-reviews", str(raw_rv_path),
            "--job-b-prime-run-id", "gha-bp-h3-1",
            "--expected-gate-tools-tendcf-rev", t_rev,
            "--attestation-key-pem", str(att_p),
            "--output", str(rv_path), "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_sign.returncode == 0, res_sign.stderr
    assert json.loads(res_sign.stdout)["attestations"] == 1
    assert rv_path.is_file()

    # 4. Job B' consumes run-scoped recipe-verdicts.json & emits approval + preview (accepting data-only input without AI review!).
    res_bp = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "job-b-prime",
            "--site-repo", site_repo, "--base-commit", pr_base, "--head-commit", pr_head, "--head-tree", pr_tree,
            "--job-b-prime-run-id", "gha-bp-h3-1", "--expected-job-a-run-id", "gha-ja-h3-1",
            "--gate-tools-tendcf-rev", t_rev, "--expected-gate-tools-tree", t_tree,
            "--base-trust-root", str(base_tr_p), "--tuf-root", str(tuf_root_p), "--site-lock", str(lock_p),
            "--manifest", str(ja_out / "job-a-manifest.json"), "--artifacts-dir", str(ja_out),
            "--output-dir", str(jbp_out), "--attestation-key-pem", str(att_p),
            "--first-release-bootstrap", str(bootstrap_p), "--expected-bootstrap-run-id", "gha-bp-h3-1",
            "--plugins-toml", str(plugins_p), "--site-root", str(site_dir),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--pin-repo", f"dataonly={dataonly_mirror}",
            "--recipe-verdicts", str(rv_path), "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_bp.returncode == 0, res_bp.stderr
    prev_sha = json.loads(res_bp.stdout)["preview_sha256"]

    # 5. Immutable per-run approval dir + signed human preview approval -> Job B signs TUF release!
    imm_dir = tmp_path / "release-store" / "approvals" / f"{pr_head}-{pr_tree}" / "gha-bp-h3-1"
    imm_dir.mkdir(parents=True)
    for fname in ("job-b-prime-approval.json", "preview.json", "recipe-verdicts.json"):
        shutil.copy2(jbp_out / fname, imm_dir / fname)
    hr_p = tmp_path / "hr.json"
    hr_p.write_bytes(
        _sign_jcs_with_pem(
            {
                "schema_version": 1,
                "attestation_kind": "human-preview-approval",
                "site_repo": site_repo,
                "head_commit": pr_head,
                "head_tree": pr_tree,
                "job_a_run_id": "gha-ja-h3-1",
                "job_b_prime_run_id": "gha-bp-h3-1",
                "preview_sha256": prev_sha,
                "approved_at": tuf.format_utc_timestamp(now - datetime.timedelta(minutes=1)),
                "expires_at": tuf.format_utc_timestamp(now + datetime.timedelta(hours=12)),
            },
            cer_p,
            tuf,
            openssl_bin,
        )
    )
    rel_dir = tmp_path / "signed-rel"
    res_b = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "job-b",
            "--site-repo", site_repo, "--expected-base-commit", pr_base,
            "--approved-head-commit", pr_head, "--merge-commit", pr_merge, "--merged-tree", pr_tree,
            "--expected-job-a-run-id", "gha-ja-h3-1", "--expected-job-b-prime-run-id", "gha-bp-h3-1",
            "--human-review", str(hr_p),
            "--gate-tools-tendcf-rev", t_rev, "--expected-gate-tools-tree", t_tree,
            "--base-trust-root", str(base_tr_p), "--tuf-root", str(tuf_root_p), "--site-lock", str(lock_p),
            "--manifest", str(ja_out / "job-a-manifest.json"), "--artifacts-dir", str(ja_out),
            "--approval", str(imm_dir / "job-b-prime-approval.json"),
            "--recipe-verdicts", str(imm_dir / "recipe-verdicts.json"),
            "--output-release-dir", str(rel_dir),
            "--targets-key-pem", str(tgt_p), "--snapshot-key-pem", str(snap_p), "--timestamp-key-pem", str(ts_p),
            "--first-release-bootstrap", str(bootstrap_p), "--expected-bootstrap-run-id", "gha-bp-h3-1",
            "--plugins-toml", str(plugins_p), "--site-root", str(site_dir),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--pin-repo", f"dataonly={dataonly_mirror}",
            "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res_b.returncode == 0, res_b.stderr
    assert json.loads(res_b.stdout)["release_version"] == 1


def test_r9_h1_h2_strict_eval_nix_with_signer_produced_v2_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Round 8 H1+H2 end-to-end proof: signer-produced schema v2 AI attestation passes compiler
    verifier, JSON schema, AND strict `eval-nix --strict-release --base-trust-root ... --site-lock ...
    --recipe-entrypoints ... --input-name ... --ai-attestation ...` without `--site` conflict!"""
    from tendcf import cli as tendcf_cli
    from tendcf.attestation import AttestationError, verify_ai_review_attestation_bytes
    from tendcf.import_verdict import scan_recipe_tree_dir

    tuf = _load_tool("_r9_tuf", REPO / "tools" / "tuf_release.py")
    openssl_bin = tuf._find_openssl_ed25519()

    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    att_p, att_k = _gen_ed25519_pem(openssl_bin, keys_dir / "att.pem", tuf)
    _, cer_k = _gen_ed25519_pem(openssl_bin, keys_dir / "cer.pem", tuf)

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    now_str = tuf.format_utc_timestamp(now)

    tendcf_mirror = tmp_path / "tendcf"
    tendcf_mirror.mkdir()
    _git(tendcf_mirror, "init", "-b", "master")
    _git(tendcf_mirror, "remote", "add", "origin", TENDCF_URL + ".git")
    (tendcf_mirror / "README.md").write_text("# tendcf\n", encoding="utf-8")
    _git(tendcf_mirror, "add", ".")
    _git(tendcf_mirror, "commit", "-m", "init")
    t_rev = _git(tendcf_mirror, "rev-parse", "HEAD")
    t_tree = _git(tendcf_mirror, "rev-parse", "HEAD^{tree}")

    acme_mirror = tmp_path / "acme"
    acme_mirror.mkdir()
    _git(acme_mirror, "init", "-b", "main")
    _git(acme_mirror, "remote", "add", "origin", "https://github.com/acme/recipes")
    (acme_mirror / "custom.expr").write_text("{ ok = 1; }\n", encoding="utf-8")
    (acme_mirror / "other.expr").write_text("{ ok = 2; }\n", encoding="utf-8")
    _git(acme_mirror, "add", ".")
    _git(acme_mirror, "commit", "-m", "custom expr")
    a_rev = _git(acme_mirror, "rev-parse", "HEAD")
    a_tree = _git(acme_mirror, "rev-parse", "HEAD^{tree}")

    # Materialize clean working tree without `.git` for `eval-nix --recipe-dir`
    acme_work = tmp_path / "acme-work"
    acme_work.mkdir()
    shutil.copy2(acme_mirror / "custom.expr", acme_work / "custom.expr")
    shutil.copy2(acme_mirror / "other.expr", acme_work / "other.expr")
    assert scan_recipe_tree_dir(acme_work, entry_relpath="custom.expr").tree == a_tree

    base_tr_p = tmp_path / "base-site-trust-root.json"
    base_tr_doc = {
        "schema_version": 1,
        "tendcf": {"url": TENDCF_URL, "branches": ["master"]},
        "external_import": {"without_ai": "require-human-ack"},
        "ceremony_keys": [cer_k],
        "attestation_keys": [att_k],
    }
    base_tr_p.write_bytes(rfc8785.dumps(base_tr_doc))

    lock_p = tmp_path / "candidate-site.lock"
    lock_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "inputs": {
                    "tendcf": {"type": "git", "url": TENDCF_URL, "ref": "master", "rev": t_rev, "tree": t_tree},
                    "acme": {
                        "type": "git",
                        "url": "https://github.com/acme/recipes",
                        "ref": "main",
                        "rev": a_rev,
                        "tree": a_tree,
                    },
                },
            }
        )
    )
    ep_p = tmp_path / "candidate-recipe-entrypoints.json"
    ep_p.write_bytes(rfc8785.dumps({"acme": "custom.expr"}))

    # 1. Produce REAL signed attestation via release_pipeline.py run-foreign-reviewers -> sign-recipe-verdicts!
    rev_py = tmp_path / "rev.py"
    rev_py.write_text(
        "import argparse, json\n"
        "p = argparse.ArgumentParser()\n"
        "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
        "    p.add_argument(a, required=True)\n"
        "p.add_argument('--entry-relpath', default=None)\n"
        "args = p.parse_args()\n"
        "with open(args.output, 'w', encoding='utf-8') as fh:\n"
        "    json.dump({'frontend': 'nix', 'ai_status': 'accept', 'reviewer': 'codex/gpt-6.3-astra', 'summary': 'clean'}, fh)\n",
        encoding="utf-8",
    )
    raw_rv_p = tmp_path / "raw-reviews.json"
    signed_rv_p = tmp_path / "recipe-verdicts.json"
    r_run = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "run-foreign-reviewers",
            "--site-lock", str(lock_p),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--recipe-entrypoint", "acme=custom.expr",
            "--job-b-prime-run-id", "gha-bp-r9-1",
            "--gate-tools-tendcf-rev", t_rev,
            "--ai-review-cmd", f"{sys.executable} -I -S {rev_py}",
            "--output", str(raw_rv_p),
            "--now", now_str,
            "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert r_run.returncode == 0, r_run.stderr
    r_sign = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "sign-recipe-verdicts",
            "--site-lock", str(lock_p),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--recipe-entrypoint", "acme=custom.expr",
            "--raw-reviews", str(raw_rv_p),
            "--job-b-prime-run-id", "gha-bp-r9-1",
            "--expected-gate-tools-tendcf-rev", t_rev,
            "--attestation-key-pem", str(att_p),
            "--output", str(signed_rv_p),
            "--now", now_str,
            "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert r_sign.returncode == 0, r_sign.stderr
    signed_list = json.loads(signed_rv_p.read_text(encoding="utf-8"))
    assert len(signed_list) == 1
    att_obj = signed_list[0]
    assert att_obj["schema_version"] == 2
    assert att_obj["entry_relpath"] == "custom.expr"
    att_bytes = rfc8785.dumps(att_obj)
    att_file = tmp_path / "single-att.json"
    att_file.write_bytes(att_bytes)

    # 2. Validate against `schema/ai-review-attestation.schema.json` AND `compiler/tendcf/attestation.py`!
    from tendcf.sitemodel import Schemas
    from tendcf.trust_root import load_site_trust_root

    schemas = Schemas(REPO / "schema")
    trust_root = load_site_trust_root(base_tr_p, schemas=schemas)
    verified = verify_ai_review_attestation_bytes(
        att_bytes,
        trust_root=trust_root,
        expected_tree=a_tree,
        expected_run_id="gha-bp-r9-1",
        expected_entry_relpath="custom.expr",
        enforce_entry_relpath=True,
        schemas=schemas,
        now=now,
    )
    assert verified.schema_version == 2
    assert verified.entry_relpath == "custom.expr"

    with pytest.raises(AttestationError, match="entry_relpath"):
        verify_ai_review_attestation_bytes(
            att_bytes,
            trust_root=trust_root,
            expected_tree=a_tree,
            expected_run_id="gha-bp-r9-1",
            expected_entry_relpath="other.expr",
            enforce_entry_relpath=True,
            schemas=schemas,
            now=now,
        )

    # 3. H1: FULL SUCCESSFUL strict `eval-nix` combining `--strict-release`, `--base-trust-root`,
    # `--site-lock`, `--recipe-entrypoints`, `--input-name`, `--verdicts`, AND signer-produced v2 `--ai-attestation`!
    verdicts_p = tmp_path / "import-verdicts.json"
    verdicts_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "verdicts": {
                    a_tree: {
                        "tree": a_tree,
                        "frontend": "nix",
                        "input_name": "acme",
                        "namespace": "acme",
                        "recorded_at": now_str,
                        "static_scan": {"findings": [], "scanner_version": 1, "status": "pass"},
                        "ai_review": {
                            "human_ack": False,
                            "reviewer": "r9-live",
                            "status": "accept",
                            "summary": "clean",
                            "without_ai_mode": None,
                        },
                    }
                },
            }
        )
    )

    class _StubNixPlugin:
        def eval_nix_file(self, path: Path, *, recipe_dir: Path | None = None) -> dict[str, object]:
            assert recipe_dir is not None and path.is_relative_to(recipe_dir)
            return {"evaluated": path.name}

    monkeypatch.setattr(tendcf_cli, "load_plugin", lambda *a, **kw: _StubNixPlugin())
    capsys.readouterr()
    rc_ok = cli_main(
        [
            "eval-nix",
            str(acme_work / "custom.expr"),
            "--recipe-dir", str(acme_work),
            "--strict-release",
            "--verdicts", str(verdicts_p),
            "--base-trust-root", str(base_tr_p),
            "--site-lock", str(lock_p),
            "--recipe-entrypoints", str(ep_p),
            "--input-name", "acme",
            "--ai-attestation", str(att_file),
            "--expected-run-id", "gha-bp-r9-1",
            "--allowed-reviewer-family", "openai",
        ]
    )
    out_ok = capsys.readouterr()
    assert rc_ok == 0, out_ok.err
    assert json.loads(out_ok.out) == {"evaluated": "custom.expr"}

    # Wrong entrypoint under strict release is REFUSED BEFORE eval!
    rc_bad_ep = cli_main(
        [
            "eval-nix",
            str(acme_work / "other.expr"),
            "--recipe-dir", str(acme_work),
            "--strict-release",
            "--verdicts", str(verdicts_p),
            "--base-trust-root", str(base_tr_p),
            "--site-lock", str(lock_p),
            "--recipe-entrypoints", str(ep_p),
            "--input-name", "acme",
            "--ai-attestation", str(att_file),
            "--expected-run-id", "gha-bp-r9-1",
            "--allowed-reviewer-family", "openai",
        ]
    )
    assert rc_bad_ep == 1
    assert "does not match committed recipe-entrypoints.json" in capsys.readouterr().err


def test_r10_h1_h2_h3_m3_strict_eval_recipe_verify_and_v2_null_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Round 9 H1, H2, H3, M3 end-to-end regressions:
    - H3: Signer-produced default v2 attestation (`entry_relpath: null`) passes Draft 2020-12 schema
          AND schema-backed compiler verifier; `./module.nix`, `a//module.nix`, `a/` rejected by BOTH.
    - H1: Strict `eval-nix` refuses missing `--site-lock` even for unnamed default `.nix`, AND auto-loads
          sibling `recipe-entrypoints.json` beside `--site-lock`.
    - H2: Both `recipe verify --entry custom.nix` AND unnamed strict `eval-nix custom.nix` enforce
          signed entrypoint matching for BOTH v1 (refused for custom entry) and v2 (mismatched entry refused).
    - M3: Ordinary `eval-nix` refuses `--site-lock`/`--recipe-entrypoints`/`--input-name` without `--verdicts`,
          and non-strict `eval-nix --verdicts --site-lock` enforces lock membership."""
    from tendcf import cli as tendcf_cli
    from tendcf.attestation import AttestationError, verify_ai_review_attestation_bytes
    from tendcf.import_verdict import scan_recipe_tree_dir
    from tendcf.sitemodel import Schemas
    from tendcf.trust_root import load_site_trust_root

    tuf = _load_tool("_r10_tuf", REPO / "tools" / "tuf_release.py")
    openssl_bin = tuf._find_openssl_ed25519()
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    att_p, att_k = _gen_ed25519_pem(openssl_bin, keys_dir / "att.pem", tuf)
    _, cer_k = _gen_ed25519_pem(openssl_bin, keys_dir / "cer.pem", tuf)

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    now_str = tuf.format_utc_timestamp(now)

    tendcf_mirror = tmp_path / "tendcf"
    tendcf_mirror.mkdir()
    _git(tendcf_mirror, "init", "-b", "master")
    _git(tendcf_mirror, "remote", "add", "origin", TENDCF_URL + ".git")
    (tendcf_mirror / "README.md").write_text("# tendcf\n", encoding="utf-8")
    _git(tendcf_mirror, "add", ".")
    _git(tendcf_mirror, "commit", "-m", "init")
    t_rev = _git(tendcf_mirror, "rev-parse", "HEAD")
    t_tree = _git(tendcf_mirror, "rev-parse", "HEAD^{tree}")

    # Recipe tree with BOTH `recipe.nix` and `custom.nix`
    acme_mirror = tmp_path / "acme"
    acme_mirror.mkdir()
    _git(acme_mirror, "init", "-b", "main")
    _git(acme_mirror, "remote", "add", "origin", "https://github.com/acme/recipes")
    (acme_mirror / "recipe.nix").write_text("{ ok = 1; }\n", encoding="utf-8")
    (acme_mirror / "custom.nix").write_text("{ ok = 2; }\n", encoding="utf-8")
    _git(acme_mirror, "add", ".")
    _git(acme_mirror, "commit", "-m", "dual nix")
    a_rev = _git(acme_mirror, "rev-parse", "HEAD")
    a_tree = _git(acme_mirror, "rev-parse", "HEAD^{tree}")

    acme_work = tmp_path / "acme-work"
    acme_work.mkdir()
    shutil.copy2(acme_mirror / "recipe.nix", acme_work / "recipe.nix")
    shutil.copy2(acme_mirror / "custom.nix", acme_work / "custom.nix")
    assert scan_recipe_tree_dir(acme_work).tree == a_tree

    base_tr_p = tmp_path / "base-tr.json"
    base_tr_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "tendcf": {"url": TENDCF_URL, "branches": ["master"]},
                "external_import": {"without_ai": "require-human-ack"},
                "ceremony_keys": [cer_k],
                "attestation_keys": [att_k],
            }
        )
    )
    schemas = Schemas(REPO / "schema")
    trust_root = load_site_trust_root(base_tr_p, schemas=schemas)

    cand_dir = tmp_path / "candidate-site"
    cand_dir.mkdir()
    lock_p = cand_dir / "site.lock"
    lock_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "inputs": {
                    "tendcf": {"type": "git", "url": TENDCF_URL, "ref": "master", "rev": t_rev, "tree": t_tree},
                    "acme": {
                        "type": "git",
                        "url": "https://github.com/acme/recipes",
                        "ref": "main",
                        "rev": a_rev,
                        "tree": a_tree,
                    },
                },
            }
        )
    )
    unpinned_lock_p = tmp_path / "other-site.lock"
    unpinned_lock_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "inputs": {
                    "tendcf": {"type": "git", "url": TENDCF_URL, "ref": "master", "rev": t_rev, "tree": t_tree},
                    "acme": {
                        "type": "git",
                        "url": "https://github.com/acme/recipes",
                        "ref": "main",
                        "rev": a_rev,
                        "tree": "f" * 40,
                    },
                },
            }
        )
    )

    rev_py = tmp_path / "rev.py"
    rev_py.write_text(
        "import argparse, json\n"
        "p = argparse.ArgumentParser()\n"
        "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
        "    p.add_argument(a, required=True)\n"
        "p.add_argument('--entry-relpath', default=None)\n"
        "args = p.parse_args()\n"
        "with open(args.output, 'w', encoding='utf-8') as fh:\n"
        "    json.dump({'frontend': 'nix', 'ai_status': 'accept', 'reviewer': 'r10-live', 'summary': 'ok'}, fh)\n",
        encoding="utf-8",
    )

    # H3: Signer-produced DEFAULT-entrypoint v2 attestation (`entry_relpath: null`) validates against schema AND compiler!
    raw_null = tmp_path / "raw-null.json"
    signed_null = tmp_path / "signed-null.json"
    r1 = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "run-foreign-reviewers",
            "--site-lock", str(lock_p),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--job-b-prime-run-id", "gha-bp-r10-1",
            "--gate-tools-tendcf-rev", t_rev,
            "--ai-review-cmd", f"{sys.executable} -I -S {rev_py}",
            "--output", str(raw_null), "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert r1.returncode == 0, r1.stderr
    r2 = subprocess.run(
        [
            sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "sign-recipe-verdicts",
            "--site-lock", str(lock_p),
            "--pin-repo", f"tendcf={tendcf_mirror}",
            "--pin-repo", f"acme={acme_mirror}",
            "--raw-reviews", str(raw_null),
            "--job-b-prime-run-id", "gha-bp-r10-1",
            "--expected-gate-tools-tendcf-rev", t_rev,
            "--attestation-key-pem", str(att_p),
            "--output", str(signed_null), "--now", now_str, "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert r2.returncode == 0, r2.stderr
    v2_null_obj = json.loads(signed_null.read_text(encoding="utf-8"))[0]
    assert v2_null_obj["schema_version"] == 2
    assert v2_null_obj["entry_relpath"] is None
    v2_null_bytes = rfc8785.dumps(v2_null_obj)
    v2_null_p = tmp_path / "att-v2-null.json"
    v2_null_p.write_bytes(v2_null_bytes)

    ver_null = verify_ai_review_attestation_bytes(
        v2_null_bytes,
        trust_root=trust_root,
        expected_tree=a_tree,
        expected_run_id="gha-bp-r10-1",
        expected_entry_relpath=None,
        enforce_entry_relpath=True,
        schemas=schemas,
        now=now,
    )
    assert ver_null.schema_version == 2 and ver_null.entry_relpath is None

    # H3: Non-normalized relative paths (`./module.nix`, `a//module.nix`, `a/`) rejected by Draft 2020-12 schema!
    for bad_ep in ("./module.nix", "a//module.nix", "a/", ".", "a/."):
        bad_doc = _sign_jcs_with_pem(
            {
                "schema_version": 2,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": a_tree,
                "entry_relpath": bad_ep,
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "r10-live",
                "summary": "bad path",
                "run_id": "gha-bp-r10-1",
                "reviewed_at": now_str,
            },
            att_p,
            tuf,
            openssl_bin,
        )
        with pytest.raises(AttestationError):
            verify_ai_review_attestation_bytes(
                bad_doc,
                trust_root=trust_root,
                expected_tree=a_tree,
                expected_run_id="gha-bp-r10-1",
                schemas=schemas,
                now=now,
            )

    # Also craft signed v1 (no entry_relpath), v2 for `custom.nix`, and v2 for `recipe.nix`!
    v1_att_p = tmp_path / "att-v1.json"
    v1_att_p.write_bytes(
        _sign_jcs_with_pem(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": a_tree,
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "codex/gpt-6.3-astra",
                "summary": "legacy v1",
                "run_id": "gha-bp-r10-1",
                "reviewed_at": now_str,
            },
            att_p,
            tuf,
            openssl_bin,
        )
    )
    v2_custom_p = tmp_path / "att-v2-custom.json"
    v2_custom_p.write_bytes(
        _sign_jcs_with_pem(
            {
                "schema_version": 2,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": a_tree,
                "entry_relpath": "custom.nix",
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "codex/gpt-6.3-astra",
                "summary": "custom nix",
                "run_id": "gha-bp-r10-1",
                "reviewed_at": now_str,
            },
            att_p,
            tuf,
            openssl_bin,
        )
    )
    v2_other_p = tmp_path / "att-v2-other.json"
    v2_other_p.write_bytes(
        _sign_jcs_with_pem(
            {
                "schema_version": 2,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": a_tree,
                "entry_relpath": "recipe.nix",
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "codex/gpt-6.3-astra",
                "summary": "recipe nix",
                "run_id": "gha-bp-r10-1",
                "reviewed_at": now_str,
            },
            att_p,
            tuf,
            openssl_bin,
        )
    )

    verdicts_p = tmp_path / "verdicts.json"
    verdicts_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "verdicts": {
                    a_tree: {
                        "tree": a_tree,
                        "frontend": "nix",
                        "input_name": "acme",
                        "namespace": "acme",
                        "recorded_at": now_str,
                        "static_scan": {"findings": [], "scanner_version": 1, "status": "pass"},
                        "ai_review": {
                            "human_ack": False,
                            "reviewer": "r10-live",
                            "status": "accept",
                            "summary": "ok",
                            "without_ai_mode": None,
                        },
                    }
                },
            }
        )
    )

    class _StubNix:
        def eval_nix_file(self, path: Path, *, recipe_dir: Path | None = None) -> dict[str, object]:
            return {"evaluated": path.name}

    monkeypatch.setattr(tendcf_cli, "load_plugin", lambda *a, **kw: _StubNix())

    # M3: Explicit `--site-lock` / `--recipe-entrypoints` / `--input-name` WITHOUT `--verdicts` MUST REFUSE!
    for bad_flag in (["--site-lock", str(lock_p)], ["--input-name", "acme"]):
        capsys.readouterr()
        assert cli_main(["eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work), *bad_flag]) == 1
        assert "require --verdicts FILE" in capsys.readouterr().err
    # M3: Non-strict `eval-nix --verdicts --site-lock <unpinned>` enforces lock membership!
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
                "--verdicts", str(verdicts_p), "--default-trust-root", "--site-lock", str(unpinned_lock_p),
            ]
        )
        == 1
    )
    assert "not pinned by any foreign input in site.lock" in capsys.readouterr().err

    # H1: Unnamed strict `eval-nix` on default `recipe.nix` WITHOUT `--site-lock` MUST REFUSE!
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--ai-attestation", str(v2_null_p), "--expected-run-id", "gha-bp-r10-1",
            ]
        )
        == 1
    )
    assert "requires --site-lock FILE" in capsys.readouterr().err

    # H2 (`recipe verify`): custom `--entry custom.nix` refuses v1 AND mismatched v2, accepts matching v2!
    capsys.readouterr()
    assert (
        cli_main(
            [
                "recipe", "verify", str(acme_work), "--entry", "custom.nix",
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--ai-attestation", str(v1_att_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "schema_version 1 AI attestation cannot bind" in capsys.readouterr().err
    capsys.readouterr()
    assert (
        cli_main(
            [
                "recipe", "verify", str(acme_work), "--entry", "custom.nix",
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--ai-attestation", str(v2_other_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "entry_relpath" in capsys.readouterr().err
    capsys.readouterr()
    assert (
        cli_main(
            [
                "recipe", "verify", str(acme_work), "--entry", "custom.nix",
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--ai-attestation", str(v2_custom_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 0
    )

    # H1 + H2 (unnamed strict `eval-nix`): sibling `recipe-entrypoints.json` beside `--site-lock` is auto-loaded!
    (cand_dir / "recipe-entrypoints.json").write_bytes(rfc8785.dumps({"acme": "custom.nix"}))
    # Omitting `--recipe-entrypoints` STILL auto-loads sibling `recipe-entrypoints.json` and rejects `recipe.nix`!
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(lock_p), "--ai-attestation", str(v2_null_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "does not match committed recipe-entrypoints.json" in capsys.readouterr().err
    # Unnamed strict `eval-nix custom.nix` REFUSES v1 AND refuses v2 signed for `recipe.nix`...
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "custom.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(lock_p), "--ai-attestation", str(v1_att_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "schema_version 1 AI attestation cannot bind" in capsys.readouterr().err
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "custom.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(lock_p), "--ai-attestation", str(v2_other_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "entry_relpath" in capsys.readouterr().err
    # ...and ACCEPTS v2 signed for `custom.nix`!
    capsys.readouterr()
    rc_unnamed_ok = cli_main(
        [
            "eval-nix", str(acme_work / "custom.nix"), "--recipe-dir", str(acme_work),
            "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
            "--site-lock", str(lock_p), "--ai-attestation", str(v2_custom_p), "--expected-run-id", "gha-bp-r10-1",
            "--allowed-reviewer-family", "openai",
        ]
    )
    out_unnamed = capsys.readouterr()
    assert rc_unnamed_ok == 0, out_unnamed.err
    assert json.loads(out_unnamed.out) == {"evaluated": "custom.nix"}

    # R10 H1: Malformed site.lock (valid foreign tree, missing required tendcf/rev/url/ref fields) REFUSED by canonical load_site_lock!
    malformed_lock_p = tmp_path / "malformed-site.lock"
    malformed_lock_p.write_bytes(
        rfc8785.dumps({"schema_version": 1, "inputs": {"acme": {"tree": a_tree}}})
    )
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(malformed_lock_p), "--ai-attestation", str(v2_null_p),
                "--expected-run-id", "gha-bp-r10-1",
            ]
        )
        == 1
    )
    err_mal = capsys.readouterr().err
    assert "REFUSED:" in err_mal

    # R10 H2 + R11 M3: Patch REAL parent-side transport `tendcf.ai_reviewer._post_https_ai_request`
    # (`raising=True`), proving ZERO calls for an unpinned tree AND 1 call for a pinned control!
    http_calls = {"n": 0}

    def _mock_https_post(*a: object, **kw: object) -> bytes:
        http_calls["n"] += 1
        return json.dumps(
            {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {"verdict": "accept", "tree": a_tree, "summary": "clean live review"}
                            )
                        }
                    }
                ]
            }
        ).encode("utf-8")

    monkeypatch.setattr("tendcf.ai_reviewer._post_https_ai_request", _mock_https_post, raising=True)
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(unpinned_lock_p),
                "--ai-endpoint", "https://reviewer.example/v1/chat/completions",
                "--ai-model", "gpt-6.3-astra",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "not pinned by any foreign input in site.lock" in capsys.readouterr().err
    assert http_calls["n"] == 0

    # Pinned control: transport mock IS invoked exactly once and strict eval-nix succeeds!
    capsys.readouterr()
    rc_https_ok = cli_main(
        [
            "eval-nix", str(acme_work / "custom.nix"), "--recipe-dir", str(acme_work),
            "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
            "--site-lock", str(lock_p),
            "--ai-endpoint", "https://reviewer.example/v1/chat/completions",
            "--ai-model", "gpt-6.3-astra",
            "--allowed-reviewer-family", "openai",
        ]
    )
    out_https = capsys.readouterr()
    assert rc_https_ok == 0, out_https.err
    assert json.loads(out_https.out) == {"evaluated": "custom.nix"}
    assert http_calls["n"] == 1

    # R11 M2: Oversized >256 KiB `recipe-entrypoints.json` rejected by descriptor-based bounded reader!
    huge_ep_p = tmp_path / "huge-entrypoints.json"
    huge_ep_p.write_bytes(b"{" + b" " * (260 * 1024) + b"}")
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "custom.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(lock_p), "--recipe-entrypoints", str(huge_ep_p),
                "--ai-attestation", str(v2_custom_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "REFUSED:" in capsys.readouterr().err

    # R10 M2: Schema & compiler BOTH refuse NUL, newline, CR, and >512-char `entry_relpath`!
    for bad_m2 in ("a\x00b.nix", "a\nb.nix", "a\rb.nix", "a" * 513):
        bad_m2_doc = _sign_jcs_with_pem(
            {
                "schema_version": 2,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": a_tree,
                "entry_relpath": bad_m2,
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "r10-live",
                "summary": "bad m2",
                "run_id": "gha-bp-r10-1",
                "reviewed_at": now_str,
            },
            att_p,
            tuf,
            openssl_bin,
        )
        with pytest.raises(AttestationError):
            verify_ai_review_attestation_bytes(
                bad_m2_doc,
                trust_root=trust_root,
                expected_tree=a_tree,
                expected_run_id="gha-bp-r10-1",
                schemas=schemas,
                now=now,
            )

    # R12 M4 + R13 M3: Sibling `site.lock` and `recipe-entrypoints.json` (BOTH implicit AND explicitly named!)
    # are read from ONE single `open_trusted_dir_fd` call on the candidate directory!
    orig_open_dir = tendcf_cli.open_trusted_dir_fd
    cand_dir_opens = {"n": 0}

    def _counting_open_dir(path: Path, **kw: object) -> tuple[int, Path]:
        if path.resolve() == cand_dir.resolve():
            cand_dir_opens["n"] += 1
        return orig_open_dir(path, **kw)

    monkeypatch.setattr(tendcf_cli, "open_trusted_dir_fd", _counting_open_dir)
    for ep_args in ([], ["--recipe-entrypoints", str(cand_dir / "recipe-entrypoints.json")]):
        cand_dir_opens["n"] = 0
        capsys.readouterr()
        rc_m4 = cli_main(
            [
                "eval-nix", str(acme_work / "custom.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(lock_p), *ep_args,
                "--ai-attestation", str(v2_custom_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        assert rc_m4 == 0, capsys.readouterr().err
        assert cand_dir_opens["n"] == 1

    # R13 M4: Case-only alias `Recipe-Entrypoints.json` beside `site.lock` is explicitly refused (never silently skipped)!
    case_cand_dir = tmp_path / "case-cand-site"
    case_cand_dir.mkdir()
    shutil.copy2(lock_p, case_cand_dir / "site.lock")
    (case_cand_dir / "Recipe-Entrypoints.json").write_bytes(rfc8785.dumps({"acme": "custom.nix"}))
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(case_cand_dir / "site.lock"),
                "--ai-attestation", str(v2_null_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "wrong casing" in capsys.readouterr().err

    # R14 M4 (1): Explicit `--recipe-entrypoints` traversing a directory symlink followed by `..`
    # (`cand_dir/sublink/../recipe-entrypoints.json` where `sublink -> other_ep_dir/nested`) MUST read
    # `other_ep_dir/recipe-entrypoints.json` (`recipe.nix`), NEVER silently substituting `cand_dir/recipe-entrypoints.json` (`custom.nix`)!
    other_ep_dir = tmp_path / "other-ep-dir"
    (other_ep_dir / "nested").mkdir(parents=True)
    (other_ep_dir / "recipe-entrypoints.json").write_bytes(rfc8785.dumps({"acme": "recipe.nix"}))
    os.symlink(other_ep_dir / "nested", cand_dir / "sublink")
    traversed_ep = cand_dir / "sublink" / ".." / "recipe-entrypoints.json"
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "custom.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(lock_p), "--recipe-entrypoints", str(traversed_ep),
                "--ai-attestation", str(v2_custom_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "does not match committed recipe-entrypoints.json" in capsys.readouterr().err
    capsys.readouterr()
    rc_trav_ok = cli_main(
        [
            "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
            "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
            "--site-lock", str(lock_p), "--recipe-entrypoints", str(traversed_ep),
            "--ai-attestation", str(v2_other_p), "--expected-run-id", "gha-bp-r10-1",
            "--allowed-reviewer-family", "openai",
        ]
    )
    out_trav = capsys.readouterr()
    assert rc_trav_ok == 0, out_trav.err
    assert json.loads(out_trav.out) == {"evaluated": "recipe.nix"}

    # R14 M4 (2): Same-directory alias (`cand-alias -> cand_dir`) proves directory identity via `samestat`
    # and reuses `cand_dir_fd` (zero second `list_dir_fd_names` call), while a simulated mid-open swap
    # returning different directory inodes for the same resolved path is explicitly refused!
    cand_alias = tmp_path / "cand-alias"
    os.symlink(cand_dir, cand_alias)
    orig_list_dir = tendcf_cli.list_dir_fd_names
    list_calls = {"n": 0}

    def _counting_list_dir(dir_fd: int, **kw: object) -> list[str]:
        list_calls["n"] += 1
        return orig_list_dir(dir_fd, **kw)

    monkeypatch.setattr(tendcf_cli, "list_dir_fd_names", _counting_list_dir)
    capsys.readouterr()
    rc_alias_ok = cli_main(
        [
            "eval-nix", str(acme_work / "custom.nix"), "--recipe-dir", str(acme_work),
            "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
            "--site-lock", str(lock_p), "--recipe-entrypoints", str(cand_alias / "recipe-entrypoints.json"),
            "--ai-attestation", str(v2_custom_p), "--expected-run-id", "gha-bp-r10-1",
            "--allowed-reviewer-family", "openai",
        ]
    )
    assert rc_alias_ok == 0, capsys.readouterr().err
    assert list_calls["n"] == 1
    monkeypatch.setattr(tendcf_cli, "list_dir_fd_names", orig_list_dir)

    # R15 M2: Real movable symlink swap between opening `--site-lock` parent and opening a differently named
    # alias (`diff_cand_alias -> movable_cand`) where BOTH inode AND resolved path differ MUST be refused!
    gen1_dir = tmp_path / "movable-gen1"
    gen2_dir = tmp_path / "movable-gen2"
    gen1_dir.mkdir()
    gen2_dir.mkdir()
    shutil.copy2(lock_p, gen1_dir / "site.lock")
    (gen1_dir / "recipe-entrypoints.json").write_bytes(rfc8785.dumps({"acme": "custom.nix"}))
    (gen2_dir / "recipe-entrypoints.json").write_bytes(rfc8785.dumps({"acme": "recipe.nix"}))
    movable_cand = tmp_path / "movable-cand"
    diff_cand_alias = tmp_path / "diff-cand-alias"
    os.symlink(gen1_dir, movable_cand)
    os.symlink(movable_cand, diff_cand_alias)
    retarget_calls = {"n": 0}

    def _retargeting_open_dir(path: Path, **kw: object) -> tuple[int, Path]:
        retarget_calls["n"] += 1
        if retarget_calls["n"] == 2:
            tmp_sym = tmp_path / "movable-cand.next"
            os.symlink(gen2_dir, tmp_sym)
            os.replace(tmp_sym, movable_cand)
        return orig_open_dir(path, **kw)

    monkeypatch.setattr(tendcf_cli, "open_trusted_dir_fd", _retargeting_open_dir)
    capsys.readouterr()
    assert (
        cli_main(
            [
                "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
                "--strict-release", "--verdicts", str(verdicts_p), "--base-trust-root", str(base_tr_p),
                "--site-lock", str(movable_cand / "site.lock"),
                "--recipe-entrypoints", str(diff_cand_alias / "recipe-entrypoints.json"),
                "--ai-attestation", str(v2_other_p), "--expected-run-id", "gha-bp-r10-1",
                "--allowed-reviewer-family", "openai",
                "--allowed-reviewer-family", "openai",
            ]
        )
        == 1
    )
    assert "changed identity" in capsys.readouterr().err
    monkeypatch.setattr(tendcf_cli, "open_trusted_dir_fd", orig_open_dir)

    # R10 M3: Explicitly empty `--input-name ""` or `"tendcf"` is immediately refused (NEVER falls back to unnamed)!
    for bad_inp in ("", "tendcf"):
        capsys.readouterr()
        assert (
            cli_main(
                [
                    "eval-nix", str(acme_work / "recipe.nix"), "--recipe-dir", str(acme_work),
                    "--verdicts", str(verdicts_p), "--default-trust-root",
                    "--site-lock", str(lock_p), "--input-name", bad_inp,
                ]
            )
            == 1
        )
        assert "invalid --input-name" in capsys.readouterr().err
