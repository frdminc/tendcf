"""End-to-end integration tests for Step 6e: Job A (`tendcf release compile-fleet`) -> Job B' -> Job B -> TUF verify."""

from __future__ import annotations

import datetime
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import rfc8785

from tendcf.cli import main as cli_main
from tendcf.release_job_a import ReleaseJobAError, build_deterministic_policy_tar

REPO = Path(__file__).resolve().parent.parent.parent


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


def test_deterministic_policy_tar_reproducibility_and_symlink_refusal(tmp_path: Path) -> None:
    pdir = tmp_path / "policy"
    (pdir / "sub").mkdir(parents=True)
    (pdir / "a.cf").write_text("bundle agent a {}\n", encoding="utf-8")
    (pdir / "sub" / "b.cf").write_text("bundle agent b {}\n", encoding="utf-8")

    t1 = tmp_path / "p1.tar"
    t2 = tmp_path / "p2.tar"
    len1, sha1 = build_deterministic_policy_tar(pdir, t1)
    # Mutate mtime and rebuild: bytes MUST be identical!
    os.utime(pdir / "a.cf", (1234567890, 1234567890))
    len2, sha2 = build_deterministic_policy_tar(pdir, t2)
    assert (len1, sha1) == (len2, sha2)
    assert t1.read_bytes() == t2.read_bytes()

    # Symlink inside policy/ -> REFUSED!
    os.symlink(pdir / "a.cf", pdir / "link.cf")
    with pytest.raises(ReleaseJobAError, match="symlink forbidden"):
        build_deterministic_policy_tar(pdir, tmp_path / "p3.tar")


def test_end_to_end_job_a_to_job_b_prime_to_job_b_and_tuf_verify_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tuf = _load_tool("_it_tuf", REPO / "tools" / "tuf_release.py")
    openssl_bin = tuf._find_openssl_ed25519()

    # Generate real OpenSSL Ed25519 keys for offline 2-of-3 root, attestation, ceremony, and online TUF roles.
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    r1_p, r1_k = _gen_ed25519_pem(openssl_bin, keys_dir / "root1.pem", tuf)
    r2_p, r2_k = _gen_ed25519_pem(openssl_bin, keys_dir / "root2.pem", tuf)
    _, r3_k = _gen_ed25519_pem(openssl_bin, keys_dir / "root3.pem", tuf)
    tgt_p, tgt_k = _gen_ed25519_pem(openssl_bin, keys_dir / "targets.pem", tuf)
    snap_p, snap_k = _gen_ed25519_pem(openssl_bin, keys_dir / "snapshot.pem", tuf)
    ts_p, ts_k = _gen_ed25519_pem(openssl_bin, keys_dir / "timestamp.pem", tuf)
    att_p, att_k = _gen_ed25519_pem(openssl_bin, keys_dir / "att.pem", tuf)
    _, cer_k = _gen_ed25519_pem(openssl_bin, keys_dir / "cer.pem", tuf)

    now = datetime.datetime(2026, 11, 29, 15, 0, 0, tzinfo=datetime.timezone.utc)
    now_str = tuf.format_utc_timestamp(now)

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

    # Set up a realistic site-private directory using tendcf's golden examples.
    site_dir = tmp_path / "site-private"
    site_dir.mkdir()
    for fname in ("services.yml", "roles.yml", "launchd-writers.yml"):
        shutil.copy2(REPO / "examples" / fname, site_dir / fname)

    base_tr_p = site_dir / "site-trust-root.json"
    base_tr_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
                "external_import": {"without_ai": "require-human-ack"},
                "ceremony_keys": [cer_k],
                "attestation_keys": [att_k],
            }
        )
    )
    lock_doc = json.loads((REPO / "examples" / "site-lock.json").read_text(encoding="utf-8"))
    # Keep only tendcf pin so Job A needs no foreign input cache.
    lock_doc["inputs"] = {"tendcf": lock_doc["inputs"]["tendcf"]}
    tendcf_rev = lock_doc["inputs"]["tendcf"]["rev"]
    lock_p = site_dir / "site.lock"
    lock_p.write_bytes(rfc8785.dumps(lock_doc))
    plugins_p = site_dir / "plugins.toml"
    plugins_p.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n', encoding="utf-8")

    # Device trust extracted from examples/goal-file.json.
    sample_goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    trust_p = site_dir / "mac-trust.json"
    trust_p.write_text(json.dumps(sample_goal["domains"]["device-trust"]), encoding="utf-8")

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

    site_repo = "https://github.com/example/tendcf-private-home"
    head_commit = "a" * 40
    head_tree = "b" * 40
    job_a_out = tmp_path / "job-a-out"

    # Job A refuses ambient $TENDCF_DIR!
    monkeypatch.setenv("TENDCF_DIR", str(REPO))
    rc_bad = cli_main(
        [
            "release",
            "compile-fleet",
            "--site",
            str(site_dir),
            "--fleet",
            str(fleet_p),
            "--site-lock",
            str(lock_p),
            "--output-dir",
            str(job_a_out),
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--head-tree",
            head_tree,
            "--job-a-run-id",
            "gha-1-1",
        ]
    )
    assert rc_bad == 1
    assert "forbids $TENDCF_DIR" in capsys.readouterr().err
    monkeypatch.delenv("TENDCF_DIR", raising=False)

    # 1. Job A compiles fleet cleanly (zero secrets, zero signing).
    rc_a = cli_main(
        [
            "release",
            "compile-fleet",
            "--site",
            str(site_dir),
            "--fleet",
            str(fleet_p),
            "--site-lock",
            str(lock_p),
            "--output-dir",
            str(job_a_out),
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--head-tree",
            head_tree,
            "--job-a-run-id",
            "gha-1-1",
            "--json",
        ]
    )
    assert rc_a == 0
    manifest_out = json.loads(capsys.readouterr().out)
    assert "targets/mac.goal.json" in manifest_out["artifacts"]
    assert "targets/policy-tree.tar" in manifest_out["artifacts"]

    # 2. Plugin-free Job B' under isolated `python3 -I -S` (with Gate 3 schema_lint.py --check-goal-file!).
    jbp_out = tmp_path / "job-b-prime-out"
    res_bp = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(REPO / "tools" / "release_pipeline.py"),
            "job-b-prime",
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--head-tree",
            head_tree,
            "--job-b-prime-run-id",
            "gha-bp-1",
            "--gate-tools-tendcf-rev",
            tendcf_rev,
            "--base-trust-root",
            str(base_tr_p),
            "--site-lock",
            str(lock_p),
            "--manifest",
            str(job_a_out / "job-a-manifest.json"),
            "--artifacts-dir",
            str(job_a_out),
            "--output-dir",
            str(jbp_out),
            "--attestation-key-pem",
            str(att_p),
            "--plugins-toml",
            str(plugins_p),
            "--schema-lint-bin",
            str(REPO / "tools" / "schema_lint.py"),
            "--now",
            now_str,
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_bp.returncode == 0, f"stdout={res_bp.stdout}\nstderr={res_bp.stderr}"
    bp_json = json.loads(res_bp.stdout)
    assert bp_json["ok"] is True

    # 3. Protected plugin-free Job B under isolated `python3 -I -S` verifies approval & signs TUF release v1!
    rel1_dir = tmp_path / "signed-release-v1"
    hwm_p = tmp_path / "client-hwm.json"
    res_b = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(REPO / "tools" / "release_pipeline.py"),
            "job-b",
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--merged-tree",
            head_tree,
            "--gate-tools-tendcf-rev",
            tendcf_rev,
            "--base-trust-root",
            str(base_tr_p),
            "--tuf-root",
            str(tuf_root_p),
            "--site-lock",
            str(lock_p),
            "--manifest",
            str(job_a_out / "job-a-manifest.json"),
            "--artifacts-dir",
            str(job_a_out),
            "--approval",
            str(jbp_out / "job-b-prime-approval.json"),
            "--output-release-dir",
            str(rel1_dir),
            "--targets-key-pem",
            str(tgt_p),
            "--snapshot-key-pem",
            str(snap_p),
            "--timestamp-key-pem",
            str(ts_p),
            "--plugins-toml",
            str(plugins_p),
            "--schema-lint-bin",
            str(REPO / "tools" / "schema_lint.py"),
            "--now",
            now_str,
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_b.returncode == 0, f"stdout={res_b.stdout}\nstderr={res_b.stderr}"
    b_json = json.loads(res_b.stdout)
    assert b_json["ok"] is True
    assert b_json["release_version"] == 1

    # 4. Bare-device pure-stdlib TUF verifier CLI verifies release v1 and writes HWM!
    res_v = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(REPO / "tools" / "tuf_release.py"),
            "verify",
            "--root",
            str(tuf_root_p),
            "--release-dir",
            str(rel1_dir),
            "--hwm",
            str(hwm_p),
            "--update-hwm",
            "--now",
            now_str,
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_v.returncode == 0, f"stdout={res_v.stdout}\nstderr={res_v.stderr}"
    v_json = json.loads(res_v.stdout)
    assert v_json["release_version"] == 1
    assert set(v_json["targets_verified"]) == {"targets/mac.goal.json", "targets/policy-tree.tar"}
    assert hwm_p.exists()
