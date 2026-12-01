"""End-to-end integration test: Step 6e OpenSSL TUF release + build_deterministic_policy_tar -> Step 6f tendcf_validate CLI."""

from __future__ import annotations

import datetime
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

from tendcf.release_job_a import build_deterministic_policy_tar

REPO = Path(__file__).resolve().parent.parent.parent


def _load_tool(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _gen_ed25519_pem(openssl_bin: str, pem_path: Path, tuf_mod):
    subprocess.run([openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", str(pem_path)], check=True)
    os.chmod(pem_path, 0o600)
    return tuf_mod.OpenSSLEd25519Signer(pem_path, openssl_bin=openssl_bin)


def test_step6e_openssl_signed_release_to_step6f_device_push_apply_and_run(tmp_path: Path) -> None:
    """Real OpenSSL Ed25519 TUF release + Job A policy-tree.tar -> Step 6f CLI init -> push -> apply -> status -> run."""
    tuf = _load_tool("_t6f_e2e_tuf", REPO / "tools" / "tuf_release.py")
    openssl_bin = tuf._find_openssl_ed25519()

    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    r1 = _gen_ed25519_pem(openssl_bin, keys_dir / "r1.pem", tuf)
    r2 = _gen_ed25519_pem(openssl_bin, keys_dir / "r2.pem", tuf)
    r3 = _gen_ed25519_pem(openssl_bin, keys_dir / "r3.pem", tuf)
    ts = _gen_ed25519_pem(openssl_bin, keys_dir / "ts.pem", tuf)
    sn = _gen_ed25519_pem(openssl_bin, keys_dir / "sn.pem", tuf)
    tg = _gen_ed25519_pem(openssl_bin, keys_dir / "tg.pem", tuf)

    now = datetime.datetime(2026, 11, 29, 20, 30, 0, tzinfo=datetime.timezone.utc)
    now_str = tuf.format_utc_timestamp(now)
    roles = {
        "root": tuf.TufRoleSpec(keyids=(r1.keyid, r2.keyid, r3.keyid), threshold=2),
        "timestamp": tuf.TufRoleSpec(keyids=(ts.keyid,), threshold=1),
        "snapshot": tuf.TufRoleSpec(keyids=(sn.keyid,), threshold=1),
        "targets": tuf.TufRoleSpec(keyids=(tg.keyid,), threshold=1),
    }
    root_bytes = tuf.build_root_metadata(
        version=1,
        expires=now + datetime.timedelta(days=365),
        roles=roles,
        signers=(r1, r2),
    )

    # Package real repo policy/ via Job A's build_deterministic_policy_tar!
    rel_dir = tmp_path / "release-v1"
    targets_dir = rel_dir / "targets"
    targets_dir.mkdir(parents=True)
    tar_path = targets_dir / "policy-tree.tar"
    tar_len, tar_prefixed_sha = build_deterministic_policy_tar(REPO / "policy", tar_path)

    host_key = "ed25519:" + "c" * 64
    goal_doc = {
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "d" * 64,
                            "state": "present",
                            "version": "ops-v1.0.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {
                            "sha256": tar_prefixed_sha,
                            "state": "present",
                        }
                    },
                    "supervisor": {
                        "host": {
                            "name": "systemd",
                            "state": "present",
                        }
                    },
                    "trust-policy": {
                        "consent": {
                            "local_yes_required": False,
                            "state": "present",
                            "tier": "operator",
                        }
                    },
                },
            },
            "supervision": {
                "coverage": "comprehensive",
                "entries": {
                    "service": {
                        "com.tendcf.e2e.svc": {
                            "bundle": "e2e",
                            "command": ["/usr/bin/e2e-svc"],
                            "run_as": "e2e",
                            "state": "present",
                            "unit": {"systemd": {"enabled": True, "restart": "on-failure", "wanted_by": "multi-user.target"}},
                            "working_dir": "/",
                        }
                    }
                },
            },
        },
        "host": host_key,
        "schema_version": 9,
    }
    goal_bytes = tuf.jcs_bytes(goal_doc)
    tuf.atomic_write_bytes(targets_dir / "node1.goal.json", goal_bytes, mode=0o644)
    tuf.atomic_write_bytes(rel_dir / "root.json", root_bytes, mode=0o644)

    custom = {
        "release_number": 1,
        "site_repo": "https://github.com/example/tendcf-private-home",
        "site_private_commit": "1" * 40,
        "site_private_tree": "2" * 40,
        "site_lock_sha256": "sha256:" + "3" * 64,
        "tendcf_rev": "4" * 40,
        "tendcf_tree": "5" * 40,
        "gate_tools_tendcf_rev": "4" * 40,
        "plugin_set": {
            "in_tree": [],
            "out_of_tree": [],
            "canonical_digest": "sha256:" + "6" * 64,
        },
        "signer_backend": "ci-env-secret",
        "signer_path": "job-b-ci",
        "break_glass": False,
        "job_a_run_id": "e2e-run-1",
        "job_b_prime_run_id": "e2e-bp-1",
        "ceremony_marker_id": None,
    }
    tuf.build_and_sign_tuf_release(
        trusted_root_bytes=root_bytes,
        release_dir=rel_dir,
        target_digests={
            "targets/policy-tree.tar": (tar_len, tar_prefixed_sha),
            "targets/node1.goal.json": (len(goal_bytes), tuf.sha256_hex(goal_bytes)),
        },
        custom=custom,
        release_version=1,
        targets_signers=(tg,),
        snapshot_signers=(sn,),
        timestamp_signers=(ts,),
        now=now,
    )

    validator = str(REPO / "tools" / "tendcf_validate.py")
    state_dir = tmp_path / "device-state"
    proj_out = tmp_path / "data" / "host_specific.json"
    proj_out.parent.mkdir(parents=True)
    pol_link = tmp_path / "inputs-tendcf"

    test_env = {**os.environ, "TENDCF_ALLOW_TEST_CLOCK": "1"}

    # 1. init
    r_init = subprocess.run(
        [
            sys.executable, "-I", "-S", "-W", "error", validator, "init",
            "--state-dir", str(state_dir),
            "--bootstrap-root", str(rel_dir / "root.json"),
            "--host-id", "node1",
            "--host-key", host_key,
            "--expected-supervisor", "systemd",
            "--now", now_str,
        ],
        capture_output=True, text=True, check=True, env=test_env,
    )
    assert json.loads(r_init.stdout)["status"] == "initialized"

    # 2. push -> apply --bundle -
    r_push = subprocess.run(
        [
            sys.executable, "-I", "-S", "-W", "error", validator, "push",
            "--release-dir", str(rel_dir),
            "--host-id", "node1",
            "--",
            sys.executable, "-I", "-S", "-W", "error", validator, "apply",
            "--state-dir", str(state_dir),
            "--bundle", "-",
            "--projection-out", str(proj_out),
            "--policy-symlink", str(pol_link),
            "--now", now_str,
        ],
        capture_output=True, text=True, check=True, env=test_env,
    )
    push_doc = json.loads(r_push.stdout)
    assert push_doc["status"] == "applied"
    assert push_doc["new_version"] == 1
    assert (pol_link / "tendcf_services.cf").is_file()

    # 3. status
    r_st = subprocess.run(
        [sys.executable, "-I", "-S", "-W", "error", validator, "status", "--state-dir", str(state_dir)],
        capture_output=True, text=True, check=True,
    )
    st_doc = json.loads(r_st.stdout)
    assert st_doc["integrity_verified"] is True
    assert st_doc["high_water_mark"]["targets_version"] == 1

    # 4. run (bind verified projection via positional argument rewritten to the private verified input)
    proof_file = tmp_path / "proof.json"
    r_run = subprocess.run(
        [
            sys.executable, "-I", "-S", "-W", "error", validator, "run",
            "--state-dir", str(state_dir),
            "--projection-out", str(proj_out),
            "--",
            sys.executable, "-I", "-S", "-c",
            f"import pathlib, sys; pathlib.Path({str(proof_file)!r}).write_bytes(pathlib.Path(sys.argv[1]).read_bytes())",
            str(proj_out),
        ],
        capture_output=True, text=True, check=True,
    )
    assert r_run.returncode == 0
    proj_loaded = json.loads(proof_file.read_text(encoding="utf-8"))
    assert proj_loaded["vars"]["tendcf_service"]["com.tendcf.e2e.svc"]["command"] == ["/usr/bin/e2e-svc"]
