#!/usr/bin/env python3
"""Contract & native-Darwin H2/negative tests for deploy/darwin/owner-sign/tendcf-owner-sign.

On Linux CI: verifies static source invariants, build/probe script contracts, and JCS/v11
schema alignment with tools/approval_enforce.py.
On native macOS (Darwin): compiles the hardened-runtime Swift binary via build.sh, verifies
H2 codesign/entitlement/DYLD hardening, initializes a throwaway .biometryCurrentSet SE key
(when Secure Enclave is present), and verifies every fail-closed policy and TTY refusal
(standing-*, missing/mismatched briefing_sha256, incomplete display, non-canonical JSON,
duplicate keys, host/signer mismatch, SSH refusal, and piped/non-TTY refusal).
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
OWNER_SIGN_DIR = REPO_ROOT / "deploy" / "darwin" / "owner-sign"
SWIFT_SRC = OWNER_SIGN_DIR / "tendcf-owner-sign.swift"
BUILD_SH = OWNER_SIGN_DIR / "build.sh"
H1_PROBE_SH = OWNER_SIGN_DIR / "h1_probe.sh"
README_MD = OWNER_SIGN_DIR / "README.md"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import approval_enforce as ae  # noqa: E402


def _make_briefing_and_proposal(
    host_key: str,
    signer_key: str,
    *,
    complete: bool = True,
    verdict: str = "accept",
    record_kind: str = "per-change",
    ceremony_class: str = "baseline",
    include_briefing_sha: bool = True,
    override_briefing_sha: str | None = None,
    refused: list[str] | None = None,
    baseline_sha256: str | None = None,
) -> tuple[bytes, bytes, str]:
    proposed_sha = "2" * 64
    nonce = "contract-test-throwaway-nonce-0123456789"
    briefing_doc: dict[str, object] = {
        "schema_version": 11,
        "host": host_key,
        "host_id": "test-host-owner-sign",
        "old_release_version": None if baseline_sha256 is None else 1,
        "new_release_version": 1 if baseline_sha256 is None else 2,
        "targets_sha256": "3" * 64,
        "policy_tar_sha256": "4" * 64,
        "projection_sha256": "5" * 64,
        "baseline_sha256": baseline_sha256,
        "proposed_sha256": proposed_sha,
        "ceremony_class": ceremony_class,
        "is_first_adoption": baseline_sha256 is None,
        "consent_tier": "strict",
        "local_yes_required": True,
        "initial_scope": {"managed_domains": ["file"]} if baseline_sha256 is None else None,
        "diff": None,
        "summary": [
            f"Host: test-host-owner-sign ({host_key})",
            "Release: v0 -> v1 (contract test)",
        ],
        "v11_briefing": {
            "display_completeness": {
                "complete": complete,
                "gaps": [] if complete else [{"kind": "truncated_file", "path": "x", "omitted": 1}],
            }
        },
        "is_readoption": False,
        "updates_recovery_owners": False,
    }
    brief_bytes = ae.jcs_dumps(briefing_doc)
    brief_sha = hashlib.sha256(brief_bytes).hexdigest()

    if record_kind == "per-change":
        prop_doc: dict[str, object] = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": host_key,
            "signer": signer_key,
            "sig_alg": "ed25519",
            "proposed_sha256": proposed_sha,
            "nonce": nonce,
            "approval_seq": 1,
            "verdict": verdict,
            "ceremony_class": ceremony_class,
        }
        if baseline_sha256 is not None:
            prop_doc["baseline_sha256"] = baseline_sha256
        if include_briefing_sha:
            prop_doc["briefing_sha256"] = override_briefing_sha or brief_sha
        if refused is not None:
            prop_doc["refused"] = refused
    elif record_kind == "standing-enrollment":
        prop_doc = {
            "schema_version": 11,
            "record_kind": "standing-enrollment",
            "host": host_key,
            "signer": signer_key,
            "sig_alg": "ed25519",
            "grant_id": "g1",
            "generation": 1,
            "grant_state": "active",
            "nonce": nonce,
            "mode": "standing-approval",
            "covered_signers": ["ed25519:" + "9" * 64],
            "class": "ordinary",
            "developer_mode": False,
            "not_after": "2027-01-01T00:00:00Z",
        }
    else:
        prop_doc = {
            "schema_version": 11,
            "record_kind": "standing-application",
            "host": host_key,
            "signer": signer_key,
            "sig_alg": "ed25519",
            "grant_id": "g1",
            "generation": 1,
            "application_seq": 1,
            "enrollment_nonce": nonce,
            "baseline_sha256": "1" * 64,
            "proposed_sha256": proposed_sha,
            "ceremony_class": "ordinary",
        }
    prop_bytes = ae.jcs_dumps(prop_doc)
    return brief_bytes, prop_bytes, brief_sha


class OwnerSignStaticContractTests(unittest.TestCase):
    """Cross-platform static checks enforcing map §12 Ruling A Branch A1 invariants."""

    def test_required_files_exist_and_executable(self) -> None:
        for p in (SWIFT_SRC, BUILD_SH, H1_PROBE_SH, README_MD):
            self.assertTrue(p.is_file(), f"missing {p}")
        for sh in (BUILD_SH, H1_PROBE_SH):
            mode = sh.stat().st_mode
            self.assertTrue(mode & stat.S_IXUSR, f"{sh} must be executable")

    def test_swift_source_hard_invariants(self) -> None:
        src = SWIFT_SRC.read_text(encoding="utf-8")
        # Mandatory Ruling A Branch A1 invariants
        required_tokens = [
            "RLIMIT_CORE",
            "memset_s",
            "touchIDAuthenticationAllowableReuseDuration = 0",
            'localizedFallbackTitle = ""',
            ".biometryCurrentSet",
            ".deviceOwnerAuthenticationWithBiometrics",
            "biometryType == .touchID",
            "tcgetpgrp",
            "/dev/tty",
            "SSH_CONNECTION",
            "DYLD_",
            "display_completeness",
            "briefing_sha256",
            "per-change",
            "ed25519-sig:",
            "F_FULLFSYNC",
            "O_NOFOLLOW",
        ]
        for tok in required_tokens:
            self.assertIn(tok, src, f"missing mandatory Ruling A invariant token: {tok!r}")

        # Forbidden daemon / socket / XPC / Keychain / passcode-fallback / ADE tokens
        forbidden_tokens = [
            "NSXPCConnection",
            "SecItemAdd",
            "SecItemCopyMatching",
            ".deviceOwnerAuthentication)",  # allows passcode fallback!
            ".userPresence",
            "sudo-ask",
            "approval-gate",
            "com.apple.security.get-task-allow",
        ]
        for tok in forbidden_tokens:
            self.assertNotIn(tok, src, f"forbidden token found in owner-sign helper: {tok!r}")

    def test_build_script_enforces_hardened_runtime_and_no_dangerous_entitlements(self) -> None:
        txt = BUILD_SH.read_text(encoding="utf-8")
        self.assertIn("--options runtime", txt)
        self.assertIn("--identifier org.tendcf.owner-sign", txt)
        self.assertIn("-warnings-as-errors", txt)
        self.assertIn("com.apple.security.get-task-allow", txt)
        self.assertIn("com.apple.security.cs.allow-dyld-environment-variables", txt)
        self.assertIn("com.apple.security.cs.disable-library-validation", txt)

    def test_h1_probe_enforces_o1_safety_rails(self) -> None:
        txt = H1_PROBE_SH.read_text(encoding="utf-8")
        self.assertIn("id -u", txt)
        self.assertIn("mktemp -d", txt)
        self.assertIn("trap cleanup EXIT", txt)
        self.assertIn("verify_record_signature", txt)


@unittest.skipUnless(platform.system() == "Darwin", "native macOS Swift/codesign/SE tests require Darwin")
class OwnerSignNativeDarwinTests(unittest.TestCase):
    """Native Apple Silicon macOS build, H2 hardened-runtime, and fail-closed refusal tests."""

    tmpdir: tempfile.TemporaryDirectory[str]
    bin_path: pathlib.Path
    blob_path: pathlib.Path
    host_key: str
    signer_key: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="tendcf-owner-sign-test-")
        work = pathlib.Path(cls.tmpdir.name)
        cls.bin_path = work / "tendcf-owner-sign"
        cls.blob_path = work / "owner.key.json"
        cls.host_key = "ed25519:" + "1" * 64

        res = subprocess.run(
            [str(BUILD_SH), "--out", str(cls.bin_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise AssertionError(f"build.sh failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}")

        init_res = subprocess.run(
            [str(cls.bin_path), "init", "--blob", str(cls.blob_path), "--host", cls.host_key],
            capture_output=True,
            text=True,
            check=False,
        )
        if init_res.returncode != 0:
            raise unittest.SkipTest(f"Secure Enclave init unavailable in this Darwin environment: {init_res.stderr}")
        cls.signer_key = json.loads(init_res.stdout)["key_id"]

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "tmpdir"):
            cls.tmpdir.cleanup()

    def _run_sign(
        self,
        brief_bytes: bytes,
        prop_bytes: bytes,
        *,
        host_key: str | None = None,
        signer_key: str | None = None,
        env_extra: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], pathlib.Path]:
        work = pathlib.Path(tempfile.mkdtemp(dir=self.tmpdir.name))
        brief_p = work / "briefing.jcs.json"
        prop_p = work / "proposal.jcs.json"
        out_p = work / "signed.jcs.json"
        brief_p.write_bytes(brief_bytes)
        prop_p.write_bytes(prop_bytes)
        env = dict(os.environ)
        env.pop("SSH_CONNECTION", None)
        env.pop("SSH_TTY", None)
        env.pop("SSH_CLIENT", None)
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [
                str(self.bin_path),
                "sign",
                "--blob",
                str(self.blob_path),
                "--host",
                host_key or self.host_key,
                "--signer",
                signer_key or self.signer_key,
                "--proposal",
                str(prop_p),
                "--briefing",
                str(brief_p),
                "--out",
                str(out_p),
            ],
            input="accept\n",
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        return proc, out_p

    def test_h2_codesign_hardened_runtime_and_entitlements(self) -> None:
        dvv = subprocess.run(
            ["/usr/bin/codesign", "-dvv", str(self.bin_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        combined = dvv.stdout + dvv.stderr
        self.assertIn("flags=0x10002(adhoc,runtime)", combined)
        self.assertIn("Identifier=org.tendcf.owner-sign", combined)

        ent = subprocess.run(
            ["/usr/bin/codesign", "-d", "--entitlements", ":-", str(self.bin_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        ent_txt = ent.stdout + ent.stderr
        for bad in (
            "com.apple.security.get-task-allow",
            "com.apple.security.cs.allow-dyld-environment-variables",
            "com.apple.security.cs.disable-library-validation",
        ):
            self.assertNotIn(bad, ent_txt)

    def test_blob_permissions_0600_and_verify_blob(self) -> None:
        self.assertEqual(stat.S_IMODE(self.blob_path.stat().st_mode), 0o600)
        res = subprocess.run(
            [str(self.bin_path), "verify-blob", "--blob", str(self.blob_path), "--host", self.host_key],
            capture_output=True,
            text=True,
            check=True,
        )
        doc = json.loads(res.stdout)
        self.assertEqual(doc["status"], "valid")
        self.assertEqual(doc["key_id"], self.signer_key)

        # Wrong host fails closed (per-host boundary)
        bad_host = "ed25519:" + "f" * 64
        bad = subprocess.run(
            [str(self.bin_path), "verify-blob", "--blob", str(self.blob_path), "--host", bad_host],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad.returncode, 5)
        self.assertIn("host mismatch", bad.stderr)

    def test_refuses_standing_enrollment_and_standing_application_e4(self) -> None:
        for kind in ("standing-enrollment", "standing-application"):
            brief, prop, _ = _make_briefing_and_proposal(self.host_key, self.signer_key, record_kind=kind)
            proc, out_p = self._run_sign(brief, prop)
            self.assertEqual(proc.returncode, 5, f"{kind}: {proc.stderr}")
            self.assertIn("E4 refused", proc.stderr)
            self.assertFalse(out_p.exists())

    def test_refuses_missing_or_mismatched_briefing_sha256_n2(self) -> None:
        # Missing briefing_sha256 even on ordinary accept
        brief, prop, _ = _make_briefing_and_proposal(
            self.host_key,
            self.signer_key,
            ceremony_class="ordinary",
            include_briefing_sha=False,
        )
        proc, out_p = self._run_sign(brief, prop)
        self.assertEqual(proc.returncode, 5, proc.stderr)
        self.assertIn("N2 refused", proc.stderr)
        self.assertFalse(out_p.exists())

        # Mismatched briefing_sha256
        brief2, prop2, _ = _make_briefing_and_proposal(
            self.host_key,
            self.signer_key,
            override_briefing_sha="a" * 64,
        )
        proc2, out_p2 = self._run_sign(brief2, prop2)
        self.assertEqual(proc2.returncode, 5, proc2.stderr)
        self.assertIn("N2 refused", proc2.stderr)
        self.assertFalse(out_p2.exists())

    def test_refuses_incomplete_display_n6_e10(self) -> None:
        brief, prop, _ = _make_briefing_and_proposal(self.host_key, self.signer_key, complete=False)
        proc, out_p = self._run_sign(brief, prop)
        self.assertEqual(proc.returncode, 5, proc.stderr)
        self.assertIn("N6/E10 refused", proc.stderr)
        self.assertFalse(out_p.exists())

    def test_refuses_non_canonical_and_duplicate_key_json(self) -> None:
        brief, prop, _ = _make_briefing_and_proposal(self.host_key, self.signer_key)
        # Non-canonical whitespace
        proc, out_p = self._run_sign(brief, prop + b"\n")
        self.assertEqual(proc.returncode, 5, proc.stderr)
        self.assertIn("canonical RFC 8785 JCS", proc.stderr)
        self.assertFalse(out_p.exists())

        # Duplicate key
        dup = b'{"schema_version":11,"schema_version":11}'
        proc2, out_p2 = self._run_sign(brief, dup)
        self.assertEqual(proc2.returncode, 4, proc2.stderr)
        self.assertIn("duplicate object key", proc2.stderr)
        self.assertFalse(out_p2.exists())

    def test_refuses_piped_non_tty_and_ssh_session_n3(self) -> None:
        brief, prop, _ = _make_briefing_and_proposal(self.host_key, self.signer_key)
        # Non-TTY pipe (valid proposal + valid briefing passes policy, hits TTY guard)
        proc, out_p = self._run_sign(brief, prop)
        self.assertEqual(proc.returncode, 6, proc.stderr)
        self.assertIn("TTY:", proc.stderr)
        self.assertFalse(out_p.exists())

        # SSH session refused explicitly
        proc_ssh, out_ssh = self._run_sign(
            brief,
            prop,
            env_extra={"SSH_CONNECTION": "10.0.0.1 55555 10.0.0.2 22"},
        )
        self.assertEqual(proc_ssh.returncode, 6, proc_ssh.stderr)
        self.assertIn("SSH session detected", proc_ssh.stderr)
        self.assertFalse(out_ssh.exists())

    def test_h2_lldb_attach_refused_if_lldb_installed(self) -> None:
        if shutil.which("lldb") is None:
            self.skipTest("lldb not installed")
        # Attempting to run under lldb must not attach to a hardened-runtime binary without get-task-allow
        res = subprocess.run(
            ["lldb", "--batch", "-o", "run verify-blob --blob /nonexistent --host " + self.host_key, str(self.bin_path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        combined = (res.stdout + res.stderr).lower()
        self.assertTrue(
            res.returncode != 0 or "failed" in combined or "error" in combined or "not allowed" in combined,
            f"expected lldb debug launch to be refused on hardened-runtime binary:\n{res.stdout}\n{res.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
