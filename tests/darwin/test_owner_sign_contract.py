#!/usr/bin/env python3
"""Contract tests for `deploy/darwin/owner-sign/tendcf-owner-sign` (PR #231, map §12 Ruling A Branch A1).

Three layers, using the repo's validators, device-issued briefings and nonces, and constructed records:

1. Static / parity (any OS): the helper's embedded Unicode-14 range table, R9 disclosure text and display-gap enums equal
   `tools/v11_contract.py`; the real-tool fixtures are accepted by `tools/approval_enforce.py` (shape AND signature).
2. Native helper, SE-free (macOS only): the helper is built by `build.sh` and `check-transaction` (a read-only dry run of the
   exact validation, display and signing-payload code `sign` uses) is exercised with real `propose_release`,
   `issue_enrollment_nonce_for_device` and `issue_safeguard_update_nonce` output. Its signing payload is signed with a THROWAWAY
   test seed and the result must be accepted by `approval_enforce` and by the real device (`accept_release`,
   `enroll_standing_grant`, `apply_safeguard_policy_update`). Every refusal has a negative test asserting the specific check
   named on stderr, so removing the check fails the test; each is paired with the unmutated positive control.
3. Opt-in Secure Enclave tests (`TENDCF_OWNER_SIGN_RUN_SE_TESTS=1`, operator only): they create a throwaway SE key. Nothing in
   this file ever types the confirmation phrase, so no test can raise a Touch ID prompt.
"""

from __future__ import annotations

import ast
import base64
import concurrent.futures
import copy
import io
import fcntl
import hashlib
import itertools
import json
import os
import platform
import pty
import re
import select
import stat
import subprocess
import sys
import tempfile
import termios
import time
import unicodedata
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import owner_sign_fixtures as FX  # noqa: E402  (real-tool fixtures; imports the repo's own validators)

AE = FX.AE
DV = FX.DV
V11C = FX.V11C
U1 = FX.U1

OWNER_DIR = REPO / "deploy" / "darwin" / "owner-sign"
SWIFT = OWNER_DIR / "tendcf-owner-sign.swift"
BUILD_SH = OWNER_DIR / "build.sh"
PROBE_SH = OWNER_DIR / "h1_probe.sh"
README = OWNER_DIR / "README.md"
CHECK_YML = REPO / ".github" / "workflows" / "check.yml"

IS_DARWIN = platform.system() == "Darwin"
RUN_SE = os.environ.get("TENDCF_OWNER_SIGN_RUN_SE_TESTS") == "1"

HOST = FX.HOST_KEY
OWNER = FX.OWNER_KEY
SEED = FX.SEED_OWNER
PLACEHOLDER = "ed25519-sig:" + "0" * 128
RC_USAGE, RC_HARDEN, RC_JSON, RC_POLICY, RC_TTY, RC_CRYPTO, RC_IO = 2, 3, 4, 5, 6, 7, 8

_COUNTER = itertools.count(1)  # next() is atomic in CPython: safe across the worker threads below


def jcs(obj: Any) -> bytes:
    return AE.jcs_dumps(obj)


def _swift_text() -> str:
    return SWIFT.read_text(encoding="utf-8")


def _region(name: str) -> str:
    text = _swift_text()
    m = re.search(rf"// BEGIN GENERATED: {re.escape(name)}[^\n]*\n(.*?)// END GENERATED: {re.escape(name)}", text, re.S)
    assert m, f"generated region {name} missing"
    return m.group(1)


# --------------------------------------------------------------------------------------------------------------------
# Shared, lazily built resources (one build and one fixture device for the whole module)
# --------------------------------------------------------------------------------------------------------------------

_SHARED: dict[str, Any] = {}


def shared_work_dir() -> Path:
    if "td" not in _SHARED:
        td = tempfile.TemporaryDirectory(prefix="tendcf-owner-sign-test-")
        _SHARED["td"] = td
        Path(td.name).chmod(0o700)
    return Path(_SHARED["td"].name).resolve()


def shared_binary() -> Path:
    if "binary" not in _SHARED:
        out = shared_work_dir() / "tendcf-owner-sign"
        cp = subprocess.run([str(BUILD_SH), "--out", str(out)], capture_output=True, text=True, timeout=3600, check=False)
        if cp.returncode != 0:
            raise AssertionError(f"build.sh failed rc={cp.returncode}\n{cp.stdout}\n{cp.stderr}")
        _SHARED["binary"] = out
    return _SHARED["binary"]


def shared_unhardened_binary() -> Path:
    if "unhardened" not in _SHARED:
        out = shared_work_dir() / "tendcf-owner-sign-unhardened"
        cp = subprocess.run(["/usr/bin/swiftc", "-O", "-warnings-as-errors", "-o", str(out), str(SWIFT)], capture_output=True, text=True, timeout=3600, check=False)
        if cp.returncode != 0:
            raise AssertionError(f"unhardened build failed:\n{cp.stderr}")
        _SHARED["unhardened"] = out
    return _SHARED["unhardened"]


def shared_fixtures() -> FX.RealFixtures:
    if "fx" not in _SHARED:
        _SHARED["fx"] = FX.RealFixtures()
    return _SHARED["fx"]


def tearDownModule() -> None:  # noqa: N802
    fx = _SHARED.pop("fx", None)
    if fx is not None:
        fx.close()
    td = _SHARED.pop("td", None)
    if td is not None:
        td.cleanup()


# --------------------------------------------------------------------------------------------------------------------
# 1. Static / parity / fixture validity (any OS)
# --------------------------------------------------------------------------------------------------------------------


class StaticAndParityTests(unittest.TestCase):
    def test_init_wipes_seed_before_publication_even_after_sealing(self) -> None:
        body = _swift_text().split("private func cmdInit(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("defer { wipeSecretBuf() }", body)
        self.assertRegex(body, r"let sealed = try AES\.GCM\.seal\([^\n]*\)\n\s+wipeSecretBuf\(\)")

    def test_ceremony_calls_the_checked_console_and_se_paths(self) -> None:
        text = _swift_text()
        console = text.split("private func requireLocalConsole(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("try requireNonSSHAncestry(startingAt: getppid(), lookup: parentAndName)", console)
        self.assertIn("try requireLocalSecuritySession()\n    guard let sess = CGSessionCopyCurrentDictionary()", console)
        for name in ("cmdVerifyBlob", "runSigningCeremony"):
            body = text.split(f"private func {name}(", 1)[1].split("\n}\n", 1)[0]
            self.assertIn("try requireNoninteractiveSeAgreementRefusal(env)", body)
        se = text.split("private func requireNoninteractiveSeAgreementRefusal(", 1)[1].split("\n}\n", 1)[0]
        self.assertRegex(se, r"try requireNoninteractiveAgreementRefusal \{\n\s+_ = try sePriv\.sharedSecretFromKeyAgreement")
        self.assertIn('"se_noninteractive_agreement_refused": .bool(true)', text)
        self.assertNotIn('"se_key_biometry_gated"', text)
        self.assertIn('get("se_noninteractive_agreement_refused") is True', PROBE_SH.read_text(encoding="utf-8"))

    def test_both_scripts_refuse_any_entitlement(self) -> None:
        for path, variable in ((BUILD_SH, "ENTITLEMENTS"), (PROBE_SH, "ENT")):
            text = path.read_text(encoding="utf-8")
            pattern = (r"^if \[\[ [^\n]*\$\{ENTITLEMENTS\}[^\n]*\]\]; then\n.*?^fi$" if path == BUILD_SH
                       else r"^    \[\[ [^\n]*\$\{ENT\}[^\n]*\]\] [^\n]*$")
            match = re.search(pattern, text, re.M | re.S)
            self.assertIsNotNone(match, path)
            assert match is not None
            # Execute only the gate with controlled codesign output. No builder, probe or signing code runs.
            gate = 'fail() { printf "%s\\n" "$*" >&2; exit 1; }\n' + match[0]
            for output, status in (("", 0), ("[Dict]\n  org.tendcf.test-only = true", 1)):
                with self.subTest(script=path.name, entitlements=output):
                    result = subprocess.run(
                        ["bash", "-c", gate], env={**os.environ, variable: output},
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)

    def test_terminal_flush_failure_guard_precedes_confirmation(self) -> None:
        # Source check: the real path requires a local console and an SE-capable host.
        self.assertRegex(
            _swift_text(),
            r'guard tcflush\(ttyFd, TCIFLUSH\) == 0 else \{\n'
            r'\s+throw SignerError\.tty\([^\n]*\)\n\s+\}\n'
            r'\s+try writeAll\(ttyFd, "Type ',
        )

    def test_debugger_probe_accepts_only_affirmative_attach_denial(self) -> None:
        # Run the embedded Python's decision logic with synthetic LLDB results. Never launch the probe or LLDB.
        driver = next(
            block.split("\nPY", 1)[0]
            for block in PROBE_SH.read_text(encoding="utf-8").split("<<'PY'")[1:]
            if "def lldb_attaches(" in block
        ).split("\n", 1)[1]
        tree = ast.parse(driver)
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
        ns = {"re": re, "subprocess": subprocess, "sys": sys}
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(PROBE_SH), "exec"), ns)
        cases = (
            (0, "Process 42 stopped\n", "", "attached", 1),
            (1, "Process 42 stopped\n", "error: detach failed", "attached", 1),
            (0, "Process 43 stopped\n", "", "inconclusive", 3),
            (1, "", "error: attach failed: attach failed (Not allowed to attach to process.)", "denied", None),
            (0, "", "error: attach failed: Not allowed to attach to process.", "inconclusive", 3),
            (1, "", "error: attach failed: no such process", "inconclusive", 3),
            (1, "", "error: attach failed: an unknown error", "inconclusive", 3),
            (0, "", "", "inconclusive", 3),
        )
        for rc, stdout, stderr, expected, exit_code in cases:
            with self.subTest(rc=rc, stdout=stdout, stderr=stderr):
                with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], rc, stdout, stderr)):
                    outcome, text = ns["lldb_attaches"](42)
                self.assertEqual(outcome, expected)
                with redirect_stdout(io.StringIO()) as output:
                    if exit_code is None:
                        ns["report_lldb_denial"](outcome, text)
                        self.assertIn("PASS", output.getvalue())
                    else:
                        with self.assertRaises(SystemExit) as caught:
                            ns["report_lldb_denial"](outcome, text)
                        self.assertEqual(caught.exception.code, exit_code)
                        self.assertNotIn("PASS", output.getvalue())
        for exc in (FileNotFoundError("lldb"), subprocess.TimeoutExpired(["lldb"], 120)):
            with patch.object(subprocess, "run", side_effect=exc):
                self.assertEqual(ns["lldb_attaches"](42)[0], "inconclusive")

    def test_required_tokens_present(self) -> None:
        text = _swift_text()
        required = [
            # custody
            "SecureEnclave.P256.KeyAgreement", ".biometryCurrentSet", ".privateKeyUsage", "touchIDAuthenticationAllowableReuseDuration = 0",
            "localizedFallbackTitle", ".deviceOwnerAuthenticationWithBiometrics", "AES.GCM", "hkdfDerivedSymmetricKey",
            # durability / no-overwrite
            "F_FULLFSYNC", "renameatx_np", "O_NOFOLLOW",
            # hardening
            "RLIMIT_CORE", "DYLD_", "mlock", "wipeSecretsAndExit", "SIGTSTP",
            # console checks: each is named so a refusal says which check fired
            "CGSessionCopyCurrentDictionary", "tcgetpgrp", "SSH_CONNECTION", "PASEO_AGENT_ID", "CLAUDECODE",
            "ssh-ancestor", "console-session", "foreground-pgrp", "tty-identity", "stdin-tty", "stderr-tty", "controlling-tty",
            "agent-env", "ssh-env",
            # policy
            "check-transaction", "E4 refused", "kUnicode14SafeRangesFlat", "kR9DisclosureText", "precomposedStringWithCanonicalMapping",
            "N6/E10 refused", "N2 refused", "tendcf-safeguard-policy-update-v1",
            # consent mode (MEDIUM-5, Option 1)
            "sign-governance", "--consent-mode", "consent_mode", "ConsentMode", "runSigningCeremony", "classifyRecord",
        ]
        for tok in required:
            with self.subTest(token=tok):
                self.assertIn(tok, text)

    def test_consent_mode_is_cryptographically_bound_and_versioned(self) -> None:
        """The mode is part of HKDF sharedInfo AND the AES-GCM AAD (one string, `aadAndInfo`), so editing it in the blob JSON makes
        the seed unwrap fail. Static check only: proving it at runtime needs the Secure Enclave key (operator-run)."""
        text = _swift_text()
        m = re.search(r"func aadAndInfo\(\) -> Data \{(.*?)\n    \}", text, re.S)
        self.assertIsNotNone(m)
        assert m is not None
        body = m.group(1)
        self.assertIn("consentMode.rawValue", body)
        self.assertLess(body.index("kBlobPurpose"), body.index("consentMode.rawValue"))
        self.assertLess(body.index("consentMode.rawValue"), body.index("(host)"))
        # the same string feeds both the key derivation and the AEAD authentication, in `init` and in the signing ceremony
        self.assertEqual(text.count("sharedInfo: info"), 2)
        self.assertEqual(text.count("authenticating: info"), 2)
        self.assertEqual(text.count("let info = envStub.aadAndInfo()") + text.count("let info = env.aadAndInfo()"), 2)
        self.assertRegex(text, r"kBlobFormatVersion: Int64 = 2\b")
        self.assertIn('"consent_mode": .string(consentMode.rawValue)', text)  # in the canonical blob JSON
        self.assertEqual(text.count('"consent_mode": .string('), 3)  # blob JSON, `init` report, `verify-blob` report

    def test_forbidden_tokens_absent(self) -> None:
        text = _swift_text()
        # No shelling out, no network, no daemon/XPC, no keychain item, no test back-doors in the security binary.
        forbidden = [
            "NSTask", "posix_spawn", "execv", "system(", "popen(", "URLSession", "socket(", "NSXPCConnection", "SecItemAdd",
            "kSecAttrAccessGroup", "get-task-allow", "TENDCF_TEST", "TENDCF_SKIP", "TENDCF_ALLOW_SIMULATED", "debugPrint", "NSLog(",
        ]
        for tok in forbidden:
            with self.subTest(token=tok):
                self.assertNotIn(tok, text)

    def test_unicode_range_table_parity_with_v11_contract(self) -> None:
        body = _region("unicode14-safe-ranges")
        nums = [int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]+)", body)]
        expected = [n for lo, hi in V11C.UNICODE_14_SAFE_RANGES for n in (lo, hi)]
        self.assertEqual(len(nums), len(expected))
        self.assertEqual(nums, expected)

    def test_r9_disclosure_text_parity(self) -> None:
        m = re.search(r'kR9DisclosureText = "(.*)"\s*$', _region("r9-disclosure"), re.M)
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(m.group(1), V11C.SAFEGUARD_R9_DISCLOSURE_TEXT)
        self.assertEqual(hashlib.sha256(m.group(1).encode()).hexdigest(), V11C.SAFEGUARD_R9_DISCLOSURE_SHA256)

    def test_display_gap_enum_parity(self) -> None:
        text = _swift_text()
        for var, py in (("kDisplayGapCodes", V11C.DISPLAY_GAP_CODES), ("kDisplayGapScopes", V11C.DISPLAY_GAP_SCOPES)):
            m = re.search(rf"private let {var}: Set<String> = \[(.*?)\]", text, re.S)
            self.assertIsNotNone(m, var)
            assert m is not None
            self.assertEqual(set(re.findall(r'"([a-z_]+)"', m.group(1))), set(py), var)
        self.assertEqual(V11C.DISPLAY_GAP_MAX_COUNT, 2**31)
        self.assertIn("kDisplayGapMaxCount: Int64 = 2_147_483_648", text)

    def test_safeguard_constants_parity(self) -> None:
        text = _swift_text()
        self.assertIn('"' + V11C.SAFEGUARD_UPDATE_DOMAIN_SEP.rstrip("\n"), text)
        for cat in (V11C.SAFEGUARD_DESTRUCTIVE, V11C.SAFEGUARD_MASS_BLAST_RADIUS, V11C.SAFEGUARD_PRIVILEGE_SURFACE):
            self.assertIn(f'"{cat}"', text)
        self.assertIn(f"kSafeguardUpdateMaxBytes = {V11C.SAFEGUARD_UPDATE_MAX_BYTES}", text)
        self.assertIn(f"kSafeguardPolicyMaxBytes = {V11C.SAFEGUARD_MAX_POLICY_BYTES}", text)

    def test_build_script_contract(self) -> None:
        text = BUILD_SH.read_text(encoding="utf-8")
        for tok in ("--options runtime", "--force", "--sign -", "-warnings-as-errors", "--verify --strict", "trap cleanup EXIT"):
            with self.subTest(token=tok):
                self.assertIn(tok, text)
        self.assertNotIn("|| true", text, "a codesign failure must never be masked")
        self.assertTrue(os.access(BUILD_SH, os.X_OK), "build.sh must be executable")

    def test_probe_script_contract(self) -> None:
        text = PROBE_SH.read_text(encoding="utf-8")
        for tok in ("id -u", "mktemp -d", "trap cleanup EXIT", "verify_record_signature", "validate_approval_record_shape",
                    "owner_sign_fixtures.py", "--help", "get-task-allow", "DYLD_INSERT_LIBRARIES", "lldb"):
            with self.subTest(token=tok):
                self.assertIn(tok, text)
        self.assertTrue(os.access(PROBE_SH, os.X_OK), "h1_probe.sh must stay runnable for the operator")

    def test_ci_shellchecks_owner_sign_scripts(self) -> None:
        yml = CHECK_YML.read_text(encoding="utf-8")
        self.assertRegex(yml, r"shellcheck [^\n]*deploy/darwin/owner-sign/\*\.sh")
        self.assertIn("unittest discover -s tests/darwin", yml)

    def test_readme_does_not_overclaim(self) -> None:
        text = README.read_text(encoding="utf-8")
        for stale in ("renders the complete non-truncated canonical briefing directly to `/dev/tty`", "wipes helper-controlled secret buffers with `memset_s`"):
            self.assertNotIn(stale, text)
        for must in ("best-effort", "check-transaction", "standing-application", "not defended"):
            self.assertIn(must, text)


class FixtureValidityTests(unittest.TestCase):
    """The real-tool fixtures are well-formed under the real validators when signed with the throwaway test seed."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.fx = shared_fixtures()

    def _sign(self, rec: dict[str, Any]) -> dict[str, Any]:
        payload = AE.signing_payload_bytes({**rec, "signature": PLACEHOLDER})
        return {**rec, "signature": "ed25519-sig:" + FX.SIGNER.sign(SEED, payload).hex()}

    def test_per_change_cases_accepted_by_real_validators(self) -> None:
        for case in FX.CASES:
            with self.subTest(case=case):
                rec, brief = self.fx.per_change(case)
                self.assertEqual(AE.canonical_sha256(brief), rec.get("briefing_sha256"))
                signed = self._sign(rec)
                AE.validate_approval_record_shape(signed)
                AE.verify_record_signature(signed)

    def test_governance_fixtures_accepted_by_real_validators(self) -> None:
        fx = FX.RealFixtures()
        try:
            with U1._env():
                en = FX.enrollment_active_record(fx.dev)
        finally:
            fx.close()
        for rec in (en, FX.enrollment_revoked_record()):
            with self.subTest(state=rec["grant_state"]):
                signed = self._sign(rec)
                AE.validate_approval_record_shape(signed)
                AE.verify_record_signature(signed)

    def test_signature_check_is_not_vacuous(self) -> None:
        rec, _ = self.fx.per_change("update-accept")
        signed = self._sign(rec)
        signed["approval_seq"] += 1
        with self.assertRaises(AE.SignatureError):
            AE.verify_record_signature(signed)


# --------------------------------------------------------------------------------------------------------------------
# 2. Native helper tests (macOS only; no Secure Enclave, no Touch ID, no dialogs)
# --------------------------------------------------------------------------------------------------------------------


class Result:
    def __init__(self, cp: subprocess.CompletedProcess[bytes]) -> None:
        self.rc = cp.returncode
        self.out = cp.stdout.decode("utf-8", "replace")
        self.err = cp.stderr.decode("utf-8", "replace")

    def json(self) -> dict[str, Any]:
        return json.loads(self.out)


def _clean_env(**extra: str) -> dict[str, str]:
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.environ.get("HOME", "/var/empty"), "LANG": "en_US.UTF-8"}
    env.update(extra)
    return env


@unittest.skipUnless(IS_DARWIN, "native helper tests need macOS (swiftc, codesign)")
class HelperBase(unittest.TestCase):
    binary: Path
    work: Path
    fx: FX.RealFixtures

    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = shared_binary()
        cls.fx = shared_fixtures()
        cls.work = Path(tempfile.mkdtemp(prefix="cls-", dir=shared_work_dir())).resolve()
        cls.work.chmod(0o700)

    # -- plumbing -------------------------------------------------------------------------------------------------
    @classmethod
    def _path(cls, suffix: str = ".json") -> Path:
        return cls.work / f"f{next(_COUNTER)}{suffix}"

    def run_helper(self, *args: str, env: dict[str, str] | None = None, binary: Path | None = None) -> Result:
        cp = subprocess.run(
            [str(binary or self.binary), *args], stdin=subprocess.DEVNULL, capture_output=True, env=env or _clean_env(),
            timeout=120, check=False,
        )
        return Result(cp)

    def check(
        self,
        prop: Any | None,
        brief: Any | None = None,
        *,
        host: str = HOST,
        signer: str | None = None,
        raw_prop: bytes | None = None,
        raw_brief: bytes | None = None,
    ) -> Result:
        pp = self._path(".proposal.json")
        pp.write_bytes(raw_prop if raw_prop is not None else jcs(prop))
        args = ["check-transaction", "--host", host, "--signer", signer or (prop or {}).get("signer", OWNER), "--proposal", str(pp)]
        if raw_brief is not None or brief is not None:
            bp = self._path(".briefing.json")
            bp.write_bytes(raw_brief if raw_brief is not None else jcs(brief))
            args += ["--briefing", str(bp)]
        return self.run_helper(*args)

    def refused(self, res: Result, rc: int, needle: str) -> None:
        self.assertEqual(res.rc, rc, f"expected rc {rc}: {res.err!r} {res.out[:200]!r}")
        self.assertIn(needle, res.err)
        self.assertEqual(res.out, "", "a refusal must print nothing on stdout")

    def ok(self, res: Result) -> dict[str, Any]:
        self.assertEqual(res.rc, 0, res.err)
        return res.json()

    def sign_placeholder_record(self, out: dict[str, Any], seed: bytes = SEED) -> bytes:
        """Sign the helper's reported payload with a throwaway seed; return the assembled record bytes."""
        payload = bytes.fromhex(out["signing_payload_hex"])
        sig = "ed25519-sig:" + FX.SIGNER.sign(seed, payload).hex()
        text = out["signed_record_with_placeholder_signature"]
        self.assertEqual(text.count(out["placeholder_signature"]), 1)
        return text.replace(out["placeholder_signature"], sig).encode()

    def synthetic_blob(
        self,
        signer: str = OWNER,
        host: str = HOST,
        mode: int = 0o600,
        consent: str = "strict",
        overrides: dict[str, Any] | None = None,
        drop: tuple[str, ...] = (),
    ) -> Path:
        """A structurally valid but cryptographically meaningless key blob. It holds no key; `sign` can never get past it."""
        def b64(n: int) -> str:
            return base64.b64encode(bytes([7]) * n).decode()

        blob: dict[str, Any] = {
            "format_version": 2, "purpose": "tendcf-v11-owner-ed25519-se-wrap", "consent_mode": consent, "host": host, "key_id": signer,
            "se_public_key_x963_b64": b64(65), "se_private_key_blob_b64": b64(40), "ephemeral_public_key_x963_b64": b64(65),
            "salt_b64": b64(32), "aes_gcm_combined_b64": b64(12 + 32 + 16),
        }
        blob.update(overrides or {})
        for k in drop:
            blob.pop(k)
        p = self._path(".blob.json")
        p.write_bytes(jcs(blob))
        p.chmod(mode)
        return p

    def sign_args(self, blob: Path, rec: dict[str, Any], brief: dict[str, Any] | None, out: Path, *, signer: str = OWNER, host: str = HOST) -> list[str]:
        pp = self._path(".proposal.json")
        pp.write_bytes(jcs(rec))
        args = ["sign", "--blob", str(blob), "--host", host, "--signer", signer, "--proposal", str(pp), "--out", str(out)]
        if brief is not None:
            bp = self._path(".briefing.json")
            bp.write_bytes(jcs(brief))
            args += ["--briefing", str(bp)]
        return args

    def gov_args(self, blob: Path, rec: dict[str, Any], out: Path, *, signer: str = OWNER, host: str = HOST) -> list[str]:
        pp = self._path(".proposal.json")
        pp.write_bytes(jcs(rec))
        return ["sign-governance", "--blob", str(blob), "--host", host, "--signer", signer, "--proposal", str(pp), "--out", str(out)]


# -- positive: payload and assembled records equal what the repo's own tools produce ------------------------------------


class PerChangePositiveTests(HelperBase):
    def test_every_real_case_matches_validator_payload_and_signs_to_identical_bytes(self) -> None:
        for case in FX.CASES:
            with self.subTest(case=case):
                rec, brief = self.fx.per_change(case)
                out = self.ok(self.check(rec, brief))
                self.assertEqual(out["kind"], "per-change")
                self.assertTrue(out["sign_permitted"])
                self.assertEqual((out["required_subcommand"], out["required_consent_mode"]), ("sign", "strict-or-delegated"))
                self.assertEqual(out["confirm_phrase"], rec["verdict"])
                self.assertEqual(out["briefing_sha256"], rec["briefing_sha256"])
                self.assertEqual(
                    out["touch_id_reason"],
                    f'tendcf {rec["verdict"]} {brief["host_id"]} v{brief["new_release_version"]}'
                    f' prop={rec["proposed_sha256"][7:19]} nonce={rec["nonce"][:12]} brief={rec["briefing_sha256"][7:19]}',
                )
                # The payload the helper would sign is exactly what the validator verifies against.
                self.assertEqual(bytes.fromhex(out["signing_payload_hex"]), AE.signing_payload_bytes({**rec, "signature": PLACEHOLDER}))
                signed = self.sign_placeholder_record(out)
                parsed = json.loads(signed)
                AE.validate_approval_record_shape(parsed)
                AE.verify_record_signature(parsed)
                # Byte-identical to the repo's own signing path (deterministic Ed25519 over canonical bytes).
                self.assertEqual(signed, U1._H._sign_approval_record(rec, SEED))

    def test_per_change_prompt_at_maximum_field_lengths(self) -> None:
        rec, brief = self.fx.per_change("update-accept")
        brief["host_id"] = "h" * 128
        brief["new_release_version"] = 2**53 - 1
        rec["nonce"] = "\\" * 128
        rec["briefing_sha256"] = AE.canonical_sha256(brief)
        reason = self.ok(self.check(rec, brief))["touch_id_reason"]
        escaped_nonce = "\\" * 24
        self.assertEqual(
            reason,
            f'tendcf accept {brief["host_id"]} v{brief["new_release_version"]}'
            f' prop={rec["proposed_sha256"][7:19]} nonce={escaped_nonce} brief={rec["briefing_sha256"][7:19]}',
        )
        self.assertLessEqual(len(reason.encode()), 384)

    def test_display_shows_what_is_being_signed(self) -> None:
        rec, brief = self.fx.per_change("update-reject")
        out = self.ok(self.check(rec, brief))
        text = out["display_text"]
        for needle in (rec["proposed_sha256"], rec["briefing_sha256"], rec["nonce"], "Display Complete: yes", "Verdict:          reject",
                       "Refused (reasons you are signing):", rec["refused"][0], f"-> v{brief['new_release_version']}", brief["host_id"]):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)
        # The full canonical briefing is rendered, not a summary of it.
        self.assertIn(jcs(brief).decode(), text)
        self.assertRegex(out["touch_id_reason"], r"^tendcf reject \S+ v\d+ prop=[0-9a-f]{12} nonce=\S{1,12} brief=[0-9a-f]{12}$")

    def test_first_adoption_has_null_old_release_version(self) -> None:
        rec, brief = self.fx.per_change("first-accept")
        self.assertIsNone(brief["old_release_version"], "fixture should be a real first adoption")
        out = self.ok(self.check(rec, brief))
        self.assertIn("<none: first adoption>", out["display_text"])

    def test_unsafe_characters_in_briefing_are_shown_escaped_never_raw(self) -> None:
        rec, brief = self.fx.per_change("update-accept")
        evil = "A\x1b[31mB\x7fC\x85D\u202eE\u200bF\u00a0G\ufeffH\ue000I\u2028J\x00K"
        brief["summary"] = [evil]
        rec["briefing_sha256"] = AE.canonical_sha256(brief)
        out = self.ok(self.check(rec, brief))
        shown = out["display_text"] + out["touch_id_reason"] + out["confirm_phrase"]
        self.assertIsNone(re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f\u00a0\u200b-\u200f\u2028-\u202e\ufeff\ue000]", shown), repr(shown))
        for esc in ("1B", "7F", "85", "202E", "200B", "A0", "FEFF", "E000", "2028", "0"):
            self.assertIn("\\u{" + esc + "}", out["display_text"])

    def test_negative_control_unsafe_in_proposal_is_refused_not_shown(self) -> None:
        rec, brief = self.fx.per_change("update-reject")
        rec["refused"] = ["bad\x1b[2Jreason"]
        self.refused(self.check(rec, brief), RC_POLICY, "outside the Unicode 14.0 safe repertoire")


# -- negative: per-change ---------------------------------------------------------------------------------------------


Mut = Callable[[dict[str, Any], dict[str, Any]], None]


def _drop(key: str) -> Mut:
    return lambda rec, brief: rec.pop(key)


def _set(key: str, value: Any) -> Mut:
    return lambda rec, brief: rec.__setitem__(key, value)


def _bset(key: str, value: Any) -> Mut:
    return lambda rec, brief: brief.__setitem__(key, value)


def _vb(key: str, value: Any) -> Mut:
    return lambda rec, brief: brief["v11_briefing"].__setitem__(key, value)


def _vb_drop(key: str) -> Mut:
    return lambda rec, brief: brief["v11_briefing"].pop(key)


def _gap(code: str = "diff_lines_cap", scope: str = "file", count: int = 3) -> dict[str, Any]:
    return {"complete": False, "reasons": [{"code": code, "count": count, "scope": scope}]}


def _flip_last(s: str) -> str:
    return s[:-1] + ("0" if s[-1] != "0" else "1")


# (name, case, mutate, rebind-briefing-sha, stderr needle)
PER_CHANGE_NEGATIVES: list[tuple[str, str, Mut, bool, str]] = [
    # hash formats: the original sha256: bug class
    ("proposed-bare-hex", "update-accept", lambda r, b: r.__setitem__("proposed_sha256", r["proposed_sha256"][7:]), False, "proposal.proposed_sha256"),
    ("proposed-uppercase", "update-accept", lambda r, b: r.__setitem__("proposed_sha256", "sha256:" + r["proposed_sha256"][7:].upper()), False, "proposal.proposed_sha256"),
    ("proposed-short", "update-accept", lambda r, b: r.__setitem__("proposed_sha256", r["proposed_sha256"][:-2]), False, "proposal.proposed_sha256"),
    ("baseline-bare-hex", "update-accept", lambda r, b: r.__setitem__("baseline_sha256", r["baseline_sha256"][7:]), False, "proposal.baseline_sha256"),
    ("baseline-non-string", "update-accept", _set("baseline_sha256", 7), False, "baseline_sha256 must be a string"),
    ("briefing-sha-bare-hex", "update-accept", lambda r, b: r.__setitem__("briefing_sha256", r["briefing_sha256"][7:]), False, "briefing_sha256"),
    ("briefing-sha-mismatch", "update-accept", lambda r, b: r.__setitem__("briefing_sha256", _flip_last(r["briefing_sha256"])), False, "does not match canonical briefing"),
    ("briefing-sha-int", "update-accept", _set("briefing_sha256", 5), False, "briefing_sha256 must be a string"),
    ("briefing-sha-null", "update-accept", _set("briefing_sha256", None), False, "briefing_sha256 must be a string"),
    ("briefing-sha-list", "update-accept", _set("briefing_sha256", ["x"]), False, "briefing_sha256 must be a string"),
    ("briefing-sha-missing-on-accept", "update-accept", _drop("briefing_sha256"), False, "required on every accept"),
    ("briefing-sha-missing-first-accept", "first-accept", _drop("briefing_sha256"), False, "required on every accept"),
    ("briefing-tampered-after-binding", "update-accept", lambda r, b: b.__setitem__("summary", b["summary"] + ["extra line"]), False, "does not match canonical briefing"),
    ("briefing-tampered-extra-key", "update-accept", lambda r, b: b["v11_briefing"].__setitem__("note", "x"), False, "does not match canonical briefing"),
    # briefing <-> proposal bindings (hash re-bound so only the binding check can fire)
    ("briefing-host-mismatch", "update-accept", _bset("host", "ed25519:" + "1" * 64), True, "briefing.host does not match"),
    ("briefing-proposed-mismatch", "update-accept", _bset("proposed_sha256", "sha256:" + "1" * 64), True, "briefing.proposed_sha256 does not match"),
    ("briefing-ceremony-mismatch", "update-accept", lambda r, b: b.__setitem__("ceremony_class", "baseline" if b["ceremony_class"] != "baseline" else "privileged"), True, "briefing.ceremony_class does not match"),
    ("briefing-baseline-mismatch", "update-accept", _bset("baseline_sha256", "sha256:" + "2" * 64), True, "briefing.baseline_sha256 does not match"),
    ("briefing-baseline-non-string", "update-accept", _bset("baseline_sha256", 5), True, "baseline_sha256 must be a sha256 string or null"),
    ("briefing-schema-version", "update-accept", _bset("schema_version", 10), True, "briefing.schema_version must be 11"),
    ("briefing-host-id-missing", "update-accept", lambda r, b: b.pop("host_id"), True, "briefing.host_id"),
    ("briefing-host-id-esc", "update-accept", _bset("host_id", "mac\x1b[2J"), True, "briefing.host_id"),
    ("briefing-host-id-empty", "update-accept", _bset("host_id", ""), True, "briefing.host_id"),
    ("briefing-host-id-non-string", "update-accept", _bset("host_id", 7), True, "briefing.host_id"),
    ("new-release-version-missing", "update-accept", lambda r, b: b.pop("new_release_version"), True, "new_release_version"),
    ("new-release-version-negative", "update-accept", _bset("new_release_version", -1), True, "new_release_version"),
    ("new-release-version-string", "update-accept", _bset("new_release_version", "2"), True, "new_release_version"),
    ("new-release-version-bool", "update-accept", _bset("new_release_version", True), True, "new_release_version"),
    ("old-release-version-string", "update-accept", _bset("old_release_version", "1"), True, "old_release_version"),
    ("old-release-version-negative", "update-accept", _bset("old_release_version", -3), True, "old_release_version"),
    ("old-release-version-missing", "update-accept", lambda r, b: b.pop("old_release_version"), True, "old_release_version"),
    ("v11-briefing-missing", "update-accept", lambda r, b: b.pop("v11_briefing"), True, "v11_briefing is missing"),
    ("truncated-missing", "update-accept", _vb_drop("briefing_truncated"), True, "briefing_truncated must be a boolean"),
    ("truncated-string", "update-accept", _vb("briefing_truncated", "false"), True, "briefing_truncated must be a boolean"),
    ("truncated-int", "update-accept", _vb("briefing_truncated", 0), True, "briefing_truncated must be a boolean"),
    ("truncated-true-on-accept", "update-accept", _vb("briefing_truncated", True), True, "briefing_truncated == false"),
    ("completeness-missing", "update-accept", _vb_drop("display_completeness"), True, "display_completeness"),
    ("completeness-incomplete-on-accept", "update-accept", _vb("display_completeness", _gap()), True, "accept requires display_completeness.complete == true"),
    ("summary-not-list", "update-accept", _bset("summary", "text"), True, "briefing.summary must be a list of strings"),
    ("summary-non-string-item", "update-accept", _bset("summary", ["ok", 3]), True, "briefing.summary must be a list of strings"),
    # record fields
    ("schema-version-10", "update-accept", _set("schema_version", 10), True, "schema_version must be 11"),
    ("schema-version-12", "update-accept", _set("schema_version", 12), True, "schema_version must be 11"),
    ("schema-version-string", "update-accept", _set("schema_version", "11"), True, "schema_version must be 11"),
    ("schema-version-bool", "update-accept", _set("schema_version", True), True, "schema_version must be 11"),
    ("sig-alg-other", "update-accept", _set("sig_alg", "p256"), True, "sig_alg must be 'ed25519'"),
    ("extra-field", "update-accept", _set("covered_signers", [OWNER]), True, "disallowed field"),
    ("signature-present", "update-accept", _set("signature", PLACEHOLDER), True, "disallowed field 'signature'"),
    ("approval-seq-negative", "update-accept", _set("approval_seq", -1), True, "approval_seq"),
    ("approval-seq-string", "update-accept", _set("approval_seq", "2"), True, "approval_seq"),
    ("approval-seq-bool", "update-accept", _set("approval_seq", True), True, "approval_seq"),
    ("verdict-unknown", "update-accept", _set("verdict", "approve"), True, "verdict must be accept, reject, or withdraw"),
    ("verdict-missing", "update-accept", _drop("verdict"), True, "missing required field 'verdict'"),
    ("ceremony-class-unknown", "update-accept", _set("ceremony_class", "bogus"), True, "ceremony_class"),
    ("nonce-too-short", "update-accept", _set("nonce", "a" * 21), True, "length must be 22..128"),
    ("nonce-too-long", "update-accept", _set("nonce", "a" * 129), True, "length must be 22..128"),
    ("nonce-space", "update-accept", _set("nonce", "a" * 21 + " "), True, "printable ASCII"),
    ("nonce-non-ascii", "update-accept", _set("nonce", "a" * 21 + "é"), True, "printable ASCII"),
    ("record-kind-unknown", "update-accept", _set("record_kind", "per-changes"), True, "E4 refused: unsupported record kind"),
    ("record-kind-missing", "update-accept", _drop("record_kind"), True, "E4 refused: unsupported record kind"),
    ("host-key-uppercase", "update-accept", _set("host", "ed25519:" + HOST[8:].upper()), True, "proposal.host"),
    ("signer-key-short", "update-accept", _set("signer", OWNER[:-2]), True, "--signer must be"),
    # reject / withdraw semantics
    ("reject-without-refused", "update-reject", _drop("refused"), True, "requires non-empty string array 'refused'"),
    ("reject-empty-refused", "update-reject", _set("refused", []), True, "requires non-empty string array 'refused'"),
    ("reject-non-string-refused", "update-reject", _set("refused", ["ok", 1]), True, "requires non-empty string array 'refused'"),
    ("accept-with-refused", "update-accept", _set("refused", ["x"]), True, "only permitted when verdict is 'reject'"),
    ("withdraw-with-refused", "update-withdraw", _set("refused", ["x"]), True, "only permitted when verdict is 'reject'"),
    # malformed (as opposed to merely incomplete) display data is refused even for a reject
    ("reject-malformed-completeness", "update-reject", _vb("display_completeness", {"complete": True}), True, "display_completeness"),
    ("reject-truncated-not-bool", "update-reject", _vb("briefing_truncated", None), True, "briefing_truncated must be a boolean"),
    ("reject-briefing-sha-wrong", "update-reject", lambda r, b: r.__setitem__("briefing_sha256", "sha256:" + "3" * 64), False, "does not match canonical briefing"),
]

# Non-canonical display_completeness documents; each must also be rejected by the repo's own parser (parity).
COMPLETENESS_MALFORMED: list[tuple[str, Any]] = [
    ("extra-key", {"complete": True, "reasons": [], "x": 1}),
    ("missing-reasons", {"complete": True}),
    ("complete-int", {"complete": 1, "reasons": []}),
    ("complete-string", {"complete": "true", "reasons": []}),
    ("reasons-not-list", {"complete": True, "reasons": {}}),
    ("complete-true-with-reasons", {"complete": True, "reasons": _gap()["reasons"]}),
    ("complete-false-without-reasons", {"complete": False, "reasons": []}),
    ("unknown-code", _gap(code="made_up_code")),
    ("unknown-scope", _gap(scope="everywhere")),
    ("count-zero", _gap(count=0)),
    ("count-negative", _gap(count=-1)),
    ("count-too-big", _gap(count=2**31 + 1)),
    ("count-string", _gap(count="3")),  # type: ignore[arg-type]
    ("reason-extra-key", {"complete": False, "reasons": [{"code": "diff_lines_cap", "count": 1, "scope": "file", "x": 1}]}),
    ("reason-missing-key", {"complete": False, "reasons": [{"code": "diff_lines_cap", "scope": "file"}]}),
    ("duplicate-pair", {"complete": False, "reasons": [{"code": "diff_lines_cap", "count": 1, "scope": "file"}, {"code": "diff_lines_cap", "count": 2, "scope": "file"}]}),
    ("unsorted", {"complete": False, "reasons": [{"code": "diff_lines_cap", "count": 1, "scope": "tree"}, {"code": "diff_lines_cap", "count": 1, "scope": "file"}]}),
    ("not-object", [True, []]),
    ("null", None),
]


class PerChangeNegativeTests(HelperBase):
    def test_unmutated_cases_are_accepted(self) -> None:
        """Positive control for every negative below: the same records, untouched, pass."""
        for case in FX.CASES:
            with self.subTest(case=case):
                rec, brief = self.fx.per_change(case)
                self.assertTrue(self.ok(self.check(rec, brief))["sign_permitted"])

    def test_every_per_change_refusal_names_its_check(self) -> None:
        for name, case, mutate, rebind, needle in PER_CHANGE_NEGATIVES:
            with self.subTest(name=name):
                rec, brief = self.fx.per_change(case)
                mutate(rec, brief)
                if rebind and isinstance(rec.get("briefing_sha256"), str):
                    rec["briefing_sha256"] = AE.canonical_sha256(brief)
                self.refused(self.check(rec, brief), RC_POLICY, needle)

    def test_malformed_display_completeness_refused_and_parity_with_python(self) -> None:
        for name, doc in COMPLETENESS_MALFORMED:
            for case in ("update-accept", "update-reject"):
                with self.subTest(name=name, case=case):
                    with self.assertRaises(V11C.DisplayCompletenessError):
                        V11C.DisplayCompleteness.from_doc(doc)
                    rec, brief = self.fx.per_change(case)
                    brief["v11_briefing"]["display_completeness"] = copy.deepcopy(doc)
                    rec["briefing_sha256"] = AE.canonical_sha256(brief)
                    self.refused(self.check(rec, brief), RC_POLICY, "display_completeness")

    def test_incomplete_display_is_refused_on_accept_but_shown_on_reject_and_withdraw(self) -> None:
        gap = _gap()
        V11C.DisplayCompleteness.from_doc(gap)  # the gap document itself is canonical
        for case, shown in (("update-reject", True), ("update-withdraw", True), ("update-accept", False)):
            with self.subTest(case=case):
                rec, brief = self.fx.per_change(case)
                brief["v11_briefing"]["display_completeness"] = copy.deepcopy(gap)
                rec["briefing_sha256"] = AE.canonical_sha256(brief)
                res = self.check(rec, brief)
                if shown:
                    out = self.ok(res)
                    self.assertIn("Display Complete: NO - gaps:", out["display_text"])
                    self.assertIn("diff_lines_cap", out["display_text"])
                else:
                    self.refused(res, RC_POLICY, "accept requires display_completeness.complete == true")
        for case, shown in (("update-reject", True), ("update-accept", False)):
            with self.subTest(case=case, truncated=True):
                rec, brief = self.fx.per_change(case)
                brief["v11_briefing"]["briefing_truncated"] = True
                rec["briefing_sha256"] = AE.canonical_sha256(brief)
                res = self.check(rec, brief)
                if shown:
                    self.assertIn("truncated flag set", self.ok(res)["display_text"])
                else:
                    self.refused(res, RC_POLICY, "briefing_truncated == false")

    def test_briefing_sha_not_required_on_reject_but_bound_when_present(self) -> None:
        rec, brief = self.fx.per_change("update-reject")
        rec.pop("briefing_sha256")
        out = self.ok(self.check(rec, brief))
        self.assertIsNone(out["briefing_sha256"])
        self.assertIn("<not bound by this record>", out["display_text"])

    def test_pinned_identity_mismatches(self) -> None:
        rec, brief = self.fx.per_change("update-accept")
        other = "ed25519:" + "9" * 64
        self.refused(self.check(rec, brief, signer=other), RC_POLICY, "proposal.signer does not match pinned --signer")
        self.refused(self.check(rec, brief, host=other), RC_POLICY, "proposal.host does not match pinned --host")
        # The device host key may never be the signer, even when both pins agree with the record.
        host_signer = copy.deepcopy(rec)
        host_signer["signer"] = HOST
        self.refused(self.check(host_signer, brief, signer=HOST), RC_POLICY, "device host key may never be signer")
        for bad in ("ed25519:" + "A" * 64, "ed25519:" + "a" * 63, "rsa:" + "a" * 64, "ed25519:"):
            with self.subTest(pin=bad):
                self.assertEqual(self.check(rec, brief, host=bad).rc, RC_POLICY)
                self.assertEqual(self.check(rec, brief, signer=bad).rc, RC_POLICY)
        self.assertEqual(self.check(rec, brief, host="").rc, RC_USAGE)

    def test_per_change_requires_briefing_and_governance_takes_none(self) -> None:
        rec, brief = self.fx.per_change("update-accept")
        self.refused(self.check(rec, None), RC_USAGE, "requires --briefing")
        self.refused(self.check(FX.enrollment_revoked_record(), brief), RC_USAGE, "takes no --briefing")


# -- strict JSON / JCS --------------------------------------------------------------------------------------------------


class StrictJsonTests(HelperBase):
    def _base(self) -> tuple[dict[str, Any], dict[str, Any], bytes]:
        rec, brief = self.fx.per_change("update-accept")
        return rec, brief, jcs(rec)

    def test_canonical_control_passes(self) -> None:
        _, brief, raw = self._base()
        self.ok(self.check(None, brief, raw_prop=raw, signer=OWNER))

    def test_non_canonical_or_malformed_proposals_refused(self) -> None:
        rec, brief, raw = self._base()
        text = raw.decode()
        seq = f'"approval_seq":{rec["approval_seq"]}'
        self.assertIn(seq, text)
        nonce = '"nonce":"' + rec["nonce"] + '"'
        self.assertIn(nonce, text)
        reordered = json.dumps(dict(reversed(list(rec.items()))), separators=(",", ":"), ensure_ascii=False).encode()
        self.assertNotEqual(reordered, raw)
        cases: list[tuple[str, bytes, set[int], str]] = [
            ("trailing-newline", raw + b"\n", {RC_JSON, RC_POLICY}, ""),
            ("leading-space", b" " + raw, {RC_JSON, RC_POLICY}, ""),
            ("pretty", json.dumps(rec, indent=1, sort_keys=True).encode(), {RC_POLICY}, "not byte-identical canonical"),
            ("reordered-keys", reordered, {RC_POLICY}, "not byte-identical canonical"),
            ("duplicate-key", raw.replace(b'"verdict":"accept"', b'"verdict":"accept","verdict":"accept"'), {RC_JSON}, "duplicate object key"),
            ("float-fraction", text.replace(seq, seq + ".0").encode(), {RC_JSON}, "integers only"),
            ("float-exponent", text.replace(seq, seq + "e0").encode(), {RC_JSON}, "integers only"),
            ("negative-zero", text.replace(seq, '"approval_seq":-0').encode(), {RC_JSON}, "-0"),
            ("leading-zero", text.replace(seq, '"approval_seq":02').encode(), {RC_JSON}, "leading zero"),
            ("int64-overflow", text.replace(seq, '"approval_seq":9223372036854775808').encode(), {RC_JSON}, "Int64"),
            ("beyond-js-safe-int", text.replace(seq, '"approval_seq":9007199254740993').encode(), {RC_JSON}, "safe JCS range"),
            ("escaped-ascii", text.replace(nonce, '"nonce":"\\u0061' + rec["nonce"][1:] + '"').encode(), {RC_POLICY}, "not byte-identical canonical"),
            ("lone-high-surrogate", text.replace(nonce, '"nonce":"\\ud800' + rec["nonce"][1:] + '"').encode(), {RC_JSON}, "surrogate"),
            ("lone-low-surrogate", text.replace(nonce, '"nonce":"\\udc00' + rec["nonce"][1:] + '"').encode(), {RC_JSON}, "surrogate"),
            ("invalid-utf8", raw.replace(b'"verdict"', b'"verd\xffct"'), {RC_JSON}, "UTF-8"),
            ("bom", b"\xef\xbb\xbf" + raw, {RC_JSON, RC_POLICY}, ""),
            ("unescaped-control", raw.replace(b'"verdict":"accept"', b'"verdict":"acc\tept"'), {RC_JSON}, "control byte"),
            ("depth-bomb", b'{"a":' + b"[" * 200 + b"]" * 200 + b"}", {RC_JSON}, "nesting"),
            ("not-an-object", b"[1]", {RC_POLICY}, "root must be a JSON object"),
            ("empty", b"", {RC_JSON}, ""),
            ("literal-typo", raw.replace(b'"verdict":"accept"', b'"verdict":tru'), {RC_JSON}, ""),
        ]
        for name, blob, rcs, needle in cases:
            with self.subTest(name=name):
                res = self.check(None, brief, raw_prop=blob, signer=OWNER)
                self.assertIn(res.rc, rcs, f"{res.rc} {res.err!r}")
                self.assertIn(needle, res.err)
                self.assertEqual(res.out, "")

    def test_non_canonical_briefing_refused(self) -> None:
        rec, brief, raw = self._base()
        braw = jcs(brief)
        ver = f'"new_release_version":{brief["new_release_version"]}'.encode()
        self.assertIn(ver, braw)
        for name, blob, rcs in (
            ("pretty", json.dumps(brief, indent=1).encode(), {RC_POLICY}),
            ("duplicate-key", braw.replace(b'"summary"', b'"summary":[],"summary"', 1), {RC_JSON}),
            ("float", braw.replace(ver, ver + b".0"), {RC_JSON}),
            ("trailing", braw + b" ", {RC_JSON, RC_POLICY}),
        ):
            with self.subTest(name=name):
                res = self.check(None, None, raw_prop=raw, raw_brief=blob, signer=OWNER)
                self.assertIn(res.rc, rcs, res.err)
                self.assertEqual(res.out, "")

    def test_input_files_must_be_plain_regular_files(self) -> None:
        _, brief, raw = self._base()
        bp = self._path(".briefing.json")
        bp.write_bytes(jcs(brief))
        real = self._path(".proposal.json")
        real.write_bytes(raw)
        link = self._path(".link.json")
        link.symlink_to(real)
        args = ["check-transaction", "--host", HOST, "--signer", OWNER, "--briefing", str(bp)]
        self.assertEqual(self.run_helper(*args, "--proposal", str(real)).rc, 0)
        self.refused(self.run_helper(*args, "--proposal", str(link)), RC_IO, "proposal")
        self.refused(self.run_helper(*args, "--proposal", str(self.work)), RC_IO, "not a regular file")
        self.refused(self.run_helper(*args, "--proposal", str(self.work / "does-not-exist.json")), RC_IO, "cannot open proposal")

    def test_usage_errors(self) -> None:
        for args, needle in (
            ((), "subcommand required"),
            (("frobnicate",), "unknown subcommand"),
            (("check-transaction", "--host", HOST), "check-transaction accepts"),
            (("check-transaction", "--host", HOST, "--host", HOST, "--signer", OWNER, "--proposal", "/x"), "duplicate flag"),
            (("check-transaction", "--host", HOST, "--signer", OWNER, "--proposal", "/x", "--bogus", "1"), "check-transaction accepts"),
            (("sign", "--host", HOST), "sign accepts"),
            (("init", "--blob", "/x", "--host", HOST, "--extra", "1"), "init accepts strictly"),
            (("init", "--blob", "/x", "--host", HOST), "init accepts strictly"),  # --consent-mode is required
            (("init", "--blob", "/x", "--host", HOST, "--consent-mode", "bogus"), "--consent-mode must be exactly"),
            (("init", "--blob", "/x", "--host", HOST, "--consent-mode", "Strict"), "--consent-mode must be exactly"),
            (("init", "--blob", "/x", "--host", HOST, "--consent-mode", ""), "missing required flag --consent-mode"),
            (("verify-blob", "--blob", "/x"), "verify-blob accepts strictly"),
            (("sign-governance", "--host", HOST), "sign-governance accepts strictly"),
            (("sign-governance", "--blob", "/x", "--host", HOST, "--signer", OWNER, "--proposal", "/x", "--out", "/x", "--briefing", "/x"),
             "sign-governance accepts strictly"),
        ):
            with self.subTest(args=args):
                self.refused(self.run_helper(*args), RC_USAGE, needle)


# -- repertoire + NFC: differential against the repo's own check ------------------------------------------------------------


class RepertoireDifferentialTests(HelperBase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.base_rec, cls.base_brief = cls.fx.per_change("update-reject")

    def _rec_with(self, text: str) -> dict[str, Any]:
        rec = copy.deepcopy(self.base_rec)
        rec["refused"] = ["x" + text + "y"]
        return rec

    def _helper(self, text: str) -> Result:
        return self.check(self._rec_with(text), self.base_brief)

    def _python_unsafe(self, text: str) -> bool:
        return V11C.check_v11_repertoire_and_nfc(self._rec_with(text)) is not None

    def test_range_edges_agree_with_v11_contract(self) -> None:
        points: set[int] = set()
        for lo, hi in V11C.UNICODE_14_SAFE_RANGES:
            points.update((lo, hi, lo - 1, hi + 1))
        points = {p for p in points if 0x20 <= p <= 0x10FFFF and not 0xD800 <= p <= 0xDFFF}
        # Plus every control / C1 / format / private-use class the review named.
        points.update((0x00, 0x08, 0x09, 0x0A, 0x0D, 0x1B, 0x7F, 0x80, 0x85, 0x9F, 0xA0, 0xAD, 0x200B, 0x200E, 0x202A, 0x202E, 0x2028,
                       0x2029, 0x2066, 0x2069, 0xFEFF, 0xFFFE, 0xFFFF, 0xE000, 0xF8FF, 0xF0000, 0x10FFFF))

        def one(cp: int) -> tuple[int, bool | None, Result | None]:
            return cp, self._python_unsafe(chr(cp)), self._helper(chr(cp))

        unsafe_seen = safe_seen = skipped = 0
        ordered = sorted(points)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for cp, py_unsafe, res in pool.map(one, ordered):
                if res is None or py_unsafe is None:
                    skipped += 1
                    continue
                if py_unsafe:
                    unsafe_seen += 1
                    self.assertEqual(res.rc, RC_POLICY, f"U+{cp:04X} is unsafe in Python but helper rc={res.rc} {res.err!r}")
                    self.assertTrue(
                        "safe repertoire" in res.err or "not NFC" in res.err or "canonical RFC 8785" in res.err, f"U+{cp:04X}: {res.err!r}"
                    )
                else:
                    safe_seen += 1
                    self.assertEqual(res.rc, 0, f"U+{cp:04X} is safe in Python but helper refused: {res.err!r}")
        self.assertGreater(unsafe_seen, 500)
        self.assertGreater(safe_seen, 500)
        self.assertLess(skipped, 20)

    def test_repertoire_refusal_is_for_the_repertoire_reason(self) -> None:
        """Not a side effect of canonical-form differences: the named scalar is reported as outside the table."""
        for cp in (0x1B, 0x7F, 0x85, 0x202E, 0x200B, 0xE000, 0x2028):
            with self.subTest(cp=hex(cp)):
                self.refused(self._helper(chr(cp)), RC_POLICY, f"U+{cp:X} outside the Unicode 14.0 safe repertoire")

    def test_nfc_agrees_with_python(self) -> None:
        samples = ["é", "é", "가", "한", "ä́", "Å", "Å", "ﬁ", "ẋ̣"]
        cps = [c for c in range(0x80, 0x30000) if not 0xD800 <= c < 0xE000 and not unicodedata.is_normalized("NFC", chr(c))]
        samples += [chr(c) for c in cps[:: max(1, len(cps) // 150)]]
        samples = list(dict.fromkeys(samples))
        saw_refusal = saw_accept = 0

        def one(s: str) -> tuple[str, bool | None, Result | None]:
            return s, self._python_unsafe(s), self._helper(s)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for s, py_unsafe, res in pool.map(one, samples):
                if res is None or py_unsafe is None:
                    continue
                if py_unsafe:
                    saw_refusal += 1
                    self.assertEqual(res.rc, RC_POLICY, f"{s!r} py-unsafe but helper rc={res.rc}")
                else:
                    saw_accept += 1
                    self.assertEqual(res.rc, 0, f"{s!r} py-safe but helper refused {res.err!r}")
        self.assertGreater(saw_refusal, 20)
        self.assertGreater(saw_accept, 0)
        self.refused(self._helper("é"), RC_POLICY, "is not NFC-normalized")


# -- governance: validated and displayed, never signed ------------------------------------------------------------------------


def _enroll_active(fx: FX.RealFixtures, **kw: Any) -> dict[str, Any]:
    with U1._env():
        return FX.enrollment_active_record(fx.dev, **kw)


def _safeguard(fx: FX.RealFixtures, **kw: Any) -> dict[str, Any]:
    with U1._env():
        return FX.safeguard_update_doc(fx.dev, **kw)


Gov = Callable[[dict[str, Any]], Any]


def _policy(key: str, value: Any) -> Gov:
    return lambda d: d["safeguard_policy"].__setitem__(key, value)


def _r9_on(d: dict[str, Any], sha: str | None = V11C.SAFEGUARD_R9_DISCLOSURE_SHA256, *, ack: bool = True) -> None:
    d["safeguard_policy"].update(disabled_categories=["destructive_delete_or_overwrite"], r9_disclosure_acknowledged=ack)
    if sha is None:
        d.pop("r9_disclosure_sha256", None)
    else:
        d["r9_disclosure_sha256"] = sha


ENROLL_ACTIVE_NEGATIVES: list[tuple[str, Gov, str]] = [
    ("signer-in-covered", lambda r: r.__setitem__("covered_signers", [OWNER]), "owner signer key may not appear in covered_signers"),
    ("host-in-covered", lambda r: r.__setitem__("covered_signers", [HOST]), "device host key may not appear in covered_signers"),
    ("covered-empty", lambda r: r.__setitem__("covered_signers", []), "non-empty list of key ids"),
    ("covered-not-list", lambda r: r.__setitem__("covered_signers", U1.ADVISOR_KEY), "non-empty list of key ids"),
    ("covered-bad-entry", lambda r: r.__setitem__("covered_signers", [5]), "key id strings"),
    ("covered-duplicate", lambda r: r.__setitem__("covered_signers", [U1.ADVISOR_KEY, U1.ADVISOR_KEY]), "duplicates"),
    ("covered-unsorted", lambda r: r.__setitem__("covered_signers", ["ed25519:" + "f" * 64, U1.ADVISOR_KEY]), "ascending byte order"),
    ("covered-malformed-key", lambda r: r.__setitem__("covered_signers", ["ed25519:XYZ"]), "ed25519"),
    ("mode-unknown", lambda r: r.__setitem__("mode", "always-yes"), "proposal.mode is invalid"),
    ("hold-seconds-on-standing-approval", lambda r: r.__setitem__("hold_seconds", 60), "only allowed for mode hold-window"),
    ("hold-window-without-seconds", lambda r: r.__setitem__("mode", "hold-window"), "requires hold_seconds"),
    ("hold-window-zero-seconds", lambda r: r.update(mode="hold-window", hold_seconds=0), "requires hold_seconds"),
    ("class-unknown", lambda r: r.__setitem__("class", "root"), "proposal.class is invalid"),
    ("developer-mode-string", lambda r: r.__setitem__("developer_mode", "false"), "developer_mode must be a boolean"),
    ("developer-mode-on-privileged", lambda r: r.update(**{"class": "privileged", "developer_mode": True}), "developer_mode: true is permitted only for class 'ordinary'"),
    ("not-after-missing", lambda r: r.pop("not_after"), "not_after is required"),
    ("not-after-offset-form", lambda r: r.__setitem__("not_after", "2027-01-01T00:00:00+00:00"), "strict YYYY-MM-DDTHH:MM:SSZ"),
    ("not-after-impossible-date", lambda r: r.__setitem__("not_after", "2027-02-30T00:00:00Z"), "strict YYYY-MM-DDTHH:MM:SSZ"),
    ("not-after-year-zero", lambda r: r.__setitem__("not_after", "0000-01-01T00:00:00Z"), "strict YYYY-MM-DDTHH:MM:SSZ"),
    ("grant-id-uppercase", lambda r: r.__setitem__("grant_id", "AI-Pilot"), "grant_id is invalid"),
    ("grant-id-leading-dash", lambda r: r.__setitem__("grant_id", "-ai"), "grant_id is invalid"),
    ("grant-id-too-long", lambda r: r.__setitem__("grant_id", "a" * 64), "grant_id is invalid"),
    ("generation-zero", lambda r: r.__setitem__("generation", 0), "generation must be an integer"),
    ("generation-string", lambda r: r.__setitem__("generation", "1"), "generation must be an integer"),
    ("nonce-bad", lambda r: r.__setitem__("nonce", "short"), "length must be 22..128"),
    ("nonce-missing", lambda r: r.pop("nonce"), "nonce length must be 22..128"),
    ("extra-field", lambda r: r.__setitem__("refused", ["x"]), "disallowed field"),
    ("signature-present", lambda r: r.__setitem__("signature", PLACEHOLDER), "disallowed field 'signature'"),
    ("schema-version", lambda r: r.__setitem__("schema_version", 10), "schema_version must be 11"),
    ("sig-alg", lambda r: r.__setitem__("sig_alg", "p256"), "sig_alg must be 'ed25519'"),
    ("grant-state-unknown", lambda r: r.__setitem__("grant_state", "paused"), "grant_state must be 'active' or 'revoked'"),
]

ENROLL_REVOKED_NEGATIVES: list[tuple[str, Gov, str]] = [
    ("active-field-on-revoked", lambda r: r.__setitem__("covered_signers", [U1.ADVISOR_KEY]), "disallowed field"),
    ("mode-on-revoked", lambda r: r.__setitem__("mode", "standing-approval"), "disallowed field"),
    ("nonce-on-revoked", lambda r: r.__setitem__("nonce", "n" * 22), "disallowed field"),
    ("generation-zero", lambda r: r.__setitem__("generation", 0), "generation must be an integer"),
    ("grant-id-invalid", lambda r: r.__setitem__("grant_id", "Bad Id"), "grant_id is invalid"),
    ("missing-generation", lambda r: r.pop("generation"), "missing required field 'generation'"),
]

SAFEGUARD_NEGATIVES: list[tuple[str, Gov, str]] = [
    ("trust-boundary-floor", _policy("disabled_categories", ["trust_or_policy_boundary"]), "cannot be disabled"),
    ("unknown-category", _policy("disabled_categories", ["made_up"]), "cannot be disabled"),
    ("categories-not-list", _policy("disabled_categories", "mass_blast_radius"), "must be a JSON array of strings"),
    ("categories-non-string", _policy("disabled_categories", [3]), "must be a JSON array of strings"),
    ("categories-duplicate", _policy("disabled_categories", ["mass_blast_radius", "mass_blast_radius"]), "sorted and unique"),
    ("categories-unsorted", lambda d: (d["safeguard_policy"].update(disabled_categories=["privilege_or_persistence_surface", "mass_blast_radius"], r9_disclosure_acknowledged=True), d.__setitem__("r9_disclosure_sha256", V11C.SAFEGUARD_R9_DISCLOSURE_SHA256)), "sorted and unique"),
    ("entries-zero", _policy("max_changed_entries", 0), "max_changed_entries must be an integer in 1..1000"),
    ("entries-too-big", _policy("max_changed_entries", 1001), "max_changed_entries must be an integer in 1..1000"),
    ("entries-string", _policy("max_changed_entries", "10"), "max_changed_entries must be an integer"),
    ("domains-zero", _policy("max_changed_domains", 0), "max_changed_domains must be an integer in 1..64"),
    ("domains-too-big", _policy("max_changed_domains", 65), "max_changed_domains must be an integer in 1..64"),
    ("r9-ack-string", _policy("r9_disclosure_acknowledged", "false"), "r9_disclosure_acknowledged must be a JSON boolean"),
    ("r9-ack-true-without-r9-category", _policy("r9_disclosure_acknowledged", True), "exactly when"),
    ("r9-ack-false-with-r9-category", lambda d: _r9_on(d, ack=False), "exactly when"),
    ("r9-sha-without-r9-category", lambda d: d.__setitem__("r9_disclosure_sha256", V11C.SAFEGUARD_R9_DISCLOSURE_SHA256), "must be omitted"),
    ("r9-sha-missing-with-r9-category", lambda d: _r9_on(d, None), "requires r9_disclosure_sha256"),
    ("r9-sha-wrong", lambda d: _r9_on(d, "0" * 64), "requires r9_disclosure_sha256"),
    ("policy-extra-key", _policy("extra", 1), "exactly disabled_categories"),
    ("policy-missing-key", lambda d: d["safeguard_policy"].pop("max_changed_domains"), "exactly disabled_categories"),
    ("policy-not-object", lambda d: d.__setitem__("safeguard_policy", []), "exactly disabled_categories"),
    ("host-id-invalid", lambda d: d.__setitem__("host_id", "Bad Host!"), "host_id is invalid"),
    ("nonce-uppercase", lambda d: d.__setitem__("nonce", d["nonce"].upper()), "64 lowercase hex"),
    ("nonce-short", lambda d: d.__setitem__("nonce", d["nonce"][:-1]), "64 lowercase hex"),
    ("issued-at-offset", lambda d: d.__setitem__("issued_at", "2026-12-25T00:00:00+00:00"), "issued_at must be a strict"),
    ("issued-at-impossible", lambda d: d.__setitem__("issued_at", "2026-02-30T00:00:00Z"), "issued_at must be a strict"),
    ("sig-alg", lambda d: d.__setitem__("sig_alg", "p256"), "sig_alg must be 'ed25519'"),
    ("wrong-host", lambda d: d.__setitem__("host", "ed25519:" + "7" * 64), "host does not match pinned --host"),
    ("non-ascii", lambda d: d.__setitem__("host_id", "café"), "printable ASCII only"),
    ("oversize", lambda d: d.__setitem__("pad", "a" * 20000), "bytes"),
]


class GovernanceTests(HelperBase):
    """Governance records are validated, displayed and given a payload by `check-transaction`, and signed only by `sign-governance`
    with a `delegated` key; `sign` and strict keys refuse them."""

    # ---- positive: real nonces, real validators, real device ---------------------------------------------------------
    def test_r6_ordinary_developer_enrollment_with_expiry(self) -> None:
        fx = FX.RealFixtures()
        try:
            rec = _enroll_active(fx, mode="wait-for-user", developer_mode=True)
            self.assertEqual(rec["class"], "ordinary")
            out = self.ok(self.check(rec))
            self.assertIn("Developer Mode:   true", out["display_text"])
            self.assertIn(f'Not After:        {rec["not_after"]}', out["display_text"])
            signed = self.sign_placeholder_record(out)
            with U1._env():
                result = DV.enroll_standing_grant(fx.dev.state, record_bytes=signed, now=FX.NOW, **fx.dev._anc_kw())
            self.assertEqual(result["grant_state"], "active")
        finally:
            fx.close()

    def test_r6_developer_mode_requires_expiry_even_without_auto_approval(self) -> None:
        for mode in ("wait-for-user", "standing-refusal"):
            with self.subTest(mode=mode):
                rec = _enroll_active(self.fx, grant_id=f"r6-{mode}", mode=mode, developer_mode=True)
                self.ok(self.check(rec))
                del rec["not_after"]
                self.refused(self.check(rec), RC_POLICY, "not_after is required")
                # The same modes allow omitting expiry when developer mode is off.
                rec["developer_mode"] = False
                self.ok(self.check(rec))

    def test_enrollment_effect_and_r9_disclosure_for_every_mode_and_class(self) -> None:
        effects = {
            "standing-approval": "applies covered {scope} changes on this host without a per-change yes",
            "hold-window": "shows covered {scope} changes on this host and applies them after 173 s unless the owner refuses first",
            "wait-for-user": "holds covered {scope} changes on this host until the owner answers per change",
            "standing-refusal": "refuses covered {scope} changes on this host",
        }
        for mode, grant_class in itertools.product(effects, ("ordinary", "privileged", "baseline")):
            with self.subTest(mode=mode, grant_class=grant_class):
                hold_seconds = 173 if mode == "hold-window" else None
                rec = _enroll_active(self.fx, grant_id=f"{mode}-{grant_class}", mode=mode,
                                     grant_class=grant_class, hold_seconds=hold_seconds)
                out = self.ok(self.check(rec))
                summary = out["display_text"].split("FULL CANONICAL RECORD", 1)[0].splitlines()
                self.assertIn(f'Mode:             {mode}' + (" (hold 173 s)" if hold_seconds else ""), summary)
                self.assertIn(f"Class:            {grant_class}", summary)
                self.assertIn(
                    f"Effect:           {effects[mode].format(scope=grant_class)} while this grant is active",
                    summary,
                )
                r9 = next((line for line in summary if line.startswith("R9 DISCLOSURE:")), "")
                self.assertIn("delegates root-equivalent authority to its covered signers", r9)
                self.assertIn("Already applied changes survive revocation or expiry.", r9)
                AE.validate_approval_record_shape(json.loads(self.sign_placeholder_record(out)))

    def test_governance_prompt_at_maximum_field_lengths(self) -> None:
        grant_id = "g" * 63
        generation = 2**53 - 1
        active = _enroll_active(self.fx, grant_id=grant_id)
        active.update(generation=generation, nonce="\\" * 128)
        revoked = FX.enrollment_revoked_record(grant_id=grant_id, generation=generation)
        disabled = tuple(sorted(V11C.SAFEGUARD_OPTOUTABLE_CATEGORIES))
        update = _safeguard(self.fx, disabled=disabled, max_entries=1000, max_domains=64)
        update["host_id"] = "h" * 128
        host_prefix = HOST[8:20]
        escaped_nonce = "\\" * 24
        for record, expected in (
            (active, f"tendcf enroll {grant_id} gen={generation} host={host_prefix} nonce={escaped_nonce}"),
            (revoked, f"tendcf revoke {grant_id} gen={generation} host={host_prefix}"),
            (update, f'tendcf safeguards {update["host_id"]} nonce={update["nonce"][:12]}'
                     f' off={",".join(disabled)} max_entries=1000 max_domains=64'
                     f' r9_disclosure_sha256={update["r9_disclosure_sha256"]}'),
        ):
            with self.subTest(kind=record.get("grant_state", "safeguard-policy-update")):
                reason = self.ok(self.check(record))["touch_id_reason"]
                self.assertEqual(reason, expected)
                self.assertLessEqual(len(reason.encode()), 384)

    def test_active_enrollment_payload_signs_to_what_the_real_device_accepts(self) -> None:
        fx = FX.RealFixtures()
        try:
            rec = _enroll_active(fx)
            out = self.ok(self.check(rec))
            self.assertEqual(out["kind"], "standing-enrollment-active")
            self.assertTrue(out["sign_permitted"])
            self.assertEqual((out["required_subcommand"], out["required_consent_mode"]), ("sign-governance", "delegated"))
            self.assertEqual(out["touch_id_reason"], f'tendcf enroll {rec["grant_id"]} gen={rec["generation"]}'
                             f' host={HOST[8:20]} nonce={rec["nonce"][:12]}')
            self.assertEqual(bytes.fromhex(out["signing_payload_hex"]), AE.signing_payload_bytes({**rec, "signature": PLACEHOLDER}))
            signed = self.sign_placeholder_record(out)
            AE.validate_approval_record_shape(json.loads(signed))
            AE.verify_record_signature(json.loads(signed))
            self.assertEqual(signed, U1._H._sign_approval_record(rec, SEED))
            # Negative control first: a record whose bytes differ from the validated payload is refused by the same device.
            with U1._env(), self.assertRaises(DV.DeviceValidateError):
                DV.enroll_standing_grant(fx.dev.state, record_bytes=signed.replace(b'"generation":1', b'"generation":3'), now=FX.NOW, **fx.dev._anc_kw())
            with U1._env():
                res = DV.enroll_standing_grant(fx.dev.state, record_bytes=signed, now=FX.NOW, **fx.dev._anc_kw())
            self.assertEqual(res["grant_state"], "active", res)
        finally:
            fx.close()

    def test_revoked_enrollment_payload_signs_to_what_the_real_device_accepts(self) -> None:
        fx = FX.RealFixtures()
        try:
            active = self.sign_placeholder_record(self.ok(self.check(_enroll_active(fx))))
            with U1._env():
                DV.enroll_standing_grant(fx.dev.state, record_bytes=active, now=FX.NOW, **fx.dev._anc_kw())
            rec = FX.enrollment_revoked_record()
            out = self.ok(self.check(rec))
            self.assertEqual(out["kind"], "standing-enrollment-revoked")
            self.assertTrue(out["sign_permitted"])
            self.assertEqual((out["required_subcommand"], out["required_consent_mode"]), ("sign-governance", "delegated"))
            self.assertEqual(out["touch_id_reason"], f'tendcf revoke {rec["grant_id"]} gen={rec["generation"]} host={HOST[8:20]}')
            self.assertEqual(bytes.fromhex(out["signing_payload_hex"]), AE.signing_payload_bytes({**rec, "signature": PLACEHOLDER}))
            signed = self.sign_placeholder_record(out)
            AE.validate_approval_record_shape(json.loads(signed))
            AE.verify_record_signature(json.loads(signed))
            with U1._env():
                res = DV.enroll_standing_grant(fx.dev.state, record_bytes=signed, now=FX.NOW, **fx.dev._anc_kw())
            self.assertEqual(res["grant_state"], "revoked", res)
        finally:
            fx.close()

    def test_safeguard_update_payload_signs_to_what_the_real_device_accepts(self) -> None:
        for disabled in ((), ("mass_blast_radius",), ("destructive_delete_or_overwrite",), ("destructive_delete_or_overwrite", "privilege_or_persistence_surface")):
            with self.subTest(disabled=disabled):
                fx = FX.RealFixtures()
                try:
                    doc = _safeguard(fx, disabled=disabled)
                    out = self.ok(self.check(doc))
                    self.assertEqual(out["kind"], "safeguard-policy-update")
                    self.assertTrue(out["sign_permitted"])
                    self.assertEqual((out["required_subcommand"], out["required_consent_mode"]), ("sign-governance", "delegated"))
                    self.assertEqual(bytes.fromhex(out["signing_payload_hex"]), V11C.canonical_safeguard_update_payload(doc))
                    summary = "off=" + ",".join(disabled) if disabled else "all-on"
                    reason = f'tendcf safeguards {doc["host_id"]} nonce={doc["nonce"][:12]} {summary} max_entries=10 max_domains=2'
                    if "r9_disclosure_sha256" in doc:
                        reason += f' r9_disclosure_sha256={doc["r9_disclosure_sha256"]}'
                        self.assertIn(V11C.SAFEGUARD_R9_DISCLOSURE_TEXT, out["display_text"])
                    self.assertEqual(out["touch_id_reason"], reason)
                    # Negative control: signed by a key that is not the owner -> the same real device refuses.
                    wrong = self.sign_placeholder_record(out, seed=bytes([0x43]) * 32)
                    with U1._env(), self.assertRaises(DV.DeviceValidateError):
                        DV.apply_safeguard_policy_update(fx.dev.state, record_bytes=wrong, now=FX.NOW, **fx.dev._anc_kw())
                    signed = self.sign_placeholder_record(out)
                    with U1._env():
                        res = DV.apply_safeguard_policy_update(fx.dev.state, record_bytes=signed, now=FX.NOW, **fx.dev._anc_kw())
                    self.assertTrue(res, res)
                finally:
                    fx.close()

    # ---- negatives ---------------------------------------------------------------------------------------------------
    def test_active_enrollment_refusals(self) -> None:
        fx = FX.RealFixtures()
        try:
            self.assertEqual(self.ok(self.check(_enroll_active(fx)))["kind"], "standing-enrollment-active", "positive control")
            for name, mutate, needle in ENROLL_ACTIVE_NEGATIVES:
                with self.subTest(name=name):
                    rec = _enroll_active(fx)
                    mutate(rec)
                    self.refused(self.check(rec, signer=OWNER), RC_POLICY, needle)
            rec = _enroll_active(fx)
            rec["signer"] = HOST
            self.refused(self.check(rec, signer=HOST), RC_POLICY, "device host key may never be signer")
        finally:
            fx.close()

    def test_revoked_enrollment_refusals(self) -> None:
        self.assertEqual(self.ok(self.check(FX.enrollment_revoked_record()))["kind"], "standing-enrollment-revoked", "positive control")
        for name, mutate, needle in ENROLL_REVOKED_NEGATIVES:
            with self.subTest(name=name):
                rec = FX.enrollment_revoked_record()
                mutate(rec)
                self.refused(self.check(rec, signer=OWNER), RC_POLICY, needle)

    def test_safeguard_update_refusals(self) -> None:
        fx = FX.RealFixtures()
        try:
            # The device caps outstanding safeguard nonces, so one real nonce is issued and every case mutates a copy of it.
            base = _safeguard(fx)
            self.assertEqual(self.ok(self.check(copy.deepcopy(base)))["kind"], "safeguard-policy-update", "positive control")
            for name, mutate, needle in SAFEGUARD_NEGATIVES:
                with self.subTest(name=name):
                    doc = copy.deepcopy(base)
                    mutate(doc)
                    self.refused(self.check(doc, signer=OWNER), RC_POLICY, needle)
            for name, field, value, needle in (
                ("signer-is-host", "signer", HOST, "device host key may never sign"),
                ("wrong-signer", "signer", "ed25519:" + "7" * 64, "signer does not match pinned --signer"),
            ):
                with self.subTest(name=name):
                    doc = copy.deepcopy(base)
                    doc[field] = value
                    self.refused(self.check(doc, signer=OWNER if name == "wrong-signer" else HOST), RC_POLICY, needle)
            doc = copy.deepcopy(base)
            doc["signature"] = PLACEHOLDER
            self.assertEqual(self.check(doc, signer=OWNER).rc, RC_POLICY)  # an already-signed document is never re-signed
            doc = copy.deepcopy(base)
            doc.pop("host_id")
            self.assertEqual(self.check(doc, signer=OWNER).rc, RC_POLICY)
        finally:
            fx.close()

    def test_standing_application_and_unknown_kinds_are_refused_permanently(self) -> None:
        # E4: a record shaped like what a covered signer produces is never accepted, whoever is pinned as signer.
        app = {"schema_version": 11, "record_kind": "standing-application", "host": HOST, "signer": U1.ADVISOR_KEY, "sig_alg": "ed25519",
               "grant_id": "ai-pilot-1", "generation": 1, "nonce": "n" * 22}
        for signer in (U1.ADVISOR_KEY, OWNER):
            with self.subTest(signer=signer):
                self.refused(self.check(dict(app, signer=signer), signer=signer), RC_POLICY, "E4 refused: 'standing-application'")
        rec, brief = self.fx.per_change("update-accept")
        # The helper never signs as the AI covered-signer: pinning the AI key for a record that names the owner is refused.
        self.refused(self.check(rec, brief, signer=U1.ADVISOR_KEY), RC_POLICY, "proposal.signer does not match pinned --signer")
        self.refused(self.check({"kind": "something-else"}, signer=OWNER), RC_POLICY, "E4 refused: unsupported record kind")

    # ---- `sign` refuses governance records before any console or Secure Enclave step ----------------------------------------
    def _governance_records(self, fx: FX.RealFixtures) -> tuple[tuple[str, dict[str, Any]], ...]:
        return (("active", _enroll_active(fx)), ("revoked", FX.enrollment_revoked_record()), ("safeguard", _safeguard(fx)))

    # ---- `sign`: per-change only, for either key mode -------------------------------------------------------------------------
    def test_sign_refuses_governance_kinds_for_either_key_mode_and_writes_nothing(self) -> None:
        fx = FX.RealFixtures()
        try:
            rec_pc, brief_pc = self.fx.per_change("update-accept")
            for mode in ("strict", "delegated"):
                blob = self.synthetic_blob(consent=mode)
                for label, rec in self._governance_records(fx):
                    with self.subTest(mode=mode, kind=label):
                        out = self.work / f"out-{mode}-{label}.json"
                        res = self.run_helper(*self.sign_args(blob, rec, None, out))
                        self.refused(res, RC_POLICY, "'sign-governance'")
                        self.assertIn("a strict key refuses them", res.err)
                        self.assertFalse(out.exists())
                        # even with a briefing alongside, the class check refuses first (policy, not usage)
                        self.refused(self.run_helper(*self.sign_args(blob, rec, brief_pc, out)), RC_POLICY, "'sign-governance'")
                        self.assertFalse(out.exists())
        finally:
            fx.close()

    def test_sign_accepts_either_key_mode_for_per_change_up_to_the_console_check(self) -> None:
        rec, brief = self.fx.per_change("update-accept")
        for mode in ("strict", "delegated"):
            with self.subTest(mode=mode):
                out = self.work / f"out-pc-{mode}.json"
                res = self.run_helper(*self.sign_args(self.synthetic_blob(consent=mode), rec, brief, out))
                self.assertEqual(res.rc, RC_TTY, res.err)
                self.assertIn("refused by check '", res.err)
                self.assertEqual(res.out, "")
                self.assertFalse(out.exists())

    def test_sign_refuses_standing_application_for_either_key_mode(self) -> None:
        rec = {"schema_version": 11, "record_kind": "standing-application", "host": HOST, "signer": OWNER, "sig_alg": "ed25519"}
        for mode in ("strict", "delegated"):
            with self.subTest(mode=mode):
                out = self.work / f"out-app-{mode}.json"
                self.refused(self.run_helper(*self.sign_args(self.synthetic_blob(consent=mode), rec, None, out)), RC_POLICY, "E4 refused")
                self.assertFalse(out.exists())

    # ---- `sign-governance`: delegated keys only, governance records only -----------------------------------------------------
    def test_sign_governance_refuses_a_strict_key_before_the_console_check(self) -> None:
        fx = FX.RealFixtures()
        try:
            blob = self.synthetic_blob(consent="strict")
            rec_pc, _ = self.fx.per_change("update-accept")
            for label, rec in (*self._governance_records(fx), ("per-change", rec_pc)):
                with self.subTest(kind=label):
                    out = self.work / f"out-gov-strict-{label}.json"
                    res = self.run_helper(*self.gov_args(blob, rec, out))
                    self.refused(res, RC_POLICY, "a strict owner key cannot sign governance records")
                    self.assertIn("init --consent-mode delegated", res.err)
                    self.assertNotIn("refused by check '", res.err)  # policy gate, not the console check
                    self.assertFalse(out.exists())
        finally:
            fx.close()

    def test_sign_governance_with_a_delegated_key_validates_then_reaches_the_console_check(self) -> None:
        fx = FX.RealFixtures()
        try:
            blob = self.synthetic_blob(consent="delegated")
            for label, rec in self._governance_records(fx):
                with self.subTest(kind=label):
                    out = self.work / f"out-gov-deleg-{label}.json"
                    res = self.run_helper(*self.gov_args(blob, rec, out))
                    # exit 6 and a named console check: blob, consent mode, class and the full transaction validation all passed
                    self.assertEqual(res.rc, RC_TTY, res.err)
                    self.assertIn("refused by check '", res.err)
                    self.assertNotIn("consent mode", res.err)
                    self.assertEqual(res.out, "")
                    self.assertFalse(out.exists())
            # control: the validation really runs first; a malformed governance record is a policy refusal, not a console refusal
            bad = _safeguard(fx)
            bad["sig_alg"] = "rsa"
            out = self.work / "out-gov-bad.json"
            self.refused(self.run_helper(*self.gov_args(blob, bad, out)), RC_POLICY, "sig_alg")
            self.assertFalse(out.exists())
        finally:
            fx.close()

    def test_sign_governance_refuses_per_change_and_standing_application(self) -> None:
        rec_pc, _ = self.fx.per_change("update-accept")
        blob = self.synthetic_blob(consent="delegated")
        out = self.work / "out-gov-wrong.json"
        self.refused(self.run_helper(*self.gov_args(blob, rec_pc, out)), RC_POLICY, "'sign-governance' signs governance records only")
        self.assertFalse(out.exists())
        app = {"schema_version": 11, "record_kind": "standing-application", "host": HOST, "signer": OWNER, "sig_alg": "ed25519"}
        self.refused(self.run_helper(*self.gov_args(blob, app, out)), RC_POLICY, "E4 refused")
        self.assertFalse(out.exists())

    def test_sign_governance_blob_gates(self) -> None:
        rec = FX.enrollment_revoked_record()
        out = self.work / "out-gov-gates.json"
        self.refused(self.run_helper(*self.gov_args(self.synthetic_blob(consent="delegated", mode=0o644), rec, out)), RC_IO, "accessible by group/others")
        self.refused(self.run_helper(*self.gov_args(self.synthetic_blob(consent="delegated", signer="ed25519:" + "5" * 64), rec, out)), RC_POLICY,
                     "key blob key_id does not match --signer")
        self.refused(self.run_helper(*self.gov_args(self.synthetic_blob(consent="delegated", host="ed25519:" + "6" * 64), rec, out)), RC_POLICY,
                     "key blob host mismatch")
        self.assertFalse(out.exists())


# -- sign: input and blob gates that sit in front of any console / SE step --------------------------------------------------


class SignGateTests(HelperBase):
    def test_blob_gates(self) -> None:
        rec, brief = self.fx.per_change("update-accept")
        out = self.work / "never.json"
        self.refused(self.run_helper(*self.sign_args(self.synthetic_blob(mode=0o644), rec, brief, out)), RC_IO, "accessible by group/others")
        real = self.synthetic_blob()
        link = self._path(".blob-link.json")
        link.symlink_to(real)
        self.refused(self.run_helper(*self.sign_args(link, rec, brief, out)), RC_IO, "key blob")
        self.refused(self.run_helper(*self.sign_args(self.synthetic_blob(signer="ed25519:" + "5" * 64), rec, brief, out)), RC_POLICY,
                     "key blob key_id does not match --signer")
        self.refused(self.run_helper(*self.sign_args(self.synthetic_blob(host="ed25519:" + "6" * 64), rec, brief, out)), RC_POLICY,
                     "key blob host mismatch")
        good = json.loads(self.synthetic_blob().read_bytes())
        for name, doc in (("extra", {**good, "x": 1}), ("missing", {k: v for k, v in good.items() if k != "salt_b64"}),
                          ("version-3", {**good, "format_version": 3}), ("purpose", {**good, "purpose": "other"})):
            with self.subTest(blob=name):
                p = self._path(".blob.json")
                p.write_bytes(jcs(doc))
                p.chmod(0o600)
                res = self.run_helper(*self.sign_args(p, rec, brief, out))
                self.assertEqual(res.rc, RC_POLICY, res.err)
                self.assertEqual(res.out, "")
        self.assertFalse(out.exists())

    def test_blob_consent_mode_and_format_version_are_enforced(self) -> None:
        """format_version 2 carries a required consent_mode; a format-1 blob, or any other value or type, never parses."""
        rec, brief = self.fx.per_change("update-accept")
        out = self.work / "never-consent.json"
        cases = [
            ("v1-without-mode", self.synthetic_blob(overrides={"format_version": 1}, drop=("consent_mode",)), "unsupported key blob format_version"),
            ("v1-with-mode", self.synthetic_blob(overrides={"format_version": 1}), "unsupported key blob format_version"),
            ("missing-mode", self.synthetic_blob(drop=("consent_mode",)), "consent_mode is required"),
        ]
        for bad in ("Strict", "DELEGATED", "", "both", "strict ", 1, None, True, ["strict"]):
            cases.append((f"mode-{bad!r}", self.synthetic_blob(overrides={"consent_mode": bad}), "must be 'strict' or 'delegated'"))
        for name, blob, needle in cases:
            with self.subTest(blob=name):
                for args in (self.sign_args(blob, rec, brief, out), self.gov_args(blob, FX.enrollment_revoked_record(), out)):
                    result = self.run_helper(*args)
                    self.refused(result, RC_POLICY, needle)
                    self.assertIn("re-create the key with 'init --consent-mode strict|delegated'", result.err)
                    self.assertFalse(out.exists())
        # control: both valid modes parse and get past the blob gate (they stop at the console check, not the blob check)
        for mode in ("strict", "delegated"):
            res = self.run_helper(*self.sign_args(self.synthetic_blob(consent=mode), rec, brief, out))
            self.assertEqual(res.rc, RC_TTY, res.err)
            self.assertIn("refused by check '", res.err)

    def test_validation_runs_before_the_console_check(self) -> None:
        rec, brief = self.fx.per_change("update-accept")
        rec["briefing_sha256"] = "sha256:" + "0" * 64
        out = self.work / "never2.json"
        self.refused(self.run_helper(*self.sign_args(self.synthetic_blob(), rec, brief, out)), RC_POLICY, "does not match canonical briefing")
        self.assertFalse(out.exists())

    def test_per_change_sign_needs_a_briefing(self) -> None:
        rec, _ = self.fx.per_change("update-accept")
        out = self.work / "never3.json"
        self.refused(self.run_helper(*self.sign_args(self.synthetic_blob(), rec, None, out)), RC_USAGE, "requires --briefing")
        self.assertFalse(out.exists())


# -- console enforcement (HIGH-3) -------------------------------------------------------------------------------------------------


class ConsoleRefusalTests(HelperBase):
    """Each check is exercised alone and must name itself on stderr. Nothing here ever supplies the confirmation phrase, so no
    path can reach the Secure Enclave or Touch ID; every run must also leave no output file."""

    def _args(self, out: Path) -> list[str]:
        rec, brief = self.fx.per_change("update-accept")
        return self.sign_args(self.synthetic_blob(), rec, brief, out)

    @staticmethod
    def _under_sshd() -> bool:
        pid = os.getpid()
        for _ in range(32):
            cp = subprocess.run(["/bin/ps", "-o", "ppid=,comm=", "-p", str(pid)], capture_output=True, text=True, check=False)
            parts = cp.stdout.split(None, 1)
            if len(parts) < 2:
                return False
            ppid, comm = int(parts[0]), os.path.basename(parts[1].strip())
            if comm.startswith("sshd"):
                return True
            if ppid <= 1:
                return False
            pid = ppid
        return False

    def _run_env(self, env: dict[str, str], out_path: Path) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([str(self.binary), *self._args(out_path)], stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=60, check=False)

    def _run_pty(
        self,
        args: list[str],
        *,
        stdin_pty: bool = True,
        stderr_pty: bool = True,
        controlling: bool = True,
        background_pgrp: bool = False,
        second_pty_for_stderr: bool = False,
        controlling_is_other_pty: bool = False,
        fake_sshd_parent: bool = False,
    ) -> tuple[int, str, str]:
        """Run the helper with the requested terminal topology and a scrubbed environment. Returns (rc, stdout, terminal+stderr text).
        If the run reaches the typed-confirmation prompt, the terminal is closed WITHOUT typing anything."""
        master, slave = pty.openpty()
        master2 = slave2 = -1
        if second_pty_for_stderr:
            master2, slave2 = pty.openpty()
        master3 = slave3 = -1
        if controlling_is_other_pty:
            master3, slave3 = pty.openpty()
        launcher = "import os,subprocess,sys\np=subprocess.Popen(sys.argv[1:],preexec_fn=lambda: os.setpgid(0,0))\nsys.exit(p.wait())\n"
        cmd = [sys.executable, "-c", launcher, str(self.binary), *args] if background_pgrp else [str(self.binary), *args]
        if fake_sshd_parent:
            # A parent whose process name starts with "sshd" (a symlink to this interpreter): the kernel-visible ancestry the
            # helper walks. The terminal, process group and (scrubbed) environment are otherwise all correct.
            link = self.work / "sshd-test-ancestor"
            if not link.exists():
                link.symlink_to(sys.executable)
            cmd = [str(link), "-c", "import subprocess,sys\nsys.exit(subprocess.run(sys.argv[1:]).returncode)\n", str(self.binary), *args]

        def child_setup() -> None:
            os.setsid()
            if controlling_is_other_pty:
                fcntl.ioctl(slave3, termios.TIOCSCTTY, 0)  # the controlling terminal is NOT the one on stdin/stderr
            elif controlling and stdin_pty:
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            cmd,
            stdin=slave if stdin_pty else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=(slave2 if second_pty_for_stderr else slave) if stderr_pty else subprocess.PIPE,
            env=_clean_env(),
            preexec_fn=child_setup,
            close_fds=True,
            pass_fds=(slave3,) if slave3 >= 0 else (),
        )
        os.close(slave)
        if slave3 >= 0:
            os.close(slave3)
        if slave2 >= 0:
            os.close(slave2)
        live = [fd for fd in (master, master2, master3) if fd >= 0]
        captured = b""
        deadline = time.time() + 60
        while time.time() < deadline and proc.poll() is None:
            if live:
                ready, _, _ = select.select(live, [], [], 0.2)
                for fd in ready:
                    try:
                        chunk = os.read(fd, 65536)
                    except OSError:
                        chunk = b""
                        live.remove(fd)
                        os.close(fd)
                        continue
                    captured += chunk
                if b"Type '" in captured:
                    for fd in live:  # hang up the terminal: the confirmation read fails; the phrase is NEVER sent
                        os.close(fd)
                    live = []
            else:
                time.sleep(0.05)
        else:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
                self.fail("helper did not exit within 60s")
        rc = proc.wait(timeout=10)
        for fd in live:
            try:
                while select.select([fd], [], [], 0.05)[0]:
                    data = os.read(fd, 65536)
                    if not data:
                        break
                    captured += data
            except OSError:
                pass
            os.close(fd)
        out = proc.stdout.read().decode("utf-8", "replace") if proc.stdout else ""
        err_pipe = proc.stderr.read() if proc.stderr is not None else b""
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()
        return rc, out, (captured + err_pipe).decode("utf-8", "replace")

    def _assert_named(self, rc: int, out: str, text: str, check: str, out_path: Path) -> None:
        self.assertEqual(rc, RC_TTY, text)
        self.assertIn(f"refused by check '{check}'", text)
        self.assertIn("Run this command yourself from a terminal opened on this Mac's local console", text)
        self.assertEqual(out, "")
        self.assertFalse(out_path.exists())

    def test_ssh_environment_markers(self) -> None:
        for var in ("SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"):
            with self.subTest(var=var):
                out_path = self.work / f"o-{var}.json"
                res = self._run_env(_clean_env(**{var: "1.2.3.4 5 6.7.8.9 22"}), out_path)
                self._assert_named(res.returncode, res.stdout.decode(), res.stderr.decode(), "ssh-env", out_path)

    def test_agent_environment_markers(self) -> None:
        for var in ("PASEO_AGENT_ID", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "TENDCF_AGENT_SESSION"):
            with self.subTest(var=var):
                out_path = self.work / f"o-{var}.json"
                res = self._run_env(_clean_env(**{var: "1"}), out_path)
                self._assert_named(res.returncode, res.stdout.decode(), res.stderr.decode(), "agent-env", out_path)

    def test_stdin_not_a_terminal(self) -> None:
        out_path = self.work / "o-stdin.json"
        rc, out, text = self._run_pty(self._args(out_path), stdin_pty=False, stderr_pty=False)
        self._assert_named(rc, out, text, "stdin-tty", out_path)

    def test_stderr_not_a_terminal(self) -> None:
        out_path = self.work / "o-stderr.json"
        rc, out, text = self._run_pty(self._args(out_path), stderr_pty=False)
        self._assert_named(rc, out, text, "stderr-tty", out_path)

    def test_no_controlling_terminal(self) -> None:
        out_path = self.work / "o-noctty.json"
        rc, out, text = self._run_pty(self._args(out_path), controlling=False)
        self._assert_named(rc, out, text, "controlling-tty", out_path)

    def test_stdin_and_stderr_on_different_terminals(self) -> None:
        out_path = self.work / "o-ident.json"
        rc, out, text = self._run_pty(self._args(out_path), second_pty_for_stderr=True)
        self._assert_named(rc, out, text, "tty-identity", out_path)

    def test_stdin_terminal_is_not_the_controlling_terminal(self) -> None:
        """stdin and stderr share one pty but the controlling terminal is another: /dev/tty opens, rdev of stdin == stderr, so
        only the controlling-terminal comparison (tcgetpgrp on stdin) can catch it."""
        out_path = self.work / "o-notctl.json"
        rc, out, text = self._run_pty(self._args(out_path), controlling_is_other_pty=True)
        self._assert_named(rc, out, text, "tty-identity", out_path)

    def test_sshd_ancestor_is_refused_even_with_a_scrubbed_environment(self) -> None:
        out_path = self.work / "o-sshd-anc.json"
        rc, out, text = self._run_pty(self._args(out_path), fake_sshd_parent=True)
        self._assert_named(rc, out, text, "ssh-ancestor", out_path)

    def test_background_process_group(self) -> None:
        out_path = self.work / "o-bg.json"
        rc, out, text = self._run_pty(self._args(out_path), background_pgrp=True)
        self._assert_named(rc, out, text, "foreground-pgrp", out_path)

    def test_scrubbed_env_with_a_real_terminal_is_stopped_unless_this_is_the_console(self) -> None:
        """No env markers and a real foreground controlling pty: only the kernel-level ancestry / login-session checks remain.
        Under an SSH login they must refuse by name. At a real console the run reaches the typed-confirmation prompt, where this
        test closes the terminal without ever typing the phrase, so it still cannot sign."""
        out_path = self.work / "o-scrub.json"
        rc, out, text = self._run_pty(self._args(out_path))
        self.assertNotEqual(rc, 0, text)
        self.assertFalse(out_path.exists())
        self.assertEqual(out, "")
        refused_by = re.search(r"refused by check '([a-z-]+)'", text)
        if refused_by:
            self.assertIn(refused_by.group(1), ("ssh-ancestor", "console-session"), text)
            if self._under_sshd():
                self.assertEqual(refused_by.group(1), "ssh-ancestor", "a scrubbed env under sshd must still be caught by ancestry")
        else:
            self.assertIn("Type 'accept'", text, "if no check refused, the run must have stopped at the typed confirmation")
            self.assertNotIn("Touch ID unavailable", text)


# -- hardening / build ---------------------------------------------------------------------------------------------------------


@unittest.skipUnless(IS_DARWIN, "isolated Darwin Swift hardening tests")
class HardeningFaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        work = Path(cls.enterClassContext(tempfile.TemporaryDirectory(prefix="tendcf-owner-faults-")))
        source = _swift_text()
        names = (
            "enum SignerError", "func hexEncode", "func writeFileAtomic0600", "func writeAll",
            "func isInteractionNotAllowedError", "func requireNoninteractiveAgreementRefusal",
            "func consoleRefusal", "func requireNonSSHAncestry", "func requireLocalSecuritySession",
        )
        # Compile these production definitions with fault-injected system calls. No signer entry point, LAContext or SE code.
        definitions = ["private " + name + source.split("private " + name, 1)[1].split("\n}\n", 1)[0] + "\n}" for name in names]
        driver = work / "main.swift"
        driver.write_text(
            "import Darwin\nimport Foundation\nimport LocalAuthentication\nimport Security\n"
            + next(line for line in source.splitlines() if line.startswith("private let kRenameExcl")) + "\n"
            + "\n\n".join(definitions) + r'''

private func expect(_ condition: Bool, _ why: String) {
    if !condition { print(why); exit(1) }
}

private func refuses(_ code: Int32, _ message: String, _ operation: () throws -> Void) {
    do { try operation(); print("expected refusal: \(message)"); exit(1) }
    catch let error as SignerError {
        expect(error.exitCode == code && error.description.contains(message), error.description)
    } catch { print(error); exit(1) }
}

private var sessionStatus: OSStatus = errSessionSuccess
private var sessionAttrs: SessionAttributeBits = [.sessionHasGraphicAccess]
private func SessionGetInfo(_ session: SecuritySessionId, _ sid: UnsafeMutablePointer<SecuritySessionId>,
                            _ attrs: UnsafeMutablePointer<SessionAttributeBits>) -> OSStatus {
    expect(session == callerSecuritySession, "expected caller's session")
    sid.pointee = 42
    attrs.pointee = sessionAttrs
    return sessionStatus
}

private var zeroWrite = false
private var fullSyncError: Int32 = 0
private var fallbackError: Int32 = 0
private var fallbackCalls = 0
private var fullSyncFd: Int32 = -1
private func write(_ fd: Int32, _ bytes: UnsafeRawPointer, _ count: Int) -> Int {
    if zeroWrite { zeroWrite = false; return 0 }
    return Darwin.write(fd, bytes, count)
}
private func fcntl(_ fd: Int32, _ command: Int32) -> Int32 {
    expect(command == F_FULLFSYNC, "expected F_FULLFSYNC")
    fullSyncFd = fd
    errno = fullSyncError
    return fullSyncError == 0 ? 0 : -1
}
private func fsync(_ fd: Int32) -> Int32 {
    if fd != fullSyncFd { return 0 } // directory flush
    fallbackCalls += 1
    errno = fallbackError
    return fallbackError == 0 ? 0 : -1
}

private final class CyclicError: NSError, @unchecked Sendable {
    private var reads = 0
    override var userInfo: [String: Any] {
        reads += 1
        let next = reads < 3 ? self : NSError(domain: LAError.errorDomain, code: -1004)
        return [NSUnderlyingErrorKey: next]
    }
}

do {
    switch CommandLine.arguments[1] {
    case "agreement":
        let la = NSError(domain: LAError.errorDomain, code: -1004)
        let os = NSError(domain: NSOSStatusErrorDomain, code: -25308)
        func wrap(_ underlying: NSError) -> NSError {
            NSError(domain: "Wrapper", code: 1, userInfo: [NSUnderlyingErrorKey: underlying])
        }
        for reason in [la, os, wrap(wrap(la)), wrap(os)] {
            try requireNoninteractiveAgreementRefusal { throw reason }
        }
        for reason in [NSError(domain: "Unrelated", code: -1004),
                       NSError(domain: "Unrelated", code: -25308),
                       NSError(domain: LAError.errorDomain, code: -1003),
                       NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed)),
                       wrap(NSError(domain: LAError.errorDomain, code: -1003))] {
            refuses(7, "unexpected error (\(reason.domain):\(reason.code))") {
                try requireNoninteractiveAgreementRefusal { throw reason }
            }
        }
        expect(!isInteractionNotAllowedError(CyclicError(domain: "Wrapper", code: 1)), "cyclic error chain was accepted")
        refuses(5, "performed a key agreement") { try requireNoninteractiveAgreementRefusal {} }
    case "ancestry":
        try requireNonSSHAncestry(startingAt: 129) { ($0 - 1, "shell") }
        refuses(6, "cannot inspect ancestor") { try requireNonSSHAncestry(startingAt: 9) { _ in nil } }
        refuses(6, "did not reach PID 1") { try requireNonSSHAncestry(startingAt: 130) { ($0 - 1, "shell") } }
        refuses(6, "did not reach PID 1") { try requireNonSSHAncestry(startingAt: 2) { _ in (0, "shell") } }
        refuses(6, "is sshd") { try requireNonSSHAncestry(startingAt: 129) { ($0 - 1, $0 == 2 ? "sshd" : "shell") } }
    case "session":
        try requireLocalSecuritySession()
        sessionStatus = -1
        refuses(6, "console-session") { try requireLocalSecuritySession() }
        sessionStatus = errSessionSuccess
        sessionAttrs = []
        refuses(6, "console-session") { try requireLocalSecuritySession() }
        sessionAttrs = [.sessionHasGraphicAccess, .sessionIsRemote]
        refuses(6, "console-session") { try requireLocalSecuritySession() }
    case "io":
        let path = CommandLine.arguments[2]
        func publish() throws { try writeFileAtomic0600(path, data: Data([1]), allowOverwrite: false, label: "fixture") }
        fullSyncError = EIO
        refuses(8, "F_FULLFSYNC failed") { try publish() }
        expect(fallbackCalls == 0 && !FileManager.default.fileExists(atPath: path), "published or fell back after EIO")
        for unsupported in [ENOTSUP, EINVAL, ENOTTY] {
            fullSyncError = unsupported
            let before = fallbackCalls
            try publish()
            expect(fallbackCalls == before + 1, "missing fsync fallback")
            try FileManager.default.removeItem(atPath: path)
        }
        fallbackError = EIO
        refuses(8, "fsync failed") { try publish() }
        zeroWrite = true
        refuses(8, "write made no progress") { try publish() }
        zeroWrite = true
        refuses(6, "write made no progress") { try writeAll(-1, "test") }
        expect(!FileManager.default.fileExists(atPath: path), "partial fixture published")
    default:
        exit(2)
    }
} catch { print(error); exit(1) }
''',
            encoding="utf-8",
        )
        cls.binary = work / "fault-tests"
        cls.out = work / "fixture.bin"
        build = subprocess.run(
            ["swiftc", "-warnings-as-errors", "-o", str(cls.binary), str(driver)],
            text=True, capture_output=True, check=False, timeout=60,
        )
        if build.returncode:
            raise AssertionError(build.stderr)

    def _run_fault_cases(self, case: str) -> None:
        result = subprocess.run([str(self.binary), case, str(self.out)], capture_output=True, text=True, check=False, timeout=3)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_noninteractive_agreement_refuses_unrelated_errors(self) -> None:
        self._run_fault_cases("agreement")

    def test_ancestor_walk_refuses_lookup_failure_or_exhaustion(self) -> None:
        self._run_fault_cases("ancestry")

    def test_security_session_requires_success_graphics_and_locality(self) -> None:
        self._run_fault_cases("session")

    def test_output_refuses_io_faults_and_zero_writes(self) -> None:
        self._run_fault_cases("io")


class HardeningTests(HelperBase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.unhardened = shared_unhardened_binary()

    def _check_args(self) -> list[str]:
        rec, brief = self.fx.per_change("update-accept")
        pp, bp = self._path(".proposal.json"), self._path(".briefing.json")
        pp.write_bytes(jcs(rec))
        bp.write_bytes(jcs(brief))
        return ["check-transaction", "--host", HOST, "--signer", OWNER, "--proposal", str(pp), "--briefing", str(bp)]

    def test_helper_refuses_dyld_environment_when_dyld_does_not_strip_it(self) -> None:
        """The unhardened build keeps DYLD_* in its environment, so the helper's own guard is what stops it (these variables load
        nothing here; they are only markers). Control: the same run without one succeeds."""
        args = self._check_args()
        self.assertEqual(self.run_helper(*args, binary=self.unhardened).rc, 0)
        for var in ("DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"):
            with self.subTest(var=var):
                res = self.run_helper(*args, env=_clean_env(**{var: "/nonexistent-tendcf-dyld"}), binary=self.unhardened)
                self.refused(res, RC_HARDEN, f"DYLD_* environment variable present ({var})")

    def test_hardened_build_never_runs_with_a_dyld_marker(self) -> None:
        """The hardened-runtime build either has dyld strip the variable (rc 0) or refuses it (rc 3); nothing else."""
        res = self.run_helper(*self._check_args(), env=_clean_env(DYLD_LIBRARY_PATH="/nonexistent-tendcf-dyld"))
        self.assertIn(res.rc, (0, RC_HARDEN), res.err)

    def test_codesign_hardened_runtime_and_zero_entitlements(self) -> None:
        info = subprocess.run(["/usr/bin/codesign", "-dvv", str(self.binary)], capture_output=True, text=True, check=False)
        self.assertEqual(info.returncode, 0, info.stderr)
        self.assertRegex(info.stderr, r"flags=0x[0-9a-f]+\([^)]*\bruntime\b")
        self.assertIn("Identifier=org.tendcf.owner-sign", info.stderr)
        ver = subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--verbose=2", str(self.binary)], capture_output=True, text=True, check=False)
        self.assertEqual(ver.returncode, 0, ver.stderr)
        ent = subprocess.run(["/usr/bin/codesign", "-d", "--entitlements", "-", str(self.binary)], capture_output=True, text=True, check=False)
        self.assertEqual(ent.returncode, 0, ent.stderr)
        self.assertEqual(ent.stdout, "")
        # Control: the unhardened build is NOT hardened-runtime signed, so the check above can fail.
        un = subprocess.run(["/usr/bin/codesign", "-dvv", str(self.unhardened)], capture_output=True, text=True, check=False)
        self.assertNotRegex(un.stderr, r"flags=0x[0-9a-f]+\([^)]*\bruntime\b")

    def test_build_script_usage(self) -> None:
        self.assertEqual(subprocess.run([str(BUILD_SH), "--help"], capture_output=True, check=False).returncode, 0)
        bad = subprocess.run([str(BUILD_SH), "--nonsense"], capture_output=True, text=True, check=False)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("USAGE", bad.stderr)
        self.assertEqual(subprocess.run([str(BUILD_SH), "--out"], capture_output=True, text=True, check=False).returncode, 2)


# -- opt-in Secure Enclave tests (operator only; never types the confirmation phrase) ---------------------------------------------


@unittest.skipUnless(IS_DARWIN and RUN_SE, "set TENDCF_OWNER_SIGN_RUN_SE_TESTS=1 on the operator's Mac; creates a THROWAWAY Secure Enclave key")
class SecureEnclaveOptInTests(HelperBase):
    def test_init_verify_blob_and_no_overwrite(self) -> None:
        for mode in ("strict", "delegated"):
            with self.subTest(mode=mode):
                blob = self.work / f"throwaway-{mode}.blob.json"
                res = self.run_helper("init", "--blob", str(blob), "--host", HOST, "--consent-mode", mode)
                self.assertEqual(res.rc, 0, res.err)
                self.assertEqual(res.json()["consent_mode"], mode)
                key_id = res.json()["key_id"]
                self.assertRegex(key_id, r"^ed25519:[0-9a-f]{64}$")
                self.assertEqual(stat.S_IMODE(blob.stat().st_mode), 0o600)
                self.assertEqual(json.loads(blob.read_bytes())["consent_mode"], mode)
                ver = self.run_helper("verify-blob", "--blob", str(blob), "--host", HOST)
                self.assertEqual(ver.rc, 0, ver.err)
                self.assertEqual(ver.json()["key_id"], key_id)
                self.assertEqual(ver.json()["consent_mode"], mode)
                self.assertIs(ver.json()["se_noninteractive_agreement_refused"], True)
                self.assertNotEqual(self.run_helper("verify-blob", "--blob", str(blob), "--host", "ed25519:" + "8" * 64).rc, 0)
                self.assertNotEqual(self.run_helper("init", "--blob", str(blob), "--host", HOST, "--consent-mode", mode).rc, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
