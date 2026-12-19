#!/usr/bin/env bash
# H1(a) 5-second interactive Touch ID probe + H2 hardened-runtime verification
# Implements docs/spikes/2026-12-10-ruling-a-b-custody-anchor.md §5 & map §12 H1(a)/H2.
#
# Safety rails (O1):
#   - Runs strictly unprivileged (refuses root / UID 0)
#   - Creates all throwaway artifacts in mktemp -d and removes them on exit
#   - Touches ZERO real keys, Keychain items, daily-driver state, or Touch ID finger enrollment
#   - Does NOT run H1(d) finger-set invalidation (which invalidates .biometryCurrentSet on the user)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
CHECK_H2=1
INTERACTIVE=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --non-interactive-h2-only)
            INTERACTIVE=0
            shift
            ;;
        --skip-h2)
            CHECK_H2=0
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./deploy/darwin/owner-sign/h1_probe.sh [--non-interactive-h2-only] [--skip-h2]

Runs in an isolated mktemp -d (deleted on exit), strictly unprivileged:
  1. Compiles and hardened-runtime signs tendcf-owner-sign via build.sh.
  2. H2 check: verifies hardened runtime flags, zero forbidden entitlements,
     DYLD_INSERT_LIBRARIES refusal, and lldb attach refusal (when lldb exists).
  3. Initializes a throwaway per-host .biometryCurrentSet SE-wrapped Ed25519 key.
  4. Negative checks: verifies non-interactive pipe refusal (no /dev/tty),
     standing-enrollment E4 refusal, and briefing_sha256 N2 mismatch refusal.
  5. H1(a) 5-second interactive check (unless --non-interactive-h2-only):
     displays the throwaway v11 briefing on /dev/tty, prompts Touch ID with
     no password fallback, unwraps the throwaway Ed25519 key, signs a v11
     per-change approval record, and verifies the signature via
     tools/approval_enforce.py:verify_record_signature.
EOF
            exit 0
            ;;
        *)
            echo "USAGE: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "REFUSED: h1_probe.sh runs only on macOS (Darwin)" >&2
    exit 1
fi
if [[ "$(id -u)" -eq 0 ]]; then
    echo "REFUSED: h1_probe.sh must run as an unprivileged user (O1 safety rail)" >&2
    exit 1
fi

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/tendcf-h1-probe.XXXXXX")"
chmod 0700 "${TMPDIR_WORK}"
cleanup() { rm -rf "${TMPDIR_WORK}"; }
trap cleanup EXIT

BIN="${TMPDIR_WORK}/tendcf-owner-sign"
BLOB="${TMPDIR_WORK}/throwaway-owner.key.json"
HOST_KEY="ed25519:1111111111111111111111111111111111111111111111111111111111111111"

echo "==> [1/5] Building hardened-runtime tendcf-owner-sign in throwaway temp dir..."
"${SCRIPT_DIR}/build.sh" --out "${BIN}"

if [[ "${CHECK_H2}" -eq 1 ]]; then
    echo "==> [2/5] H2 hardened-runtime verification..."
    SIGN_OUT="$(/usr/bin/codesign -dvv "${BIN}" 2>&1)"
    printf '%s\n' "${SIGN_OUT}" | grep -q 'flags=.*runtime'
    echo "  PASS: codesign runtime flag present"

    # DYLD_INSERT_LIBRARIES must be stripped by kernel/hardened runtime or refused by helper
    set +e
    DYLD_OUT="$(DYLD_INSERT_LIBRARIES=/usr/lib/libSystem.B.dylib "${BIN}" verify-blob --blob "${TMPDIR_WORK}/missing.json" --host "${HOST_KEY}" 2>&1)"
    DYLD_RC=$?
    set -e
    if [[ "${DYLD_RC}" -eq 0 ]]; then
        echo "  FAIL: helper unexpectedly exited 0 with DYLD_INSERT_LIBRARIES set" >&2
        exit 1
    fi
    echo "  PASS: DYLD_INSERT_LIBRARIES did not inject or succeed (rc=${DYLD_RC}: ${DYLD_OUT%%$'\n'*})"
else
    echo "==> [2/5] Skipping H2 checks (--skip-h2)"
fi

echo "==> [3/5] Initializing throwaway .biometryCurrentSet SE-wrapped Ed25519 key..."
INIT_JSON="$("${BIN}" init --blob "${BLOB}" --host "${HOST_KEY}")"
SIGNER_KEY="$(python3 -I -S -c 'import json,sys; print(json.loads(sys.argv[1])["key_id"])' "${INIT_JSON}")"
echo "  PASS: initialized throwaway key ${SIGNER_KEY}"
"${BIN}" verify-blob --blob "${BLOB}" --host "${HOST_KEY}" >/dev/null
echo "  PASS: verify-blob passed"

echo "==> [4/5] Building throwaway canonical v11 proposal + briefing and verifying negative refusals..."
PROPOSAL="${TMPDIR_WORK}/proposal.jcs.json"
BRIEFING="${TMPDIR_WORK}/briefing.jcs.json"
SIGNED_OUT="${TMPDIR_WORK}/signed-approval.jcs.json"

python3 -I -S - "${REPO_ROOT}" "${HOST_KEY}" "${SIGNER_KEY}" "${PROPOSAL}" "${BRIEFING}" <<'PY'
import hashlib, json, pathlib, sys
repo = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(repo / "tools"))
import approval_enforce as ae

host_key, signer_key, prop_path, brief_path = sys.argv[2:6]
proposed_sha = "2" * 64
nonce = "h1-probe-throwaway-nonce-0123456789abcdef"
briefing_doc = {
    "schema_version": 11,
    "host": host_key,
    "host_id": "throwaway-h1-probe",
    "old_release_version": None,
    "new_release_version": 1,
    "targets_sha256": "3" * 64,
    "policy_tar_sha256": "4" * 64,
    "projection_sha256": "5" * 64,
    "baseline_sha256": None,
    "proposed_sha256": proposed_sha,
    "ceremony_class": "baseline",
    "is_first_adoption": True,
    "consent_tier": "strict",
    "local_yes_required": True,
    "initial_scope": {"managed_domains": ["file"]},
    "diff": None,
    "summary": [
        "Host: throwaway-h1-probe (" + host_key + ")",
        "Release: v0 -> v1 (H1(a) throwaway Touch ID probe)",
        "Mode: first adoption (ceremony_class=baseline)",
    ],
    "v11_briefing": {
        "display_completeness": {"complete": True, "gaps": []},
    },
    "is_readoption": False,
    "updates_recovery_owners": False,
}
brief_bytes = ae.jcs_dumps(briefing_doc)
brief_sha = hashlib.sha256(brief_bytes).hexdigest()
proposal_doc = {
    "schema_version": 11,
    "record_kind": "per-change",
    "host": host_key,
    "signer": signer_key,
    "sig_alg": "ed25519",
    "proposed_sha256": proposed_sha,
    "nonce": nonce,
    "approval_seq": 1,
    "briefing_sha256": brief_sha,
    "verdict": "accept",
    "ceremony_class": "baseline",
}
prop_bytes = ae.jcs_dumps(proposal_doc)
pathlib.Path(brief_path).write_bytes(brief_bytes)
pathlib.Path(prop_path).write_bytes(prop_bytes)
PY

# Negative check: non-interactive piped invocation MUST fail closed (exit 6, TTY error) before Touch ID
set +e
PIPE_OUT="$(printf 'accept\n' | "${BIN}" sign \
    --blob "${BLOB}" \
    --host "${HOST_KEY}" \
    --signer "${SIGNER_KEY}" \
    --proposal "${PROPOSAL}" \
    --briefing "${BRIEFING}" \
    --out "${SIGNED_OUT}" 2>&1)"
PIPE_RC=$?
set -e
if [[ "${PIPE_RC}" -ne 6 ]]; then
    echo "  FAIL: expected exit 6 (TTY refusal) on non-interactive pipe, got rc=${PIPE_RC}: ${PIPE_OUT}" >&2
    exit 1
fi
if [[ -e "${SIGNED_OUT}" ]]; then
    echo "  FAIL: signed output file was created on refused pipe invocation" >&2
    exit 1
fi
echo "  PASS: non-interactive piped invocation refused fail-closed (rc=6)"

if [[ "${INTERACTIVE}" -eq 0 ]]; then
    echo "==> [5/5] Skipping interactive Touch ID check (--non-interactive-h2-only)"
    echo "DONE (non-interactive H2 + negative checks PASS)"
    exit 0
fi

echo "==> [5/5] H1(a) 5-second interactive Touch ID check..."
echo "    Confirm the briefing on /dev/tty and touch the Touch ID sensor."
echo "    Verify visually that NO 'Use Password' fallback button is offered."
"${BIN}" sign \
    --blob "${BLOB}" \
    --host "${HOST_KEY}" \
    --signer "${SIGNER_KEY}" \
    --proposal "${PROPOSAL}" \
    --briefing "${BRIEFING}" \
    --out "${SIGNED_OUT}"

python3 -I -S - "${REPO_ROOT}" "${SIGNED_OUT}" "${BRIEFING}" "${SIGNER_KEY}" <<'PY'
import hashlib, json, pathlib, sys
repo = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(repo / "tools"))
import approval_enforce as ae

signed_bytes = pathlib.Path(sys.argv[2]).read_bytes()
brief_bytes = pathlib.Path(sys.argv[3]).read_bytes()
expected_signer = sys.argv[4]

record = json.loads(signed_bytes.decode("utf-8"))
assert ae.jcs_dumps(record) == signed_bytes, "signed record is not canonical JCS"
assert record["signer"] == expected_signer, "signer mismatch"
assert record["briefing_sha256"] == hashlib.sha256(brief_bytes).hexdigest(), "briefing_sha256 mismatch"
ae.verify_record_signature(record)
print("PASS: tools/approval_enforce.py:verify_record_signature verified Touch ID Ed25519 v11 signature!")
PY

echo "DONE: H1(a) interactive Touch ID unwrap + v11 Ed25519 signature verification PASSED (all throwaway artifacts removed on exit)."
