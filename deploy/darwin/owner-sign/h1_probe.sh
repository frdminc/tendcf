#!/usr/bin/env bash
# H1(a) interactive Touch ID probe + H2 hardened-runtime verification for tendcf-owner-sign.
# Implements docs/spikes/2026-12-10-ruling-a-b-custody-anchor.md §5 and map §12 H1(a)/H2.
#
# OPERATOR-RUN. Run it yourself from a terminal opened on this Mac's local console (Terminal.app / iTerm2 on the logged-in
# desktop). Not over SSH, not from an agent. Steps 1-5 raise no Touch ID prompt; step 6 does, once.
#
# Safety rails (O1): unprivileged only; every artifact lives in one `mktemp -d` that is removed on exit; the Secure Enclave key it
# creates is a throwaway bound to a fixed fake host key; it touches no real key, Keychain item, daily-driver state or finger
# enrollment, and never runs H1(d) (finger-set invalidation).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
CHECK_H2=1
CHECK_LLDB=1
INTERACTIVE=1

usage() {
    cat <<'EOF'
Usage: ./deploy/darwin/owner-sign/h1_probe.sh [--non-interactive-h2-only] [--skip-h2] [--skip-lldb]

  --non-interactive-h2-only  run steps 1-5 only (no Touch ID prompt)
  --skip-h2                  skip step 2 (codesign flags, entitlements, DYLD sentinel)
  --skip-lldb                skip the live-process debugger-attach check inside step 2
                             (lldb may ask for Developer Tools / admin authorization)
  -h, --help                 this text

Steps (all in one mktemp -d, deleted on exit; unprivileged):
  1. Build and hardened-runtime sign tendcf-owner-sign with build.sh.
  2. H2 on the exact binary: `codesign --verify --strict`, the runtime flag, zero entitlements, a DYLD_INSERT_LIBRARIES
     sentinel dylib that must not load into the helper (positive control: it does load into an unhardened program), and, unless
     --skip-lldb, `lldb -p` against the live helper (it must refuse to be attached; positive control: a get-task-allow program).
  3. Create a throwaway biometry-gated Secure Enclave key (`init --consent-mode strict`) and re-check it (`verify-blob`, which
     must report `"consent_mode":"strict"` and `"se_noninteractive_agreement_refused":true`).
  4. Generate briefings with the repo's device code and construct the proposal records (tests/darwin/owner_sign_fixtures.py),
     bound to the throwaway key. Require `check-transaction` payloads to equal tools/approval_enforce.py:signing_payload_bytes.
  5. Negative checks: non-terminal `sign` is refused and names the check, standing-application is refused (E4), a tampered
     briefing is refused (N2), and `sign-governance` refuses the strict throwaway key (exit 5, nothing written).
  6. H1(a) (unless --non-interactive-h2-only): `sign` a first-adoption `accept`. Read the briefing on the terminal, type `accept`,
     and touch the sensor. Confirm macOS offers NO "Use Password" fallback. The signed record must pass BOTH
     approval_enforce.validate_approval_record_shape and verify_record_signature.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --non-interactive-h2-only) INTERACTIVE=0; shift ;;
        --skip-h2) CHECK_H2=0; shift ;;
        --skip-lldb) CHECK_LLDB=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "USAGE: unknown argument '$1'" >&2; exit 2 ;;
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

PYTHON="${TENDCF_PYTHON:-python3}"
if ! "${PYTHON}" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
    echo "REFUSED: ${PYTHON} is missing or older than 3.10 (set TENDCF_PYTHON to a newer interpreter)" >&2
    exit 1
fi

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/tendcf-h1-probe.XXXXXX")"
chmod 0700 "${TMPDIR_WORK}"
cleanup() { rm -rf "${TMPDIR_WORK}"; }
trap cleanup EXIT

BIN="${TMPDIR_WORK}/tendcf-owner-sign"
BLOB="${TMPDIR_WORK}/throwaway-owner.key.json"
FX_DIR="${TMPDIR_WORK}/fixtures"
SIGNED_OUT="${TMPDIR_WORK}/signed-approval.json"
# The fixtures are bound to the fixed host key defined in tests/darwin/owner_sign_fixtures.py; read it from there.
HOST_KEY="$("${PYTHON}" -I - "${REPO_ROOT}" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("fx", sys.argv[1] + "/tests/darwin/owner_sign_fixtures.py")
mod = importlib.util.module_from_spec(spec); sys.modules["fx"] = mod; spec.loader.exec_module(mod)
print(mod.HOST_KEY)
PY
)"

fail() { echo "  FAIL: $*" >&2; exit 1; }
pass() { echo "  PASS: $*"; }

echo "==> [1/6] Building hardened-runtime tendcf-owner-sign in a throwaway temp dir..."
"${SCRIPT_DIR}/build.sh" --out "${BIN}"

if [[ "${CHECK_H2}" -eq 1 ]]; then
    echo "==> [2/6] H2: hardened runtime, entitlements, DYLD injection, debugger attach..."
    /usr/bin/codesign --verify --strict --verbose=2 "${BIN}" 2>/dev/null || fail "codesign --verify --strict failed"
    SIGN_OUT="$(/usr/bin/codesign -dvv "${BIN}" 2>&1)" || fail "codesign -dvv failed"
    printf '%s\n' "${SIGN_OUT}" | grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)' || fail "runtime flag missing"
    pass "codesign verifies and the runtime flag is present"
    ENT="$(/usr/bin/codesign -d --entitlements - "${BIN}" 2>/dev/null)" || fail "cannot read entitlements"
    [[ -z "${ENT}" ]] || fail "owner-sign binary must have zero entitlements"
    pass "zero entitlements"
fi

echo "==> [3/6] Initializing a throwaway biometry-gated SE key (no Touch ID prompt)..."
INIT_JSON="$("${BIN}" init --blob "${BLOB}" --host "${HOST_KEY}" --consent-mode strict)" || fail "init failed"
SIGNER_KEY="$("${PYTHON}" -I -S -c 'import json,sys; print(json.loads(sys.argv[1])["key_id"])' "${INIT_JSON}")"
pass "throwaway key ${SIGNER_KEY}"
VERIFY_JSON="$("${BIN}" verify-blob --blob "${BLOB}" --host "${HOST_KEY}")" || fail "verify-blob failed"
"${PYTHON}" -I -S -c 'import json,sys; sys.exit(0 if json.loads(sys.argv[1]).get("consent_mode") == "strict" else 1)' "${INIT_JSON}" \
    || fail "init did not report consent_mode strict: ${INIT_JSON}"
"${PYTHON}" -I -S -c 'import json,sys; sys.exit(0 if json.loads(sys.argv[1]).get("consent_mode") == "strict" else 1)' "${VERIFY_JSON}" \
    || fail "verify-blob did not report consent_mode strict: ${VERIFY_JSON}"
"${PYTHON}" -I -S -c 'import json,sys; sys.exit(0 if json.loads(sys.argv[1]).get("se_noninteractive_agreement_refused") is True else 1)' "${VERIFY_JSON}" \
    || fail "verify-blob did not report that non-interactive agreement was refused: ${VERIFY_JSON}"
pass "verify-blob (pinned SE public key; non-interactive agreement refused; consent_mode is strict)"

echo "==> [4/6] Generating REAL proposals and briefings (repo device code) bound to the throwaway key..."
"${PYTHON}" -I "${REPO_ROOT}/tests/darwin/owner_sign_fixtures.py" --out "${FX_DIR}" --signer "${SIGNER_KEY}"
"${PYTHON}" -I - "${REPO_ROOT}" "${BIN}" "${HOST_KEY}" "${SIGNER_KEY}" "${FX_DIR}" <<'PY' || fail "check-transaction differential failed"
import importlib.util, json, subprocess, sys
repo, binary, host, signer, fxdir = sys.argv[1:6]
spec = importlib.util.spec_from_file_location("fx", repo + "/tests/darwin/owner_sign_fixtures.py")
fx = importlib.util.module_from_spec(spec); sys.modules["fx"] = fx; spec.loader.exec_module(fx)
ae = fx.AE
for case in fx.CASES:
    cp = subprocess.run([binary, "check-transaction", "--host", host, "--signer", signer,
                         "--proposal", f"{fxdir}/{case}.proposal.json", "--briefing", f"{fxdir}/{case}.briefing.json"],
                        capture_output=True, text=True, timeout=60)
    if cp.returncode != 0:
        print(f"FAIL {case}: rc={cp.returncode} {cp.stderr}"); sys.exit(1)
    out = json.loads(cp.stdout)
    rec = json.loads(open(f"{fxdir}/{case}.proposal.json", "rb").read())
    expected = ae.signing_payload_bytes({**rec, "signature": out["placeholder_signature"]})
    if bytes.fromhex(out["signing_payload_hex"]) != expected:
        print(f"FAIL {case}: helper payload != approval_enforce.signing_payload_bytes"); sys.exit(1)
    print(f"  PASS: {case}: helper payload equals the validator's signing payload")
PY

if [[ "${CHECK_H2}" -eq 1 ]]; then
    echo "==> [4b/6] H2 DYLD sentinel against the helper with a VALID blob (so the helper really runs)..."
    command -v clang >/dev/null || fail "clang is required for the DYLD sentinel (install the Xcode command line tools)"
    cat >"${TMPDIR_WORK}/sentinel.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
__attribute__((constructor)) static void tendcf_sentinel(void) {
    const char *p = getenv("TENDCF_SENTINEL_FILE");
    if (p) { FILE *f = fopen(p, "w"); if (f) { fputs("loaded\n", f); fclose(f); } }
}
EOF
    printf 'int main(void) { return 0; }\n' >"${TMPDIR_WORK}/ctl.c"
    clang -dynamiclib -o "${TMPDIR_WORK}/sentinel.dylib" "${TMPDIR_WORK}/sentinel.c"
    clang -o "${TMPDIR_WORK}/ctl" "${TMPDIR_WORK}/ctl.c"
    DYLD_INSERT_LIBRARIES="${TMPDIR_WORK}/sentinel.dylib" TENDCF_SENTINEL_FILE="${TMPDIR_WORK}/marker.ctl" "${TMPDIR_WORK}/ctl"
    [[ -e "${TMPDIR_WORK}/marker.ctl" ]] || fail "INCONCLUSIVE: the sentinel does not even load into an unhardened program"
    pass "positive control: the sentinel loads into an unhardened program"
    DYLD_RC=0
    DYLD_INSERT_LIBRARIES="${TMPDIR_WORK}/sentinel.dylib" TENDCF_SENTINEL_FILE="${TMPDIR_WORK}/marker.helper" \
        "${BIN}" verify-blob --blob "${BLOB}" --host "${HOST_KEY}" >/dev/null 2>"${TMPDIR_WORK}/dyld.err" || DYLD_RC=$?
    [[ ! -e "${TMPDIR_WORK}/marker.helper" ]] || fail "the injected dylib RAN inside the helper"
    [[ "${DYLD_RC}" -eq 0 || "${DYLD_RC}" -eq 3 ]] || fail "unexpected rc=${DYLD_RC}: $(cat "${TMPDIR_WORK}/dyld.err")"
    pass "the sentinel did not load into the helper (rc=${DYLD_RC}: 0 = dyld stripped it, 3 = the helper refused it)"

    if [[ "${CHECK_LLDB}" -eq 1 ]]; then
        echo "==> [4c/6] H2 live-process debugger attach (run from the local console; lldb may ask for authorization)..."
        command -v lldb >/dev/null || fail "lldb not found (use --skip-lldb to skip)"
        printf '#include <unistd.h>\nint main(void) { sleep(120); return 0; }\n' >"${TMPDIR_WORK}/sleeper.c"
        clang -o "${TMPDIR_WORK}/sleeper" "${TMPDIR_WORK}/sleeper.c"
        printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>\n' >"${TMPDIR_WORK}/debuggable.plist"
        /usr/bin/codesign --force --sign - --options runtime --entitlements "${TMPDIR_WORK}/debuggable.plist" "${TMPDIR_WORK}/sleeper"
        "${PYTHON}" -I - "${BIN}" "${BLOB}" "${HOST_KEY}" "${SIGNER_KEY}" "${TMPDIR_WORK}/sleeper" "${FX_DIR}" "${TMPDIR_WORK}" <<'PY' || exit "$?"
import os, pty, re, select, signal, subprocess, sys, time
binary, blob, host, signer, sleeper, fxdir, work = sys.argv[1:8]

def lldb_attaches(pid):
    try:
        cp = subprocess.run(["lldb", "--batch", "-o", f"process attach --pid {pid}", "-o", "process detach", "-o", "quit"],
                            capture_output=True, text=True, errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "inconclusive", str(exc)
    text = cp.stdout + cp.stderr
    if re.search(rf"^Process {pid} stopped\b", text, re.M):
        return "attached", text
    if cp.returncode > 0 and re.search(
        r"^error: attach failed: (?:attach failed \()?not allowed to attach to process\b", text, re.I | re.M
    ):
        return "denied", text
    return "inconclusive", text

def report_lldb_denial(outcome, text):
    if outcome == "attached":
        print("FAIL: lldb ATTACHED to the live hardened helper:\n" + text[-600:])
        sys.exit(1)
    if outcome != "denied":
        print("INCONCLUSIVE: no affirmative lldb attachment denial for the live hardened helper:\n" + text[-600:])
        sys.exit(3)
    print("  PASS: lldb explicitly denied attachment to the live hardened helper")

# Positive control: a hardened program that DOES carry get-task-allow can be attached, so the refusal below is meaningful.
ctl = subprocess.Popen([sleeper])
try:
    time.sleep(0.5)
    outcome, text = lldb_attaches(ctl.pid)
    if outcome != "attached":
        print("INCONCLUSIVE: lldb could not attach even to a get-task-allow control:\n" + text[-600:])
        sys.exit(3)
finally:
    ctl.kill(); ctl.wait()
print("  PASS: positive control: lldb attaches to a get-task-allow program")

pid, master = pty.fork()
if pid == 0:
    os.execv(binary, [binary, "sign", "--blob", blob, "--host", host, "--signer", signer,
                      "--proposal", fxdir + "/update-accept.proposal.json", "--briefing", fxdir + "/update-accept.briefing.json",
                      "--out", work + "/never-written.json"])
captured = b""
deadline = time.time() + 30
while time.time() < deadline and b"Type '" not in captured:
    r, _, _ = select.select([master], [], [], 0.5)
    if r:
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        if not chunk:
            break
        captured += chunk
if b"Type '" not in captured:
    print("INCONCLUSIVE: the helper did not reach its confirmation prompt (are you on the local console?):\n"
          + captured.decode("utf-8", "replace")[-800:])
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    sys.exit(3)
try:
    outcome, text = lldb_attaches(pid)
finally:
    os.close(master)  # EOF on the terminal: the helper aborts; the confirmation phrase is never typed
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    os.waitpid(pid, 0)
report_lldb_denial(outcome, text)
PY
    else
        echo "    (live-process debugger-attach check skipped by --skip-lldb)"
    fi
else
    echo "==> [2/6] H2 checks skipped (--skip-h2)"
fi

echo "==> [5/6] Negative checks (no Touch ID)..."
PIPE_RC=0
PIPE_OUT="$(printf 'accept\n' | "${BIN}" sign --blob "${BLOB}" --host "${HOST_KEY}" --signer "${SIGNER_KEY}" \
    --proposal "${FX_DIR}/first-accept.proposal.json" --briefing "${FX_DIR}/first-accept.briefing.json" --out "${SIGNED_OUT}" 2>&1)" || PIPE_RC=$?
[[ "${PIPE_RC}" -eq 6 ]] || fail "expected rc 6 (console refusal) for a piped sign, got ${PIPE_RC}: ${PIPE_OUT}"
printf '%s\n' "${PIPE_OUT}" | grep -q "refused by check '" || fail "the refusal did not name its check: ${PIPE_OUT}"
[[ ! -e "${SIGNED_OUT}" ]] || fail "an output file was written by a refused sign"
pass "piped sign refused and named its check"

"${PYTHON}" -I - "${BIN}" "${HOST_KEY}" "${SIGNER_KEY}" "${FX_DIR}" <<'PY' || fail "negative check failed"
import json, os, subprocess, sys, tempfile
binary, host, signer, fxdir = sys.argv[1:5]

def run(prop, brief=None):
    cmd = [binary, "check-transaction", "--host", host, "--signer", signer, "--proposal", prop]
    if brief:
        cmd += ["--briefing", brief]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)

with tempfile.TemporaryDirectory(dir=fxdir) as d:
    # E4: standing-application is never signed by the owner helper.
    app = {"schema_version": 11, "record_kind": "standing-application", "host": host, "signer": signer, "sig_alg": "ed25519"}
    p = os.path.join(d, "app.json")
    open(p, "w").write(json.dumps(app, sort_keys=True, separators=(",", ":")))
    r = run(p)
    if r.returncode != 5 or "E4 refused" not in r.stderr:
        print("FAIL: standing-application was not refused with E4:", r.returncode, r.stderr); sys.exit(1)
    print("  PASS: standing-application refused (E4)")
    # N2: a briefing that does not hash to proposal.briefing_sha256 is refused.
    brief = json.load(open(f"{fxdir}/update-accept.briefing.json"))
    brief["summary"] = brief["summary"] + ["tampered after binding"]
    bp = os.path.join(d, "tampered.briefing.json")
    open(bp, "w").write(json.dumps(brief, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    r = run(f"{fxdir}/update-accept.proposal.json", bp)
    if r.returncode != 5:
        print("FAIL: tampered briefing was not refused:", r.returncode, r.stderr); sys.exit(1)
    print("  PASS: tampered briefing refused (N2):", r.stderr.strip().splitlines()[0])
PY

# MEDIUM-5: a strict owner key never signs governance records. Use a REAL governance record (a revoked standing-enrollment from the
# repo's fixtures, bound to the throwaway signer) so the refusal is the consent-mode refusal, not a validation failure.
GOV_PROPOSAL="${FX_DIR}/gov-revoke.proposal.json"
"${PYTHON}" -I - "${REPO_ROOT}" "${SIGNER_KEY}" "${GOV_PROPOSAL}" <<'PY' || fail "could not build the governance fixture"
import importlib.util, sys
repo, signer, out = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("fx", repo + "/tests/darwin/owner_sign_fixtures.py")
fx = importlib.util.module_from_spec(spec); sys.modules["fx"] = fx; spec.loader.exec_module(fx)
open(out, "wb").write(fx.jcs(fx.enrollment_revoked_record(signer=signer)))
PY
GOV_OUT="${TMPDIR_WORK}/never-written-governance.json"
GOV_RC=0
GOV_MSG="$("${BIN}" sign-governance --blob "${BLOB}" --host "${HOST_KEY}" --signer "${SIGNER_KEY}" \
    --proposal "${GOV_PROPOSAL}" --out "${GOV_OUT}" 2>&1 </dev/null)" || GOV_RC=$?
[[ "${GOV_RC}" -eq 5 ]] || fail "expected rc 5 (policy refusal) for sign-governance with a strict key, got ${GOV_RC}: ${GOV_MSG}"
printf '%s\n' "${GOV_MSG}" | grep -q "consent mode 'strict'" || fail "the refusal did not name the strict consent mode: ${GOV_MSG}"
[[ ! -e "${GOV_OUT}" ]] || fail "an output file was written by a refused sign-governance"
pass "sign-governance refused the strict key (exit 5, nothing written)"

if [[ "${INTERACTIVE}" -eq 0 ]]; then
    echo "==> [6/6] Skipping the interactive Touch ID check (--non-interactive-h2-only)"
    echo "DONE: non-interactive H2 and negative checks PASSED (H1(a) not exercised)."
    exit 0
fi

echo "==> [6/6] H1(a) interactive Touch ID check..."
echo "    Read the briefing, type 'accept', then touch the sensor."
echo "    Confirm visually that NO 'Use Password' fallback button is offered."
"${BIN}" sign --blob "${BLOB}" --host "${HOST_KEY}" --signer "${SIGNER_KEY}" \
    --proposal "${FX_DIR}/first-accept.proposal.json" --briefing "${FX_DIR}/first-accept.briefing.json" --out "${SIGNED_OUT}"

"${PYTHON}" -I - "${REPO_ROOT}" "${SIGNED_OUT}" "${FX_DIR}" "${SIGNER_KEY}" <<'PY'
import importlib.util, json, sys
repo, signed_path, fxdir, expected_signer = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("fx", repo + "/tests/darwin/owner_sign_fixtures.py")
fx = importlib.util.module_from_spec(spec); sys.modules["fx"] = fx; spec.loader.exec_module(fx)
ae = fx.AE
signed_bytes = open(signed_path, "rb").read()
record = json.loads(signed_bytes)
assert ae.jcs_dumps(record) == signed_bytes, "signed record is not canonical JCS"
assert record["signer"] == expected_signer, "signer mismatch"
brief = json.load(open(f"{fxdir}/first-accept.briefing.json"))
assert record["briefing_sha256"] == ae.canonical_sha256(brief), "briefing_sha256 does not bind the briefing that was shown"
ae.validate_approval_record_shape(record)
ae.verify_record_signature(record)
print("PASS: approval_enforce validate_approval_record_shape AND verify_record_signature accept the Touch ID signature.")
PY

echo "DONE: H1(a) Touch ID unwrap and v11 Ed25519 signature verification PASSED (throwaway artifacts removed on exit)."
