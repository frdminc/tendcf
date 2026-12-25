#!/usr/bin/env bash
# Build and hardened-runtime sign tendcf-owner-sign (macOS arm64, map §12 Ruling A Branch A1 / H2).
# Usage: ./deploy/darwin/owner-sign/build.sh [--out /path/to/tendcf-owner-sign]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${SCRIPT_DIR}/tendcf-owner-sign.swift"
OUT=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)
            [[ $# -ge 2 ]] || { echo "USAGE: --out requires a path" >&2; exit 2; }
            OUT="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--out PATH]"
            exit 0
            ;;
        *)
            echo "USAGE: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "REFUSED: tendcf-owner-sign builds only on macOS (Darwin)" >&2
    exit 1
fi

if [[ -z "${OUT}" ]]; then
    OUT="${SCRIPT_DIR}/tendcf-owner-sign"
fi

OUT_DIR="$(dirname "${OUT}")"
mkdir -p "${OUT_DIR}"
TMP_BIN="$(mktemp "${OUT_DIR}/.tendcf-owner-sign.build.XXXXXX")"
cleanup() { rm -f "${TMP_BIN}"; }
trap cleanup EXIT

# Compile hardened release binary (warnings as errors, Apple Swift CryptoKit + LocalAuthentication)
/usr/bin/swiftc \
    -O \
    -warnings-as-errors \
    -framework CryptoKit \
    -framework Foundation \
    -framework LocalAuthentication \
    -framework Security \
    -o "${TMP_BIN}" \
    "${SRC}"

# Sign with hardened runtime (`-o runtime`), deterministic identifier, NO get-task-allow,
# and NO DYLD/library-validation exceptions (H2)
/usr/bin/codesign \
    --force \
    --sign - \
    --identifier org.tendcf.owner-sign \
    --options runtime \
    --timestamp=none \
    "${TMP_BIN}"

# Verify the signature and the hardened-runtime flag immediately before publish. Every status is checked: a codesign failure
# must stop the build, never be masked (an earlier version swallowed the entitlements dump status).
if ! /usr/bin/codesign --verify --strict --verbose=2 "${TMP_BIN}" 2>/dev/null; then
    echo "REFUSED: codesign --verify --strict failed on the built binary" >&2
    exit 1
fi
if ! SIGN_INFO="$(/usr/bin/codesign -dvv "${TMP_BIN}" 2>&1)"; then
    echo "REFUSED: codesign -dvv failed on the built binary" >&2
    exit 1
fi
if ! printf '%s\n' "${SIGN_INFO}" | grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)'; then
    echo "REFUSED: hardened runtime flag missing after codesign" >&2
    exit 1
fi

if ! ENTITLEMENTS="$(/usr/bin/codesign -d --entitlements :- "${TMP_BIN}" 2>/dev/null)"; then
    echo "REFUSED: codesign could not dump the entitlements of the built binary" >&2
    exit 1
fi
for forbidden in \
    "com.apple.security.get-task-allow" \
    "com.apple.security.cs.allow-dyld-environment-variables" \
    "com.apple.security.cs.disable-library-validation" \
    "com.apple.security.cs.allow-unsigned-executable-memory" \
    "com.apple.security.cs.allow-jit"
do
    if printf '%s\n' "${ENTITLEMENTS}" | grep -q "${forbidden}"; then
        echo "REFUSED: forbidden entitlement '${forbidden}' present on binary" >&2
        exit 1
    fi
done

chmod 0755 "${TMP_BIN}"
mv -f "${TMP_BIN}" "${OUT}"
trap - EXIT

SHA256="$(/usr/bin/shasum -a 256 "${OUT}" | awk '{print $1}')"
echo "Built & hardened-runtime signed: ${OUT}"
echo "SHA-256: ${SHA256}"
/usr/bin/codesign -dv --verbose=2 "${OUT}" 2>&1 | grep -E '^(Executable|Identifier|Format|CodeDirectory|Signature)'
