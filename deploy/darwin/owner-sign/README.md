# `tendcf-owner-sign` — Hardened One-Shot macOS Touch ID Signer (`map §12` Ruling A Branch A1)

Implements the `Ruling A` Branch A1 physical-presence owner signer (`N2`, `N3`, `N6`/`E10`, `E4`, `E5`, `H1`, `H2`) for Schema `v11` on Apple Silicon macOS.

## Design Invariants

- **One-shot CLI only:** zero daemon, zero socket, zero XPC, zero ADE integration (`N3`).
- **Secure Enclave custody (`.biometryCurrentSet`):** wraps a helper-generated 32-byte Ed25519 seed with an ephemeral P-256 ECDH + domain-separated HKDF-SHA256 + AES-GCM envelope bound to `(format_version, purpose, host, key_id, se_pubkey, ephemeral_pubkey)`. No Keychain item, no Apple Developer Team ID, no provisioning profile.
- **Biometric-only `LAContext`:** fresh `LAContext` per ceremony, `touchIDAuthenticationAllowableReuseDuration = 0`, `localizedFallbackTitle = ""` (no passcode fallback), strict `.deviceOwnerAuthenticationWithBiometrics` + `biometryType == .touchID`, transaction-bound `localizedReason`.
- **Foreground owner-attended TTY (`N3`/`N6`/`E10`):** refuses SSH (`SSH_CONNECTION`/`SSH_TTY`/`SSH_CLIENT`), refuses non-TTY stdin/stderr, refuses background process groups (`tcgetpgrp(/dev/tty) != getpgrp()`), renders the complete non-truncated canonical briefing directly to `/dev/tty`, and requires explicit typed verdict confirmation before invoking Touch ID.
- **Fail-closed policy checks (`N2`/`N6`/`E4`):** strict RFC 8785 JCS parsing + byte-equality verification (rejecting duplicate keys and non-canonical encodings), refuses all `standing-*` records (`E4`), enforces `briefing_sha256` on every `accept` (`N2`), and refuses any briefing without `v11_briefing.display_completeness.complete == true` (`N6`/`E10`).
- **Memory & binary hardening (`H2`):** disables core dumps (`RLIMIT_CORE = 0`), refuses `DYLD_*` env vars, wipes helper-controlled secret buffers with `memset_s` on normal exit and catchable signals (`SIGINT`/`SIGTERM`/`SIGHUP`), and builds with `codesign --force --sign - --options runtime --timestamp=none` (zero `get-task-allow`, zero DYLD/library-validation exceptions).

## Build & Install Path (`N3`)

Build on macOS:

```bash
./deploy/darwin/owner-sign/build.sh --out /tmp/tendcf-owner-sign
```

For production `U2a` use, install the signed binary to a root-owned, non-agent-writable location (for example `/usr/local/libexec/tendcf/tendcf-owner-sign`, `root:wheel`, `0755`) and record its SHA-256 digest and `H2` verification output in the `U2a` evidence packet.

## Pre-`U2` Physical Gate Checklist (`H1` + `H2`)

1. **`H1(a)` — 5-second interactive Touch ID check (safe on daily-driver Mac; touches zero live state or finger enrollment):**
   ```bash
   ./deploy/darwin/owner-sign/h1_probe.sh
   ```
   Confirm visually that macOS shows Touch ID with **no** "Use Password" fallback, unwraps the throwaway key, and passes `tools/approval_enforce.py:verify_record_signature`.
2. **`H1(b)` — Apple Watch refusal:** confirm an Apple Watch does not satisfy `.biometryCurrentSet`.
3. **`H1(c)` — Biometric lockout:** confirm five failed biometric reads fail closed with no password fallback.
4. **`H1(d)` — Finger-set invalidation (WARNING):** changing the enrolled finger set invalidates **every** `.biometryCurrentSet`-bound item for that macOS user. Run `H1(d)` ONLY on a spare Mac or an isolated disposable macOS user enrollment (or with explicit operator acceptance of that loss). Never add/remove a finger on the daily-driver user casually.
5. **`H2` — Shipped-binary hardened runtime verification:** verify `codesign -dvv` (`runtime` flag), `codesign -d --entitlements :-` (zero forbidden entitlements), `DYLD_INSERT_LIBRARIES` stripping/refusal, and `lldb -p` attach refusal on the exact shipped binary digest.
