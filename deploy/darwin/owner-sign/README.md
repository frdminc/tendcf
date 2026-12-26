# `tendcf-owner-sign` — one-shot macOS Touch ID signer (`map §12` Ruling A Branch A1)

Implements the physical-presence owner signer (`N2`, `N3`, `N6`/`E10`, `E4`, `E5`, `H1`, `H2`) for Schema `v11` on Apple Silicon macOS. PR `#231` is a draft: the interactive `H1` check and the Secure Enclave paths have **not** been run on a physical Mac by anyone yet (see "What is and is not verified").

## Subcommands

| Subcommand | Touches the Secure Enclave / Touch ID? | What it does |
| --- | --- | --- |
| `init --blob P --host H --consent-mode strict\|delegated` | Creates a key (no biometric prompt) | Creates the biometry-gated SE key and a wrapped Ed25519 seed with the consent mode fixed for the key's whole life; writes the key blob (`0600`, no-clobber). `--consent-mode` is required: a missing or other value is a usage error (exit 2). The report includes `consent_mode` |
| `verify-blob --blob P --host H` | No | Checks the blob envelope and that the SE key is the pinned biometry-gated key; the report includes `consent_mode` |
| `check-transaction --host H --signer S --proposal P [--briefing B]` | **No** | Key-less, read-only dry run of every policy check, for all four record kinds. Prints one JCS JSON object: `kind`, `required_subcommand` (`sign` or `sign-governance`), `required_consent_mode` (`strict-or-delegated` or `delegated`), `sign_permitted` (`true` when the record validates), `confirm_phrase`, `display_text`, `touch_id_reason`, `briefing_sha256`, `signing_payload_hex`, `placeholder_signature`, `signed_record_with_placeholder_signature` |
| `sign --blob P --host H --signer S --proposal P --briefing B --out O` | Yes | **Per-change approval records only**, for a `strict` or a `delegated` key. `--briefing` is required. Shows the escaped briefing, requires the typed verdict phrase (`accept`/`reject`/`withdraw`), then Touch ID, then writes the signed record. Governance records are refused (exit 5, pointing at `sign-governance`) |
| `sign-governance --blob P --host H --signer S --proposal P --out O` | Yes | **Governance records only** (`standing-enrollment` active or revoked, `safeguard-policy-update`), and only with a `delegated` key. Flags are exactly these five; `--briefing` is refused (exit 2). Shows the escaped record, requires the typed phrase `enroll` / `revoke` / `safeguards`, then Touch ID, then writes the signed record |

### Consent modes (Design A, operator ruling 2026-12-25)

A key's consent mode is chosen once, at `init`, and cannot change afterwards:

- **`strict`**: signs per-change approvals only. It never signs governance records: `sign-governance` refuses it (exit 5, before any console check or prompt).
- **`delegated`**: signs per-change approvals with `sign` and governance records with `sign-governance`. Design A delegated AI decisions need the owner key to be able to enrol, revoke and change safeguards, so an owner who wants them enrols a new key with `init --consent-mode delegated`. This is a separate, new key: an existing `strict` key is never upgraded.

The mode is not just a label in the blob: `consent_mode` is part of the AES-GCM AAD and the HKDF `sharedInfo` (`aadAndInfo()` is `"tendcf-owner-key-v2\0<purpose>\0<consent_mode>\0<host>\0<key_id>\0…"`), and the blob `format_version` is `2`. Editing `consent_mode` in a blob therefore makes the seed fail to unwrap (this is checked statically; the runtime failure needs the Secure Enclave and is **not** tested). A `format_version: 1` blob, or one with a missing or invalid `consent_mode`, is refused at parse time (exit 5) with a message to re-create the key.

Both signing commands refuse `standing-application` permanently (`E4`, exit 5): it is produced by the enrolled AI `covered-signer`, never by this helper. A per-change record given to `sign-governance` is refused (exit 5, use `sign`). Both commands validate the whole transaction before any terminal or Secure Enclave step.

Exit codes: `2` usage, `3` hardening, `4` JSON, `5` policy, `6` terminal/console refusal, `7` crypto, `8` I/O.

## Design invariants

- **One-shot CLI only:** no daemon, socket, XPC or ADE integration (`N3`).
- **Secure Enclave custody (`.privateKeyUsage` + `.biometryCurrentSet`):** a 32-byte Ed25519 seed is wrapped with an ephemeral P-256 ECDH + HKDF-SHA256 + AES-GCM envelope bound to `(format_version, purpose, consent_mode, host, key_id, se_pubkey, ephemeral_pubkey)`. No Keychain item, Team ID or provisioning profile.
- **Biometric-only `LAContext`:** fresh context per ceremony, `touchIDAuthenticationAllowableReuseDuration = 0`, empty `localizedFallbackTitle`, `.deviceOwnerAuthenticationWithBiometrics` with `biometryType == .touchID`, transaction-bound `localizedReason` (escaped, length-capped).
- **Strict input handling:** an integers-only strict JSON parser (floats, duplicate keys, lone surrogates and non-canonical encodings are refused; the input must equal its own RFC 8785 JCS form), then the same Unicode 14 repertoire and NFC rules as `tools/v11_contract.py` (the range table embedded in the Swift source is checked against the Python table by a test). Every hash is `sha256:`-prefixed. The helper refuses a `host_id` / `new_release_version` it cannot validate, requires `briefing_sha256` on every `accept`, requires `v11_briefing.display_completeness` to be well formed on every verdict and complete on `accept` (a rejection or withdrawal may be shown with a gap), and bars the host key from `covered_signers`.
- **What is displayed:** the whole canonical briefing, not a summary, with every control, DEL, C1, bidi and non-printable character shown as an escape. Nothing from the briefing is passed to Touch ID unescaped.
- **Owner-attended console (`N3`/`N6`/`E10`), best-effort.** `sign` and `sign-governance` refuse, in this order, and the refusal names the check that fired and what to do (run it yourself from a terminal on this Mac's local console):
  1. `ssh-env` (`SSH_CONNECTION`/`SSH_TTY`/`SSH_CLIENT`); 2. `agent-env` (`PASEO_AGENT_ID`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_SANDBOX*`, `TENDCF_AGENT_SESSION`); 3. `stdin-tty`; 4. `stderr-tty`; 5. `controlling-tty` (`/dev/tty` cannot be opened); 6. `tty-identity` (stdin and stderr must both be this process's controlling terminal); 7. `foreground-pgrp`; 8. `ssh-ancestor` (a process ancestor is `sshd*`); 9. `console-session` (no CoreGraphics session, not on console, or screen locked).
  These checks stop accidents and ordinary agent or SSH sessions. **They are not a defence against a hostile process of the same user**: one that allocates its own pseudo-terminal, scrubs the environment and runs outside an `sshd` tree is not defended, and the environment markers are advisory. The physical Touch ID touch, and the escaped briefing you read before typing the phrase, are what stop signing without you.
  Ways these checks can refuse the operator's own terminal: a terminal launched from, or inheriting the environment of, an agent or SSH session (`agent-env`/`ssh-env`); a `tmux`/`screen` server or `mosh` session whose process tree includes `sshd` (`ssh-ancestor`); a locked screen, a fast-user-switched session or a headless Mac (`console-session`); redirected stdin/stderr or a background job (`stdin-tty`, `stderr-tty`, `tty-identity`, `foreground-pgrp`). `tmux`/`screen` started on the console are not refused.
- **Memory and binary hardening (`H2`), best-effort:** core dumps disabled (`RLIMIT_CORE = 0`); `DYLD_*` environment refused; the seed lives in one fixed `mlock`ed buffer wiped with `memset_s` on normal exit and on the handled fatal signals (`SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`, `SIGPIPE`, `SIGABRT`, `SIGILL`, `SIGTRAP`, `SIGFPE`, `SIGBUS`, `SIGSEGV`). **CryptoKit and Swift runtime copies of the seed are not wiped and cannot be**; `SIGKILL` cannot be handled. Built with `codesign --force --sign - --options runtime` (no `get-task-allow`, no DYLD or library-validation exceptions); `build.sh` fails if `codesign --verify --strict`, the `runtime` flag or the entitlement check fails.
- **Atomic, no-clobber output:** files are written `0600` to a temporary name, fsynced (checked), then renamed with `RENAME_EXCL`; an existing path is never overwritten.

## Build

```bash
./deploy/darwin/owner-sign/build.sh --out /tmp/tendcf-owner-sign   # then --verify, --strict, entitlement checks run
```

For production `U2a` use, install the signed binary somewhere root-owned and not agent-writable (for example `/usr/local/libexec/tendcf/tendcf-owner-sign`, `root:wheel`, `0755`) and record its SHA-256 and the `H2` output in the `U2a` evidence packet.

## Tests

- `python3 -I -m unittest discover -s tests/darwin -v` — runs in CI (Linux and macOS). Linux runs the static and parity checks and the fixture-validity tests (real `approval_enforce` / `v11_contract` / `tendcf_validate` validators); the compiled-helper tests run on macOS only and **never** touch the Secure Enclave, Touch ID or a dialog, and never type the confirmation phrase.
- `tests/darwin/owner_sign_fixtures.py` builds proposals and briefings with the repo's real committed device code, not hand-made look-alikes.
- Opt-in Secure Enclave tests: `TENDCF_OWNER_SIGN_RUN_SE_TESTS=1` (operator only; may prompt).

## Pre-`U2` physical gate (`H1` + `H2`) — operator-run

1. **`H1(a)` + `H2`:** from a terminal on this Mac's local console:
   ```bash
   ./deploy/darwin/owner-sign/h1_probe.sh                       # everything, one Touch ID prompt at step 6
   ./deploy/darwin/owner-sign/h1_probe.sh --non-interactive-h2-only
   ```
   It works in one `mktemp -d` (deleted on exit), refuses root, uses only a throwaway key, and: builds the helper; verifies `codesign --verify --strict`, the `runtime` flag and entitlements on that exact binary; shows a `DYLD_INSERT_LIBRARIES` sentinel dylib does not load into the helper (with a positive control that it loads into an unhardened program); attaches `lldb -p` to the live helper at its confirmation prompt (positive control: a `get-task-allow` program; an inconclusive control is a failure; `--skip-lldb` skips it); creates the throwaway key with `init --consent-mode strict` and requires `verify-blob` to report `"consent_mode":"strict"`; generates real fixtures and requires the helper's signing payload to equal `approval_enforce.signing_payload_bytes` for all four per-change cases; checks the negative cases (non-terminal `sign`, `standing-application`, tampered briefing, and `sign-governance` refusing the strict throwaway key with exit 5 and no output file); then does the interactive `sign` and requires the result to pass BOTH `validate_approval_record_shape` and `verify_record_signature`. Confirm visually that macOS offers **no** "Use Password" fallback.
2. **`H1(b)` — Apple Watch refusal:** confirm an Apple Watch does not satisfy `.biometryCurrentSet`.
3. **`H1(c)` — biometric lockout:** confirm five failed reads fail closed with no password fallback.
4. **`H1(d)` — finger-set invalidation (WARNING):** changing the enrolled fingers invalidates **every** `.biometryCurrentSet` item for that macOS user. Run it ONLY on a spare Mac or disposable macOS user. Never run it casually on the daily-driver user. `h1_probe.sh` never does.

## What is and is not verified

Verified by running (see the PR report): compile with warnings as errors, `check-transaction` against real fixtures (all four kinds, key-less), the negative-test tables (including consent-mode and blob-format gates and the `sign` / `sign-governance` split, with each check mutation-tested), console-check refusals in non-console topologies, DYLD guard on an unhardened build, codesign flags. **Not verified by anyone yet:** Secure Enclave key creation and unwrap, the runtime effect of the `consent_mode` AAD binding (statically checked only), Touch ID (`H1`), `lldb` attach refusal on a live process, the positive (accepting) console path on a real desktop terminal, the `console-session` check on a real console, `sign` / `sign-governance` past the confirmation prompt, and any execution of `h1_probe.sh` beyond `--help`, `bash -n` and shellcheck.
