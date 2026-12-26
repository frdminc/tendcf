# `tendcf-owner-sign` — one-shot macOS Touch ID signer (`map §12` Ruling A Branch A1)

Implements the physical-presence owner signer (`N2`, `N3`, `N6`/`E10`, `E4`, `E5`, `H1`, `H2`) for Schema `v11` on Apple Silicon macOS. PR `#231` is a draft: the interactive `H1` check and the Secure Enclave paths have **not** been run on a physical Mac by anyone yet (see "What is and is not verified").

## Subcommands

| Subcommand | Touches the Secure Enclave / Touch ID? | What it does |
| --- | --- | --- |
| `init --blob P --host H --consent-mode strict\|delegated` | Creates a key (no biometric prompt) | Creates the biometry-gated SE key and a wrapped Ed25519 seed with the consent mode fixed for the key's whole life; writes the key blob (`0600`, no-clobber). `--consent-mode` is required: a missing or other value is a usage error (exit 2). The report includes `consent_mode` |
| `verify-blob --blob P --host H` | SE access, no UI requested | Checks the blob envelope and the pinned SE public key, then requires an explicit interaction-not-allowed error from key agreement. The report includes `consent_mode` and `se_noninteractive_agreement_refused: true` |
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
  The `verify-blob` probe accepts `LAError.notInteractive` or `errSecInteractionNotAllowed` in the error chain. It refuses successful non-interactive agreement and unexpected errors. Establishing the specific access-control list on hardware requires separate evidence.
- **Biometric-only `LAContext`:** fresh context per ceremony, `touchIDAuthenticationAllowableReuseDuration = 0`, empty `localizedFallbackTitle`, and `.deviceOwnerAuthenticationWithBiometrics` with `biometryType == .touchID`. The transaction-bound `localizedReason` uses validated fields and escapes backslashes in nonce previews. Field bounds keep the reason within 384 ASCII bytes, including all safeguard opt-outs and the full `r9_disclosure_sha256` when required. Actual macOS dialog rendering and truncation remain unverified on hardware.
- **Strict input handling:** an integers-only strict JSON parser (floats, duplicate keys, lone surrogates and non-canonical encodings are refused; the input must equal its own RFC 8785 JCS form), then the same Unicode 14 repertoire and NFC rules as `tools/v11_contract.py` (the range table embedded in the Swift source is checked against the Python table by a test). Approval and briefing digests use `sha256:<64 lowercase hex>`. The safeguard update field `r9_disclosure_sha256` uses bare 64-digit lowercase hex. The helper refuses a `host_id` / `new_release_version` it cannot validate, requires `briefing_sha256` on every `accept`, requires `v11_briefing.display_completeness` to be well formed on every verdict and complete on `accept` (a rejection or withdrawal may be shown with a gap), and bars the host key from `covered_signers`.
- **What is displayed:** the whole canonical briefing or governance payload, with controls, DEL, C1, bidi and non-printable characters shown as escapes. Active enrollments also describe the effect for the chosen mode and class and show the R9 delegation disclosure.
- **Owner-attended console (`N3`/`N6`/`E10`), best-effort.** `sign` and `sign-governance` refuse, in this order, and the refusal names the check that fired and what to do (run it yourself from a terminal on this Mac's local console):
  1. `ssh-env` (`SSH_CONNECTION`/`SSH_TTY`/`SSH_CLIENT`); 2. `agent-env` (`PASEO_AGENT_ID`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_SANDBOX*`, `TENDCF_AGENT_SESSION`); 3. `stdin-tty`; 4. `stderr-tty`; 5. `controlling-tty` (`/dev/tty` cannot be opened); 6. `tty-identity` (stdin and stderr must both be this process's controlling terminal); 7. `foreground-pgrp`; 8. `ssh-ancestor` (`sshd*` ancestor, failed process lookup or no PID 1 within 128 hops); 9. `console-session` (requires a local graphical security session and an active, unlocked CoreGraphics console session).
  These checks stop accidents and ordinary agent or SSH sessions. **They are not a defence against a hostile process of the same user**: one that allocates its own pseudo-terminal, scrubs the environment and runs outside an `sshd` tree is not defended, and the environment markers are advisory. The physical Touch ID touch, and the escaped briefing you read before typing the phrase, are what stop signing without you.
  Ways these checks can refuse the operator's own terminal: inherited agent or SSH environment markers (`agent-env`/`ssh-env`), a `tmux`/`screen` server under `sshd` (`ssh-ancestor`), a detached `mosh-server` reparented to PID 1 or a locked, fast-user-switched or headless session (`console-session`), and redirected terminal streams or a background job (`stdin-tty`, `stderr-tty`, `tty-identity`, `foreground-pgrp`).
- **Memory and binary hardening (`H2`):** core dumps disabled (`RLIMIT_CORE = 0`), `DYLD_*` environment refused, and one fixed seed buffer with best-effort `mlock`. The helper wipes that buffer with `memset_s` on normal exit and on the handled fatal signals (`SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`, `SIGPIPE`, `SIGABRT`, `SIGILL`, `SIGTRAP`, `SIGFPE`, `SIGBUS`, `SIGSEGV`). **CryptoKit and Swift runtime copies of the seed are not wiped and cannot be**; `SIGKILL` cannot be handled. Built with `codesign --force --sign - --options runtime` (no `get-task-allow`, no DYLD or library-validation exceptions); `build.sh` fails if `codesign --verify --strict`, the `runtime` flag or the entitlement check fails.
- **Atomic, no-clobber output:** files are written `0600` to a temporary name and flushed with `F_FULLFSYNC`. The helper falls back to checked `fsync` only for `ENOTSUP`, `EINVAL` or `ENOTTY`. Publication uses `RENAME_EXCL`. For `--blob` and `--out`, use `/private/tmp/...` or a real subdirectory. A direct path such as `/tmp/x.json` fails because the output parent is opened with `O_NOFOLLOW` and macOS makes `/tmp` a symlink.

## Build

```bash
./deploy/darwin/owner-sign/build.sh --out /tmp/tendcf-owner-sign   # then --verify, --strict, entitlement checks run
```

For production `U2a` use, install the signed binary somewhere root-owned and not agent-writable (for example `/usr/local/libexec/tendcf/tendcf-owner-sign`, `root:wheel`, `0755`) and record its SHA-256 and the `H2` output in the `U2a` evidence packet.

## Tests

- CI discovers `tests/darwin/test_owner_sign_contract.py` on Ubuntu via `python3 -I -m unittest discover -s tests/darwin -v` in `.github/workflows/check.yml`. It runs static, parity and fixture-validity checks and skips native Darwin cases. The macOS fork workflow omits this suite. Native helper coverage comes from the manual macOS runs reported in PR #231, with the Secure Enclave opt-in unset.
- `tests/darwin/owner_sign_fixtures.py` uses device-generated briefings and nonces to construct unsigned records. The revocation fixture is a literal record with no nonce.
- `.github/workflows/check.yml` includes the owner-sign shell scripts in its ShellCheck gate.
- Opt-in Secure Enclave tests: `TENDCF_OWNER_SIGN_RUN_SE_TESTS=1` (operator only; may prompt).

## Pre-`U2` physical gate (`H1` + `H2`) — operator-run

1. **`H1(a)` + `H2`:** from a terminal on this Mac's local console:
   ```bash
   ./deploy/darwin/owner-sign/h1_probe.sh                       # everything, one Touch ID prompt at step 6
   ./deploy/darwin/owner-sign/h1_probe.sh --non-interactive-h2-only
   ```
   It works in one `mktemp -d` (deleted on exit), refuses root, and uses only a throwaway key. The probe verifies the exact helper with `codesign --verify --strict`, checks the `runtime` flag and zero entitlements, and exercises DYLD injection and debugger attachment with positive controls. It creates a throwaway key with `init --consent-mode strict` and requires `verify-blob` to report `"consent_mode":"strict"` and `"se_noninteractive_agreement_refused":true`. It compares all four per-change signing payloads with `approval_enforce.signing_payload_bytes`, checks the refusals for non-terminal `sign`, `standing-application`, a tampered briefing and strict-key `sign-governance`, then signs interactively. The resulting record must pass `validate_approval_record_shape` and `verify_record_signature`. Confirm visually that macOS offers **no** "Use Password" fallback.

   Live H2 requires a successful debugger attach to the control and an explicit denial with a nonzero exit from the helper attach. If Apple LLDB's `--batch ... -o "quit"` returns zero after a failed attach, the probe exits 3 (`INCONCLUSIVE`). Check the status during live H2. During H1, check macOS renders the prompt context, including the tail of the longest safeguard reasons.
2. **`H1(b)` — Apple Watch refusal:** confirm an Apple Watch does not satisfy `.biometryCurrentSet`.
3. **`H1(c)` — biometric lockout:** confirm five failed reads fail closed with no password fallback.
4. **`H1(d)` — finger-set invalidation (WARNING):** changing the enrolled fingers invalidates **every** `.biometryCurrentSet` item for that macOS user. Run it ONLY on a spare Mac or disposable macOS user. Never run it casually on the daily-driver user. `h1_probe.sh` never does.

## What is and is not verified

The reported manual runs cover compilation with warnings as errors, key-less `check-transaction` for all four kinds, negative-test tables, console-check refusals in non-console topologies, the DYLD guard on an unhardened build, and codesign flags.

Earlier reported mutation checks covered `foreground-pgrp`, `ssh-ancestor`, controlling-terminal identity, `ssh-env`, `agent-env`, `N2` briefing binding, `N6` completeness, and `E4`. The consent-mode round reported mutations for strict-key governance refusal, `sign` refusing governance records, governance class check, blob version, missing and invalid blob modes, missing and invalid init modes, governance refusing a briefing, AAD binding, and ceremony use of the shared info/AAD.

The Round 2 mutation pass caught changes to the enrollment effect, hold duration and R9 disclosure, the active-enrollment host prefix, the safeguard all-on label, disabled categories, entry limit, domain limit, R9 digest and its conditional inclusion, blob mode and version error guidance, the `tcflush` return-code guard, and LLDB's ambiguous-result refusal.

The physical gate still needs Secure Enclave key creation, the non-interactive agreement error on hardware, unwrap (including runtime `consent_mode` binding), Touch ID and dialog rendering, live debugger attachment and refusal, the accepting console path and `console-session` check on a real desktop terminal, and signing past typed confirmation. Tests use synthetic agreement errors, security-session results, I/O faults and LLDB output. Reported `h1_probe.sh` checks are `--help`, `bash -n` and ShellCheck.
