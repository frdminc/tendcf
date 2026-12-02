# nix2cf — design notes for the groundwork slice

Authority on the architecture: `tendcf/docs/paper/tendcf-architecture-guide.md`
(the guide); the technical paper and `architecture-DEFINITIVE-v3.md` must agree
with it. This file records only what nix2cf itself decided and why. It is
not a second copy of the architecture.

## What nix2cf renders, and what it does not

**Output is the per-host goal file**, the canonical JSON document of guide §7
and `tendcf/schema/goal-file.schema.json` ("compiler output, consent object,
validator input"). It is RFC 8785 (JCS) bytes with no trailing newline, no
defaults, no prose, no nulls, no floats (goal-file reconciliation §2.1).

**Output is not the CFEngine Augments file.** The README's one-line pipeline
(and map §5) ends at "CFEngine Augments JSON", but the guide (§7) and the
reconciliation (§9) are explicit that the goal file never reaches CFEngine and
that `host_specific.json` is produced *device-side, after approval* by a
policy-free projection whose reference implementation is
`tools/projector.py`. `tendcf compile` therefore renders the goal file, and
`tendcf compile --project` runs tendcf's projector over it as a preview of what
`cf-agent` would read. Two implementations of the projection would drift; the
oracle for the one that exists is `tendcf/examples/host_specific.json`.

**Not implemented, by design of the build order:**

- *Dependency inference* (`provides`/`requires` → ordering edges). Guide §10:
  "Inference does not start until real type definitions exist on two
  platforms." The goal file also has no edge kind (reconciliation §8), so there
  is nothing to render an edge into yet. `provides`/`requires` are used only by
  the conflict check (two providers of one token on one host) and to report
  unmatched `requires` as notes.
- *Every supervisor's units except launchd's.* The goal file's `unit` admits
  launchd, systemd and runit; only the launchd adapter exists (guide §4, §18
  Step 1). A systemd or runit host is stated (its `supervisor` entry) but any
  service selected for it is a compile error here, not a guess. The systemd
  renderer is linux-targets step 6 proper, so none of the v2 systemd fields
  (`restart`, `wanted_by`) or the systemd argv/`working_dir` alphabet is
  written by nix2cf yet. A `nixos` host is complete: it has no units to
  render (see below).
- *Android/Termux* (Step 2) — deferred (linux-targets ruling 2026-10-29). `android`
  is not a `--platform` choice and the platform↔supervisor table refuses it;
  the `runit` flavour exists in the goal file but has no renderer here.
- *Extra-entry reporting* — device-side, needs tendcf-agent.
- *def.json* — MPF glue under the policy-tree digest, never per-host
  (reconciliation §9).

## Language and tooling

Python 3.11+, packaged with `uv` (`pyproject.toml`, `uv run pytest`). The
reasons:

1. The contract's own tooling is Python with the same three libraries
   (`tendcf/tools/schema_lint.py`, `tools/projector.py`: `jsonschema`, `pyyaml`,
   `rfc8785`). Using the same JSON Schema dialect implementation and the same
   JCS implementation means the compiler and the lint cannot disagree on what
   "valid" or "canonical" means.
2. `tendcf compile --project` imports tendcf's projector in-process, so the preview
   is the reference projection, not a reimplementation.
3. **No flake, no Nix at build time.** D12 says the Nix module frontend "MAY"
   author the Site Model later; the guide (§1, §3) says nobody adopting the
   project has to know Nix and YAML/JSON is the stranger path. Making Nix a
   toolchain requirement of the compiler would invert that. Nix is also not
   installed on the machine this was built on, so a flake could not have been
   tested. The Nix frontend plugin (`plugins/frontends/nix/eval.py`, named
   `nix2cf`) is invoked by `tendcf eval-nix FILE`, which shells out to
   `nix-instantiate --eval --strict --json` under the tested D-b restricted
   evaluation limits (`restrict-eval true`, no IFD, empty `allowed-uris`, no
   unsafe native code, isolated Nix env, `-I <RECIPE_DIR>`) and prints the
   Site Model JSON. `examples/site/site.nix` is the same Site Model as
   `services.yml` as a plain attribute set; the integration test is skipped
   without a Nix install.

## The contract is consumed, not copied

nix2cf holds no schema. Validation of inputs and of the rendered goal file
loads `tendcf/schema/*.schema.json` from a tendcf checkout (the enclosing
repository by default; `--tendcf` or `$TENDCF_DIR` override); the registry is
built exactly as `schema_lint.py` builds its own (from each schema's `$id`). Without a tendcf directory the compiler still
renders but says loudly that nothing was schema-validated.

The example site under `examples/site/` is tendcf's own fixtures with one edit
(`tailscaled` declared on host `mac`, so an interlock renders). It is a fixture,
not site data, like tendcf's.

## Merge rules (stage 1) — the open choices, decided conservatively

Each of these is documented in `tendcf/compile.py` (and `plugins/supervisors/launchd/renderer.py`).

| Choice | Decision here | Where the paper leaves it open |
| --- | --- | --- |
| Site Model domain → goal-file domain | The one domain a host's cfengine services come from becomes `supervision` (the only domain the projector reads). Two domains on one host is a compile error. No other domains are emitted, matching the oracle `tendcf/examples/goal-file.json`. | Reconciliation §4.1 says every declared domain should appear (as `not-yet-migrated` at minimum); the oracle does not do that; no mapping is written down. |
| Which host gets a role-bound service | The role's `main` only. Backups/peers get a note. | `roles.schema.json` says backups "can take main over"; whether they hold the service is unstated. |
| Service with neither `hosts` nor `role` | Declared on no host; a note. | "Every host of its platform" is the other reading. |
| `managed_by` ≠ `cfengine` | Skipped with a note. | v1 service entries are cfengine-actuated; "present and not ours" has no spelling. |
| `working_dir` omitted | `/` for launchd. | Stated by the goal-file schema (F-1). Not open. |
| `run_at_load` / `keep_alive` omitted | `false` (launchd's own default when the plist omits the key). | The Site Model schema states no default. |
| `launchd.domain` omitted | `system` (schema v9 / services v4; operator rulings 2026-11-23 #94 and 2026-11-24 #103). | Resolved explicitly into `unit.launchd.domain` (`system` \| `user-gui` \| `user-background`); stale v8 `user` is refused everywhere (older-version rendering was removed in D46 Step 4). Moving an existing launchd label across privilege tiers (`system` ↔ `user-gui`/`user-background`) is a two-step procedure because each tier's `cf-agent` skips valid entries targeting the opposite tier (Q1) and a goal file holds one entry per id: (1) tombstone the label (`{"state": "absent"}`) in the goal file and converge both tiers so the old tier boots out the job and removes its plist, then (2) re-add the label under the new domain. Note: the compiler cannot currently emit tombstones (see the `Tombstones` row below) — deleting a service from `services.yml` does **not** stop or remove the old job; until the Site Model can express `"absent"`, step (1) requires a hand-authored goal-file tombstone (or another operator-approved route). |
| Interlock `expect_exit` / `timeout_seconds` omitted | `0` / `30`. | Stated as `default` in `common.schema.json`. Not open. |
| Interlock without `defines_class` | Compile error. | Optional in the Site Model, required in the goal file; deriving one would be a second spelling of identity. |
| Unit-writer registry | Every declared prefix or exact label is carried (the device runs extra-entry detection without the Site Model, reconciliation §8). | — |
| Unmatched `requires` | A note, and `path:`/`secret:` kinds only counted (their providers are site registries, not Site Model records). | Guide §15 says a compile error with near-misses once the lookup exists. |
| `device-trust`, host key, platform | Supplied by the caller (`--device-trust`, `--host-key`, `--platform`). | Inventory and trust-policy shapes are "Step 0 remaining". |
| `supervisor` | A required host input (`--supervisor launchd\|systemd\|runit\|nixos`) next to `platform`, **no default** (house rule; spec Q1/Q8). Written into `device-trust.entries.supervisor` as `{"host":{"name":X,"state":"present"}}`. A supplied `device-trust` document whose `supervisor` entry differs is refused; one that omits it is fine. | No inventory schema exists (spec Q8); the flag goes when it does. |
| Platform ↔ supervisor | `macos` has `launchd`; `linux` has `systemd`, `runit` or `nixos`; any other pairing, and `android`, is refused. | Not in the spec. Android/Termux is deferred (linux-targets ruling 2026-10-29), so `android` is refused rather than mapped to runit. |
| `nixos` host | Any selected service is refused ("host is nixos-supervised; its units are the Nix configuration's"). With none, the goal file carries `supervision: {"coverage": "deliberately-unmanaged"}` and no unit-writer registry; tendcf's projector reads it as `{"vars":{}}`. | Spec §6.2 item 3, Q3. |
| Older `schema_version` | Removed in D46 Step 4 (`docs/architecture/plugin-layout.md` §4 "Current schema version only"). The compiler renders only `GOAL_FILE_SCHEMA_VERSION` (11) and refuses every other version. Multi-version rendering returns with map §9.6's ceiling check when non-operator devices enroll. | D46 §4; map §9.6. |
| Unit-writer keys (schema v8) | Launchd prefixes (`.*`) and exact reverse-DNS labels (including `org.tendcf.execd` with `writer: tendcf-install`) are emitted from `launchd-writers.yml` (v2). No `unit-package` (systemd only). Schema-validated v5+ output carries no `dpkg` writer (retired in v5: the writers schema and the goal-file schema both refuse it); the renderer copies declared writers unchanged, so an old Site Model with one still renders at v4 (unvalidated) and is refused at v5+. A systemd host gets no `supervision` domain (its renderer is not built), so the "systemd prefix must be cfengine" rule has nothing to apply to. | Schema-v5 spec §2.1, §7 item 12; issue #99. |
| Tombstones | Cannot be rendered: the Site Model has no way to say "absent". So the v5 rules that a tombstone sit under a same-domain `cfengine` claim and that no unit be present in one domain and absent in another cannot fire on nix2cf output. | Goal file supports them; the Site Model does not yet. |

## Conflict check (stage 2)

Over the merged per-host picture, as the guide requires: a refusal names the
resource, every writer with its source location (file:line, recorded by the
YAML loader), the values, and what a resolution would look like. Never
last-wins; duplicate keys are refused at parse time for the same reason.
Rules today: duplicate service names; two services claiming one entry id
(launchd label) on one host; two services providing one token on one host;
an interlock id colliding with a service id (the projector keeps one id space);
a service id outside every declared writer prefix, or under a non-cfengine
prefix in a comprehensive domain; a bundle whose domain differs from its
member's.

## Multi-site local workspace and dev-only overrides (issue #98)

Operator rulings `2026-11-24` (`Ref: ANTIGRAVITY-we`, `Ref: ANTIGRAVITY-wf`)
establish the local workspace resolver (`tendcf/workspace.py`) and
`tendcf workspace` subcommand:

- **Base directory:** `~/tendcf-ops`, overridden by `--ops-root` >
  `TENDCF_OPS_ROOT` > `~/tendcf-ops`. Holds optional `tendcf/` (strictly
  informational in `tendcf workspace`; `tendcf compile` never auto-loads schemas or
  `tools/projector.py` from it), required `tendcf-private-<site>/`, optional
  `tendcf-public-<site>/`, and read-only foreign `tendcf-public-<other>/`
  clones. Development worktrees live outside the site scan namespace (`~/src/`
  or `~/tendcf-ops/.worktrees/`); `-wt` suffixes are rejected as site slugs and
  flagged by `workspace --list`.
- **Fail-closed, pair-bound selection:** `--site-name` > `TENDCF_SITE` >
  XDG `active-site` (`$XDG_CONFIG_HOME/tendcf/active-site` if absolute, else
  `~/.config/tendcf/active-site`; plain single-line non-symlink regular file
  opened with `O_NOFOLLOW | O_NONBLOCK`, <= 4096 bytes), or explicit `--config`
  on `workspace` (mutually exclusive with `--site-name`, taking precedence over
  ambient `TENDCF_SITE`, failing closed if missing). There is no sole-directory
  glob, no legacy alias (`tendcf-private`, `site-private`, `.mysite`), and no
  uncoupled public/private selector. On `compile`, XDG `active-site` requires
  explicit opt-in (`--workspace`, `--ops-root`, or ambient `TENDCF_SITE` with
  no `--site` or explicit file flags). `--site DIR` and explicit file flags
  stay backward compatible and are mutually exclusive with workspace flags.
- **Dev-only `--override-input <ns>=<path>`:** repeatable on `compile` and
  `workspace`. Validates `<ns>` as a strict slug, refuses duplicate namespaces
  (never last-wins), verifies `<path>` exists as a directory, records the
  canonical path (`tainted = True`), warns loudly on stderr, and fails
  `refuse_release_if_tainted()` / `assert_releasable()` / `--check-releasable`.
  `tendcf workspace` inspects and taints workspace metadata only (without
  reading `site.lock` or composing recipes); `tendcf compile` additionally
  requires a validated canonical `site.lock` (`schema/site-lock.schema.json`,
  `tendcf/lockfile.py`) declaring `<ns>` as a foreign input namespace, reads
  bounded non-symlink foreign `services.yml` recipes via anchored directory
  descriptors into `compile_host` under `<ns>.<service>` / `<ns>--<bundle>`
  isolation (never loading foreign `roles.yml` or `launchd-writers.yml` and
  keeping private `domains` authoritative), records `site_lock_sha256` on
  `CompileResult`, and blocks `compile -o` artifact writes unless
  `--allow-tainted` is passed. Future release/signing pipelines (§9.11) must
  enforce the release gate and refuse artifacts from override builds (an
  override path is unpinned, and D46 amendment (9)(b) (D-b) requires release
  compiles to evaluate only pinned, verdict-bound recipes).
- **Offline pinned foreign inputs (`tendcf/input_cache.py`, `tendcf lock`):**
  declared foreign namespaces in `site.lock` without a dev `--override-input`
  are loaded offline from `$XDG_CACHE_HOME/tendcf/inputs/<tree>/` (or
  `--input-cache DIR`) through a single-pass dir-fd Git tree verifier (40-hex
  SHA-1 or 64-hex SHA-256) capturing `services.yml` bytes in memory before
  composition (`CompileResult.pinned_inputs`, untainted and releasable under
  `--check-releasable`). `tendcf lock cache-input` stages pinned trees from a
  local git repo/mirror with optional `--verify-ref` ancestry checking; writes
  require an exclusive current-user-owned, owner-only (`0700`), ACL-free cache
  directory (advisory `flock` on `.cache.lock` serializes cooperating same-UID
  writers). `tendcf lock verify` verifies every pinned foreign tree and
  `services.yml` schema offline.
- **Step 6c & 6d Gate 1 trust root, opt-in fetch, D-b recipe verdicts, and cryptographic attestations (`tendcf/trust_root.py`, `tendcf/lock_fetch.py`, `tendcf/import_verdict.py`, `tendcf/ed25519_verify.py`, `tendcf/attestation.py`, `tendcf/ai_reviewer.py`, `tendcf recipe`, `tendcf attest`):**
  `site-trust-root.json` (`schema/site-trust-root.schema.json`) declares the
  site's accepted `tendcf.url`, protected `tendcf.branches`,
  `external_import.without_ai` policy, and strictly disjoint Ed25519
  `ceremony_keys` and `attestation_keys`. `tendcf lock gate1` always evaluates
  PR locks against the protected-base trust root, refuses PRs that change the
  trust root and move the `tendcf` pin together, detects input additions and
  URL changes against both the protected base and the previous release, and
  verifies all four operator-ruled branch protection properties across every
  declared branch (full pass via live `--check-branch-protection` or an
  Ed25519-signed `branch-protection-attestation.json` bound to
  `--expected-run-id`; unsigned snapshots and bare `--first-release` stay
  `--allow-partial`, while Ed25519-signed `--first-release-bootstrap` binds
  Job B′'s single resolved protected-branch rev/tree). `tendcf lock fetch` is
  strictly opt-in HTTPS-only (`GIT_ALLOW_PROTOCOL=https`, `fsckObjects=true`,
  no hooks) and verifies Gate 1 Rule 3 `rev` ancestry before promoting into
  the offline cache. `tendcf recipe scan|record|verify`, `tendcf eval-nix --verdicts`,
  and `tendcf attest` enforce D-b single-pass dir-fd tree hashing, deterministic
  Nix static scanning, canonical advisory `import-verdicts.json`
  (`schema/import-verdicts.schema.json`), pure-stdlib strict RFC 8032 Ed25519
  Gate 5 `--ceremony-marker` verification (`schema/ceremony-marker.schema.json`),
  Job B′ `--strict-release` live AI review (`--ai-attestation` signed under
  `attestation_keys` or strict HTTPS-only `--ai-endpoint` operating on verified
  in-memory snapshot bytes), and unconditional Guix/Guile refusal.
- **Step 6e two-job CI release pipeline & TUF-subset signing (`tendcf/release_job_a.py`, `tools/tuf_release.py`, `tools/release_pipeline.py`, `tools/gate-tools-requirements.txt`, `deploy/ci/site-private-job-a.yml`, `deploy/ci/site-private-release.yml`):**
  Throwaway, zero-secret Job A (`tendcf release compile-fleet` in
  `deploy/ci/site-private-job-a.yml`, `on: pull_request`, `persist-credentials: false`)
  compiles every host in strict release mode (refusing `$TENDCF_DIR`, overrides,
  and escaping/symlinked `device_trust` paths), packages `policy/` through
  pinned `O_DIRECTORY | O_NOFOLLOW` dir-fds into a deterministic POSIX ustar
  tarball (`targets/policy-tree.tar`, refusing symlinks), and emits canonical
  unsigned `job-a-manifest.json` (`schema/job-a-manifest.schema.json`).
  Protected-branch Job B′ (`on: workflow_run`) and serialized Job B (`on: push`
  to `master`) live in `deploy/ci/site-private-release.yml` (never `pull_request`),
  with plugin-free logic strictly under `tools/` (zero `compiler/`/`plugins/`/`tendcf`
  imports, `python3 -I -S` compatible, enforced by `tools/device_boundary_lint.py`):
  `tools/release_pipeline.py preflight` verifies real Git commit/tree/branch
  ancestry for every `site.lock` pin, enforces Gate 1 trust-root anchoring and
  full canonical `plugins.toml` + keyring digest parity with
  `tendcf/plugin_manifest.py`, and checks Job A hold rules against external
  verified Gate 5 ceremony markers; keyless hash-locked Gate 3 runs
  `tools/schema_lint.py --check-goal-file` via `tools/gate-tools-requirements.txt`;
  pure-stdlib `job-b-prime` authenticates the prior release via TUF (or signed
  `first-release-bootstrap.json` on release 1), re-hashes Job A's targets,
  enforces Gates 3–5 (projector + per-host private-value isolation, full
  authoritative per-host diffs and recipe verdicts embedded in `preview.json`,
  mandatory host ceilings, migrations, tools-bump byte-identity, and external
  ceremony markers), and signs `job-b-prime-approval.json`
  (`schema/job-b-prime-approval.schema.json`); `job-b` separates
  `approved_head_commit` from `merge_commit` while verifying
  `merged_tree == approved head_tree`, verifies independent CI run provenance,
  re-runs Gates 3–5 independently (or verifies explicit break-glass ceremony
  markers), and signs TUF `targets.json`, `snapshot.json`, and `timestamp.json`
  (`schema/tuf-{root,targets,snapshot,timestamp}.schema.json`) via constant-time
  OpenSSL Ed25519 signing or pluggable external token signers (`tools/tuf_release.py`),
  with pure-stdlib client verification, chain-anchored N→N+1 root rotation, and
  interprocess-locked (`flock`) CAS high-water-mark anti-rollback protection.
- **XDG runtime state:** `state_dir()` (`$XDG_STATE_HOME/tendcf` or
  `~/.local/state/tendcf`) and `cache_dir()` (`$XDG_CACHE_HOME/tendcf` or
  `~/.cache/tendcf`) keep mutable state out of git checkouts.

## Tests

`uv run --locked pytest` (through `~/ops/site-private/bin/bg` on the operator's machine).
Goldens under `tests/golden/` are the compiler's regression test (paper §6.2);
regenerate with `TENDCF_UPDATE_GOLDEN=1` and read the diff first. The tests
also validate the output against `goal-file.schema.json`, re-serialize it with
JCS to prove the bytes are canonical, and run tendcf's projector over it with
zero findings.
