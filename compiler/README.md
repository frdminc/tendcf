# tendcf compiler

The **compiler tool** for the [tendcf](..) architecture, living in `compiler/`
of the tendcf repository (imported from the archived `frdminc/nix2cf` repository
with full history on 2026-11-13 and renamed `tendcf` in D46 Step 4): **Site Model → merge → conflict check → (inference, later) →
per-host canonical goal file**.

YAML and JSON are the primary inputs (`plugins/frontends/yaml/loader.py`). An
optional Nix frontend (`plugins/frontends/nix/eval.py`, named `nix2cf`)
evaluates Nix expressions under restricted D-b limits via `tendcf eval-nix`.
In-tree plugins (frontends and supervisor renderers under `../plugins/`) are
loaded strictly through `compiler/tendcf/plugins.py`'s static import table
(never Python entry points). This directory does not hold site facts,
inventory, schemas, or the product engine.

**Schemas and types live in tendcf** (D21):
[`schema/`](../schema/),
[`examples/`](../examples/),
[`tools/schema_lint.py`](../tools/schema_lint.py),
[`tools/projector.py`](../tools/projector.py).
A schema change is a tendcf interface change. This tool consumes that
contract from the enclosing tendcf checkout; it does not own or copy it.

> Authority: `tendcf/docs/paper/tendcf-architecture-guide.md` (vetted
> current-state). If this README and that guide disagree, the guide wins.
> `architecture-DEFINITIVE-v3.md` is the implementer map and must agree
> with the guide. The compiler's own choices are in [`docs/DESIGN.md`](docs/DESIGN.md).

## What it does today

The primary compiler command: **`tendcf compile`** (replacing `nix2cf buildfile`
outright with no alias, per D46 §6) — render exactly what one host would
receive, without touching the host.

```sh
# Run from compiler/. The schemas and reference projector are found in the
# enclosing tendcf checkout; TENDCF_DIR (or --tendcf) is optional in dev mode
# and refused under --check-releasable.
uv run tendcf compile \
    --host mac --platform macos --supervisor launchd \
    --host-key ed25519:a1a1…a1 \
    --device-trust examples/site/device-trust.json \
    --site examples/site                  # services.yml, roles.yml, launchd-writers.yml
```

`--platform` (`macos` or `linux`) and `--supervisor` (`launchd`, `systemd`,
`runit` or `nixos`) are both required and have no default. It is written into the goal file's `device-trust.entries.supervisor`;
a `--device-trust` document that already carries a different `supervisor` is
refused. The output is **schema_version 11** only (tendcf's `goal-file.schema.json`;
older-version rendering was removed in D46 Step 4); CI fails when
`GOAL_FILE_SCHEMA_VERSION` and tendcf's schema const differ.

That prints the host's **goal file**: the canonical (RFC 8785, no trailing
newline) JSON document of guide §7 that a release carries, that consent binds
to, and that `tendcf/schema/goal-file.schema.json` checks. Add `--project` to
print instead the `host_specific.json` that tendcf's *device-side* projector
derives from it — the only shape `cf-agent` reads. The compiler does not emit
CFEngine Augments itself; see `docs/DESIGN.md` for why.

What the compile does, in order:

1. **Merge** — select the services that apply to the host (`hosts:` or the
   role's `main`), resolve every default the goal file refuses to leave
   implicit (`working_dir`, launchd booleans, interlock exit/timeout), map the
   Site Model's coverage pair onto the goal file's single enum, carry the
   unit-writer registry.
2. **Conflict check** — over the merged per-host picture: two services with
   one launchd label, two providers of one token, an id outside every declared
   writer prefix, a bundle in the wrong domain. A conflict diagnostic should name the resource,
   each writer and its `file:line`, the conflicting claim keys, and a concrete remedy. Never
   last-wins, and duplicate keys are refused at parse time.
3. **Render** — JCS bytes, validated against `goal-file.schema.json`, NFC
   checked, and (in the tests) projected through tendcf's reference projector
   with zero findings.

A `nixos` host gets no services: selecting any is refused ("host is
nixos-supervised; its units are the Nix configuration's"), and the goal file
carries `supervision: {"coverage": "deliberately-unmanaged"}` with the
`supervisor` entry, which tendcf's projector reads as `{"vars":{}}`.

`examples/site/` is tendcf's own fixtures with one edit, so an interlock
renders. Fixture, not site data.

### Multi-site workspace (`tendcf workspace` and `--site-name`)

For multi-site local ops workspaces under `~/tendcf-ops` (override:
`--ops-root` or `TENDCF_OPS_ROOT`), a single validated site slug pairs
`tendcf-private-<site>` (required primary site root) with optional
`tendcf-public-<site>` (publishable recipes/exports):

```sh
# Inspect the resolved workspace (human-readable or --json)
uv run tendcf workspace --site-name djbclark --json
uv run tendcf workspace --list

# Compile from a workspace site (prints selected site + source to stderr)
uv run tendcf compile \
    --host mac --platform macos --supervisor launchd \
    --host-key ed25519:a1a1…a1 \
    --device-trust ~/tendcf-ops/tendcf-private-djbclark/device-trust.json \
    --site-name djbclark
```

- **Selector precedence:** `--site-name` > `TENDCF_SITE` > XDG `active-site`
  file (`$XDG_CONFIG_HOME/tendcf/active-site` when absolute, else
  `~/.config/tendcf/active-site`), or explicit `--config PATH` on `workspace`
  (mutually exclusive with `--site-name`, honored ahead of ambient
  `TENDCF_SITE`, and failing closed if missing). Fails closed when unset (never
  globs a sole checkout; zero legacy aliases). On `compile`, XDG `active-site`
  is read only when workspace mode is explicitly opted in (`--workspace`,
  `--ops-root`, or ambient `TENDCF_SITE` with no `--site` or explicit file
  flags), keeping omitted-`--site` invocations hermetic.
- **`--site DIR`** and explicit `--services`/`--roles`/`--launchd-writers`
  remain available and are mutually exclusive with `--site-name`, `--ops-root`,
  and `--workspace`.
- **`<ops_root>/tendcf`** is reported by `tendcf workspace` strictly as
  informational metadata; `tendcf compile` never auto-loads schemas or
  `tools/projector.py` from a sibling `<ops_root>/tendcf` checkout.
- **Release guard (`--check-releasable`):** refuses `--override-input`,
  `--tendcf`, and `$TENDCF_DIR` overrides so release builds run strictly from
  the verified in-tree tendcf checkout (D46 §4 Activation step 7 / F9).
- **Dev-only `--override-input NS=PATH`** (repeatable on `compile` and
  `workspace`): on `tendcf workspace`, validates namespace/directory syntax,
  marks `WorkspaceResolution` tainted, and fails `--check-releasable` without
  reading `site.lock` or composing recipes; on `tendcf compile`, additionally
  requires a canonical lockfile validated against `schema/site-lock.schema.json`
  (default: `site.lock` in the selected site root, for example
  `~/tendcf-ops/tendcf-private-lab/site.lock`; override with `--site-lock`), loads bounded non-symlink
  foreign `services.yml` recipes into `compile_host` under `<ns>.<service>` /
  `<ns>--<bundle>` isolation (never loading foreign `roles.yml` or
  `launchd-writers.yml` and keeping private `domains` authoritative), warns
  loudly on stderr, records taint on `CompileResult`, refuses `-o`/`--output`
  writes unless `--allow-tainted` is also passed, and fails
  `--check-releasable` / `assert_releasable()`. Release builds never read local
  overrides; future release/signing pipelines must call the release gate and
  refuse override builds.
- **Offline pinned foreign inputs (`tendcf lock`, `--input-cache`):** when
  `site.lock` declares foreign input namespaces without `--override-input`,
  `tendcf compile` loads each pinned foreign `services.yml` offline from
  `$XDG_CACHE_HOME/tendcf/inputs/<tree>/` (or `--input-cache DIR`), verifying
  the full cached Git tree hash (40-hex SHA-1 or 64-hex SHA-256) in a single
  dir-fd pass before parsing (untainted and releasable under
  `--check-releasable`). Populate and verify the offline cache from a local git
  checkout or mirror with `tendcf lock cache-input --namespace NS --repo PATH`
  (optional `--verify-ref` for Gate 1 ancestry) and `tendcf lock verify`.
- **Gate 1 trust-root checks, opt-in network fetch, and D-b recipe verdicts (`tendcf lock fetch|gate1`, `tendcf recipe`, `tendcf eval-nix --verdicts`):**
  `tendcf lock fetch` opts into HTTPS-only fetching into an ephemeral `0700`
  bare repo with Gate 1 Rule 3 `rev` ancestry and `tree` verification before
  promoting into the offline cache (`tendcf compile` and `tendcf lock verify`
  stay strictly offline). `tendcf lock gate1` enforces the protected-base
  `site-trust-root.json` (`tendcf.url`, `tendcf.branches`, disjoint Ed25519
  `ceremony_keys`/`attestation_keys`, dual-change refusal, PR-relative and
  release-relative change detection, previous-release descent, four-rule
  branch protection via live API or Ed25519-signed
  `branch-protection-attestation.json`, Ed25519-signed Job B′
  `--first-release-bootstrap`, and Ed25519-signed Gate 5 `--ceremony-marker`;
  unsigned offline snapshots and bare `--first-release` stay `--allow-partial`).
  `tendcf recipe scan|record|verify`, `tendcf eval-nix --verdicts FILE [--strict-release]`,
  and `tendcf attest verify-{ceremony,branch-protection,bootstrap,ai-review}`
  enforce D-b whole-tree dir-fd digesting, deterministic Nix static scanning,
  advisory `import-verdicts.json` verification, `external_import.without_ai`
  policy floors, fail-closed Guix/Guile refusal, cryptographically verified
  Gate 5 recipe overrides (`--ceremony-marker`), and Job B′ live AI review
  (`--ai-attestation` or strict HTTPS `--ai-endpoint`).
- **Two-job release pipeline & TUF signing (`tendcf release compile-fleet`,
  `tools/release_pipeline.py`, `tools/tuf_release.py`,
  `tools/gate-tools-requirements.txt`, `deploy/ci/site-private-job-a.yml`,
  `deploy/ci/site-private-release.yml`):** throwaway zero-secret Job A
  (`on: pull_request`, `persist-credentials: false`) compiles every fleet host
  and builds deterministic `targets/policy-tree.tar` + `job-a-manifest.json`;
  protected-branch Job B′ (`on: workflow_run`, loaded strictly from `master`)
  verifies Git pin ancestry, authenticates the prior TUF release (or signed
  `first-release-bootstrap.json`), runs keyless hash-locked Gate 3
  `schema_lint.py --check-goal-file`, and runs pure-stdlib `python3 -I -S`
  Gates 3–5 to emit full `preview.json` and signed `job-b-prime-approval.json`;
  serialized protected Job B (`on: push` to `master`) verifies the PR approval
  and `merged_tree == approved head_tree`, re-runs Gates 3–5 under
  `python3 -I -S`, signs TUF `targets.json`/`snapshot.json`/`timestamp.json`,
  and publishes durably to `tendcf-releases` with interprocess-locked
  high-water-mark anti-rollback protection.
- **XDG runtime state:** `workspace.state_dir()` (`$XDG_STATE_HOME/tendcf` or
  `~/.local/state/tendcf`) and `workspace.cache_dir()` (`$XDG_CACHE_HOME/tendcf`
  or `~/.cache/tendcf`) keep mutable state out of git checkouts.

### nix-darwin target preview (`tendcf darwin-target plan`)

State 2 macOS slice 2. A read-only preview that binds one explicit target to a
committed nix-darwin flake and an **already-evaluated** native evaluation
record. It evaluates nothing, starts no process, uses no network and writes no
file, and it has no flag to evaluate, fetch, update a lock or activate. The
existing `nix2cf` Site Model evaluation (`tendcf eval-nix`) is unchanged.

```sh
tendcf darwin-target plan --target-id ID --system aarch64-darwin \
    --darwin-configuration KEY --target target.json \
    --flake-dir DIR --evaluation evaluation.json [--launchd-writers FILE] [--json]
```

Exit 0 is a preview, 1 is a refusal with diagnostics, 2 is an unreadable or
unparseable input. All three selectors are required and are compared with the
target document; nothing is chosen from the host name or the flake. The
plan binds the flake directory's Git tree id (computed here, no `.git`, no
symlinks), the SHA-256 of the exact `flake.lock` bytes, the system closure
store path and the digest of the normalized evaluation of
`system.defaults.*`, `system.keyboard.*`, launchd agents and Homebrew casks
(`binding_sha256`). Every lock input must be pinned to immutable content.
Diagnostics cover a wrong or missing host, stale source or lock pins, a
platform mismatch, a missing family, typed-option violations, an impure or
lock-updating evaluation record, a Homebrew activation that is not inert, and
launchd label collisions (tendcf's reserved labels, duplicates, and with
`--launchd-writers`, another writer or an overlapping writers file).

Inputs are data, never code. The writers file goes through the same bounded
regular-file reader as the target and evaluation record (no symlink leaf, no
special file, at most 1 MiB), is parsed in memory by PyYAML's safe loader
(no aliases, no duplicate keys, one document) and is checked against the
`schema/` of the compiler's own checkout; `--tendcf` may only name that same
checkout, and `$TENDCF_DIR` is not consulted. Options may not be repeated with a
different value, and `--launchd-writers ''` (an empty path) is an error, not
"absent". The nix-darwin revision is the one selected by the **root's own
input edges** (a direct node name, or a follows path of input names starting at
the root, resolved hop by hop as Nix 2.35.6 does: an empty path is the root
itself, a direct edge naming the root is refused as a cycle). Two root edges
resolving to the same node are one selection; two distinct root-selected
nix-darwin nodes are ambiguous and refuse the plan. A second nix-darwin node
reached only as a transitive input is pinned and listed like any other input but
is not a root selection, so it neither decides nor blocks. A node unreachable
from the root, and a dangling or cyclic follows path, refuse the plan. Follows
paths are validated as Nix 2.35.6's `LockFile::check()` does: each non-empty
follows path is looked up from the root with one list of whole follows paths per
lookup, never popped, so a path met twice in one lookup (two hops that share a
follows path, or an empty path used twice such as `["back","back","nix-darwin"]`
where `back` is `[]`) is a "follow cycle detected" refusal, while separate
lookups of one shared alias, a single empty path and alias chains stay accepted.
The validation is bounded: at most 256 nodes, and one work budget
(200,000 steps per lock) that both follows passes share, the edge resolver as
well as the Nix-compatible check, whether or not an edge resolves. Exhausting it
is terminal: the lock is refused with one "too many or too tangled to validate"
diagnostic and no further follows traversal runs. Lock diagnostics for the
node/input shape and the follows validation are bounded too: submitted names and
follows paths are clipped to 60 characters and six hops before a message is built
(so a message costs the same however large the lock value is), at most 20
problems are listed followed by one "more problems, not listed" notice, and the
work-limit message is never dropped by that cap. That bound covers those two
checks only. The findings made after the edges resolve (an unreachable node, an
unpinned or unsupported input) are listed one per node, with the node name
unclipped and no omission notice, and a strict-JSON duplicate-key error quotes
the whole key it names; the lock itself is already limited to 1 MiB and 256
nodes.

A supplied writers file is checked against the renderer's and the site lint's
rules, and the plan is refused otherwise: a key may not cover the installer-owned
label `org.tendcf.execd` (compared case-insensitively) unless it is exactly that
label with writer `tendcf-install`, and `tendcf-install` is valid on that one
exact label only (never a prefix or another label), whether or not an evaluated
job has that name. Each key is declared once (repeating an identical row is
refused too) and keys may not overlap; duplicate and overlap checks compare
case-insensitively and conservatively, in O(n log n). Attributing an evaluated
job to a writer is literal, as the renderer does it: an exact label equals the job
label and a prefix is a literal start of it, so a declaration that differs only
in letter case does not claim the job (`launchd-label-unclaimed`). At most 20
concrete writers-file findings (reserved, duplicate, overlap) are reported; when
more exist one further `launchd-writers-truncated` finding says the rest are not
listed. Malformed explicitly typed YAML scalars (`!!bool maybe`, `!!timestamp
x`, `!!int ''`) are a controlled input error (exit 2). The loader itself turns
a `KeyError`, `AttributeError`, `IndexError`, `ValueError` or `ArithmeticError`
from a typed scalar (bool, int, float, timestamp) and a `TypeError` from an
unhashable mapping key into a YAML error. Of the exceptions that escape the
loader, only a YAML error, a `ValueError`, an `ArithmeticError` or a
`RecursionError` is reported as invalid YAML; an escaping exception of any other
type (a `RuntimeError`, say) is not swallowed. Native numeric types are part of the evaluation digest (`typed-v1`:
an integer `1` and a real `1.0` bind differently).

What the preview rests on is stated in its `evidence` block, computed from the
observed and supplied hashes (`equals-target-pin`, `differs-from-target-pin` or,
for the lock, `missing`), so a refused plan never claims a match: the source
tree is compared with the target's pin (no commit or history was consulted),
the closure is an evaluator claim (store-path syntax only; not built or looked
up), that the flake exports the configuration key is not checked, and no native
evaluation or build ran in this command. A trusted native run (the spike
workflow) produced a retained record that this command reproduces, but a
submitted record is still an unattested claim.

The plan is a **preview**: `approval` is `none`, `running_state` is
`not-observed`, and `evaluation.provenance` is `unattested-claim`: the
existing D-b recipe verdict and `site.lock` import path covers a small recipe
tree (4096 entries), and the pinned nixpkgs tree alone has more than 73,700, so
this slice does not claim to verify a native evaluation. The three formats
(`target_format`, `evaluation_format`, `plan_format`) are local contracts of
this command, not a goal-file or release `schema_version`. See
`compiler/tendcf/darwin_target.py` for the exact record shapes and bounds and
`compiler/tests/data/darwin_target/` for the frozen spike fixture.

## Not here yet

- **Inference** (`provides`/`requires` → ordering edges): waits until real
  types exist on two platforms (guide §10, §18 Step 3), and the goal file has no
  edge kind to render into.
- **Units for any supervisor but launchd** (Steps 1–2, 4, 6). A `systemd` or
  `runit` host gets its `supervisor` entry, but a service selected for it is a
  compile error via its in-tree stub renderer (`plugins/supervisors/{systemd,runit}/renderer.py`):
  the systemd renderer (and with it the v2 `restart`/`wanted_by` fields) is
  step 6 proper. `nixos` needs no renderer, as above. Android has no supervisor
  decided: it is not a `--platform` choice.
- **Extra-entry reporting** (device-side, tendcf-agent) and `def.json`.
- **Inventory, trust policy, peer actions** as Site Model inputs (Step 0
  remaining): the host key, platform, supervisor and `device-trust` domain are
  passed on the command line until those schemas exist.
- **Tombstones** from the Site Model (it cannot yet say "absent").
- **The Nix module frontend** (D12). `tendcf eval-nix FILE` evaluates a plain
  Nix expression through `plugins/frontends/nix/eval.py` (`nix2cf`) under the
  tested D-b `restrict-eval` limits; the integration test is skipped without a
  Nix install.

Every choice the paper leaves open is marked in `tendcf/compile.py` and
tabulated in `docs/DESIGN.md`.

## Tests

```sh
uv run --locked pytest        # from compiler/; TENDCF_DIR=<dir> overrides in dev mode
```

Goldens under `tests/golden/` are the compiler's own regression test; update
them deliberately with `TENDCF_UPDATE_GOLDEN=1` and read the diff first.
CI runs the same command from the `compiler` job of the root `.github/workflows/check.yml`.

## Rebuild evidence

`scripts/rebuild_evidence.py` (issue #137) compiles a pinned revision's public
inputs in new work directories, each with its own HOME, caches, uv environment
and source checkout, and writes a JSON record: revision, toolchain, input and
output digests, and what happened when the offline input cache was missing or
empty, had no origin, or held content that did not match the locked digest. The
compiler binds its output to each input's tree digest; the commit id in a lock
is checked when an input is imported, not by an offline compile.

```sh
# From the repository root. --network adds two HTTPS `lock fetch` probes.
python3 -I compiler/scripts/rebuild_evidence.py run \
    --work-root /path/to/new/dir --attempts 2 --network \
    --builder-label my-machine --out record.json
python3 -I compiler/scripts/rebuild_evidence.py compare \
    --expect machine-a --expect machine-b record-a.json record-b.json
```

`compare` recomputes failures from each case's recorded facts and names every
expected builder that has no record. Each record must hold at least `--attempts`
attempts (default 2) and, in each, every case and digest of the study, with raw
exit, cache and output fields that fit the recorded outcome; `--no-network`
declares a study run without `--network`. A record must also state its builder,
runner hash and pinned revision, and each attempt its source, inputs and
toolchain; the observed revision must equal the record's own pin (which `--rev`
may select). Each case must be recorded as the study's kind of command, with an
output field, and a refusal with its matched reason. This checks that records are complete
and consistent with themselves, not that they are truthful. `agreement` is the
pass or fail result.
`outputs_agree` compares inputs, digests and offline outcomes only: it ignores
network cases, so it says nothing about fetch or refusal behaviour and is never
a pass. `commands_as_expected`, `failures` and `network_outcomes` report those.

Attempts on one machine show isolation between directories only. `compare`
refuses to report agreement for fewer than two distinct reported platforms. The
builder fields are what each record says about itself: one machine run natively
and emulated counts twice, and a local record has no provenance beyond its
author. The `Evidence rebuild` workflow runs two hosted Linux runners. It always
rebuilds the revision named by `PINNED_REV` in the script, not the commit that
triggered it, until that constant is changed. Recorded runs are under
`tests/evidence/`.

License: [GPL-3.0-or-later](../LICENSE) (the repository's license).
