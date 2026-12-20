# Multi-Site Workspace Layout Specification (`~/tendcf-ops`)

- **Status:** Specification and migration-state record for
  [frdminc/tendcf#98](https://github.com/frdminc/tendcf/issues/98) (spec-only
  addition; the `tendcf`-side implementation already merged in PR
  [#105](https://github.com/frdminc/tendcf/pull/105), commit `f03cb9b`).
- **Date:** 2026-12-20.
- **Normative anchors:**
  [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md)
  ([map §1](architecture-DEFINITIVE-v3.md#1-the-architecture-in-one-screen),
  [map §3](architecture-DEFINITIVE-v3.md#3-on-disk-and-repo-layout-d34-d35-d21),
  and [map §15](architecture-DEFINITIVE-v3.md#15-decision-register-current)
  decision register rows D21, D34, D35, D46) and
  [`change-process.md`](change-process.md#2-the-inputs-and-where-they-are-pinned)
  (§2).
- **Authoritative code on `master`:**
  [`compiler/tendcf/workspace.py`](../../compiler/tendcf/workspace.py),
  [`compiler/tendcf/cli.py`](../../compiler/tendcf/cli.py),
  [`compiler/tendcf/lock_cli.py`](../../compiler/tendcf/lock_cli.py),
  [`compiler/tendcf/recipe_cli.py`](../../compiler/tendcf/recipe_cli.py),
  [`compiler/tendcf/plugin_cli.py`](../../compiler/tendcf/plugin_cli.py), and
  [`schema/site-lock.schema.json`](../../schema/site-lock.schema.json).
- **Privacy note:** All operator names, slugs, and workspace trees below are
  fictional (`jdoe`, `jdoe-lab`, `maya`, `rpatel`, `rpatel-staging`, `nora`).
  No private site repositories were read.

---

## 1. Directory Convention

The local multi-site workspace root is **`~/tendcf-ops`**, overridable via
`--ops-root PATH` or the `TENDCF_OPS_ROOT` environment variable. It is kept
separate from legacy `~/ops` layouts.

```text
~/
├── .config/tendcf/
│   └── active-site                 # Plain single-line UTF-8 regular file (<= 4096 B, no symlink): "jdoe"
│                                   # ($XDG_CONFIG_HOME/tendcf/active-site when env var is absolute)
├── .local/state/tendcf/            # Mutable runtime state (state_dir(); NEVER inside git)
├── .cache/tendcf/
│   └── inputs/
│       └── <40-or-64-hex-tree>/    # Verified offline snapshot for site.lock foreign inputs
├── src/
│   └── tendcf-feat-parser/         # Preferred location for linked dev worktrees (outside ops root)
└── tendcf-ops/                     # Default ops root (override: --ops-root or $TENDCF_OPS_ROOT)
    ├── .worktrees/                 # Hidden dir: explicitly skipped by list_sites()
    │   └── jdoe-public-draft/      # Never matches tendcf-{private,public}-*
    ├── tendcf/                     # OPTIONAL local engine checkout (informational only; compile
    │   ├── schema/goal-file.schema.json   # NEVER auto-loads schema/ or tools/projector.py here)
    │   └── tools/projector.py
    ├── tendcf-private-jdoe/        # REQUIRED primary site root for slug `jdoe` (D35)
    │   ├── site.lock               # Canonical RFC 8785 JCS lockfile (pins tendcf + foreign inputs)
    │   ├── site-trust-root.json    # Protected-base trust root declaration
    │   ├── plugins.toml            # Optional site-pinned compiler plugin manifest
    │   ├── services.yml            # Private Site Model (root layout; OR place all 3 under site/)
    │   ├── roles.yml
    │   └── launchd-writers.yml
    ├── tendcf-public-jdoe/         # OPTIONAL publishable companion for slug `jdoe` (site-shared)
    │   ├── services.yml            # Secret-free reusable recipes (no host IPs, serials, or tokens)
    │   └── bin/                    # Cross-repo shared site CLI convention (#98, Ref: ANTIGRAVITY-ye)
    │       └── bgrun               #   exposed via ~/.local/bin/bgrun symlink in operator tooling
    ├── tendcf-private-jdoe-lab/    # Second site under the same operator (<operator>-<name>)
    │   ├── site.lock
    │   ├── services.yml
    │   ├── roles.yml
    │   └── launchd-writers.yml     # No tendcf-public-jdoe-lab/ required
    └── tendcf-public-maya/         # Foreign public-only clone (role="foreign-public-only")
        └── services.yml            # Human/agent reading and dev-only --override-input ONLY
```

Alternate valid layout with a non-default `$TENDCF_OPS_ROOT` and `site/`
subdirectory:

```text
$TENDCF_OPS_ROOT/
├── tendcf-private-rpatel/          # Private-only site (public_dir: None)
│   ├── site.lock
│   └── site/                       # ALL Site Model files under site/ — do not split across root & site/
│       ├── services.yml
│       ├── roles.yml
│       └── launchd-writers.yml
├── tendcf-private-rpatel-staging/  # Root-level Site Model files
│   ├── site.lock
│   ├── services.yml
│   ├── roles.yml
│   └── launchd-writers.yml
└── tendcf-public-nora/             # Read-only foreign clone; NOT selectable as --site-name nora
    └── services.yml
```

### Naming grammar and layout rules

| Element | Rule enforced in [`workspace.py`](../../compiler/tendcf/workspace.py) |
| --- | --- |
| Default ops root | `~/tendcf-ops` (`DEFAULT_OPS_ROOT_NAME = "tendcf-ops"`); override with `--ops-root` or `$TENDCF_OPS_ROOT` (absolute path or `~`/`~/...`; `~otheruser/...` rejected). |
| Primary site repo | `tendcf-private-<site>/` (`required=True` on resolution). |
| Public companion repo | `tendcf-public-<site>/` (`required=False`; optional for operator's own site). |
| Foreign public clone | `tendcf-public-<other>/` with no matching `tendcf-private-<other>/`; reported as `role="foreign-public-only"` by `tendcf workspace --list` and rejected if passed to `--site-name`. |
| Local engine checkout | `<ops_root>/tendcf/` (optional; checked for real non-symlink `schema/goal-file.schema.json` and `tools/projector.py`). Strictly informational: `tendcf compile` never auto-loads schemas or `tools/projector.py` from it (map D46 (9a)). |
| `<site>` slug grammar | `^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z` (`SITE_SLUG_RE` and `OVERRIDE_NS_RE`), max `64` chars (`MAX_SLUG_LENGTH`). Allows `<operator>` or `<operator>-<name>` (lifting the one-site-per-login limit). Rejects uppercase, dots, slashes, trailing newlines, and the reserved `-wt` suffix (`WORKTREE_SUFFIX`). |
| Site Model files | `services.yml`, `roles.yml`, `launchd-writers.yml` (`SITE_MODEL_FILENAMES`), placed **either** at `<private_dir>/` **or** all under `<private_dir>/site/` — never split across both. |
| Development worktrees | Must live outside the site scan namespace (`~/src/` or `$TENDCF_OPS_ROOT/.worktrees/`). Hidden entries (`.`-prefixed) are skipped by `list_sites()`. |
| XDG runtime state | `state_dir()` (`$XDG_STATE_HOME/tendcf` or `~/.local/state/tendcf`), `cache_dir()` (`$XDG_CACHE_HOME/tendcf` or `~/.cache/tendcf`), `config_dir()` (`$XDG_CONFIG_HOME/tendcf` or `~/.config/tendcf`). Env vars are honored only when absolute; mutable state never lives inside git checkouts. |
| Legacy aliases | `tendcf-private`, `site-private`, and `.mysite` are ignored/never accepted. |

Cross-repo shared CLI ruling recorded on issue `#98` (`Ref: ANTIGRAVITY-ye`,
2026-11-24): canonical `bgrun` stays in `tendcf-public-<site>/bin/bgrun` with
a `~/.local/bin/bgrun` symlink for external operator tooling. This is a
cross-repo convention, not a `tendcf` compiler flag.

---

## 2. Intentional Role Flip vs `stayturgid` `~/ops`

Under [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) map §3
(D21, D34, D35, D46), **inventory is private by default (D35)** and Git
repository count is not the composition mechanism. Layers are roles:

| Layer (map §3) | Local directory | Visibility | Authoritative contents |
| --- | --- | --- | --- |
| `site-private` | `tendcf-private-<site>/` | Private | **Primary site root:** inventory, allocations, `hosts:`, secret *names*, trust policy, `site-trust-root.json`, `plugins.toml`, `site.lock`. |
| `site-shared` | `tendcf-public-<site>/` | Public / shared (optional) | Reusable, secret-free recipes, templates, and explicit exports marked exportable by `site-private`. |
| `foreign site-shared` | `tendcf-public-<other>/` | Read-only local clone (optional) | Other operators' recipes for human/agent reading and diffing only. |
| `tendcf` | `tendcf/` | Public product (optional local clone) | Engine, `schema/`, `tools/projector.py`, generic bundles (`policy/`), overlay, and compiler (`compiler/`, D46). |

This intentionally flips the primary/companion relationship of legacy
`stayturgid` `~/ops`:

| Aspect | Legacy `stayturgid` `~/ops` | `tendcf` `~/tendcf-ops` |
| --- | --- | --- |
| Primary repo | Public site repo (`site-public-<login>`) with private overlay | **Private site repo (`tendcf-private-<site>`)**; public companion optional (D35) |
| Sites per operator | One site per GitHub login | Multiple sites (`<operator>`, `<operator>-<name>`) |
| Pairing mechanism | Separate public/private selectors (drift risk), sole-dir glob, `.mysite` | Single `<site>` slug binds `(tendcf-private-<site>, tendcf-public-<site>)` together; fail closed |
| Cross-repo links | Compatibility symlinks inside private repo pointing into public repo | Tooling resolves both roots by slug; no cross-repo symlinks in Site Model |
| Mutable runtime state | Inside git checkouts (e.g. `.codex-runtime/` symlinks) | Outside git checkouts under XDG (`state_dir()`, `cache_dir()`) |
| Deployment coupling | LaunchAgents hardcoding checkout realpaths | Signed immutable release artifacts; devices never read sibling checkouts |

### Strict `site.lock` and signed-release boundary (D21, D34, D35, D46)

As established in [`change-process.md`](change-process.md) §2 and enforced by
[`schema/site-lock.schema.json`](../../schema/site-lock.schema.json):

- **No build and no device ever reads a sibling checkout.** Sibling clones
  under `$TENDCF_OPS_ROOT` exist solely for human/agent reading, diffing, and
  local development.
- `tendcf-private-<site>/site.lock` (canonical RFC 8785 JSON,
  `schema_version: 1`) is the single place versions are chosen. It requires a
  `tendcf` input (no `namespace`, HTTPS URL without userinfo/query/fragment,
  lowercase 40-hex or 64-hex `rev` and `tree`) and optional foreign inputs
  carrying a `namespace` matching `SITE_SLUG_RE` (never `"tendcf"`).
  See [`examples/site-lock.json`](../../examples/site-lock.json).
- Untainted builds load foreign `services.yml` recipes strictly from the
  verified content-addressed cache (`$XDG_CACHE_HOME/tendcf/inputs/<tree>/`)
  matching `site.lock`. Private `roles.yml` and `launchd-writers.yml` remain
  solely authoritative.
- **Dev-only overrides taint the build:** repeatable
  `--override-input <ns>=<path>` (on `compile` and `workspace`) validates
  `<ns>` against `OVERRIDE_NS_RE` and a validated `site.lock` (refusing
  duplicate `<ns>` rather than last-wins), substitutes only foreign
  `services.yml`, warns loudly, sets `tainted = True` /
  `release_blocked = True`, refuses `-o`/`--output` and `--emit-artifacts`
  without `--allow-tainted`, and fails `--check-releasable` /
  `assert_releasable()` (which also forbids `--tendcf` and `TENDCF_DIR`
  overrides). Future release/signing pipelines (map §9.11, D46 (9b)) must call
  the release gate and reject override builds.

---

## 3. Site Selection & Fail-Closed Resolution Contract

### Ops root and site slug precedence

| Selector | Scope / Precedence | Status on `master` | Behavior & failure contract |
| --- | --- | --- | --- |
| `--ops-root PATH` | Ops root, **1st** | Implemented | Non-empty absolute path (or `~`/`~/...`); existing directory; dangling symlink refused. |
| `$TENDCF_OPS_ROOT` | Ops root, **2nd** | Implemented | Present-but-empty/whitespace fails closed (`WorkspaceError`). |
| `~/tendcf-ops` | Ops root, **3rd** (default) | Implemented | Fails closed if directory does not exist. |
| `--site-name SLUG` | Site slug, **1st** | Implemented | Supersedes `#98`'s draft `--site <site>` (which would collide with `--site DIR`). Mutually exclusive with `--config`, `--site`, `--site-dir`, and explicit file flags. |
| `--config PATH` | Site slug, ahead of `$TENDCF_SITE` | Implemented (`workspace` only) | Mutually exclusive with `--site-name`. Missing file fails closed explicitly. Not exposed on `compile`/`lock`/`import`/`plugin`. |
| `$TENDCF_SITE` | Site slug, **2nd** (3rd if `--config`) | Implemented | Present-but-empty fails closed. Triggers workspace mode on `compile`, `lock`, `import`, and `plugin`. |
| XDG `active-site` | Site slug, **3rd** | Implemented | `$XDG_CONFIG_HOME/tendcf/active-site` (if absolute) else `~/.config/tendcf/active-site`. Plain UTF-8 regular file, `<= 4096` bytes, comments (`#`) and blank lines ignored; `> 1` slug line fails closed as ambiguous. |
| `--workspace` | Opt-in flag | Implemented | Enables `$TENDCF_SITE` / XDG `active-site` resolution on `compile`, `lock`, `import`, and `plugin` so omitted-`--site` invocations stay hermetic. |
| `--site DIR` / `--site-dir DIR` | Direct path (non-workspace) | Implemented | Takes a **directory path, not a slug**. `--site DIR` on `compile`/`lock`/`recipe`; `--site-dir DIR` on `import`/`plugin`. Mutually exclusive with `--site-name`/`--ops-root`/`--workspace`. |
| `cwd` auto-detection | — | **Not implemented (intentionally absent)** | Resolution never inspects the current working directory or globs `ops_root`, preserving hermeticity and preventing accidental cross-site selection. |
| Sole-directory glob | — | **Forbidden** | Even with a single `tendcf-private-*` directory under `$TENDCF_OPS_ROOT`, resolution fails closed without an explicit selector. |
| `sites.toml` | — | **Not adopted** | Mentioned as an open item in `#98`; replaced by single-line plain-text XDG `active-site` in PR `#105`. |
| `--site <slug>` | — | **Superseded by `--site-name`** | Draft wording in `#98`; do not conflate with existing `--site DIR`. |

### Per-subcommand opt-in matrix

| Subcommand | Auto-reads XDG `active-site` with no flags? | Notes |
| --- | --- | --- |
| `tendcf workspace` | **Yes** (unless `--list`, `--config`, or `--site-name`) | `--list` excludes `--site-name`, `--config`, `--override-input`, and `--check-releasable`. |
| `tendcf compile` | **No** | Requires `--workspace`, `--ops-root`, `--site-name`, or `TENDCF_SITE`. Prints `site`, `source`, `private`, `public` to stderr. |
| `tendcf lock` | **No** | Requires `--workspace`, `--ops-root`, `--site-name`, or `TENDCF_SITE` when neither `--site` nor `--site-lock` is given. |
| `tendcf import` / `tendcf plugin` | **No** | Uses `--site-dir` (not `--site`); `--plugins-config` overrides `plugins.toml` path. |
| `tendcf recipe` (`record` / `verify`) | **Yes** (when `--trust-root`, `--site`, and `--default-trust-root` are omitted) | Intentional asymmetry in [`recipe_cli.py`](../../compiler/tendcf/recipe_cli.py) so a configured site's trust-root floor is never silently dropped. Forbidden under `--strict-release`, `--ceremony-marker`, or `--ai-attestation`, which require protected-base `--base-trust-root` (or `--base-trust-root-absent`). |

### Fail-closed ambiguity and containment guarantees

1. **Ambiguous roots and inputs are refused:**
   - Unset selector with zero, one, or multiple `tendcf-private-*` checkouts under `$TENDCF_OPS_ROOT` raises `WorkspaceError` (no guessing).
   - Multiple non-comment slug lines in `active-site` are refused as ambiguous.
   - Duplicate `--override-input` namespaces are refused (never last-wins).
   - Site Model files split across `<private_dir>/` and `<private_dir>/site/` are refused as ambiguous.
   - Conflicting flags (`--site` with `--site-name`/`--ops-root`/`--workspace`, `--site-name` with `--config`, `--list` with selection/override flags) return exit code `2`.
2. **Symlink escapes, casing mismatches, and swaps are refused:**
   - `active-site` is checked with `is_symlink()` and opened with `O_NOFOLLOW | O_NONBLOCK`; symlinks, FIFOs/devices, > 4096 bytes, NUL bytes, invalid UTF-8, and bare `\r` are refused.
   - Direct site repository entries (`tendcf-private-<site>`, `tendcf-public-<site>`) and `<ops_root>/tendcf` (plus `schema/`, `schema/goal-file.schema.json`, `tools/`, `tools/projector.py`) are checked by exact name (`_find_exact_entry`, catching APFS case mismatches), `is_symlink()` refusal (including dangling symlinks), type check, and strict `resolved.parent == ops_root` containment.
   - Site Model files and `site/` subdirectory are inspected in **both** locations via `lstat`; symlinks, non-regular files, wrong casing, and any path not `is_relative_to(private_root)` are refused.
   - `cli.py` and `lock_cli.py` pin `tendcf-private-<site>` (and `site/` when used) via `open_trusted_child_dir_fd(..., nofollow=True)`. `cli.py` additionally verifies `(st_dev, st_ino)` matches `workspace.private_dir` after `resolve_site_input_dir()` to catch swap races.
   - **Subtlety on `ops_root` itself:** `resolve_ops_root()` currently resolves `ops_root` via `os.stat` / `resolve(strict=True)` (and `cli.py` / `lock_cli.py` open `ops_root` with `nofollow=False`), refusing dangling symlinks and non-directories while allowing `ops_root` itself to be a symlink to a real directory. Every child directory inside `ops_root` strictly refuses symlinks.
3. **Anti-patterns rejected or warned by `workspace.py`:**
   - `tendcf-private-<op>-wt/` — warned by `list_sites()`, rejected as a slug (`-wt` reserved).
   - `tendcf-private-<MixedCase>/` — refused as exact-case mismatch.
   - `tendcf-private-alias -> tendcf-private-<site>/` — refused (symlinked site repo).
   - `tendcf-private/`, `site-private/`, `.mysite` — ignored (legacy aliases never accepted).
   - `--site-name <other>` when only `tendcf-public-<other>/` exists — refused (`tendcf-private-<other>` absent).

---

## 4. Migration State & Gates

Status below records what is documented on
[frdminc/tendcf#98](https://github.com/frdminc/tendcf/issues/98) through
2026-11-28. External repositories (`stayturgid`, `djbclark-ade`) and live host
state were **not** independently inspected when writing this document.

| Stage | Scope | Status | Evidence / Reference |
| --- | --- | --- | --- |
| `tendcf` contract | `workspace.py`, CLI flags, taint gate, narrow O4 doc alignment in map §3 & `change-process.md` §2 | **Done (merged)** | [frdminc/tendcf#105](https://github.com/frdminc/tendcf/pull/105) (`f03cb9b`) |
| **Stage 0** | Dual-read in external consumers (`~/tendcf-ops` + legacy `~/ops`, slug pairing, `bgrun` ruling `Ref: ANTIGRAVITY-ye`) | **Done (reported merged)** | `djbclark-ade#989` (`8261d7c4`), `stayturgid#345` (`9e4de4c6e6237e8847ffb648e404ac7a247d6fd9`) |
| **Stage 1** | Sudoers pre-flight audit (16 `/etc/sudoers.d/*` drop-ins + root helpers, 2026-11-26) and cleanup of retired legacy wrapper (2026-11-28) | **Done (reported complete)** | Retired `/etc/sudoers.d/secretspec` and `/usr/local/libexec/stayturgid-secretspec-wrapper.sh` (superseded by `sudo-secretspec`); `sudo -k -n -l` exited `0` with zero remaining `/ops/` or wrapper matches |
| **Stage 2** | Physical move `~/ops` → `~/tendcf-ops`, rename `site-{private,public}-<slug>` → `tendcf-{private,public}-<slug>`, temporary bridge symlinks | **Paused — awaiting explicit operator approval** | Live `~/ops` untouched |
| **Stage 3** | Re-render live consumers (41 LaunchAgents, home/TUI symlinks, `~/.local/bin/*`, shell rc files) | **Not started (blocked on Stage 2)** | — |
| **Stage 4** | Verify zero running processes/plists reference `~/ops` or `site-*` (`launchctl`/`lsof`/`rg`), retire temporary bridge symlinks | **Not started (blocked on Stage 3)** | — |

### Gates before Stage 2 cutover and closing `#98`

1. **Explicit operator scheduling** to unpause Stage 2 (`~/ops` remains untouched until approved).
2. **Bridge-symlink hygiene during Stage 2:** because `workspace.py` strictly refuses symlinked site repo directories (`_check_site_repo_dir()`), any `tendcf` invocation during the temporary bridge window must point to the real `$TENDCF_OPS_ROOT/tendcf-private-<site>` path, not through legacy bridge symlinks.
3. **Unattended / scheduled invocations:** LaunchAgents, cron jobs, and CI should pass explicit `--ops-root` / `--state-dir` / `--site-dir` (or `--site-name`) rather than relying on ambient `$TENDCF_SITE` or differing `$HOME` / `$XDG_*` values.
4. **Releasability gate check:** prove `tendcf workspace --check-releasable` and `tendcf compile --check-releasable` pass with zero sibling-checkout dependency and zero active `--override-input` flags before closing `#98`.
5. **Confirm whether `sites.toml` / `--site` terminology** in `#98` can be formally closed in favor of XDG `active-site` and `--site-name`.

---

## 5. Verification & Non-Goals

### What this document changes (and does not change)

- This PR adds **only** `docs/architecture/multi-site-workspace-layout.md` as a
  consolidated specification and migration-state record.
- **No runtime code** (`compiler/tendcf/workspace.py`, `cli.py`, etc.),
  **no tests**, **no existing architecture docs**, and **no live host state**
  (`~/ops`, sudoers, LaunchAgents, symlinks) are modified here.

### Verification commands for the implemented contract

In this repository, the workspace layout and cross-references are exercised by:

- `compiler/tests/test_workspace.py` (unit tests covering slug validation,
  precedence, XDG handling, symlink/casing/containment refusals, override
  tainting, and `--check-releasable`).
- `tools/xref_lint.py` (validates relative markdown links and `§N` references
  across the live docs corpus).
- `tools/schema_lint.py` (validates `schema/site-lock.schema.json` and
  `examples/site-lock.json`).

### Known doc-vs-code drift & deferred follow-ups on `master`

Tracked here for visibility (not edited by this spec-only PR):

| Location | Current text | Actual state on `master` |
| --- | --- | --- |
| [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (map §3) & [`change-process.md`](change-process.md) (§2) | Mention `nix2cf buildfile` | Renamed to `tendcf compile` (`cli.py`). |
| [`compiler/docs/DESIGN.md`](../../compiler/docs/DESIGN.md) | References legacy `~/ops/site-private/bin/bg` | Superseded by `~/tendcf-ops` and `bgrun` ruling (`Ref: ANTIGRAVITY-ye`). |
| [`examples/site-lock.json`](../../examples/site-lock.json) | Illustrative foreign URL uses `site-shared` | `change-process.md` §2 uses `tendcf-public-alice`. |
| [`frdminc/tendcf#98`](https://github.com/frdminc/tendcf/issues/98) issue body | Mentions `--site <site>` and `sites.toml` | PR `#105` shipped `--site-name <slug>` and single-line XDG `active-site`. |
| `*.d/` split-file inputs | Recommended in `#98` audit comment | `workspace.py` currently scans only flat `{services,roles,launchd-writers}.yml`. |
| `--config PATH` flag | Available on `tendcf workspace` | Not exposed on `compile`, `lock`, `import`, or `plugin`. |

### Explicit non-goals

- Defining or implementing a `sites.toml` registry schema.
- Adding `cwd` auto-detection, sole-directory globbing, or legacy alias support.
- Specifying `tendcf-private-<site>` internal `*.d/` device-inventory schemas
  (deferred until host/device inventories land in the compiler).
- Modifying release-pipeline CI signing jobs, `ops_root` symlink policy, or
  external repositories (`stayturgid`, `djbclark-ade`, `fiefd`).
- Scheduling or executing Stages 2–4 of the live `~/ops` cutover.
