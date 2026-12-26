# Notes for AI sessions working in this repo

`CLAUDE.md` is a symlink to this file.

## Persistent goal and staging (2026-12-10)

Deliver an owner-consented, daily-usable configuration system as early as safety
evidence permits, then expand features, platforms, and `frdminc/fiefd`
consolidation in stages. `nix2cf` lives in `compiler/` (`tendcf compile`) and
`plugins/frontends/nix/`; archived `frdminc/nix2cf` (`cb3cb238`) is read-only.
Plan and normative `U2` gate checklist: [`master-implementation-plan-2026-12-10.md`](docs/architecture/master-implementation-plan-2026-12-10.md).
Existing [`architecture-DEFINITIVE-v3.md`](docs/architecture/architecture-DEFINITIVE-v3.md)
(`map`), [`tendcf-architecture-guide.md`](docs/paper/tendcf-architecture-guide.md)
(`guide`), and operator rulings govern on conflict; this section changes none.

1. **Phase 0 (open PR queue):** `#173` is merged (`c00a5ac1`); land `#170`,
   `#172`, `#171`, and split `#165` on Rule 3 tiers (plus `#151` triage) in
   parallel without blocking Phase 1 engineering.
2. **Phase 1 (fastest usable Mac user scope):** Run `U0` (non-actuating
   `verify` / `apply --dry-run` — acquires/`fchmod`s `<state_dir>/lock` and
   unpacks temp staging, so use an isolated scratch `--state-dir` if zero
   live writes are required — plus non-persisting Step-9 preview before
   daily-driver `propose`, `#98` authoring/VM selector prep, restricted
   `eval.py` -> Job A `release_job_a.py` + Job B `release_pipeline.py` signing,
   and unprivileged O1 Ruling A/B spike with throwaway keys) -> `U1`
   (standalone disposable-Mac ADE capsule canary `Wave 4a`: signed dry-run,
   VM root-baseline consent apply, uncommitted pre-activation auto-revert, 5
   fault fixtures, non-weakening V1–V4 `verify_patch.py`, pinned `hypothesis`
   tests, 5-value `doctor` display label, and signed removal) -> `U2`
   (daily-driver non-root apply under `map §12` only after the full normative
   `U2` gate in master plan section 3.1 — `Rulings A & B`, `E9`, and
   `N1`–`N6`/`E1`–`E11`/`L1`–`L6` — passes review). Root `launchd` stays
   VM-only; this is not a `State 1.5`.
3. **Phase 2 (complete State 1, `G8.1`):** `map §13` Stages 3–8 (Android
   `profile`+`agent` id on `v12` if Ruling A preserves `v11` custody, or
   `v13+` if Ruling A takes a `v12` P-256 `sig_alg` schema review + bump;
   Termux/Kotlin `tendcf-agent`, `ShizukuPlus`, event-joined log archive,
   Stage 8 score/AGPL-3.0 TUI, initial B13 rehearsal, `#137` paper). `fiefd`
   Wave 1 (`#2`) runs in parallel throughout Phases 1–2.
4. **Phase 3–4 (`G8.2` -> `G8.3` -> `later`):** Freeze new `ade_sched.py` OS
   backends immediately and migrate existing backends onto capsules in State 2;
   run `fiefd` Waves 2–3 and Wave 4b alongside State 2 (Stages 9–14,
   `nix-darwin` Slices 4–5 on `v13+`/`v14+`, `#167` `mise`, `#153`/`#164`/`#166`
   Linux/Omarchy, legacy site retirement), then State 3 (Stages 15–16,
   `tendcf-Eval`, redacted `adopt`, Wave 5 CAA) and `later` items.

Hold at every stage: (a) never weaken silently (`INCONCLUSIVE` checks never
pass); (b) preserve strict proposer / release-signer / approval-signer
separation — a proposing credential or release key never self-approves its own
output, and synthesized/repaired edits never self-approve via proposer or
release keys or bypass `SafeguardPolicy` or `R1`/`R7`; delegated AI decisions
use only a distinct, revocable owner-enrolled AI `covered-signer` key with
per-change signer attribution under Schema `v11` standing-enrollment (`Design
A`, operator rulings 2026-12-18, `fiefd` `docs/06` §6 row 19 / `map §12`
erratum item 9) to authorize ordinary in-grant changes subject to the
device-enforced default-on plain-English `SafeguardPolicy`, while governance
(enrolling/widening/revoking grants, changing or disabling safeguards) and
`R1`/`R7` (`device-trust`, `policy-tree`, schema bumps, validator state paths)
remain permanently owner-authenticated and are never AI self-approved;
(c) schema versions only rise monotonically (D1 `v12+` next); (d) automated
test suites and disposable-VM harness runs (`v11_canary_pack.py` targeting a
disposable guest) may use `TENDCF_ALLOW_SIMULATED_ANCHOR` or ephemeral test
keys, which never run against real operator hosts; (e) follow Standing Rule 3
review tiers.

## How these instructions are laid out (2026-12-09)

This root file holds the rules that apply to every task. Longer task-specific
text lives in tracked documents under `docs/agents/`, moved there verbatim so
this file fits Codex's default 32,768-byte project-instruction budget
(`project_doc_max_bytes`, which not every host raises; at 38,824 bytes Codex
loaded only the first 32,768 and cut the rest). No agent loader follows these
links by itself (Claude Code expands only `@` imports, which this file does not
use; Codex and Pi follow nothing), so **read the linked document before you
start the task it names**:

| Before you ... | read |
| --- | --- |
| open, review, route a review of, or merge any PR; write a spike, a spike note or a design doc | [`docs/agents/review-rule-3.md`](docs/agents/review-rule-3.md) (standing rule 3, full text) |
| write or review CFEngine policy; answer a CFEngine design, deployment, daemon or privilege question | [`docs/agents/cfengine-book.md`](docs/agents/cfengine-book.md) |
| run or change `tests/policy/`, `tests/deploy/`, `deploy/linux/canary/`, the CI workflows, `overlay/` or the fork pin; run ad-hoc `cf-agent` validations; touch a live host | [`docs/agents/policy-verification.md`](docs/agents/policy-verification.md) |
| work on Android or ShizukuTendCF, developer mode, standing approvals or grants, device trust, or the approval-record or goal-file schema | [`docs/agents/android-shizukutendcf.md`](docs/agents/android-shizukutendcf.md) |

The linked documents are part of these instructions, with the same force as if
they were inline here; moving them changed no rule, ruling, exception or
precedence. A summary in this file points at its full text and neither adds nor
removes anything; if the two ever seem to differ, the full text governs. Lead
reading, which only tightens: an edit to a document under `docs/agents/` takes
the review tier of an edit to this file (rule 3, limit (a)), because that text
was in this file when the operator ruled.

## Handoffs are data — commit and push in place

`docs/handoffs/` is session-handoff memory (Tier 2 deep-recovery
documents), not code — an append-only log, one file per handoff, never
rewritten. Per the operator's explicit instruction (2026-08-15), this repo
has a push-in-place exception for that directory, matching the pattern
used elsewhere in the ops-djbclark suite (e.g. `site-private/memory/`):

- Commit handoff files directly to `master`, in place — no branch, no PR,
  no worktree required.
- Push immediately after committing. Don't leave it local awaiting a
  separate "ok to push" prompt.
- This exception is narrow: `docs/handoffs/` only. Ordinary code/doc
  changes in this repo go through the standing rule below (a PR with a
  cross-model review whose depth is tiered by what the change can break;
  rule 3); this file doesn't blanket-authorize pushing arbitrary work.

## Standing rule: most important work — be pedantic, pay for the best models (2026-10-31)

Native routing update: 2026-11-10 (Wave 6 A3/A4; admission limits preserved).

**Environment availability exception (operator, 2026-11-10):** requirements
below that name an agent or model unavailable in the current environment may
be overridden with an available, appropriately capable agent. This includes
the lead-model rule and the named frontier/cross-family reviewer requirement.
Use a separate reviewer with fresh context, disclose its actual model and
effort and the unavailable preferred route in the PR, and resolve findings
before merge. Do not describe a same-family review as cross-family review.
This exception does not waive review, CI, quota/headroom/reservation checks,
untrusted-input boundaries, or explicit operator approval for other actions.

djbclark, 2026-10-31: tendcf and nix2cf are the most important work he is
doing, and getting it right outranks cost. This lifts `model-routing` item 1b's
*reason* test for these two repos only: here a frontier review needs no "really
needs a frontier model" case, and a second opinion is reason enough. Every
other repo keeps the default. The mechanics stay: frontier allowance,
fresh quota readings, estimate floors and caps, headroom, per-wave limits
and in-flight reservations are not overridden. Native routing is described
in djbclark-ade's `skills/model-routing/SKILL.md`, sections D–E. Never
override a route, lower headroom, change the estimate or omit admission
checks to force a review. A printed native launch command or an
`ade.kind=frontier` label is not proof of admission. If the current native
path cannot preserve these checks, hold the review and report the missing check.

1. **Be pedantic.** Re-read what you changed. Verify every claim by running it,
   never by recall. Read the plan or spec section before changing what it
   describes. When in doubt, look it up (the CFEngine book, upstream source,
   the host itself) instead of assuming. Take the slower path. Never narrow
   scope or call something verified that you did not run, and say what you did
   not check.
2. **Models.** Every lead session runs the newest Opus (`claude-opus-*`) at
   `high`, pipeline-only sessions (merges, waiters) included;
   `[lead].pipeline_model` does not apply here. Never Sonnet as a lead, and
   Fable (Mythos on the default Claude login) is never a lead. Code slices
   run on the newest Sonnet (`claude-sonnet-*`) at `high` or better on
   whichever routed pool `route_agent.py plan` picks, through `/fan-out`.
   Never use a weaker tier (GLM, Gemini Flash, Cursor Auto, `gpt-*-luna`) in
   these repos. A slice climbs a tier only on evidence of failure.
3. **Review is cross-model, never same-model, and its depth is tiered by what
   the change can break.** The full text, with every operator ruling quoted
   and dated, the lead notes in force under L64 and the launch mechanics, is
   [`docs/agents/review-rule-3.md`](docs/agents/review-rule-3.md); read it
   before you open, review or merge a PR. In brief:
   - **Family.** No PR merges on a review by the model family that wrote the
     change (absent an explicit operator ruling or the environment
     availability exception above). Exclude the author's model family first,
     then select reviewers in order from the remaining eligible families. For
     Opus- or Sonnet-authored work, astra, Fable (Mythos on the default
     Claude login) or Antigravity Gemini (Neon or Carbon) count; for a
     Codex-authored slice, Fable (Mythos) or Antigravity Gemini (Neon or
     Carbon); for a Fable/Mythos-authored slice, astra or Antigravity Gemini
     (Neon or Carbon); for an Antigravity Gemini-authored slice, astra or
     Fable (Mythos). Opus and Sonnet are one family (lead reading in force),
     and Antigravity Gemini models (Neon and Carbon) are one family (not
     cross-family with each other, though both are outside the Anthropic and
     Codex families). An Opus review of Opus work is not an independent
     check.
   - **Tiers** (operator ruling B10, O2, 2026-11-14; Q2 and L64): a light
     review for docs and spike notes, by any model outside the author's family
     that is not on rule 2's ban list (light changes depth, never routing,
     quota or admission); one frontier review for device code, and (lead
     practice) for compiler, CI and tooling PRs; two frontier reviews (astra
     and Fable by default, or the two eligible independent families after
     excluding the author's family; see **Two-review cases** below) for root,
     trust-root, key and handshake code and for design rulings (a
     `schema_version` bump, the privilege or enforcement scope on a host, a
     deploy plan, the unit-writer or consent-diff design). Never
     light, at least one frontier review and two if it changes a design
     ruling: every edit to this file (and, per the reading above, to
     `docs/agents/`), and every doc that defines or instructs privileged,
     trust, consent, key, deploy or enforcement behaviour. A mixed PR takes
     its highest tier; policy run by a root `cf-execd` is root code.
   - **Spike lane (O1).** A `spike/*` branch is never merged and gets no
     frontier review; its one-page note takes the light tier. A spike never
     runs as root on the daily-driver Mac and never on pastebin, touches no
     real secrets or keys used elsewhere, and its workflow runs with
     `permissions: contents: read` and no secrets.
   - **Docs freeze (O4) — retired (operator ruling, 2026-12-06):** O4 is no
     longer in force across `tendcf` (O1 spike lane, O2 tiered review, and the
     lead preference for errata and schema over new prose remain unchanged;
     full text in `docs/agents/review-rule-3.md`).
   - **Reviewers**, in order from the eligible families remaining after
     excluding the author's family: Astra (newest `gpt-*-astra`, resolved by
     `route_agent.py`, `high`), Fable (Mythos `claude-mythos-*`, currently
     Mythos 5.2, on the default Claude login per `djbclark-ade`
     `skills/model-routing/SKILL.md` A6a, operator 2026-12-06; `Fable` is
     preserved in historical rulings and named-account usage; `high`),
     Gemini 4 Neon / Gemini 4 Carbon (`gemini-*-neon` then `gemini-*-carbon`,
     `high`, via `antigravity-neon` / `antigravity-carbon` sharing the Google
     AI Ultra 20x `google:gemini` subscription pool; replacing Gemini 4 Argon,
     retired 2026-11-30 in `djbclark-ade`; fallback behind eligible Astra /
     Fable (Mythos) on a fresh `google:gemini` subscription reading — so
     eligible on Codex-authored work where Astra is excluded even when Astra
     is healthy, and never selected for Antigravity Gemini-authored work even
     if Astra and Fable are short, absent explicit exception). Plan with
     `~/src/djbclark-ade/bin/route_agent.py plan --kinds frontier --repo tendcf --json`;
     `plan` does not filter out the author's family automatically, so pass
     `--exclude codex` for Codex-authored slices, `--exclude claude` for
     Claude-authored slices when excluding the Claude frontier seat (e.g.
     Fable/Mythos-authored work), or `--exclude-pool antigravity-neon` for
     Antigravity Gemini-authored slices (since Neon and Carbon share the
     `google:gemini` pool/family). Re-plan immediately before admission and
     launch, and record the reason `tendcf standing rule: cross-model review`.
     Missing or stale quota readings do not establish availability; a short
     pool moves you to the next eligible reviewer, never to forced admission.
     Astra's fallback estimate floor and cap here are 20 points, which is not
     a minimum quota balance. Launch only after admission, through the current
     ADE review path, keeping the enforced `bin/review-launch` boundary for
     untrusted external input.
   - **Two-review cases:** exclude the author's family first, then pick two
     eligible independent families in order. Antigravity Gemini (Neon or
     Carbon) stands in for at most one of the two and never counts twice
     (Neon and Carbon share one model family and cannot serve as both reviews
     unless explicitly excepted by the operator), and never reviews
     Antigravity Gemini-authored work unless explicitly excepted under the
     environment availability exception above or an explicit operator ruling.
     For non-Gemini work when eligible Astra and Fable (Mythos) are both short
     (or when the one eligible primary is short because the other primary was
     excluded as author), take one eligible Gemini review (Neon or Carbon) now
     and wait for a reset for the second; for Antigravity Gemini-authored
     work, both reviews must come from Astra and Fable (Mythos), waiting for a
     reset if either is short (absent explicit exception). A disagreement goes
     to djbclark.
   - **No eligible seat remaining:** wait for the reset whenever no eligible
     reviewer family has room (preserving the explicit environment
     availability exception above and explicit operator rulings). Never merge
     on a weaker review, never substitute an Opus review; a GitHub app review
     is not the frontier review, and neither is the adversary round.
   - **PR body:** each reviewer model and effort (light: reviewer and tier),
     the verdict quoted (or "no findings"), and what was fixed.
4. **Limits that still hold.** Preserve the effective frontier allowance
   and per-wave caps from ADE's `config/ade.toml` (`[gates.frontier]`),
   estimate floors/caps, headroom and in-flight reservation accounting. The 20-point
   Astra estimate override is not a permanent minimum quota balance and
   waives no other check. Fable remains advisory; execution or elevated
   effort requires the operator approvals prescribed by ADE. No Fable
   `xhigh`/`max` without djbclark's approval. At most one Astra slice at a time.

   For frontier plans, native `route_agent.py plan` and `adjust` now subtract
   other holders' in-flight `held` reservations plus same-holder rows carrying
   `launch_claim`, `consumers`, or `override_pending` (skipping only plain
   same-holder holds in planning, while `reserve` counts all active holds),
   unreconciled `settling` rows, and unreserved live Paseo frontier consumers
   from pool headroom via the machine-wide reservation ledger (`djbclark-ade`
   `skills/model-routing/SKILL.md` D5, Issue #1348). An unreadable ledger or
   Paseo census fails closed for frontier globally, while an unreconciled
   `settling` row timed out past 30 minutes without a post-release reading
   blocks its pool and shared-pool peers. Before every frontier launch,
   re-plan with Rule 3's author-family exclusions (`route_agent.py plan
   --kinds frontier --holder "$PASEO_AGENT_ID" --repo tendcf ...`), reserve
   atomically (`route_agent.py reserve`), pass `--reservation ID` to
   `ade-worker-run` before `--`, and `release` promptly on completion. Because
   `frontier_order` (D5a) orders eligible pools without restricting results to
   the listed reviewers, if a launch is refused or returns an unlisted
   service, hold that launch, report why, and re-plan with Rule 3 exclusions
   to try the next eligible reviewer; hold the review whenever no eligible
   route remains or required admission checks are unavailable, and never
   launch unguarded or revive retired tools.
5. **Gemini 4 Carbon (adopted 2026-11-30):** adopted into `djbclark-ade`
   routing alongside Gemini 4 Neon (`antigravity-neon` and
   `antigravity-carbon`, sharing the Google AI Ultra 20x `google:gemini`
   pool), replacing retired Gemini 4 Argon and retiring the earlier weekly
   availability check.

<!-- graft:start -->
## Graft — repo context graph

This repo is indexed in `graft/`: small linked markdown nodes that explain each
system and carry exact file:line spans, kept in sync with the code through git.

For ANY task here — understanding how something works, finding where code lives,
or scoping a change — get context from the graph before grepping or opening
source files. Re-ask freely (it's cheap) and reuse literal identifiers you
already have (symbol, error string, file name) as the query. New to this repo?
Run `graft map` first — a token-budgeted orientation (dir clusters, hubs,
hotspots), no LLM, no key.

- Run `graft ask "<your question>" --source` → ranked nodes with the relevant
  code spans inlined (each hit's ≤8-line crux by default; `--full` for whole
  definitions when the crux isn't enough). Match the tool to the task shape:
  for understanding or editing, the top node IS the answer — cite its
  `covers:` file:line spans and edit straight from `--source`. For
  exhaustive tasks ("every occurrence / every caller of this pattern"), ranked
  results are top-N, not complete — run `graft grep "<literal>"` instead
  (exhaustive over indexed files, grouped by enclosing symbol), falling back
  to raw `grep -rn` only for unindexed files.
- `graft skeleton <file>` → every definition's signature + span, ~10× cheaper
  than reading the file; use it to skim an API surface.
- `graft callers <symbol>` gives precomputed, exact edges — who calls this.
  Add `--direction out` for what it calls, or `--depth N` to walk
  transitively for the full blast radius. For structural questions, skip
  ranking and use this directly.
- Or browse: `graft/INDEX.md` lists every node; follow the links.
- Monorepos and folders of multiple repos rank fairly across sub-projects —
  hits carry `[scope/]` labels naming which one they're from. Narrow with
  `graft ask "<task>" --in <scope>/` once you know where you're working.

If a returned span is truncated ("+N more lines"), open the file at that exact
range before finalizing. Only open source files when a node genuinely lacks a
needed detail, and then at the exact file:line the node points to — never
re-read whole files.

After big code changes, refresh the graph with `graft build` (deterministic,
no API key, $0).
<!-- graft:end -->
## CFEngine reference book — Basic Memory first, don't guess (2026-10-03, 2026-10-31)

Before you write or review policy, and before any CFEngine design, deployment,
daemon or privilege question, ask the indexed `Learning CFEngine` book (CFEngine
3.12) first: `bm tool search --project books "<question>"`, then confirm with
`~/ops/site-private/bin/book-kb query '<regex>' learning-cfengine`. Never read
`~/kb/raw/learning-cfengine.md` (the whole book, ~115k tokens). For anything
newer than 3.12, say so and check docs.cfengine.com. Full procedure:
[`docs/agents/cfengine-book.md`](docs/agents/cfengine-book.md).

## Verifying policy and the CFEngine build (2026-10-29, 2026-10-31)

`tests/policy/run.sh --bindir DIR` is the policy test CI runs; run it through
`~/ops/site-private/bin/bg`. Never run the root scripts
`tests/deploy/linux-install.sh` or `tests/deploy/bare-host-libs.sh` on a real
host. The fork-loader SKIP rules (`TENDCF_REQUIRE_FORK_LOADER`), the opt-in root
checks, the CI jobs, the live hosts, the PR 52 macOS gate and its follow-up
issues are in [`docs/agents/policy-verification.md`](docs/agents/policy-verification.md).

## Android work: ShizukuTendCF builds (2026-11-14)

The operator rulings on ShizukuTendCF builds (Smaller 1, 2026-11-14), on
standing modes and grants (issue 64, 2026-11-19; PR 75 review R1 to R11,
2026-11-20; issue #76, 2026-11-26) and the lead readings labelled as such are
in [`docs/agents/android-shizukutendcf.md`](docs/agents/android-shizukutendcf.md).
Its numbered items 1 to 5 are the items that other documents cite as
"`AGENTS.md`, Android item N". In brief: every build has an owner-enrolled
developer mode; a separate developer build exists only for contributors' test
devices and is never the published public build; build only the flavour a task
needs. Read the full text before any of that work.

## Licensing: the review TUI is AGPL-3.0-only (2026-11-14)

Operator ruling, 2026-11-14, B12: "2. Borrow both freely; raise Python" (first:
"I am thinking 2, May 26th isn't that long ago, but see if there are any
important ignored issues or other traffic in the repos. AGPL is a fine license
for us, as long as it doesn't prevent us from using any other code we need.").

1. Toad and textual-diff-view (AGPL-3.0) may be borrowed as needed. The review
   TUI becomes **AGPL-3.0-only** and moves to **Python >=3.14** (Toad's floor;
   Toad pins `textual==8.2.7`).
2. **Keep licences that AGPL-3.0 cannot combine with out of the TUI module**:
   GPL-2.0-only, CDDL, EPL-2.0 without a secondary-licence designation, and
   proprietary code. Nothing tendcf uses today is affected (the licence
   research note, which is not in this repository, found no security or
   licence red flags).
3. Follow-ups: check that Python >=3.14 is available on Termux and on the Mac.

## Editing in a worktree: absolute paths only (2026-10-31)

A session's working directory is usually the main checkout (`~/src/tendcf`)
while the work happens in a claimed worktree (`~/src/tendcf-<name>-wt`). The
`edit`, `read` and `write` tools resolve a relative path against that working
directory, so `edit AGENTS.md` lands in the main checkout, not the worktree
(happened three times on 2026-10-31, each caught only because `git status` in
the main checkout showed the stray change). **In a worktree, give every
`edit`/`read`/`write` the worktree's absolute path**, and run `git status` in
the main checkout before reporting a worktree change done: it must be clean.
