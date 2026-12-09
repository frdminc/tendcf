# Standing rule 3 (full text): cross-model review, tiered by what a change can break

Part of tendcf's agent instructions: the root [`AGENTS.md`](../../AGENTS.md)
links here and this text binds exactly as if it were still inline there. It was
moved out of the root, verbatim and unchanged, on 2026-12-09 so that the root fits
Codex's 32,768-byte project-instruction budget. In the moved text, "this file"
means the root `AGENTS.md` together with the documents under `docs/agents/`;
"above", "below" and rule numbers that this document does not contain point
into the root `AGENTS.md` (standing rules 1, 2, 4 and 5, the handoffs exception).

3. **Review is cross-model, never same-model, and its depth is tiered by what
   the change can break.** An Opus review of Opus work is
   one model with a fresh context, not an independent check. No PR merges on a
   review by the model family that wrote the change. For Opus- or
   Sonnet-authored work, astra, Fable or Argon count; for a Codex-authored
   slice, Fable or Argon count. Operator ruling, 2026-11-14, B10: "1. Spike
   lane, 2. Tiered review, 3. Docs freeze" (options O1, O2 and O4). **O6 was
   not chosen** and O5 (dogfood the gate) was not asked; neither is in force.
   - **Tiered review (O2).** Operator ruling, 2026-11-14, B10 (record line
     L22): O2 is "tiered review (light for docs and spike notes, one frontier
     review for device code, two for root/trust-root/key/handshake code)".
     **Light** review for docs and spike notes; **one frontier review** for
     device code; **two frontier reviews** for root, trust-root, key and
     handshake code (the two are the independent astra-and-Fable pair
     described under design rulings below). This supersedes the earlier text
     "Every PR, docs-only included, gets one frontier review before merge"
     (this rule's own first PR was reviewed that way).
     Who may perform a light review: "2. Cheaper reviewer allowed" (operator
     ruling, 2026-11-14, PR 62 review Q2; record line L58): any model outside
     the author's family that is not on the weaker-tier ban list in rule 2
     (GLM, Gemini Flash, Cursor Auto, `gpt-6-luna`) may perform a light
     review; if the reviewer is a frontier model, the frontier checks (the
     frontier allowance, fresh quota readings, estimate floors and caps,
     reservation and admission) still apply to that launch.
     Lead and reviewer reading of Q2, **not part of the ruling**: the
     cross-model rule above is what says which families are "outside the
     author's family", and it implies that Opus and Sonnet are one family
     (an Opus review of Sonnet work, or the reverse, is not outside it),
     while Fable, astra and Argon count as outside it for Opus- or
     Sonnet-authored work. "Light" changes the depth and scope of the review.
     It does **not** waive model routing, quota readings, reservation or
     admission rules.
     **Lead notes in force until the operator rules otherwise.** The three
     notes below (the light-docs limits, the spike-workflow hardening worded
     under the spike lane, and the compiler, CI and tooling tier) are lead and
     reviewer text that is not part of the O1, O2 or Q2 rulings (except that
     limit (a)'s widening below is L64's own wording). They are "in force as
     lead practice until djbclark rules otherwise" (operator ruling,
     2026-11-14, PR 62 round-2 review, L64: "1. In force + widen"). Where this
     file says "not part of the ruling", that means the text is not the
     operator's wording; it does not mean the text is not in force. That
     sentence covers only these three notes and the readings this file labels
     as readings (the Q2 family reading above, and Android item 5), all of
     which only tighten. Those two readings are in force as lead practice, on
     the lead's authority; L64 covers only the three notes. A reading that
     loosens a rule needs an operator ruling; it is not in force on this
     file's say-so.
     1. **Four limits on what counts as "light docs"** (limit (a)'s widening is
        the operator's own L64 wording; limits (b) to (d) are lead practice, in
        force per L64). (a) Not light (operator ruling, 2026-11-14, PR 62
        round-2 review, L64): **every edit to this file, in any section**, and
        every doc that defines or instructs privileged, trust, consent, key,
        deploy or enforcement behaviour (an open "including ..." list, not a
        closed one). Such an edit takes **at least one frontier review, and two
        if the PR changes a design ruling** (the design-ruling tier below). L64
        names no files; the lead's current examples are the architecture map's
        trust, consent and privilege sections,
        `docs/architecture/change-process.md`,
        `docs/architecture/linux-targets.md` section 3,
        `docs/architecture/nixos-passthrough-plan.md` and
        `docs/architecture/tendcf-validate-proposal-2026-11-03.md`. (b) A PR that carries a design
        ruling takes the design-ruling tier below. (c) A mixed PR takes its
        highest tier. (d) Policy run by a root `cf-execd` counts as root code.
     2. **Spike workflow hardening** (lead practice, in force per L64): see the
        spike lane below.
     3. **Compiler, CI or tooling PRs keep one frontier review** (lead practice,
        in force per L64; the operator was not asked this sub-question when
        ruling O2). A PR that is neither docs, a spike note nor device code
        (compiler, CI or tooling, say) keeps the one frontier review this rule
        required of every PR before 2026-11-14.
   - **Spike lane (O1).** A `spike/*` branch is never merged, so it gets no
     frontier review. Each spike runs on a real, non-production device and
     leaves a one-page note, which is reviewed under the light tier. What a
     spike proves is then built in a normal PR that takes its own tier.
     Safety rails, word for word from the option the operator chose (O1,
     `docs/review-2026-11-13/13-premortem-and-ideas.md` X-pm-07): "a spike
     never runs as root on the daily-driver Mac and never on pastebin. It runs
     only on a test phone, a spare Mac or VM, or as an unprivileged user. It
     touches no real secrets and no keys used elsewhere."
     Hardening added by the lead and reviewers on PR 62, **not part of the
     operator's ruling O1**, and "in force as lead practice until djbclark
     rules otherwise" (operator ruling, 2026-11-14, PR 62 round-2 review, L64):
     a spike workflow runs with `permissions: contents: read` and no secrets.
   - **Docs freeze (O4).** No new design doc is written for a state-1 piece
     until a spike for that piece has run.
     Clarified and given a sunset: "1. Clarify + sunset" (operator ruling,
     2026-11-20, O4 docs-freeze chooser; the operator first said "Lets
     discuss the docs-freeze rule in general. It still being in place may be
     a bug."). The chosen option's text, word for word: "Keep O4, but schema
     files, fixtures, errata and operator-ordered design reviews (like Q4)
     are not frozen. The freeze lifts per piece once a spike has run or you
     order a design review. Issue 64 then proceeds as a schema PR plus
     errata." Items 1 to 3 are the lead's wording of that option, not the
     operator's words:
     1. **Not frozen:** files under `schema/`, `examples/` and test fixture
        directories, and errata items in existing docs, none of which is a
        design doc; and a design review the operator orders, with what it
        reviews (like Q4, record line L60: issue 64 proceeds as a schema
        PR plus errata, the option's words).
     2. **Sunset, per piece:** the freeze on a piece lifts once a spike for
        it has run or the operator orders a design review for it.
     3. **Unchanged:** the review tier for whatever is written (O2 with its
        limits (a) to (d), and the design-ruling tier below), and the intent
        of O4 (`docs/review-2026-11-13/13-premortem-and-ideas.md` A(i) items
        1 and 8).
     Lead reading, not part of the ruling (it only tightens): "orders" means
     an operator ruling that names the review, quoted and dated; the standing
     design-ruling tier below is not an order, and neither is a request from
     a lead, a reviewer or an issue. A lift by order covers what that review
     is ordered to decide, no wider. A spike "has run" when it ran under the
     spike lane above and its one-page note is merged. A new design section
     in an existing doc counts as a new design doc. The PR that relies on a
     lift cites the note or the ruling. Prefer errata and schema over new
     prose.
   - A PR that needs a frontier review gets it before merge. `docs/handoffs/`
     commits are not PRs and keep the push-in-place exception above. Try the
     reviewers in this order:
     1. Astra: Codex provider, `gpt-6-astra`, `high`.
     2. Fable: Claude provider, its current Fable frontier model, `high`.
     3. Gemini 4 Argon: Antigravity provider, `gemini-4-argon`, `high`.
        Argon is fallback-only when Astra or Fable is short. Require a fresh
        reading for its Google AI Pro subscription pool; an API entitlement is
        not a substitute.

     Plan each review with
     `~/src/djbclark-ade/bin/route_agent.py plan --kinds frontier --repo tendcf --json`.
     Keep the reviewer order and model-family independence above; a non-frontier model
     cannot satisfy a frontier review (it may do a light one, above). Re-plan immediately before admission and launch.
     Record the reason `tendcf standing rule: cross-model review` in the brief
     and admission evidence.

     Use the current ADE review launch path after admission. Preserve the
     enforced `bin/review-launch` boundary when reviewing untrusted external
     input; do not replace it with an unrestricted invocation. Trusted own-agent
     work follows ADE's ordinary permission policy. For reviews relying on
     instructions rather than tool restrictions, direct the reviewer to change
     nothing and compare worktree status and diff before and after; do not claim
     that this is an enforced read-only sandbox.

     Native Paseo launches use the admitted provider/model and `--thinking high`,
     carry `ade.kind=frontier`, `ade.name`, `ade.lead` and `ade.task` labels,
     and use the explicit workspace and cwd verified under ADE's orchestration
     practices. Include the delivery footer in the positional brief. Do not
     translate retired launcher flags into unsupported native flags.
   - A pool is short when a fresh quota reading marks it unusable, the intended
     reviewer does not fit every relevant window with the required headroom,
     or admission refuses it for concurrency, reservation or preflight reasons.
     Missing or stale readings do not establish availability. Move to the next
     eligible reviewer and report the reason; never force admission.

     Read `aiuse --available --json` first, `paseo usage ls --json` second, and
     inspect the fresh planner's structured result. A Paseo report whose status
     is not `available` is unknown. Planner output is not proof that a subsequent
     launch passed admission; native commands do not inherit the old dispatcher's
     exit-code or dry-run contract. Preserve admission and actual launch results.

     **Astra's fallback estimate
     floor and estimate cap in these two repos are 20 percentage points**
     (djbclark, 2026-11-01). The `codex:frontier` estimate uses comparable
     measured history. The configured fallback floor applies separately when
     the scalar or a quota window has fewer than three comparable measurements;
     three measurements overall do not release every window's floor.
     In tendcf and nix2cf the fallback floor is 20, and the resulting scalar
     and per-window estimates are also capped at 20: a measured median of 70
     becomes 20, while a median of 2 from sufficient history stays 2.
     This is not a permanent minimum of 20% quota remaining; headroom, fit,
     in-flight reservation and the other dispatch checks still apply.
     The override is configured in djbclark-ade's `config/routing.toml` at
     `[dispatch.repo_overrides.<repo>.estimate_floor]`, selected explicitly with
     `plan --repo tendcf`. Every other repository keeps
     the configured 60-point `codex:frontier` fallback floor, which sufficient
     comparable history can replace. On 2026-10-31 a lead treated the 60% fallback as a
     permanent minimum and declared astra short at 45% remaining. That
     comparison alone did not establish that astra was short. Only fresh quota, fit and admission
     evidence establish availability.
   - Design rulings (a `schema_version` bump, the privilege or enforcement
     scope on a host, a deploy plan, the unit-writer or consent-diff design),
     and root, trust-root, key and handshake code (O2, above), get two
     independent frontier reviews, astra and Fable. Argon stands in
     for one of them and never counts twice. With both astra and Fable short,
     take the Argon review now and wait for a reset for the second. A
     disagreement goes to djbclark, not to the lead to settle.
   - If all three are short, wait for the reset. Never merge on a weaker
     review, and never substitute an Opus review. A GitHub app review (for
     example the chatgpt-codex-connector bot) is not the frontier review.
   - The additional adversary round still runs where the current ADE workflow
     calls for it, using an eligible judgment route. It never counts as the
     cross-model frontier review and must not revive the retired omp client.
   - The PR body names each reviewer model and effort (for a light review,
     the reviewer and the tier), quotes the verdict (or "no findings") and
     lists what was fixed.
