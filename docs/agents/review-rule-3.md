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
   review by the model family that wrote the change (absent an explicit
   operator ruling or the environment availability exception in `AGENTS.md`).
   Exclude the author's model family first, then select reviewers in order
   from the remaining eligible families. For Opus- or Sonnet-authored work,
   astra, Fable (Mythos on the default Claude login) or Antigravity Gemini
   (Neon or Carbon) count; for a Codex-authored slice, Fable (Mythos) or
   Antigravity Gemini (Neon or Carbon) count; for a Fable/Mythos-authored
   slice, astra or Antigravity Gemini (Neon or Carbon) count; for an
   Antigravity Gemini-authored slice, astra or Fable (Mythos) count.
   Antigravity Gemini models (Neon and Carbon) are one model family for
   cross-model independence (they are not cross-family with each other, though
   both are outside the Anthropic and Codex families). Operator ruling, 2026-11-14, B10: "1. Spike
   lane, 2. Tiered review, 3. Docs freeze" (options O1, O2 and O4); O4 was
   subsequently retired globally across `tendcf` by operator ruling on
   2026-12-06 (see **Docs freeze (O4) — retired** below), while O1 and O2
   remain in force. **O6 was not chosen** and O5 (dogfood the gate) was not
   asked; neither is in force.
   - **Tiered review (O2).** Operator ruling, 2026-11-14, B10 (record line
     L22): O2 is "tiered review (light for docs and spike notes, one frontier
     review for device code, two for root/trust-root/key/handshake code)".
     **Light** review for docs and spike notes; **one frontier review** for
     device code; **two frontier reviews** for root, trust-root, key and
     handshake code (astra and Fable by default, or the two eligible
     independent families after excluding the author's family, as described
     under design rulings below). This supersedes the earlier text
     "Every PR, docs-only included, gets one frontier review before merge"
     (this rule's own first PR was reviewed that way).
     Who may perform a light review: "2. Cheaper reviewer allowed" (operator
     ruling, 2026-11-14, PR 62 review Q2; record line L58): any model outside
     the author's family that is not on the weaker-tier ban list in rule 2
     (GLM, Gemini Flash, Cursor Auto, `gpt-*-luna`) may perform a light
     review; if the reviewer is a frontier model, the frontier checks (the
     frontier allowance, fresh quota readings, estimate floors and caps,
     reservation and admission) still apply to that launch.
     Lead and reviewer reading of Q2, **not part of the ruling**: the
     cross-model rule above is what says which families are "outside the
     author's family", and it implies that Opus and Sonnet are one family
     (an Opus review of Sonnet work, or the reverse, is not outside it) and
     Antigravity Gemini models (Neon and Carbon) are one family (a Neon review
     of Carbon work, or the reverse, is not outside it), while Fable, astra
     and Antigravity Gemini (Neon or Carbon) count as outside it for Opus- or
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
   - **Docs freeze (O4) — retired (operator ruling, 2026-12-06).** Recorded
     operative wording in
     [frdminc/tendcf#167](https://github.com/frdminc/tendcf/issues/167#issuecomment-7483932016)
     and
     [issuecomment-7534808383](https://github.com/frdminc/tendcf/issues/167#issuecomment-7534808383)
     (see `docs/review-2026-11-13/14-synthesis-and-rulings.md` B10): "retire O4
     (docs freeze) globally across `tendcf`".
     Lead wording, **not the operator's words** (states consequences and keeps
     existing rules unchanged): O4 is no longer in force; new design documents
     and new design sections no longer require a prior spike or a per-piece
     operator lift, and the 2026-11-20 per-piece sunset and associated lead
     lift reading are superseded.
     **Unchanged:** O1 (spike lane), O2 (tiered review, with Q2 light-reviewer
     eligibility), the L64 limits (a) to (d), the two-frontier-review
     design-ruling tier below, and the adversary round where the current ADE
     workflow calls for it.
     **Lead preference carried over from the superseded O4 reading** (not part
     of the ruling): prefer errata and schema over new prose (addressing the
     spec-first and review-bottleneck concerns noted in
     `docs/review-2026-11-13/13-premortem-and-ideas.md` A(i) items 1 and 8).
     *(History: adopted 2026-11-14 under B10; clarified with a per-piece
     sunset on 2026-11-20 under "1. Clarify + sunset" after the operator noted
     "Lets discuss the docs-freeze rule in general. It still being in place may
     be a bug." — prior full text preserved at git commit
     `02909ab86c72faf117d129c27ee0f21e17af01b6`; retired globally on
     2026-12-06.)*
   - A PR that needs a frontier review gets it before merge. `docs/handoffs/`
     commits are not PRs and keep the push-in-place exception above. Exclude
     the author's model family first, then try the remaining eligible
     reviewers in this order:
     1. Astra: Codex provider, newest `gpt-*-astra` (resolved by
        `route_agent.py`), `high`.
     2. Fable: Claude provider, its current Fable frontier model — Mythos
        (`claude-mythos-*`, currently Mythos 5.2) on the default Claude login
        per `djbclark-ade` `skills/model-routing/SKILL.md` A6a (operator
        2026-12-06), with `Fable` preserved in historical rulings and
        named-account usage — `high`.
     3. Gemini 4 Neon / Gemini 4 Carbon: Antigravity provider,
        `gemini-*-neon` (`high`, `antigravity-neon`) then `gemini-*-carbon`
        (`high`, `antigravity-carbon`), sharing the Google AI Ultra 20x
        `google:gemini` subscription pool (replacing Gemini 4 Argon, which
        was retired on 2026-11-30 in `djbclark-ade`). Fallback behind
        eligible Astra / Fable (Mythos): on Codex-authored work where Astra
        is excluded, Antigravity Gemini is still eligible even if Astra is
        healthy; on Antigravity Gemini-authored work, Gemini is never
        selected even if Astra and Fable (Mythos) are both short (absent the
        environment availability exception in `AGENTS.md` or an explicit
        operator ruling). Require a fresh reading for the Google AI Ultra 20x
        `google:gemini` subscription pool — an API entitlement is not a
        substitute. Neon and Carbon are one model family for cross-model
        independence (not cross-family with each other).

     Plan each review with
     `~/src/djbclark-ade/bin/route_agent.py plan --kinds frontier --repo tendcf --json`.
     Because `route_agent.py plan` does not filter out the author's family
     automatically, exclude the author's family explicitly before selecting:
     pass `--exclude codex` for Codex-authored slices, `--exclude claude` for
     Claude-authored slices when excluding the Claude frontier seat (e.g.
     Fable/Mythos-authored work), or `--exclude-pool antigravity-neon` for
     Antigravity Gemini-authored slices (since `antigravity-neon` and
     `antigravity-carbon` share the `google:gemini` pool/family). Keep the
     reviewer order and model-family independence above; a non-frontier model
     cannot satisfy a frontier review (it may do a light one, above). Re-plan
     immediately before admission and launch. Record the reason
     `tendcf standing rule: cross-model review` in the brief and admission
     evidence.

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
     The override is configured in djbclark-ade's `config/ade.toml` at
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
     independent frontier reviews: exclude the author's family first, then
     pick two eligible independent families in order (`Astra`, `Fable`/Mythos,
     `Antigravity Gemini (Neon or Carbon)`). Antigravity Gemini (Neon or
     Carbon) stands in for at most one of them and never counts twice (Neon
     and Carbon share one model family and cannot serve as both reviews unless
     explicitly excepted by the operator), and never reviews Antigravity
     Gemini-authored work unless explicitly excepted under the environment
     availability exception in `AGENTS.md` or an explicit operator ruling.
     For non-Gemini work when both eligible primaries are short (or when the
     one eligible primary is short because the other primary was excluded as
     author), take one eligible Gemini review (Neon or Carbon) now and wait
     for a reset for the second. For Antigravity Gemini-authored work, both
     reviews must come from Astra and Fable (Mythos); wait for a reset if
     either is short (absent explicit exception). A disagreement goes to
     djbclark, not to the lead to settle.
   - If no eligible reviewer family has room (all eligible families are
     short), wait for the reset (preserving the explicit environment
     availability exception in `AGENTS.md` and explicit operator rulings).
     Never merge on a weaker review, and never substitute an Opus review. A
     GitHub app review (for example the chatgpt-codex-connector bot) is not
     the frontier review.
   - The additional adversary round still runs where the current ADE workflow
     calls for it, using an eligible judgment route. It never counts as the
     cross-model frontier review and must not revive the retired omp client.
   - The PR body names each reviewer model and effort (for a light review,
     the reviewer and the tier), quotes the verdict (or "no findings") and
     lists what was fixed.
