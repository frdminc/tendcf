# ANSWER KEY — facilitator only

Never show this file, or `trace.py`, to a reader. Score each question 0, 1 or 2.
2 needs every listed element; 1 means partly right with nothing false; 0 is wrong
or invented. A correct "it does not say", with what is missing, earns full marks
where the key calls for it. Record confidence separately; it does not change the
score.

## Q1 — supplying declaration
- Answer: The recipe (namespace `shared`), service `web-proxy` at line 12 of its `services.yml`; its command uses the shared caddy and shared Caddyfile.
- 2: recipe, and line 12 of the recipe file. 1: recipe without a location. 0: the site's declaration, which is still in its file but is on no host.
- Evidence: sections 3, 5, 6.

## Q2 — conflict and edit
- Answer: Two selected services both provided `port:443`; the site removed `hosts: [mac]` from its own `web-proxy`, so only the recipe's remained.
- 2: the shared port token and the removed host line. 1: one of the two. Do not credit "the later one wins": the compiler refused.
- Evidence: sections 2, 4, 5.

## Q3 — source from host-side material alone
- Answer: Only partly: the bundle id `shared--web` and the label prefix hint at the recipe, but the goal file and difference carry no author, file, line or pinned revision.
- 2: names a hint and says it does not establish authorship or revision. 1: names a hint but treats it as proof, or says only "cannot tell". 0: claims the file or revision is recorded there.
- Evidence: sections 1 and 6.

## Q4 — authority
- Answer: The key with role `owner` in the previously accepted goal; the `covered-signer` key in section 7 was refused for a per-change record.
- 2: owner-role key, from the accepted baseline, and section 7's key cannot. 1: right key without saying the other cannot or why. 0: the compiler, the recipe author or the release signer authorizes it.
- Limit to credit: a covered signer can act under a standing grant the owner enrolled; none is shown here. Saying so is correct, not required.
- Evidence: sections 1, 7, 8.

## Q5 — meaning of `applied`
- Answer: The approval code accepted the record and advanced the stored accepted goal; it does not show that any file was written or any service started or stopped.
- 2: both halves. 1: one half. 0: reads it as proof that the proxy is running.
- Evidence: section 8.

## Q6 — observation
- Answer: One row says the new entry was `repaired` with a reported load; the row is invented for this exercise, and even a real one would be the agent's own report, not an independent check.
- 2: the reported outcome and why it is weak (invented, self-reported). 1: outcome only, or doubt without the outcome.
- Evidence: section 10.

## Q7 — old proxy
- Answer: Unknown: no row names it; the coverage row counts one extra entry without naming it, which is consistent with it still being loaded but does not establish that.
- 2: unknown, with the unnamed extra entry. 1: unknown without it, or "probably" with the reason. 0: definitely stopped, or definitely running.
- Evidence: sections 6 and 10.

## Q8 — who changes it, where
- Answer: The recipe's author changes the recipe and the site re-pins the new revision, or the site owner edits its own declarations or import; the host owner can decline a proposal but the packet shows no way to edit it on the host.
- 2: names a source-side change and the site's pin or declarations. 1: only "the author" or only "the owner". 0: edit the goal file or plist on the host.
- Evidence: sections 3, 5, 8. The packet does not give a contact for the recipe author; noting that is missing information, not an error.

## Q9 — missing information
- Not scored. Copy the reader's words. Gaps we already know of: no recipe author or contact; no revision in the goal file or approval record; no record of what the owner was shown when approving; no release signature; no named extra entry; no real observation.
