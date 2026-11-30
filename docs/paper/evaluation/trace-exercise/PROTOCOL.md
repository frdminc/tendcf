# Operator trace exercise: protocol

Part of the [state-1 evidence follow-up](https://github.com/frdminc/tendcf/issues/137).

**Status: materials only. Nobody has taken this exercise and there are no
observations.** Until someone does, traceability remains a design feature and
ease of use is open.

## Question

Given one change, can a reader say which declaration supplied it, who could
authorize it, and what was actually observed, including what is unknown?

## The scenario

A site declares its own web proxy. It imports a recipe that declares another on
the same port. The compiler refuses. The owner takes the site's declaration off
the host, and the recipe's proxy is compiled, approved and (in invented rows)
reported.

## Provenance: what is real

| Material | Label | Origin |
| --- | --- | --- |
| Site and recipe declarations, host, keys | invented | `inputs/`; keys derive from public strings in `trace.py` and protect nothing |
| Goal files, conflict and compile messages | tool output | `tendcf compile` with a pinned recipe read from an offline cache |
| Goal difference | tool output | `compute_authoritative_diff` |
| Both approval records | assembled | built and signed by `trace.py` with the repository's test-only signer |
| Refusal and acceptance results | tool output | `ApprovalEnforcer.process_per_change`, temporary store, in-memory rollback anchor, fixed clock |
| Audit entry | assembled | `trace.py` calls the audit library; no tendcf component emitted it in this run |
| Report rows | invented | match `report-row.schema.json`; nothing writes these rows yet |

Nothing was captured from a device, a fleet or a person. No cf-agent ran, no
release was signed or verified, and no service changed. The site lock's `tendcf`
entry is a placeholder and its recipe URL does not exist. The recipe revision
and tree are real Git hashes of the invented files.

## Verify

```sh
uv run --frozen --project compiler python docs/paper/evaluation/trace-exercise/trace.py verify
```

It re-runs the compiler, the diff and the approval code; requires identical
output apart from nonces, signatures and what depends on them; verifies the
committed signatures and audit chain; validates artifacts against `schema/`;
tests each provenance claim the key relies on; re-renders the packet; and checks
the freeze. It needs `git` and the compiler's locked dependencies, no network
once they are installed. `build` regenerates artifacts (new nonces), `render`
regenerates only the packet, `freeze` records digests.

## Materials

Give the reader **only** `reader/packet.md`, as one document. Keep
`facilitator/`, `trace.py` and this file away from them, including browser access
to the repository. To study a longer introduction as well, give every reader the
same pinned revision of it and record that as a different condition.

## Who

An adult who administers or could administer computers. Record familiarity with
tendcf. Authors of tendcf or of this packet are rehearsal readers: label their
records and never report them as participants. One reader can show that a
problem exists; it cannot show a rate. Recruiting and contacting anyone needs the
project owner's say-so; this packet contacts nobody.

## Session and timings

| Step | Limit |
| --- | --- |
| Consent (`consent.md`) | not timed |
| Read the background and skim sections 1–10 | 8 minutes, record actual |
| Questions 1–8, one at a time, document open | 2 minutes each |
| Question 9 and comments | 3 minutes |
| Whole session | 25 minutes, hard stop |

Time each question from when the reader starts it to when they finish answering.
At the limit, record what they have, mark it timed out, and move on; unanswered
questions score 0 and are reported as timed out, not as wrong beliefs. Do not
explain terms or confirm answers. If you must help, record exactly what you said
and report that question separately.

Fill in a copy of `facilitator/observation-record.template.json`, outside the
repository. Record the packet commit.

## Scoring and reporting

Score after the session with `facilitator/answer-key.md`, from the written
answers. Where possible a second person scores independently; report both and
how disagreements were settled. Score and keep every record privately,
including stopped and timed-out sessions. Do not report a single total as a
usability score. Withdrawn records are deleted and only counted.

## Publication

Each permission in `consent.md` is separate, defaults to no, and applies to
completed, stopped and timed-out sessions alike.

| Reader said yes to | May be published for that reader |
| --- | --- |
| anonymous answers | per question: answer, score, time, confidence and missing information, without verbatim text |
| short quotes | short verbatim excerpts of what they wrote or said |
| neither | nothing but their place in the session counts |

Verbatim text, including a verbatim answer, needs the quote permission. Without
it, paraphrase an answer. Quote permission alone does not release scores or
times. Report how many sessions took place, completed, stopped or were
withdrawn, and how many records each permission excludes, so that a reader of
the report can see what is missing. Among publishable answers, report confident
wrong answers on questions 4, 5 and 7 prominently: they are mistakes about
authority and state.

## Limitations

- A document prototype, not a tendcf interface; it shows more history side by
  side than any tendcf surface does today.
- The author chose which evidence to show. The conflict message and both
  declarations make question 1 much easier than a receipt alone would.
- The section labels tell the reader the observations are invented, which affects
  question 6.
- One conflict kind, one host, one accepted change. No standing grant, revocation,
  device refusal, interlock or interrupted application.
- The answer key is public in this repository.
- Replacing section 10 with rows and an independent probe from a disposable VM is
  the next step for observed state.
