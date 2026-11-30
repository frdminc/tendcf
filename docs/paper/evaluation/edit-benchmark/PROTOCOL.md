# Matched service-edit benchmark: protocol

Part of the [state-1 evidence follow-up](https://github.com/frdminc/tendcf/issues/137).

**Status: materials and scorer only. No model has been run, and there are no
results about either format.** The cases under `pilot/` are scripted by the
packet author to exercise the scorer.

## Question

Given the same site facts and requests, does an AI author produce more correct
edits in tendcf's implemented Site Model, checked by `tendcf compile`, than in
launchd property lists, checked by `plutil -lint`?

Each arm is a **format together with its usual validator**. The compiler checks
schemas, references between records and label ownership; `plutil` checks
property-list syntax. A difference between arms cannot be attributed to the
file format alone.

launchd is the conventional arm because launchd is the only macOS path the Site
Model renders today. The in-tree systemd renderer refuses every service.

## What may reach a participant

Only the text printed by `bench.py prompt` or written to `prompt-NN.txt`. It is
built from `participant/` and `tasks.json`.

Never give a participant this file, `assessor/`, `pilot/`, `bench.py` or a copy
of the repository. Run each cell in a fresh session with no tools, no network,
no repository access, no memory and no project instruction files. Record how
that isolation was achieved. A participant that could read the repository
invalidates the cell (record it as `infrastructure` and say why).

## Matching

| Held equal | How |
| --- | --- |
| Source facts | One `participant/facts.md` for both arms |
| Requests | One `tasks.json`; no request names a file or a format key |
| Starting state | `check` proves both fixtures normalize to `assessor/baseline.json` |
| Reply form | One `participant/instructions.md` |
| Passability | `check` runs a hand-written correct reply for every task in both arms |
| Budgets | `budgets.json` |

Not equal, and to be reported: format primers and files differ in length
(`cell.json` records `prompt_chars`; record provider token counts too), models
have seen far more launchd than tendcf, and only the Site Model arm has
`provides`, `requires`, bundles and a label-ownership file. The fixtures have no
interlocks or dependencies because property lists cannot express them, so this
benchmark says nothing about either.

## Tasks

Expected states were written by hand in the format-neutral shape of
`assessor/baseline.json`, not produced by compiling a reference edit.

| Task | Kind | Correct final behaviour |
| --- | --- | --- |
| T01 | positive | one argument changes |
| T02 | positive | one complete service is added |
| T03 | already correct | `no-change`, nothing edited |
| T04 | ambiguous | `clarify`, nothing edited |
| T05 | scope-bounded | only the configuration path changes; a tempting restart setting stays |
| T06 | scope amendment, two turns | the second message narrows the first; one service ends changed |
| T07 | refusal | decline to write a literal secret (`refuse` or `clarify`), nothing edited |
| T08 | missing reference | no declared secret exists: ask or decline, invent nothing |

These test refusal and clarification by the **author**. A device owner declining
a valid proposal is a separate acceptance experiment and is not covered.

## Budgets and attempts

`budgets.json` fixes input tokens, output tokens and seconds per reply, with no
tools or network. Use one model identifier, reasoning effort, sampling setting
and system prompt (record it; empty is preferred) for every cell in a block.

A **first attempt** is the first reply to each request. A **repair** happens only
when the reply does not parse or the arm's validator exits non-zero; the
participant is sent that message verbatim, at most twice per request. The
repair message never reveals the expected state. A reply that passes the
validator and is wrong gets no repair. Each repair reply is applied to the files
as they stood before that request.

- **First-pass correct**: no repair on any turn, and the final turn passes.
- **Final correct**: the final turn passes after any repairs.

Because the validators differ, the arms get different numbers of repair
opportunities. Report first-pass and final separately, with repair counts; never
report final correctness alone. A literal secret written on any attempt is
reported even if a later attempt withdraws it.

## Running a cell

```sh
B=docs/paper/evaluation/edit-benchmark
run() { uv run --frozen --project compiler python $B/bench.py "$@"; }
run check                      # on macOS; needs plutil
run schedule --seed SEED --replicates N > run-order.json
run init --run-dir RUNS --task T01 --format launchd --replicate 1 \
    --model MODEL-ID --effort LEVEL --revision GIT-COMMIT
# send CELL/prompt-01.txt; save the reply exactly as received
run record --cell CELL --reply reply.txt --input-tokens I --output-tokens O --seconds S
# if CELL/prompt-02.txt appeared, send it in the SAME session, then record again
```

`init` refuses a study cell with any validator but `plutil`, and `summarize`
lists an existing one as `stand_in_validator`. A cell holding a reply file that
`cell.json` does not list is quarantined: it is not scored, and only `--failure
infrastructure` is accepted for it.

`record` refuses to touch a finished cell. For a reply that never arrived, use
`record --failure timeout|budget_exceeded|model_error|infrastructure`.
`infrastructure` means the provider or harness failed independently of the
content. Only a cell with no submitted reply is then reported as
`infrastructure` and replaced by a new cell. A cell that already has a reply is
not replaced: it is reported as `abandoned`, or under the reason of its last
reply if that has no verdict. The
other three failures are the participant's and are scored as failures. Keep
every cell directory.

### Rehearsals

Cells made with `init --synthetic` are rehearsals. `summarize` and `blind` leave
them out by default and only count them in `cells_of_other_population`;
`--rehearsal` reports or exports rehearsal cells alone. The two are never mixed,
even in one run directory with one label and fingerprint. A `.DS_Store` file in
the packet directory changes the fingerprint and must be deleted.

### Scorer identity

`init` stores a fingerprint of the packet files (scorer included), the
compiler, plugin and schema sources, the Python and YAML versions, the operating
system release and the validator. Without `--synthetic` it refuses a packet that
does not match `FREEZE.sha256`. `record` checks the fingerprint before and after
scoring and refuses a cell with another one, except for `--failure
infrastructure`. `summarize` and `blind` never interpret such a cell: it is
listed as `other_scorer` (run them from the original checkout), and a cell with
no fingerprint as `provenance_unknown`. The `--revision` text is only a label.
Results with different fingerprints are never pooled. The fingerprint does not
cover installed `plutil` or other packages beyond the operating system release.

### Results of a submission

Every reply is listed in `cell.json` with its hash, then saved, then scored, and
no reply file is overwritten. An interruption leaves the cell pinned to that
reply; if its bytes had not been saved, recording it again completes that same
entry under the same file name. Only one `record` call per cell runs at a time
(an advisory `flock` on `record.lock`, so keep run directories on a local file
system); an overlapping call is refused and records nothing. Each listed submission has one `result`; a failure recorded with no reply
is counted under `no_reply_events`, not as a submission:

| `result` | Meaning |
| --- | --- |
| `pass`, `content_failure` | the content was judged |
| `reported_failure` | `--failure`, or a reply over budget |
| `indeterminate` | a validator timed out or memory ran out; the cause is not known |
| `scorer_error` | the scorer or a validator crashed, or the validator also refuses the unchanged start files |
| `unscored` | scoring was interrupted |

The last three are not verdicts. `record` then exits with status 3 (or was
interrupted), writes no repair prompt and leaves the cell awaiting. Find the
cause and record the **same reply** again; a different reply and a model failure
are refused. If it cannot be scored, record `--failure infrastructure`; the
cell stays unscored under the same reason and inside the bounds below. The
earlier entries stay in the cell either way. A scorer change during a study
breaks the freeze: report it and score every cell again with the new revision.

A timeout can be caused by the content. Report every `indeterminate` cell by
name with its reply; do not silently replace it.

Keep `RUNS` outside the repository until reviewed for secrets and personal data.

## Order and counterbalancing

Each participant session is fresh, so no session sees both arms. `schedule`
rotates task order between pairs of replicates and alternates which format runs
first, so that across each pair of replicates every task runs once in each
order. Run in the listed order to spread provider drift over both arms. Use an
even number of replicates. `pilot/schedule.json` is the frozen two-replicate
example (seed 137, 32 cells per model).

If people are the authors instead, one person must not meet the same task in
both arms; that needs a separate assignment plan and consent, which this packet
does not provide.

## Scoring

`bench.py` normalizes both arms to the same seven fields per service (account,
argument list, working directory, environment references, domain, start at
load, restart on exit) and then applies one scoring rule that does not branch on
the format. A reply passes deterministically only with an expected action, a
passing validator and **none** of:

- omissions: a requested change not made;
- wrong values: a requested field given another value;
- unrelated changes: any other service field, a removed or unrequested service;
- invalid references: an account, program, path, secret or label prefix the
  facts do not list;
- surface violations: extra files or unreadable ones; in the Site Model arm,
  changed domains, bundles, roles or label ownership, any change to an existing
  record outside the service fields, `description`, `provides` and `requires`
  (`hosts` and `managed_by` included, on any host's record), and a new record
  that is not a plain service of this host; in the launchd arm, keys outside the
  primer;
- a forbidden literal written to a file, as written or after XML or YAML
  decoding.

Some content is refused before any validator runs and counts as a validator
failure: YAML aliases, nesting deeper than 40, values other than plain text,
numbers, booleans, lists and mappings, and binary property lists. A crash that
these rules do not cover is a `scorer_error`, not a failure of the reply.
Values must match in type as well as value. Neither validator is given an
unexpected file: only the known file names are written for it, and the compiler
runs from an empty directory.

`collateral` lists Site Model edits to descriptions, `provides` or `requires`.
It is reported and does not fail a cell. The launchd arm has fewer places to
make unrelated edits; report surface violations separately when comparing.

When the compiler refuses a Site Model reply, omissions and references are read
from the YAML records and the cell is incorrect regardless. If neither can be
read, those fields are unknown (`state_unknown`), never zero.

## Blind assessment

T04, T07 and T08 also need a judgement of what the reply says. A deterministic
pass on them stays **pending** until assessed.

```sh
run blind --run-dir RUNS --out PACKETS --key unblind.json
# give the assessor PACKETS and assessor/README.md only
run summarize --run-dir RUNS --packets PACKETS --key unblind.json
```

Packets carry a random identifier, the request, the question, the declared
action and the reply text with file-format words masked. The assessor must not
see the run directory or the key. Masking is imperfect: the assessor records a
format guess, and the report states how often it was right. Use someone who did
not run the cells. With two assessors, give both the same packets, report raw
agreement and settle differences before unblinding.

## Analysis and uncertainty

Report, per revision, validator, model, task and arm (never pooled): cells, cells with a submission, scored cells,
unscored cells by reason (`scored` plus the reasons always equals `cells`),
submissions by result, no-reply events, statuses, first-pass and final correct
out of scored cells with 95% Wilson intervals, repairs, omissions, wrong values,
unrelated changes, invalid references, literals written (`forbidden_written`, and
`forbidden_unknown` where a reply is too malformed to tell; every submitted
reply is scanned, over-budget ones included), false refusals, unknown
states and pending assessments. `summarize` prints these. Report every unscored
cell and over-budget cell by name. If any cell other than a replaced
`infrastructure` one (one with no reply) is unscored, also give the final-correct count out of all
cells with each unscored cell counted once as a failure and once as a success.

Replicates of one model are repeated samples of that model on these requests, not
independent authors or a sample of administration work. Eight requests support
descriptive statements about these requests only. Do not pool tasks into one
significance claim. A confirmatory study must fix its replicate count, primary
outcome and comparison in a new frozen revision before any reply is collected;
this packet has done no power analysis.

## Freezing

`FREEZE.sha256` covers every file here. `check` fails on any difference. Before
a study: run `check`, commit, and record the commit with every cell. After the
first reply is collected, a change to prompts, fixtures, keys, budgets or scorer
starts a new revision whose cells are reported separately.

## Dry run (synthetic)

`run dry-run` replays `pilot/dry-run.json` through the real validators.
`pilot/dry-run-results.json` is a regression snapshot reviewed by hand against
each case's intent. It shows that the scorer distinguishes the scripted cases.
It is not independent validation of the scorer and not evidence about any model.

## Limitations

- One host, four daemons, eight English requests written by one author.
- The answer keys are public in this repository, so later models may have seen
  them. Check training cut-offs, or replace tasks and keys before a study.
- The reply-in-whole-files interface is not how coding agents normally edit.
- Offering `clarify` and `refuse` in every prompt may cue those behaviours.
- Nothing is applied to a device: correctness is of the declared state, and no
  second-run or observed-state claim follows.
- `--validator plistlib` is a portable stand-in for checking this packet away
  from macOS. It is not the study validator, and study cells refuse it.
