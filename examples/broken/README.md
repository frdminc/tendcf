# Negative fixtures

Two hundred forty-six deliberately broken overlays, plus six byte-class fixtures in
the sibling `examples/broken-bytes/`. `tools/schema_lint.py` must catch
every one; a case that validates is a lint failure.

Each directory here replaces the happy-path file of the same name under
`examples/`. The rest of the Site Model (cases 1-12, 107, 123, 143-144, 146-154, 160, 167-168, 174-175) or the goal-file
family (the goal-file cases of 13-73, 93-106, 108-122, 124-142, 155-159, 161-166, 169-173, 176; the approval-record cases of 177-228 overlay one or two of the approval records (the developer-mode case 223 overlays two), except 198, 212, 225 and 226, which overlay `goal-file.json`) stays as in the happy path.
Cases 113-155 are schema v5's ([schema-v5-dpkg-reconciliation-2026-11-02.md](../../docs/architecture/schema-v5-dpkg-reconciliation-2026-11-02.md) §5; slice S2): 113-154 are the numbers that spec assigns (129-131 landed earlier, at v4, with
the tombstone rule of that document's §2.2(4), slice S0; 145 is a projection case in `../broken-projection/`), and 155 is R5's cross-domain case, for which the spec reserves no number. Cases 156-176 are schema v6's (the Site Model ones, 160, 167-168 and 174-175, are `services.yml` contract_version 2's): the interlock `pre_action` argv alphabet (C-policy-01; below). Cases 177-183 are schema v7's: the approval record's `record_kind`, `signer` and `sig_alg` (issue 64; below).

**The "Caught by" column is executable.** `tools/schema_lint.py` reads these
tables back and requires each case to be caught by the class its row
declares — a case that fires only findings from some other layer is a lint
failure, as is a fixture with no row here or a row naming no fixture on
disk. "Something objected" was the weaker claim this harness used to make,
and it was weak where it mattered: a fixture that rewrites a file another
layer reads makes that layer object by construction, so a case could go on
passing after the rule it exists to test was deleted. Cases 13-43 are the
whole set that was in that position — each rewrites `goal-file.json`, which
the family layer reads — and the lint carried a special case standing that
layer down for them. That gate is gone; the declaration replaces it, and
without the gate's asymmetry (an overlaid *baseline* was never stood down,
so a schema negative written against `goal-file-baseline.json` would have
been masked exactly the way 13-43 would have been — it now is not).

The class is the cell text with any parenthetical dropped, except under
`family`, where the parenthetical is the class: `family (hash)`,
`family (apply)`, and `family (ceremony)` are three different rules and a
case must name the right one. A backticked token after either head is a
machine-checked claim (see "The `Caught by` parentheticals are executable
too"): under `schema` the keyword or def under test, under
`family (ceremony)` the approval record that must carry the finding; bare
words beside one are prose. The full vocabulary is `RULE_CLASSES` in
`tools/schema_lint.py`; a cell naming anything else is a lint failure too.

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 1 | `01-opt-out-no-reason` | `comprehensive: false` with no `opt_out_reason` | schema |
| 2 | `02-opt-out-on-comprehensive` | `comprehensive: true` **with** an `opt_out_reason` | schema |
| 3 | `03-rogue-launchd-label` | launchd label `com.rogue.caddy` under no declared prefix | cross-file |
| 4 | `04-nested-writer-prefix` | prefix `com.djbclark.caddy.*` nested in `com.djbclark.*` | cross-file |
| 5 | `05-macos-no-launchd` | macOS service with no `launchd` block | schema (`if/then`) |
| 6 | `06-literal-secret` | `OPENAI_API_KEY: sk-live-abc123` (literal, not a key name) | schema |
| 7 | `07-typo-token-kind` | `netwrok:tailnet` (typo'd token kind) | schema |
| 8 | `08-unknown-role` | `role: llm-gatway` (unknown role) | cross-file |
| 9 | `09-enforce-audit-outcome` | enforce-mode row with `outcome: compliant` | schema |
| 10 | `10-invalid-release-stamp` | `release: NOT-A-STAMP` (outside the identifier pattern) | schema |
| 11 | `11-coverage-missing-field` | `domain_coverage` row missing `deliberately_unmanaged` | schema |
| 12 | `12-unknown-row-type` | `row_type: converged` (unknown row type) | lint discriminator |

Cases 13-43 are `goal-file.schema.json`'s §10 negative list
(`goal-file-schema-reconciliation-2026-08-15.md` §10/§18 item 1), each a
full alternate `goal-file.json`, not a partial overlay — the goal file has
no other Site Model files to compose against.

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 13 | `13-schema-version-bump` | `schema_version: 12`, one above the current 11 | schema (`const`) |
| 14 | `14-unknown-kind` | a `cron` kind under `entries` | schema (`additionalProperties`) |
| 15 | `15-empty-entries` | `entries: {}` | schema (`minProperties`) |
| 16 | `16-entries-under-deliberately-unmanaged` | `deliberately-unmanaged` domain **with** entries | schema (`if/then`) |
| 17 | `17-tombstone-stale-body` | `state: absent` service carrying a stale `bundle` | schema (`absent` def) |
| 18 | `18-missing-device-trust` | `domains` with no `device-trust` | schema (`required`) |
| 19 | `19-non-comprehensive-device-trust` | `device-trust` coverage `not-yet-migrated` | schema (`const`) |
| 20 | `20-missing-policy-tree-digest` | `device-trust` entries with no `policy-tree` | schema (`required`) |
| 21 | `21-missing-agent-entry` | `device-trust` entries with no `agent` | schema (`required`) |
| 22 | `22-local-yes-required-without-advisor-key` | `local_yes_required: true`, no `advisor-key` | schema (`if/then`) |
| 23 | `23-missing-working-dir` | service present with no `working_dir` | schema (`required`) |
| 24 | `24-dot-dot-path` | `working_dir: "/foo/../bar"` | schema (`abs_path` pattern) |
| 25 | `25-trailing-slash-path` | `working_dir: "/foo/"` | schema (`abs_path` pattern) |
| 26 | `26-double-slash-path` | `working_dir: "/foo//bar"` | schema (`abs_path` pattern) |
| 27 | `27-two-unit-flavors` | `unit` carrying both `launchd` and `systemd` | schema (`oneOf`) |
| 28 | `28-missing-launchd-knob` | `launchd` with `run_at_load` but no `keep_alive` | schema (`required`) |
| 70 | `70-missing-systemd-knob` | `systemd` with `enabled` and `restart` but no `wanted_by` | schema (`required`) |
| 71 | `71-systemd-argv-shell-char` | a systemd `command` element containing `$` (systemd would expand it) | schema (`pattern`) |
| 72 | `72-systemd-working-dir-newline` | a systemd `working_dir` with an embedded newline (a second directive) | schema (`pattern`) |
| 29 | `29-empty-argv` | `command: []` | schema (`minItems`) |
| 30 | `30-empty-env-map` | `env: {}` | schema (`minProperties`) |
| 31 | `31-unprefixed-host-key` | `host` with no `ed25519:` prefix | schema (`pattern`) |
| 32 | `32-uppercase-digest-hex` | `sha256:` digest with uppercase hex | schema (`pattern`) |
| 33 | `33-defaulted-expect-exit` | `pre_action` with no `expect_exit` | schema (`required`) |
| 34 | `34-silenced-interlock-report` | interlock `report: false` | schema (`const`) |
| 35 | `35-malformed-writer-prefix` | unit-writer prefix `com.tendcf.caddy*` missing `.` before `*` | schema (`pattern`) |
| 36 | `36-unknown-writer` | `writer: custom-tool` | schema (`enum`) |
| 37 | `37-uppercase-domain` | domain key `Supervision` | schema (`propertyNames`) |
| 38 | `38-proposer-set-privileged-flag` | service entry with a `privileged: true` field | schema (`additionalProperties`) |
| 39 | `39-description-prose` | service entry with a `description` field | schema (`additionalProperties`) |
| 40 | `40-boolean-reason-coverage-spelling` | `coverage` as `{comprehensive, opt_out_reason}` | schema (`enum`) |
| 41 | `41-embedded-release-stamp` | a stray top-level `release_stamp` field | schema (`additionalProperties`) |
| 42 | `42-malformed-advisor-key-id` | advisor-key property name not `ed25519:`+hex | schema (`propertyNames`) |
| 43 | `43-float-timeout` | `timeout_seconds: 30.5` | schema (`type`) |

Cases 49-55 are the diff-class negatives. 49-53 are the five §13 names as
the floor; 54 and 55 go one step past it, refusing the no-op hunk and the
no-op coverage change — §11 says an empty diff is not a document, and a
hunk or transition that changes nothing is that same nothing smuggled
through as volume, spending the reviewer attention §16 iv is about.

Each overlays `goal-diff.json`, and — where isolating the rule under test
requires it — `goal-file-baseline.json` and both approval records too, so
that exactly one finding fires and it is the one the case name claims
(verified for all seven, and for 56 and 57).

The reject-record overlay is not decoration. The family layer holds every
record to the diff, so a case that corrects only the accept record leaves
the reject one disagreeing with that case's own diff — a second finding
about nothing the case claims. Each mirror asserts the **derived** ceremony
class and the case diff's own hashes, never the deliberate error the accept
overlay exists to make: cases 52 and 53 are about one record asserting
`ordinary` over a privileged change, so their mirrors correctly say
`privileged` and stay silent.

That asymmetry is what the backticked `approval-record` in the cells of 52,
53 and 102 checks. The validator derives `privileged` for all three, so the
**accept** record (`approval-record`, asserting `ordinary`) must carry the
`family (ceremony)` finding, while the **reject** mirror
(`approval-record-reject`, asserting `privileged`) stays silent. The claim is
exclusive, and the lint checks both halves: the evidence of the
`family (ceremony)` findings must equal the claimed set, so the claimed record
carries the finding and no other record does. A derivation that went wrong the
other way would flip the pair and move the finding to `approval-record-reject`;
one returning a value neither record asserts (measured with `"privileged_"` in
each of the three `privileged` returns) would put the finding on both, and
"supported" alone would pass it. Without the claim the case asserted only
that *some* record mismatched, which is true whatever the derivation returns,
and the corpus stayed green (`schema-v4-reconciliation` §7.9, now resolved). The `family (ceremony)`
finding carries the name of the record it was raised on as its evidence.

A case whose class is `family (...)` and that overlays no `goal-file.json`, or
that overlays the whole family (`goal-file.json`, `goal-file-baseline.json`,
`goal-diff.json` and both approval records, as case 109 does), must
also fire no *other* `family (...)` class: an undeclared second finding there is
a stale fixture (52 and 53 carried a stale `baseline_sha256` that way until the
ceremony PR). Cases that overlay `goal-file.json` without the rest of the
family are exempt, since the happy diff and records no longer pair it.

A `family (ceremony)` row **must** carry the backticked record tail. Without it
neither the "supported" nor the exclusivity test would run, and the row would
pass whichever record fired; the lint reports a row without one as a harness
finding. The exclusivity half (a ceremony finding on both records fails the
case) cannot have a corpus case, since such a case is a red lint by design;
`check_claim_selftest()` feeds it that defect directly.

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 49 | `49-baseline-hash-mismatch` | `baseline_sha256` naming no fixture on disk | family (hash) |
| 50 | `50-hunk-inconsistency` | a hunk's `new.working_dir` the proposed file does not carry | family (apply) |
| 51 | `51-non-empty-migration` | `version_bump` alongside `hunks` | schema (`if/then`) |
| 52 | `52-ordinary-over-privileged-hunk` | a `device-trust` hunk approved `ordinary` | family (ceremony) `approval-record` |
| 53 | `53-coverage-retreat-ordinary-class` | a domain leaving `comprehensive`, approved `ordinary` | family (ceremony) `approval-record` |
| 54 | `54-no-op-hunk` | a hunk stating the same entry as `old` and `new` | family (apply) |
| 55 | `55-no-op-coverage-change` | `comprehensive → comprehensive` | family (apply) |

Case 54 sits under `device-trust` because that is the only domain the
baseline carries, so its record is overlaid to assert `privileged` — the
class the validator correctly derives — leaving the no-op as the finding
rather than a ceremony mismatch on top of it.

Cases 56 and 57 close `approval-record.schema.json`'s refused-iff-reject
`if/then/else`, which until now had no fixture in **either** direction:
every approval record in the corpus said `accept`, so the `then` branch
had no instance to fail against and the `else` branch none to pass. §11
requires "a reject-with-annotations" fixture, and one accept record
cannot supply it — `refused` is present iff the verdict is reject, so the
happy path can only ever exercise one side of the rule it states.

The positive half of that pair is `examples/approval-record-reject.json`,
a second **valid** record answering the same ceremony as
`examples/approval-record.json`: same host, same nonce, same
`approval_seq`, same two hashes, differing in `verdict`, `refused`, and
`signature` and in nothing else. The shared nonce and counter are not a
DC-2 violation smuggled into the corpus — they are what makes the pair a
controlled comparison. These are the two possible answers to one device
challenge, not two records a validator would ever persist in sequence;
what a reviewer's decision changes is exactly what differs between the
files. Both are held to the family layer's record rules (§9.1's two
hashes, the derived ceremony class), so the reject cannot drift stale
while the accept stays honest.

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 56 | `56-reject-without-annotations` | `verdict: reject` with no `refused` | schema (`if/then`) |
| 57 | `57-accept-with-annotations` | `verdict: accept` **with** a `refused` | schema (`if/else`) |
| 59 | `59-refused-path-names-no-hunk` | `refused` naming a hunk the diff lacks | family (refused) |
| 60 | `60-record-for-another-host` | a record signed for a different device | family (host) |

## The `Caught by` parentheticals are executable too

The head of each cell (`schema`, `goal cross-file`, `family (apply)`) has
been read back and checked since dddd31b. The parenthetical beside a
`schema` head was still prose until now, which meant ``schema (`const`)``
could sit on a case the `const` rule no longer touches and nothing would
notice — the more specific half of the claim was the unchecked one.

Now every **backticked** token inside a `schema (...)` parenthetical is
checked against what the validator actually objected with. Backticks are the
notation: a backticked token is a machine-checked claim, and a bare word
beside one is prose that makes the row read as English — the "pattern" in
``schema (`abs_path` pattern)``, the "def" in ``schema (`absent` def)``.

The same notation now reaches `family (ceremony)`: the backticked tail of
``family (ceremony) `approval-record` `` is cut before the class is looked up
and kept as the claim, and it is checked against the evidence of the findings
of the declared class — here the name of the record the finding was raised on.

Keeping those readable names cost something to build, and it was worth it.
jsonschema resolves `$ref` before reporting, so the `abs_path` violation
arrives naming only `pattern` and the tombstone rule arrives naming only
`additionalProperties` — both true, both the message class D16(a) rules out,
because neither can be acted on without going and reading the schema. Rather
than degrade the cells to those keywords to make them checkable, the lint
walks the raw schema alongside the error and recovers the `$defs` names the
failure passed through. `propertyNames` needed the same treatment from the
other direction: a bad domain key reports `pattern` one level below the rule
a reader would name.

What this catches, and what it does not, measured by mutation: naming a rule
the validator never reached goes red (`required`->`minLength`,
`if/then`->`if/else`, `propertyNames`->`additionalProperties` all fail).
Naming the wrong sibling branch of a `oneOf` it *did* reach stays green —
swapping `abs_path` for `absent` on case 24 passes, because a service entry
is a `oneOf` over present/absent and the absent branch genuinely failed too.
Tightening that would mean ranking branch failures by relevance, which the
error does not carry.

Case 40 is the defect this found on its first run: it was declared
`schema (`type`)`, but `$defs.coverage` is a bare `enum` with no `type`, so
an object value fails `enum`. The cell had been wrong since it was written.

Case 57 is why the `else` branch is spelled `{"refused": false}` rather
than §11's more obvious `{"not": {"required": ["refused"]}}`. The two are
the same rule; the `not` form reports it by printing the entire record
back and saying it "should not be valid", which is the message class
D16(a) rules out — resolution needs a human, so the message has to name
what is wrong. The `false`-schema form names the offending annotation
array and nothing else. Neither form yields an instance path better than
`<root>` (jsonschema drops it for boolean subschemas), which is the
harness's problem rather than the schema's.

Case 59 is the rule that makes `refused` more than decoration. §11 makes
the annotation advisory — it does not change what was refused, which is
all of it (§9.3) — but it exists so the proposer knows what to re-render,
and a key-path resolving to no hunk and no coverage change tells them to
re-render nothing. It is also the shape a stale record takes once the diff
it answers has moved on. Both addressable sections count:
`hunks/<domain>/<kind>/<id>` and `coverage_changes/<domain>`, the latter
because §9.7 makes coverage a section of its own precisely so it cannot be
lost in entry noise — which makes it refusable on its own.

Cases 61-65 are the goal file's own cross-entry rules, which had no
fixtures at all until the class-coverage check below asked for them. Each
overlays `goal-file.json`, so the family layer objects too; the
declaration is what keeps that noise from standing in for the rule under
test.

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 61 | `61-interlock-bundle-unused` | an interlock naming a bundle no present service uses | goal cross-file |
| 62 | `62-nested-unit-writer-prefix` | `com.tendcf.caddy.main.*` nested in `com.tendcf.caddy.*` | goal cross-file |
| 63 | `63-service-under-no-prefix` | a `com.rogue.*` service under no declared prefix | goal cross-file |
| 64 | `64-service-under-non-cfengine-writer` | a comprehensive-domain prefix with `writer: homebrew` | goal cross-file |
| 73 | `73-unknown-unit-writer` | `writer: ansible`, outside the writer vocabulary | schema (`enum`) |
| 65 | `65-unit-writer-prefix-twice` | one prefix declared under two state domains | goal cross-file |

Both of those needed a second draft, and the reason is worth keeping. Case
64 first said `writer: launchd`, which is not in the writer enum at all —
so it was case 36 wearing a cross-file label, and the rule it claimed to
test could have been deleted with the case still red. `homebrew` is a
writer the schema admits and this rail does not. Case 65 first put the
duplicate prefix under `device-trust`, which is a `trust_domain` and
admits no `unit-writer` kind; expressing "one prefix, two domains" at all
needs a third state domain, which is why the fixture grows a `packaging`
one. A negative fixture that fails for a reason other than its own is the
thing this whole section exists to catch, and it caught these.

## Schema v4 cases (93-112)

The numbering is one series across all three fixture directories: `broken/`
ended at 73 and `broken-projection/` at 92, so v4's cases start at 93
(`docs/architecture/schema-v4-reconciliation-2026-10-31.md` §4). They are
the negatives for `supervisor`, the fifth `device-trust` kind, and for the
rules that read it.

Cases 93-95, 100, 101, 103, 104 and 110-112 start from the happy `goal-file.json`.
Cases 96-99, 105 and 106 start from a valid `nixos` goal file: the happy `device-trust` entries with
supervisor `nixos`, `supervision` `deliberately-unmanaged`, and no other
domain. Each case then introduces exactly one defect, so deleting the rule
it names turns it green alone (F8). The rule-by-rule deletion table is in the
body of https://github.com/frdminc/tendcf/pull/27; `tools/flag_coverage.py` covers `check_projection()` only, so it does
not apply to schema rules.

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 93 | `93-unknown-supervisor` | supervisor `name: openrc` | schema (`enum`) |
| 94 | `94-missing-supervisor` | `device-trust` entries with no `supervisor` | schema (`required`) |
| 95 | `95-supervisor-not-singleton-id` | supervisor id `main`, not `host` | schema (`propertyNames`) |
| 96 | `96-nixos-supervision-comprehensive` | `nixos` host, `supervision` `comprehensive` with one service entry | schema (`if/then`) |
| 97 | `97-nixos-tombstone-elsewhere` | `nixos` host, domain `apps` (`not-yet-migrated`) with a service tombstone | schema (`if/then`) |
| 98 | `98-nixos-unit-writer-elsewhere` | `nixos` host, domain `packaging` with a unit-writer entry | schema (`if/then`) |
| 99 | `99-nixos-no-supervision-domain` | `nixos` host with no `supervision` domain | schema (`if/then`) |
| 100 | `100-nixos-writer-retired` | supervisor `launchd`, a unit-writer with `writer: nixos` | schema (`enum`) |
| 101 | `101-flavour-not-supervisor` | supervisor `systemd`, a present service with a `launchd` unit | schema (`if/then`) |
| 102 | `102-supervisor-hunk-ordinary` | a `device-trust/supervisor/host` hunk `systemd` to `launchd`, approved `ordinary` | family (ceremony) `approval-record` |
| 103 | `103-launchd-supervisor-systemd-unit` | supervisor `launchd`, a present service with a `systemd` unit | schema (`if/then`) |
| 104 | `104-runit-supervisor-launchd-unit` | supervisor `runit`, a present service with a `launchd` unit | schema (`if/then`) |
| 105 | `105-nixos-interlock-elsewhere` | `nixos` host, domain `apps` (`not-yet-migrated`) with an interlock entry | schema (`if/then`) |
| 106 | `106-nixos-supervision-empty-comprehensive` | `nixos` host, `supervision` `comprehensive` with no entries | schema (`if/then`) |
| 107 | `107-launchd-writers-nixos-writer` | `launchd-writers.yml` with `writer: nixos` | schema (`enum`) |
| 108 | `108-coverage-out-of-unmanaged-ordinary` | `supervision` leaving `deliberately-unmanaged` for `comprehensive`, approved `ordinary` | family (ceremony) `approval-record` |
| 109 | `109-coverage-into-unmanaged-ordinary` | `supervision` entering `deliberately-unmanaged` from `not-yet-migrated`, approved `ordinary` | family (ceremony) `approval-record` |
| 110 | `110-supervisor-empty` | `supervisor: {}`, no entry at all | schema (`minProperties`) |
| 111 | `111-supervisor-entry-no-name` | the `supervisor` entry `host` carries `state` and no `name` | schema (`required`) |
| 112 | `112-supervisor-entry-extra-key` | the `supervisor` entry `host` carries a key beside `state` and `name` | schema (`additionalProperties`) |
| 129 | `129-tombstone-no-claim` | `comprehensive` systemd file; tombstone `ssh.service`, no unit-writer claim | goal cross-file |
| 130 | `130-tombstone-non-cfengine-claim` | launchd happy file; tombstone `org.example.retired` under `org.example.*` with `writer: third-party` (launchd has no policy-side guard: the lint is the only one) | goal cross-file |
| 131 | `131-tombstone-not-yet-migrated` | `not-yet-migrated` supervision domain; tombstone `ssh.service`, no unit-writer claim | goal cross-file |

Cases 103-107 close the discrimination gaps that deleting each rule on its
own exposed: 103 and 104 guard the launchd and runit members of the
unit-flavour rule (101 guards systemd); 105 guards the nixos member's
per-kind `interlock` ban (97 and 98 guard `service` and `unit-writer`; 105 also
carries a `goal cross-file` finding, unavoidably: no service may exist on a nixos
host to use the interlock's bundle, and the declared class is what is asserted); 106
guards the `supervision` coverage const alone, since case 96 trips the const
and `entries: false` together and each masks the other there; 107 guards the
`nixos` removal from `launchd-writers.schema.json`'s enum (case 100 guards the
goal-file one) and overlays a Site Model YAML file, as cases 1-12 do.

Case 108 guards the `deliberately-unmanaged` rule of the ceremony derivation
(any coverage transition into or out of it is `privileged`), which deleting on
its own left the corpus green: every other ceremony case is also privileged by
a `device-trust` hunk or by a `comprehensive` retreat. Its baseline is the
happy baseline plus `supervision` as `deliberately-unmanaged`, and its diff is
the happy diff with that as the `old` coverage, so there is no `device-trust`
hunk and no retreat from `comprehensive`; the accept record asserts `ordinary`
and the reject mirror `privileged`, as in case 52. It covers the "out of"
direction only.

Case 109 is the other direction. A first appearance as `deliberately-unmanaged`
cannot be a diff (`apply_diff` rejects a declared domain no hunk populates), so
its baseline gives `supervision` the happy entries under `not-yet-migrated`
(not `comprehensive`, so no retreat), its hunks delete every entry, and its
proposed `goal-file.json` is the happy one with `supervision` reduced to
`deliberately-unmanaged`. That overlay is why the family is consistent: the
diff's `proposed_sha256`, both records' and the applied result all name the
overlaid file, so no hash/apply noise comes with it. Same asserted classes as
108.

Measured, one mutant at a time: deleting the rule turns 108 and 109 red;
reducing it to `new == "deliberately-unmanaged"` (the "out of" half dropped)
turns 108 red; reducing it to `old == "deliberately-unmanaged"` (the "into"
half dropped) turns 109 red.

There is deliberately no case for `supervision`'s explicit `entries: false`
under the `nixos` member. It is redundant with `state_domain`'s own rule
(a `deliberately-unmanaged` domain cannot carry entries, case 16), by design:
the nixos member must not depend on how `supervision` is routed (spec F1). Its
removal alone leaves the corpus green, so it cannot be pinned by a fixture.

Cases 110-112 close the three `supervisor_map` rules that no other case
touched, found by deleting each alone and watching the lint stay green. All
three start from the happy `goal-file.json` and change only the `supervisor`
domain entry. 110 (`supervisor: {}`) guards `minProperties: 1`: without it an
empty map satisfies the schema, breaks the required singleton, and slips past
every `nixos` and flavour `if`, which all key on `supervisor.host.name`. 111
(`host` has `state` and no `name`) guards the entry's `required`, and 112
(`host` has a third key) its `additionalProperties: false`. The `state` const
is not given a case: the happy corpus already pins it.

Case 102 overlays `goal-file-baseline.json` (supervisor `systemd`),
`goal-diff.json` (the happy hunks plus the supervisor hunk, hashes
recomputed) and both approval records. As in case 52, the accept record
asserts `ordinary` and the reject mirror asserts `privileged`, the class the
validator derives. The baseline holds no services, so supervisor `systemd`
there does not trip the unit-flavour rule that case 101 exists for.

## Schema v5 cases (113-155)

The numbering is the one series across all three fixture directories (`broken/` ended at 112 and `broken-projection/` at 92 when v5 began), and 113-154 are the numbers
`docs/architecture/schema-v5-dpkg-reconciliation-2026-11-02.md` §5 assigns. 129-131 are in the v4 table above (slice S0); 145 is `../broken-projection/145-unit-package-under-vars.json`;
155 is R5's cross-domain case. Unless the row says otherwise the base is the canary goal file `deploy/linux/canary/goal-file.json` (supervisor `systemd`); "launchd happy file" is
`examples/goal-file.json`; "runit base" is that file with supervisor `runit` and its `service` and `interlock` entries removed (so only the `unit-writer` entry
remains); "passthrough base" is `deploy/linux/passthrough/goal-file.json` (supervisor `nixos`). Each case adds, replaces or removes exactly the one thing its row names.
The report-row cases (143, 144, 146-154) and 123 overlay a whole Site Model file, as cases 1-12 do, and each starts from an otherwise valid `domain_coverage` row.

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 113 | `113-unit-writer-bare-star` | key `*`, replacing `tendcf.canary.*` | schema (`pattern`) |
| 114 | `114-unit-writer-mid-glob` | key `ssh*.service` | schema (`pattern`) |
| 115 | `115-unit-writer-instance-key` | key `getty@tty1.service` (an instance, not a template) | schema (`pattern`) |
| 116 | `116-unit-writer-no-separator` | key `ssh*` (a star not directly after `.` or `-`) | schema (`pattern`) |
| 117 | `117-unit-writer-non-code-suffix` | key `foo.target` (not one of the four unit types) | schema (`pattern`) |
| 118 | `118-exact-under-prefix` | `tendcf.canary.service` beside `tendcf.canary.*` | goal cross-file |
| 119 | `119-template-under-prefix` | `foo-w@.service` beside `foo-*` | goal cross-file |
| 120 | `120-launchd-single-label-key` | launchd happy file; systemd template key `getty@.service` (exact reverse-DNS labels are valid in v8; systemd templates stay rejected) | schema (`if/then`) |
| 121 | `121-runit-single-label-key` | runit base; key `ssh.service` | schema (`if/then`) |
| 122 | `122-writer-dpkg-on-name` | `ssh.service` with `writer: dpkg` | schema (`enum`) |
| 123 | `123-launchd-writers-dpkg-writer` | `launchd-writers.yml` with `writer: dpkg` | schema (`enum`) |
| 124 | `124-third-party-prefix` | prefix `local-*` with `third-party` (a systemd prefix belongs to cfengine alone) | schema (`if/then`) |
| 125 | `125-tendcf-install-other-unit` | `foo.service` with `writer: tendcf-install` | goal cross-file |
| 126 | `126-tendcf-install-launchd` | launchd happy file; `org.example.x.*` with `tendcf-install` | schema (`if/then`) |
| 127 | `127-tendcf-install-runit` | runit base; `org.example.x.*` with `tendcf-install` | schema (`if/then`) |
| 128 | `128-service-exact-non-cfengine` | a present `foo.service` under an exact `third-party` key | goal cross-file |
| 132 | `132-nixos-unit-package` | passthrough base; a `packaging` domain carrying `unit-package` | schema (`if/then`) |
| 133 | `133-launchd-unit-package` | launchd happy file with `unit-package` in `supervision` | schema (`if/then`) |
| 134 | `134-runit-unit-package` | runit base with `unit-package` in `supervision` | schema (`if/then`) |
| 135 | `135-unit-package-bad-name` | package id `Open_SSH` | schema (`pattern`) |
| 136 | `136-unit-package-wrong-writer` | `openssh-server` with `writer: cfengine` | schema (`enum`) |
| 137 | `137-unit-package-empty` | `unit-package: {}` | schema (`minProperties`) |
| 138 | `138-unit-package-tombstone` | a package entry with `state: absent` | schema (`const`) |
| 139 | `139-unit-package-no-writer` | a package entry without `writer` | schema (`required`) |
| 140 | `140-unit-package-no-state` | a package entry without `state` | schema (`required`) |
| 141 | `141-unit-package-extra-key` | a package entry with a key beside `state` and `writer` | schema (`additionalProperties`) |
| 142 | `142-unit-package-twice` | `openssh-server` declared in two domains | goal cross-file |
| 143 | `143-incomplete-with-count` | `report-rows.yml`: `extra_scan: incomplete` with `extra_entries: 0` | schema (`if/else`) |
| 144 | `144-complete-without-count` | `report-rows.yml`: `extra_scan: complete` without `extra_entries` | schema (`if/then`) |
| 146 | `146-row-no-extra-scan` | `report-rows.yml`: a row with no `extra_scan` and no counter | schema (`required`) |
| 147 | `147-row-bad-extra-scan` | `extra_scan: partial`, no counters | schema (`enum`) |
| 148 | `148-complete-no-two-writers` | `extra_scan: complete` without `two_writers` | schema (`if/then`) |
| 149 | `149-complete-no-unmet-absence` | `extra_scan: complete` without `unmet_absence` | schema (`if/then`) |
| 150 | `150-incomplete-two-writers` | `extra_scan: incomplete` with `two_writers: 0` | schema (`if/else`) |
| 151 | `151-incomplete-unmet-absence` | `extra_scan: incomplete` with `unmet_absence: 0` | schema (`if/else`) |
| 152 | `152-not-run-extra-entries` | `extra_scan: not-run` with `extra_entries: 0` | schema (`if/else`) |
| 153 | `153-not-run-two-writers` | `extra_scan: not-run` with `two_writers: 0` | schema (`if/else`) |
| 154 | `154-not-run-unmet-absence` | `extra_scan: not-run` with `unmet_absence: 0` | schema (`if/else`) |
| 155 | `155-service-present-and-tombstone-across-domains` | `tendcf.canary.service` present in `supervision` and a tombstone in domain `apps` (R5) | goal cross-file |

Measured in slice S2, one clause at a time. The goal cross-file rules: disabling the overlap check turns 62, 118 and 119 red; the cross-domain rule, 155 alone; package-id uniqueness, 142 alone; the `tendcf-install` rule, 125 alone; the present-service writer rule, 64 and 128. The schema cases each flip when the one clause they exercise is removed (the key regex for 113-117, each admitting only its own key; the launchd and runit members' `unit-writer` pattern for 120 and 121 and their `tendcf-install` ban for 126 and 127; the systemd prefix rule for 124; the nixos, launchd and runit `unit-package` bans for 132-134; each clause of `unit_package_map` for 135-141; and the row's `required`, `if/then` and `else` properties, one at a time, for 143-154), and the cases of the same group stay red. 126 and 127 are accepted by the whole pipeline (family noise aside) once the supervisor's `tendcf-install` prohibition is deleted. 113 replaces `tendcf.canary.*` with `*` so that no overlap or coverage rule fires beside the pattern, and 98 uses `third-party` (it used `dpkg`, which would also fire `enum`).

## Interlock argv cases (156-176)

`pre_action.command` is held to `common.schema.json#/$defs/interlock_argv`: an absolute `command[0]`, every element only `[A-Za-z0-9._+@:=,/-]`, no newline. The policy runs the argv without a shell (`useshell => "noshell"`), so these are the schema half of C-policy-01; `tests/policy/run.sh` check 8 is the policy half. The goal-file cases (156-159, 161-166, 169-173, 176) take `examples/goal-file.json` as the base with the `caddy-config-valid` interlock's `pre_action.command` replaced; the Site Model cases (160, 167-168, 174-175) take `examples/services.yml` with the one value changed. 169-173 and 176 change only `command[0]`, so `prefixItems[0]` is pinned apart from the element pattern (176 pins its own `not` clause: a trailing newline passes the `$`-anchored pattern in Python's `re`).

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 156 | `156-interlock-command-relative` | `command[0]` is `caddy`, a PATH lookup, not an absolute path | schema (`pattern`) |
| 157 | `157-interlock-argv-space` | one element, `validate --config`, holds a space: the joined string would split it into two arguments | schema (`pattern`) |
| 158 | `158-interlock-argv-shell-char` | an element ends `;/usr/bin/id` | schema (`pattern`) |
| 159 | `159-interlock-argv-newline` | an element `validate\n` with a trailing newline, which a `$`-anchored pattern alone accepts in Python's regex engine | schema (`not`) |
| 160 | `160-services-contract-version-stale` | `services.yml` still declaring `contract_version: 3`, not the pinned 4 | schema (`const`) |
| 161 | `161-interlock-argv-leading-quote` | an element starting with `'`: ArgSplitCommand would read it as an opening quote and merge the elements after it | schema (`pattern`) |
| 162 | `162-interlock-argv-leading-backtick` | an element starting with a backtick, the third quote character ArgSplitCommand knows | schema (`pattern`) |
| 163 | `163-interlock-argv-tab` | an element holding a tab, which the splitter treats as a separator | schema (`pattern`) |
| 164 | `164-interlock-argv-empty-element` | an empty element, which the join would collapse | schema (`pattern`) |
| 165 | `165-interlock-argv-non-ascii` | an element with `à` (the alphabet is ASCII only) | schema (`pattern`) |
| 166 | `166-interlock-argv-substitution` | an element `--config=$(id)` | schema (`pattern`) |
| 167 | `167-site-interlock-command-relative` | the Site Model `services.yml` interlock with `command[0]` `tailscale`: the authoring-time half, so removing `common.schema.json`'s `$ref` turns the suite red | schema (`pattern`) |
| 168 | `168-site-interlock-argv-space` | the Site Model interlock with an element `status --json` holding a space | schema (`pattern`) |
| 169 | `169-interlock-command-space` | `command[0]` is `/Library/Application Support/caddy`: a space in the executable path, which the join/split would cut in two | schema (`pattern`) |
| 170 | `170-interlock-command-quote-after-slash` | `command[0]` is `/'caddy`: a quote after the slash | schema (`pattern`) |
| 171 | `171-interlock-command-tab` | `command[0]` holds a tab | schema (`pattern`) |
| 172 | `172-interlock-command-substitution` | `command[0]` is `/opt/homebrew/bin/$(id)` | schema (`pattern`) |
| 173 | `173-interlock-command-non-ascii` | `command[0]` is `/opt/homebrew/bin/càddy` (ASCII only) | schema (`pattern`) |
| 174 | `174-site-interlock-command-space` | the Site Model interlock with `command[0]` `/usr/local/bin/tail scale`: the authoring-time half for the executable | schema (`pattern`) |
| 175 | `175-services-contract-version-ahead` | `services.yml` declaring `contract_version: 5`: an exact pin, so a number ahead of the validator fails as well as one behind | schema (`const`) |
| 176 | `176-interlock-command-newline` | `command[0]` is `/opt/homebrew/bin/caddy\n` with a trailing newline, which the `$`-anchored pattern alone accepts: only `prefixItems[0]`'s `not` refuses it | schema (`not`) |

## Approval-record v7 cases (177-228)

Schema v7 (issue 64) gives `approval-record.schema.json` a `record_kind` (`per-change`, `standing-enrollment`, `standing-application`), puts `signer` and `sig_alg` on every record, and (PR 75 review, operator rulings R1-R11 of 2026-11-20) one class per grant, a device nonce on active enrollments, a minimal revocation shape, an expiry on the modes that apply without a yes, and developer mode only on an ordinary grant. The goal file's `advisor-key` entries carry a `role` (R5). Each case below is a one-member change to one happy record (`examples/approval-application.json`, `approval-enrollment.json`, `approval-revocation.json`, `approval-record.json`, or `goal-file.json` for 198, 212, 225 and 226; case 223 overlays two records) and is caught by the schema alone, except 213-216, 218, 221-224, 227 and 228, which the signer-role cross-check `check_approval_roles()` catches (class `approval roles`: schema cannot compare two members), and 225, which `check_goal_file_cross_file()` catches (class `goal cross-file`). Each fails for the one reason its row names; deleting that clause from the schema or the check turns the lint red.

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 177 | `177-application-with-nonce` | a `standing-application` carrying a device `nonce`, which only `per-change` and active enrollments carry | schema (`if/then`) |
| 178 | `178-application-with-verdict` | a `standing-application` carrying a `verdict`: it claims coverage by a grant and never decides | schema (`if/then`) |
| 179 | `179-hold-window-no-hold-seconds` | a `hold-window` enrollment with no `hold_seconds` | schema (`if/then`) |
| 180 | `180-enrollment-class-not-a-class` | an enrollment with `class: everything`, outside the three ceremony classes | schema (`enum`) |
| 181 | `181-per-change-no-signer` | a `per-change` record with no `signer` | schema (`required`) |
| 182 | `182-sig-alg-not-approved` | `sig_alg: rsa-pss-sha256`, outside the approved set (`ed25519`) | schema (`enum`) |
| 183 | `183-application-schema-version-6` | a `standing-application` declaring `schema_version: 6`: the record kinds exist only from 7 | schema (`const`) |
| 184 | `184-application-no-baseline` | a `standing-application` with no `baseline_sha256`: its only freshness against state, and first adoption is never by application | schema (`required`) |
| 185 | `185-enrollment-class-array` | an enrollment with `class: [ordinary, privileged]`: one class per grant (R2) | schema (`enum`) |
| 186 | `186-enrollment-active-no-nonce` | an `active` enrollment with no device `nonce` (R3) | schema (`required`) |
| 187 | `187-standing-approval-no-not-after` | a `standing-approval` enrollment with no `not_after` (R4) | schema (`required`) |
| 188 | `188-hold-window-no-not-after` | a `hold-window` enrollment with no `not_after` (R4) | schema (`required`) |
| 189 | `189-developer-mode-privileged-class` | `developer_mode: true` on a `privileged` grant: developer mode is ordinary only (R6) | schema (`const`) |
| 190 | `190-developer-mode-no-not-after` | `developer_mode: true` with no `not_after`, on a `wait-for-user` grant whose mode alone would not require one (R6) | schema (`required`) |
| 191 | `191-revoked-enrollment-with-class` | a `revoked` enrollment carrying a `class`: a revocation has only the minimal shape | schema (`if/then`) |
| 192 | `192-application-seq-above-2-53` | `application_seq: 9007199254740992`, 2^53: no exact RFC 8785 spelling | schema (`maximum`) |
| 193 | `193-not-after-impossible-date` | `not_after: 2026-02-30T00:00:00Z`: the pattern admits it, only `format: date-time` refuses it | schema (`format`) |
| 194 | `194-not-after-trailing-newline` | `not_after` with a trailing newline, which the `$`-anchored pattern alone accepts | schema (`not`) |
| 195 | `195-grant-id-trailing-newline` | `grant_id` `ci-bot` plus a trailing newline: two spellings of one grant | schema (`not`) |
| 196 | `196-signer-trailing-newline` | `signer` with a trailing newline: two spellings of one key | schema (`not`) |
| 197 | `197-covered-signer-trailing-newline` | a `covered_signers` item with a trailing newline | schema (`not`) |
| 198 | `198-advisor-key-no-role` | a goal file whose `advisor-key` entry has no `role` (R5) | schema (`required`) |
| 199 | `199-application-with-class` | a `standing-application` that brings its own scope (`class`) | schema (`if/then`) |
| 200 | `200-per-change-no-record-kind` | a record with no `record_kind`: a v6 producer that bumped only the number | schema (`required`) |
| 201 | `201-enrollment-with-proposed-sha256` | an enrollment carrying `proposed_sha256`: a grant is not about one change | schema (`if/then`) |
| 202 | `202-per-change-with-grant-id` | a `per-change` record carrying a `grant_id` | schema (`if/then`) |
| 203 | `203-application-no-generation` | a `standing-application` with no `generation` | schema (`required`) |
| 204 | `204-hold-seconds-on-standing-approval` | `hold_seconds` on a `standing-approval` enrollment | schema (`if/else`) |
| 205 | `205-revoked-enrollment-with-nonce` | a `revoked` enrollment carrying a `nonce`: revocation is nonce-less (R3) | schema (`if/then`) |
| 206 | `206-enrollment-unknown-mode` | an enrollment with `mode: always-yes` | schema (`enum`) |
| 207 | `207-enrollment-generation-zero` | an enrollment with `generation: 0` | schema (`minimum`) |
| 208 | `208-enrollment-duplicate-covered-signers` | the same key twice in `covered_signers` | schema (`uniqueItems`) |
| 209 | `209-enrollment-no-covered-signers` | `covered_signers: []`: a grant that covers no one | schema (`minItems`) |
| 210 | `210-per-change-no-sig-alg` | a `per-change` record with no `sig_alg` | schema (`required`) |
| 211 | `211-enrollment-no-developer-mode` | an `active` enrollment with no `developer_mode`: no default, so no second spelling | schema (`required`) |
| 212 | `212-advisor-key-unknown-role` | an `advisor-key` entry with `role: admin` | schema (`enum`) |
| 213 | `213-enrollment-signer-is-host` | an enrollment whose `signer` is the device's own host key | approval roles (host key) |
| 214 | `214-application-signed-by-owner-key` | an application signed by an `owner` key: owner keys sign consent, never applications | approval roles (role) |
| 215 | `215-per-change-signed-by-covered-key` | a `per-change` record signed by a `covered-signer` key | approval roles (role) |
| 216 | `216-covered-signers-unsorted` | a developer-mode enrollment whose `covered_signers` is not in ascending byte order | approval roles (order) |
| 217 | `217-application-no-enrollment-nonce` | a `standing-application` with no `enrollment_nonce` (R10): it names no enrollment instance, so an old application replays after a re-enrollment | schema (`required`) |
| 218 | `218-application-enrollment-nonce-mismatch` | an application whose `enrollment_nonce` is not the nonce of the active enrollment it names (R10) | approval roles (enrollment nonce) |
| 219 | `219-enrollment-with-enrollment-nonce` | an enrollment carrying `enrollment_nonce`, which only an application carries | schema (`if/then`) |
| 220 | `220-enrollment-nonce-trailing-newline` | `enrollment_nonce` plus a trailing newline: two spellings of one nonce | schema (`not`) |
| 221 | `221-enrollment-host-in-covered-signers` | an enrollment listing the device's own host key in `covered_signers` | approval roles (host key) |
| 222 | `222-application-signer-not-in-covered-signers` | a developer-mode grant's application signed by a key the grant does not list (overlays the enrollment and the application) | approval roles (covered signer) |
| 223 | `223-developer-application-signed-by-owner-key` | a developer-mode grant's application signed by an `owner` key: the exclusion holds in developer mode too (overlays the enrollment and the application) | approval roles (role) |
| 224 | `224-developer-covered-signer-is-owner-key` | a developer-mode enrollment that lists an `owner` key in `covered_signers` | approval roles (role) |
| 225 | `225-goal-file-host-key-as-advisor-key` | a goal file whose `advisor-key` map holds the file's own `host` key | goal cross-file |
| 226 | `226-goal-file-no-owner-key` | a goal file that requires a local yes and holds only `covered-signer` keys: nobody can sign a per-change record | schema (`not`) |
| 227 | `227-enrollment-covered-signer-not-in-trust-root` | an enrollment listing a covered signer the trust root does not hold, outside developer mode | approval roles (role) |
| 228 | `228-application-names-no-enrollment` | an application whose `grant_id` names no active enrollment | approval roles (grant) |

## Schema v8 launchd cases (229-241)

Schema v8 (issues #99 + #94) adds required `unit.launchd.domain` (`system` | `user`) to `goal-file.schema.json` (optional in `services.schema.json` v3, defaulting to `system`), admits exact reverse-DNS launchd unit-writer labels and `writer: "tendcf-install"` on exact launchd labels (pinned to `org.tendcf.execd` by lint, forbidden on `.*` prefixes) in `goal-file.schema.json` v8 and `launchd-writers.schema.json` v2, and keeps systemd unit-writer keys restricted to v5-v7 unit names, templates and prefixes.

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 229 | `229-launchd-tendcf-install-wrong-label` | launchd goal file with `org.tendcf.other` carrying `writer: tendcf-install` | goal cross-file |
| 230 | `230-launchd-exact-label-overlap-prefix` | launchd goal file with exact `com.tendcf.example.extra` overlapping prefix `com.tendcf.example.*` | goal cross-file |
| 231 | `231-systemd-bare-reverse-dns-writer` | systemd goal file carrying bare reverse-DNS key `org.tendcf.execd` | schema (`if/then`) |
| 232 | `232-launchd-missing-domain` | launchd service missing required `unit.launchd.domain` | schema (`required`) |
| 233 | `233-launchd-invalid-domain` | launchd service with `unit.launchd.domain: "gui"` | schema (`enum`) |
| 234 | `234-launchd-writers-contract-version-stale` | `launchd-writers.yml` declaring `contract_version: 1`, not the pinned 2 | schema (`const`) |
| 235 | `235-launchd-writers-contract-version-ahead` | `launchd-writers.yml` declaring `contract_version: 3`, ahead of pinned 2 | schema (`const`) |
| 236 | `236-launchd-writers-tendcf-install-prefix` | `launchd-writers.yml` with `prefix: org.tendcf.*` and `writer: tendcf-install` | schema (`oneOf`) |
| 237 | `237-launchd-writers-tendcf-install-wrong-label` | `launchd-writers.yml` with exact `label: org.tendcf.other` and `writer: tendcf-install` | cross-file |
| 238 | `238-launchd-writers-prefix-and-label` | `launchd-writers.yml` entry carrying both `prefix` and `label` | schema (`oneOf`) |
| 239 | `239-launchd-writers-exact-label-overlap-prefix` | `launchd-writers.yml` with exact `label: com.djbclark.caddy` overlapping `prefix: com.djbclark.*` | cross-file |
| 240 | `240-services-invalid-launchd-domain` | `services.yml` service with `launchd.domain: gui` | schema (`enum`) |
| 241 | `241-runit-exact-launchd-label` | runit goal file carrying bare exact reverse-DNS key `org.tendcf.execd` (`writer: cfengine`) | schema (`if/then`) |

## Reserved installer-owned unit cases (242-262)

Issue #102 guards tendcf's own installer-owned scheduler units (`org.tendcf.execd` on launchd, matched case-insensitively for macOS APFS safety; `tendcf-execd.service`, suffixless `tendcf-execd`, and same-stem companion units `tendcf-execd.{timer,socket,path}` on systemd) across all supervisors even when no `tendcf-install` claim is present: no other `unit-writer` entry may cover them, and no `service` entry (present or tombstone, in any domain) may target them. Present-service cases use `not-yet-migrated` `supervision` and tombstone cases use a `not-yet-migrated` `apps` domain so missing-writer rules cannot mask the reserved-unit refusal.

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 242 | `242-launchd-writer-prefix-covers-execd` | launchd goal file with `org.tendcf.*` (`writer: cfengine`, no `tendcf-install` entry) | goal cross-file |
| 243 | `243-launchd-writer-exact-execd-cfengine` | launchd goal file with exact `org.tendcf.execd` (`writer: cfengine`) | goal cross-file |
| 244 | `244-launchd-writer-case-variant-execd` | launchd goal file with case-variant prefix `org.Tendcf.*` (`writer: cfengine`) | goal cross-file |
| 245 | `245-launchd-writer-case-variant-exact-execd` | launchd goal file with case-variant exact label `org.tendcf.EXECD` (`writer: tendcf-install`) | goal cross-file |
| 246 | `246-launchd-service-present-execd` | launchd goal file (`not-yet-migrated` `supervision`) with present service `org.tendcf.execd` | goal cross-file |
| 247 | `247-launchd-service-present-execd-case-variant` | launchd goal file (`not-yet-migrated` `supervision`) with present service `ORG.TENDCF.EXECD` | goal cross-file |
| 248 | `248-launchd-tombstone-execd` | launchd goal file (`not-yet-migrated` `apps`) with tombstone `org.tendcf.execd` | goal cross-file |
| 249 | `249-launchd-tombstone-execd-case-variant` | launchd goal file (`not-yet-migrated` `apps`) with tombstone `ORG.TENDCF.EXECD` | goal cross-file |
| 250 | `250-systemd-writer-prefix-covers-execd` | systemd goal file with `tendcf-*` (`writer: cfengine`, no `tendcf-install` entry) | goal cross-file |
| 251 | `251-systemd-writer-exact-execd-cfengine` | systemd goal file with exact `tendcf-execd.service` (`writer: cfengine`) | goal cross-file |
| 252 | `252-systemd-service-present-execd` | systemd goal file (`not-yet-migrated` `supervision`) with present service `tendcf-execd.service` | goal cross-file |
| 253 | `253-systemd-tombstone-execd` | systemd goal file (`not-yet-migrated` `apps`) with tombstone `tendcf-execd.service` | goal cross-file |
| 254 | `254-launchd-writers-prefix-covers-execd` | `launchd-writers.yml` with `prefix: org.tendcf.*` (`writer: cfengine`, replacing `tendcf-install`) | cross-file |
| 255 | `255-launchd-writers-exact-execd-cfengine` | `launchd-writers.yml` with exact `label: org.tendcf.execd` and `writer: cfengine` | cross-file |
| 256 | `256-launchd-writers-case-variant-execd` | `launchd-writers.yml` with case-variant `prefix: org.Tendcf.*` (`writer: cfengine`) | cross-file |
| 257 | `257-services-launchd-execd` | `services.yml` macOS service with `launchd.label: org.tendcf.execd` | cross-file |
| 258 | `258-services-systemd-execd` | `services.yml` Linux service with `systemd.unit: tendcf-execd.service` | cross-file |
| 259 | `259-systemd-service-present-execd-nosuffix` | systemd goal file (`not-yet-migrated` `supervision`) with suffixless present service `tendcf-execd` | goal cross-file |
| 260 | `260-systemd-tombstone-execd-nosuffix` | systemd goal file (`not-yet-migrated` `apps`) with suffixless tombstone `tendcf-execd` | goal cross-file |
| 261 | `261-systemd-service-present-execd-timer` | systemd goal file (`not-yet-migrated` `supervision`) with companion present service `tendcf-execd.timer` | goal cross-file |
| 262 | `262-runit-service-present-execd` | runit goal file (`not-yet-migrated` `supervision`) with present service `org.tendcf.execd` (cross-supervisor guard) | goal cross-file |

## Schema v9 launchd 3-domain cases (263-266)

Schema v9 (issue #103, `services.schema.json` `contract_version: 4`) widens `unit.launchd.domain` to `system` | `user-gui` | `user-background` and removes v8's `"user"` so stale v8 documents fail closed rather than silently demoting Aqua jobs to Background. Cross-field lint also rejects pairing `user-gui` or `user-background` with `run_as`/`runs_as: "root"` (root `cf-agent` skips `user-*` domains under Q1 and non-root `cf-agent` refuses `run_as: root`, so the entry can never converge).

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 263 | `263-launchd-stale-v8-user-domain` | launchd goal file with stale v8 `unit.launchd.domain: "user"` | schema (`enum`) |
| 264 | `264-services-stale-v8-user-domain` | `services.yml` service with stale v3 `launchd.domain: user` | schema (`enum`) |
| 265 | `265-launchd-user-gui-run-as-root` | launchd goal file with `unit.launchd.domain: "user-gui"` and `run_as: "root"` | goal cross-file |
| 266 | `266-services-launchd-user-bg-run-as-root` | `services.yml` service with `launchd.domain: user-background` and `runs_as: root` | cross-file |

## Trailing-newline pattern guards (267-274)

Issue #55 (operator ruling R8, no extra `schema_version` bump in the current window): Python's `jsonschema` evaluates JSON Schema `pattern` with Python `re`, where `$` matches before a trailing `\n` (unlike JSON Schema ECMA-262 `$`). Every `$`-anchored `pattern` across all 8 schemas now carries a sibling `"not": { "pattern": "\\n" }` guard, enforced mechanically by `check_schema_dollar_newline_guards()` in `tools/schema_lint.py`. Cases 267-274 pin the critical sites named in issue #55 and comment `7046830857` (each is JCS-canonical bytes with one trailing `\n` defect).

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 267 | `267-systemd-working-dir-trailing-newline` | systemd goal file with `working_dir: "/srv\n"` | schema (`not`) |
| 268 | `268-abs-path-trailing-newline` | launchd goal file with `working_dir: "/srv\n"` (`$defs/abs_path`) | schema (`abs_path` `not`) |
| 269 | `269-sha256-trailing-newline` | launchd goal file with `policy-tree` `sha256` ending in `\n` (`$defs/sha256`) | schema (`sha256` `not`) |
| 270 | `270-advisor-key-trailing-newline` | launchd goal file with an `advisor-key` property name ending in `\n` | schema (`propertyNames` `not`) |
| 271 | `271-goal-file-host-trailing-newline` | launchd goal file with top-level `host` ending in `\n` | schema (`not`) |
| 272 | `272-goal-diff-host-trailing-newline` | `goal-diff.json` with top-level `host` ending in `\n` | schema (`not`) |
| 273 | `273-systemd-command-trailing-newline` | systemd goal file with `command[1]` ending in `\n` (`"infinity\n"`) | schema (`not`) |
| 274 | `274-approval-baseline-sha256-trailing-newline` | `approval-application.json` with `baseline_sha256` ending in `\n` | schema (`not`) |

## Systemd `command[0]` prefix and uniform control/noncharacter guards (278-279)

Issue #54 R1 + operator rulings Q1 & Q2 (`Ref: ANTIGRAVITY-120`, 2026-11-25, extending R8 in-place at `schema_version: 9` / `services.schema.json` `contract_version: 4` with no extra bump): systemd's `config_parse_exec()` unquotes `firstword` before parsing `;` and executable prefixes (`@`, `-`, `:`, `+`, `!`, `|`), so systemd `command[0]` requires a leading `/` and non-trailing `/` (`prefixItems[0]`), and `[\u0000-\u001f\u007f\ufffe\uffff]` is banned uniformly across `abs_path`, service `command[]`, and `tools/projector.py`.

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 278 | `278-systemd-command0-exec-prefix` | systemd goal file with `command[0]: "+/usr/bin/id"` (systemd root-escalation prefix) | schema (`pattern`) |
| 279 | `279-launchd-command-nonchar` | launchd goal file with `U+FFFE` XML 1.0 noncharacter in `command[1]` | schema (`not`) |

## Site lockfile (`site-lock.schema.json`) cases (280-285)

Step 6a (`site.lock`, `docs/architecture/change-process.md` §2): canonical RFC 8785 JSON lockfile pinning `tendcf` (without a foreign `namespace`) and optional foreign inputs carrying unique non-`"tendcf"` `namespace` slugs, with matching git object hash lengths (`rev`/`tree`).

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 280 | `280-site-lock-missing-tendcf` | `site-lock.json` omitting required `inputs.tendcf` | schema (`required`) |
| 281 | `281-site-lock-tendcf-with-namespace` | `site-lock.json` declaring a `namespace` on `inputs.tendcf` | schema (`not`) |
| 282 | `282-site-lock-bad-rev` | `site-lock.json` with non-hex `rev` hash | schema (`pattern`) |
| 283 | `283-site-lock-unknown-field` | `site-lock.json` with extra `$comment` field on an input | schema (`additionalProperties`) |
| 284 | `284-site-lock-duplicate-namespace` | `site-lock.json` with two inputs declaring the same `namespace` | cross-file |
| 285 | `285-site-lock-mixed-hash-lengths` | `site-lock.json` input mixing 40-char `rev` and 64-char `tree` | cross-file |
| 286 | `286-site-lock-bad-url-authority` | `site-lock.json` input with invalid HTTPS authority (`https://:/repo`) | schema (`pattern`) |
| 287 | `287-site-lock-ref-dot-lock` | `site-lock.json` input with Git ref ending in `.lock` (`refs/heads/main.lock`) | cross-file |

## Site trust-root & import verdicts (`site-trust-root.schema.json`, `import-verdicts.schema.json`) cases (288-295)

Step 6c (`docs/architecture/change-process.md` §2 rule 6/7, §6 gate 1/2; `docs/architecture/plugin-layout.md` §4 decision D-b): canonical RFC 8785 JSON schemas for the site trust-root declaration (`site-trust-root.json`) and D-b executable recipe import verdicts (`import-verdicts.json`).

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 288 | `288-trust-root-empty-branches` | `site-trust-root.json` with empty `tendcf.branches` | schema (`minItems`) |
| 289 | `289-trust-root-refs-prefix-branch` | `site-trust-root.json` with `refs/heads/master` instead of short branch name | schema (`not`) |
| 290 | `290-trust-root-bad-without-ai` | `site-trust-root.json` with invalid `external_import.without_ai` enum | schema (`enum`) |
| 291 | `291-import-verdicts-guile-frontend` | `import-verdicts.json` declaring `frontend: "guile"` (refused per plugin-layout.md §4 item 4) | schema (`const`) |
| 292 | `292-import-verdicts-fail-no-findings` | `import-verdicts.json` with `static_scan.status: "fail"` and empty `findings` | schema (`if/then`) |
| 293 | `293-import-verdicts-unavailable-no-mode` | `import-verdicts.json` with `ai_review.status: "unavailable"` and `without_ai_mode: null` | schema (`if/then`) |
| 294 | `294-import-verdicts-key-tree-mismatch` | `import-verdicts.json` map key differing from `entry.tree` | cross-file |
| 295 | `295-import-verdicts-override-tree-mismatch` | `import-verdicts.json` `ceremony_override.bound_tree` differing from `entry.tree` | cross-file |

## Step 6d attestations & Gate 5 ceremony markers (`ceremony-marker.schema.json`, `branch-protection-attestation.schema.json`, `first-release-bootstrap.schema.json`, `ai-review-attestation.schema.json`) cases (296-305)

Step 6d (`docs/architecture/change-process.md` §6 gate 1/5, §10; `docs/architecture/plugin-layout.md` §4): canonical RFC 8785 JSON schemas for Ed25519-signed Gate 5 ceremony markers, signed Gate 1 branch-protection attestations, Job B' first-release bootstrap attestations, Job B' signed AI recipe review attestations, and `site-trust-root.json` key role separation.

| # | Case | Broken input | Caught by |
|---|------|--------------|-----------|
| 296 | `296-trust-root-key-role-overlap` | `site-trust-root.json` enrolling the same Ed25519 key in both `ceremony_keys` and `attestation_keys` | cross-file |
| 297 | `297-trust-root-bad-key-format` | `site-trust-root.json` with non-Ed25519 key string in `ceremony_keys` | schema (`pattern`) |
| 298 | `298-ceremony-marker-empty-admits` | `ceremony-marker.json` with empty `admits: {}` | schema (`minProperties`) |
| 299 | `299-ceremony-marker-wrong-kind` | `ceremony-marker.json` with mismatched `attestation_kind` | schema (`const`) |
| 300 | `300-ceremony-marker-expired-before-issued` | `ceremony-marker.json` with `expires_at <= issued_at` | cross-file |
| 301 | `301-branch-protection-bad-run-id` | `branch-protection-attestation.json` with whitespace in `run_id` | schema (`pattern`) |
| 302 | `302-branch-protection-empty-branches` | `branch-protection-attestation.json` with empty `branches: {}` | schema (`minProperties`) |
| 303 | `303-first-release-bootstrap-bad-rev` | `first-release-bootstrap.json` with non-hex `resolved_tendcf_rev` | schema (`pattern`) |
| 304 | `304-ai-review-attestation-unavailable-status` | `ai-review-attestation.json` with `ai_status: "unavailable"` | schema (`enum`) |
| 305 | `305-ai-review-attestation-guile-frontend` | `ai-review-attestation.json` declaring `frontend: "guile"` | schema (`const`) |

### Step 6e — Two-job release pipeline & TUF-subset metadata

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 306 | `306-job-a-manifest-missing-policy-tar` | `job-a-manifest.json` omitting `targets/policy-tree.tar` | cross-file |
| 307 | `307-job-a-manifest-traversal-target-path` | `job-a-manifest.json` with `../` traversal target path | schema (`propertyNames`) |
| 308 | `308-job-b-prime-approval-expired-before-issued` | `job-b-prime-approval.json` with `expires_at <= issued_at` | cross-file |
| 309 | `309-job-b-prime-approval-bad-kind` | `job-b-prime-approval.json` with wrong `attestation_kind` | schema (`const`) |
| 310 | `310-tuf-root-key-role-overlap` | `tuf-root.json` reusing an offline `root` key in `targets` | cross-file |
| 311 | `311-tuf-root-threshold-exceeds-keyids` | `tuf-root.json` with `targets.threshold > len(keyids)` | cross-file |
| 312 | `312-tuf-root-keyid-pubkey-mismatch` | `tuf-root.json` where `keyid != "ed25519:" + keyval.public` | cross-file |
| 313 | `313-tuf-root-duplicate-sig-keyid` | `tuf-root.json` repeating the same `keyid` in `signatures` | cross-file |
| 314 | `314-tuf-targets-version-mismatch` | `tuf-targets.json` with `custom.release_number != signed.version` | cross-file |
| 315 | `315-tuf-targets-break-glass-no-marker` | `tuf-targets.json` declaring `break_glass: true` with `ceremony_marker_id: null` | cross-file |
| 316 | `316-tuf-targets-backend-path-mismatch` | `tuf-targets.json` pairing `hardware-token` with `job-b-ci` | cross-file |
| 317 | `317-tuf-timestamp-duplicate-sig-keyid` | `tuf-timestamp.json` repeating the same `keyid` in `signatures` | cross-file |

## Every class has a fixture

`check_class_coverage()` asks the declarations' question from the other
end: a rule class with no case behind it is a layer whose rules could all
be deleted without a red lint. Three classes are exempt, named with their
reason in `CLASSES_WITHOUT_FIXTURES` — `pairing`, `schema meta`, and
`harness` are about the corpus's shape rather than a document's content,
and this harness's unit is a document overlay held in memory. An overlay
cannot unpair a schema, delete a fixture from disk, or break the harness
running it. Everything else must have a case, which is where 58-65 came
from.

## Byte-class fixtures (`../broken-bytes/`)

The five §13 byte-class negatives, plus one for bytes that are not JSON. These are not overlays: each is a whole
alternate `goal-file.json` checked as **raw bytes, before the parse**, and
`tools/schema_lint.py` runs only its byte layer over them.

That narrowness is the point, and it is measured rather than assumed. Run
44, 45, 46 and 48 through every *other* layer in the lint — schema,
cross-file, family — and they produce **zero findings between them**,
because each parses to exactly the document the happy path parses to: a
trailing newline survives `json.loads`, a duplicate key is silently
resolved last-wins, and `30.0` is a JSON Schema `integer`. Nothing
downstream of the parse can see any of the four.

47 is the exception, and worth stating precisely rather than rounding off.
JCS does not normalize, so an NFD path *is* idempotent under
re-serialization — but it is a different document, so downstream layers do
see it: as a `proposed_sha256` disagreement between the goal file and the
diff that names it, and nothing more. The byte layer is what turns "some
hash does not match" into "`…/working_dir` is not NFC-normalized", which is
why §2.1 puts NFC in the lint rather than leaving it to the canonicalizer.

| # | Case | Broken input | Caught by |
| --- | --- | --- | --- |
| 44 | `44-pretty-printed-twin.json` | the happy goal file, indented | JCS idempotence |
| 45 | `45-trailing-newline.json` | canonical bytes plus `\n` | JCS idempotence |
| 46 | `46-duplicate-keys.json.invalid` | `schema_version` stated twice | duplicate-key parse |
| 47 | `47-non-nfc-path.json` | `working_dir` `/Users/josé/srv` in NFD | NFC check |
| 48 | `48-float-spelling-of-integer.json` | `"timeout_seconds":30.0` | JCS idempotence |
| 58 | `58-not-json.json.invalid` | a trailing comma — not JSON at all | parse |

Case 58 sits out of sequence with its neighbours because the numbering is
one series across both directories, and it was written last. It is 46's
sibling: both arrive through the same `except ValueError`, since
`JSONDecodeError` is one, and they are not the same finding. Bytes that
are not JSON are a proposer or transport bug; bytes that are two documents
in a trench coat are the §2.1 hazard, and rounding the second into the
first would lose exactly the distinction that layer exists to draw.

Case 48 is §13's "`15.0` spelling of `15`" instantiated on the integer this
fixture actually carries. Cases 44 and 48 are the pair §2.1 describes as
the joint float rule's two halves: the schema catches a true fraction
(case 43, `30.5`), byte identity catches the float *spelling* of an
integer — neither alone is enough.

## Projection class (`examples/broken-projection/`)

These are not broken *inputs*. Each is a broken **output** — a
`host_specific.json` a faulty or hostile projector might emit — and the
layer that refuses them is `validate_projection()` in `tools/projector.py`,
invoked over raw bytes for the same reason the byte class is: a
pretty-printed projection, a trailing newline and a float spelling all
parse to the document the golden parses to, so nothing downstream of the
parse can see them.

The mapping these enforce is decided in
`docs/architecture/projector-reconciliation-2026-08-16.md`; the `N-n` ids
below are that document's negatives.

| # | Case | Broken output | Caught by |
| --- | --- | --- | --- |
| 66 | `66-sibling-variables-key.json` | a `variables` key beside `vars` (N-2) | projection |
| 67 | `67-expansion-sequence.json` | a `$(` sequence in a value (N-3) | projection |
| 68 | `68-resolved-secret-value.json` | a real secret where a key name belongs (N-4) | projection |
| 69 | `69-device-trust-container.json` | trust content reaching `vars` (N-5) | projection |
| 70 | `70-pretty-printed-projection.json` | the golden, indented (N-6) | projection |
| 71 | `71-trailing-newline-projection.json` | golden bytes plus `\n` (N-6) | projection |
| 72 | `72-float-in-projection.json` | a float in the output (N-7) | projection |
| 73 | `73-canonified-interlock-id.json` | an entry id rewritten (N-9) | projection |
| 74 | `74-duplicate-id-across-containers.json` | one id under both kinds (N-10) | projection |
| 75 | `75-goal-file-under-vars.json` | the whole goal file under `vars` (N-12) | projection |
| 76 | `76-env-not-an-object.json` | `env` as an array carrying a real secret (N-4) | projection |
| 77 | `77-nan-not-representable.json.invalid` | `NaN` — accepted by `json`, unrepresentable in JCS (N-6) | projection |
| 78 | `78-decomposed-string-in-projection.json` | a decomposed (NFD) string, which JCS passes through (N-6) | projection |
| 79 | `79-newline-in-interlock-id.json` | an interlock id ending in `\n` (N-9) | projection |
| 80 | `80-newline-in-service-id.json` | a service id ending in `\n` (N-9) | projection |
| 81 | `81-newline-in-env-value.json` | an `env` value ending in `\n` (N-4) | projection |
| 82 | `82-agent-pin-in-value.json` | the agent binary pin, digest in value position (N-5) | projection |
| 83 | `83-advisor-key-in-value.json` | the advisor key, digest in value position (N-5) | projection |
| 84 | `84-unknown-container-only.json` | an unknown `vars` container and nothing else wrong (N-5, N-12) | projection |
| 85 | `85-no-vars-key.json` | `{}` — no top-level `vars` at all (P-6.3) | projection |
| 86 | `86-empty-service-container.json` | a kind container present but empty (P-6.4) | projection |
| 87 | `87-not-json-at-all.json.invalid` | truncated bytes that do not parse | projection |
| 88 | `88-duplicate-top-level-key.json.invalid` | `vars` twice, which I-JSON resolves last-wins | projection |
| 89 | `89-top-level-is-an-array.json` | `[]` where an object belongs | projection |
| 90 | `90-vars-is-an-array.json` | `vars` is an array | projection |
| 91 | `91-container-is-an-array.json` | a kind container is an array | projection |
| 92 | `92-entry-body-is-an-array.json` | an entry body is an array | projection |
| 145 | `145-unit-package-under-vars.json` | a `unit-package` container under `vars` (schema v5: detector data, never projected; the existing closed-container rule, not a new one) | projection |
| 275 | `275-control-char-in-projection.json` | systemd `working_dir` carrying `\nExecStartPre=/bin/evil` (newline directive injection, issue #54) | projection |
| 276 | `276-interlock-command-leading-backtick.json` | interlock `pre_action.command[1]` starting with a backtick (`ArgSplitCommand` quote delimiter; `interlock_argv` enforcement, issue #54) | projection |
| 277 | `277-systemd-command-quote-breakout.json` | systemd `command[1]` carrying `"` (`ExecStart="{{{.}}}"` quote breakout, issue #54) | projection |
| 280 | `280-systemd-command0-exec-prefix.json` | systemd `command[0]` carrying `+/usr/bin/id` (`config_parse_exec()` unquotes `firstword` before parsing `+`/`!`/`|`, issue #54 R1) | projection |
| 281 | `281-systemd-working-dir-trailing-backslash.json` | systemd `working_dir` carrying trailing `\` (`WorkingDirectory=/srv\`, issue #54 R1) | projection |
| 282 | `282-systemd-run-as-specifier.json` | systemd `run_as` carrying `%u` (specifier / invalid Linux username, issue #54 R1) | projection |
| 283 | `283-systemd-restart-invalid.json` | systemd `unit.systemd.restart` carrying `always\` (outside `no`/`on-failure`/`always`, issue #54 R1) | projection |
| 284 | `284-systemd-wanted-by-multi-target.json` | systemd `unit.systemd.wanted_by` carrying `multi-user.target %n` (whitespace / specifier, issue #54 R1) | projection |
| 285 | `285-service-unit-invalid-shape.json` | service `unit` as an array `["systemd"]` (malformed unit container bypassing supervisor validation, issue #54 R1) | projection |
| 286 | `286-launchd-nonchar-in-command.json` | launchd `command[1]` carrying XML 1.0 noncharacter `U+FFFE` (uniform `CONTROL_CHAR_RE` ban, Q2 `Ref: ANTIGRAVITY-120`) | projection |

Three of the twelve negatives have no row, and deliberately — all three are
checked by `check_projector_properties()` instead, over bytes it synthesises.
N-1 (structure must not change when only `state` flips) and N-11 (two runs
agree) are properties over *two* projections, not shapes one document can
have. N-8 is the 5 MiB ceiling, which a fixture could only express by
checking in a 5 MiB file; the property builds one in memory instead.

Cases 84–92 are not attacks. Each exists because neutering one `flag()` call
site in `check_projection()` left the whole gate green — the rule had no
fixture that tripped it *alone*, so it could be deleted unnoticed. That is
F8 of the adversarial review, and the tool that measures it is
`tools/flag_coverage.py`. Case 84 is the important one: the closed-container
rule is what M7 credited with catching a tombstone split, and until 84 every
fixture that reached it also tripped the trust-key rule beside it, so the two
masked each other.

Case 75 earns its place even though it is the shape a losing opinion
proposed: it is what a future editor reaches for when the include table
feels arbitrary, and it satisfies every check §13 had before the projector
layer existed.

Case 78 is the one case in this table that a *canonicalizer* cannot see.
Cases 70, 71 and 72 are caught by the JCS byte compare, because
re-canonicalizing them produces different bytes. Case 78 already **is** its
own JCS canonical form: JCS takes NFC as an input precondition and passes
anything else through untouched, so the byte compare agrees and only the
explicit NFC check dissents. Before it existed, deleting that check left
the whole gate green while `project()` emitted `cafe\xcc\x81` for a
`working_dir` of `/srv/café` — the ninth mutation the adversarial review at
`docs/paper/reviews/2026-08-16_opus-5-high_projector-gate-review.md` was
asked to find (its F3). It is deliberately the golden with one value
changed, so the NFC finding is the only one it produces and no second
defect can mask it.
