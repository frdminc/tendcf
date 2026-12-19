# nix-darwin target implementation plan

2026-12-05 · State 2 macOS client work · rulings updated 2026-12-06, 2026-12-19

## Goal and scope

Use an owner's existing nix-darwin flake to reproduce selected macOS settings
on another Mac. tendcf identifies the target and pinned desired state, previews
the change, and reports drift. The owner runs native activation separately
while the conditional exact-closure apply path is designed and verified.
Native option and module evaluation stays with nix-darwin. The first target covers
`system.defaults.*`, `system.keyboard.*`, launchd agents, and Homebrew casks.
A flake can use other nix-darwin modules verbatim, and activation runs
root-equivalent code from modules supplied by any flake input. Live drift
coverage is explicit per resource.

The initial read-only slices follow the existing D12 passthrough direction in
[Linux targets §5](linux-targets.md#5-nix-ruling-2026-10-29) and the
[State 2 macOS client milestone](architecture-DEFINITIVE-v3.md#13-build-order).
[B6](../review-2026-11-13/14-synthesis-and-rulings.md)
governs the separate plain-macOS State 1 VM. Standing
[D3](schema-v4-reconciliation-2026-10-31.md#1-rulings-djbclark-2026-10-31-r-s3-3-and-r-s3-4-2026-11-01)
limits tendcf on a Nix host to reporting and refusal, with `cf-execd` off.
The [December 6 ruling](#operator-rulings) authorizes a
conditional Darwin-only exception for the future apply path.
The schema already accepts `nix-darwin` as a launchd unit writer. The existing `nix2cf`
frontend under `plugins/frontends/nix/` continues to evaluate Site Model
recipes for the compiler. The old standalone repository is archived.

Public code and tests use synthetic settings and host identities. On
2026-12-05 the operator chose
[`site-djbclark`](https://github.com/djbclark/site-djbclark) as the home of the
shared flake.
The [public flake scaffold](https://github.com/djbclark/site-djbclark/tree/a08ad70427804ff89501c65187ccc3c8a351fc15/macos/nix-darwin)
exports a Karabiner cask module and synthetic configurations. Keep any private
host data out of the public flake. The owner supplies the personal Karabiner
JSON separately, outside every flake input and the Nix store. Installation
and changes to the operator's live files require operator approval.

## Slices and exit criteria

The [disposable Mac spike](nix-darwin-target-spike.md) records the first native
evaluation, activation, drift and rollback evidence.

| Slice | Work | Evidence required |
| --- | --- | --- |
| 1. Disposable Mac spike | Use a dedicated Tart clone and a locked synthetic flake with two explicit Darwin host names, one typed preference, one native keyboard option, one no-op launchd agent and one benign cask. Exercise native evaluation, build, operator-invoked native switch, repeat switch and rollback. | Record Darwin and Nix versions, image provenance, lock, command results, generated service labels and paths, session requirements and observation gaps. Use a `spike/*` branch that never merges and a read-only, secret-free workflow. The note records coverage and remaining evidence. |
| 2. Target and plan | Verify the supplied flake tree pin and lock digest. Bind the requested host ID, architecture and `darwinConfigurations` key to an offline preview of the supplied native evaluation record, including its claimed closure. Preserve the flake modules verbatim. | Verify deterministic binding, refusals for changed input, selector mismatch, unsupported or unpinned inputs and writer collisions. Include real native evaluation and absent-key evidence from a disposable environment. Keep the evaluation and closure labelled as unattested. |
| 3. Observe | Compare the expected state with native read-only probes in the relevant identity and launchd domain, preserving the expected state's provenance in the report. | Inject drift into a managed preference, a launchd agent and a managed cask in the VM. Check each family before drift, after it, and after native switch. Record which changes remain drifted and require a reviewed reconciliation path before claiming repair. Unit-test typed comparisons, missing and unreadable observations, unsupported keys, timeouts, and duplicate labels across domains. Show that the observer leaves the checked state alone. |
| 4. Attestation and exact-closure apply design | Design a trusted isolated builder attestation and a Darwin-only interface that activates the exact owner-approved Nix store closure without root reevaluation, subject to the Homebrew boundary below. Keep `cf-execd` off. | Require two independent frontier reviews of the trust design, the separate rule 3 code reviews, disposable-VM verification of the trust and apply path, and explicit operator confirmation of Darwin exact-closure D1 (2026-12-06) completion. All standing enforcement gates below also apply. Test wrong host, moved input, failed build, interrupted activation, repeat activation and explicit rollback. Issue a success receipt only after verifying the generation and managed state. |
| 5. Two-Mac rehearsal and inventory | Both operator Macs stay inventory-only. Rehearse delivery of the public flake, host overlays and separately provided Karabiner JSON on a disposable VM or an approved spare. | Verify cask presence, reload, both profiles, backup and recovery in rehearsal. Real enrollment requires separate, explicit operator approval. TCC and physical key behavior require human verification. |

Slice 3 consumes the preview contract from slice 2. Slice 4 begins with trust
design. Privileged apply requires the Darwin exact-closure D1 (2026-12-06)
checks, explicit operator confirmation and the standing enforcement gates below.
Use a claimed workspace per writer, focused checks through `bgrun` before
opening each PR, and CI first for heavy work. A Darwin VM supplies host
evidence beyond Linux CI and fake probes. Record the cross-family review tier
per PR. Design rulings and root, trust-root, key or handshake code take two
independent frontier reviews. Track shared golden-state testing with
[issue 164](https://github.com/frdminc/tendcf/issues/164), and coordinate
Slice 4/5 scheduling (`Phase 3`, serialized schema bump under schema
monotonicity `D1` `#156` — defaulting to `v13+` after Android Stage 6 `v12`
under locked Branch A1, shifting to `v14+` if one earlier standalone Branch A2
or rotation-only recovery bump takes `v12`, or `v15+` if both do, per
[`map §12` `2026-12-11` erratum item 4](architecture-DEFINITIVE-v3.md#12-platforms))
plus serial two-VM-clone negative-control side-effect rehearsal under
[`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md)
and [`iac-papers-research-report-2026-12-10.md`](iac-papers-research-report-2026-12-10.md).

## Target checks

The existing Linux [passthrough probe](nixos-passthrough-plan.md) provides the
ownership precedent. For Slices 1–3 observation and passthrough, nix-darwin
owns the resources it declares (see [Operator rulings (2026-12-19)](#operator-rulings-2026-12-19)
for the Mode 1 Stage 10 split that assigns user LaunchAgents to `tendcf`). Use
the existing label-wide launchd writer contract and reject overlaps between
writers. Inventory by label from the rendered plist because Nix attribute
names and launchd labels can differ. Record the launchd domain, UID and
plist path in observations.
Treat an unavailable GUI session as an observation gap. Preserve tendcf's
reserved labels and existing independently owned resources.

Native evaluation can run Nix code, and builds can populate the Nix store.
The bounded D-b recipe import path uses `restrict-eval` and a 4,096-entry
tree limit. The spike’s pinned `nixpkgs` tree (`8ffbc60b`) alone exceeds that
limit. Its `pkgs/development/python-modules` directory has 10,152 direct entries
against `MAX_CACHED_TREE_ENTRIES = 4096` in
[`compiler/tendcf/input_cache.py`](../../compiler/tendcf/input_cache.py). Pure flake
evaluation and a lock pin do not establish approval-grade provenance.
Treat supplied evaluation values and closure paths as unattested claims.

## Operator rulings

These four rulings summarize the 2026-12-06 operator chooser relay. The
option letters (D1/B, D2/A, D3/A, D4/A) refer to a chooser outside this repo.
The summaries paraphrase the relayed choices. Every elaboration is lead
wording that only tightens. Loosening a rule requires a new operator ruling.

1. **D1, privileged apply. Relayed operator choice.** Authorize a narrow
   Darwin-only exception to standing D3 for exact-closure activation after a
   trust design, disposable-VM verification and two independent frontier
   reviews. Keep `cf-execd` off.
   **Lead wording (only tightens).** The two independent frontier reviews cover
   the trust design at the design-ruling tier. The signer, verifier,
   approval-binding and apply-path code each take their own [`AGENTS.md` rule 3](../../AGENTS.md)
   review tier, with two independent frontier reviews for root, trust-root,
   key and handshake code. Explicit operator confirmation records that the
   three D1 conditions are met. Reporting and refusal remain the working
   scope pending confirmation and satisfaction of the standing gates. The
   three conditions are necessary, not sufficient. Any enforcing host still
   follows rule 3, [D45(3)](architecture-DEFINITIVE-v3.md#15-decision-register-current)
   (`tendcf-validate` before any further host is enforced), Q4/Q6 (a schema bump
   for any lock binding and a separate device approval record contract), and
   D4 real-enrollment approval.
2. **D2, launchd ownership. Relayed operator choice.** Keep label-wide
   ownership and reject overlapping claims across writers, including across
   launchd domains.
   **Lead wording (only tightens).** Record the launchd domain, UID and plist
   path in observations. Reconsider a domain-qualified schema only when a
   real case requires two writers to use the same label and their runtime
   domains and plist paths are verified to be isolated.
3. **D3, native flake attestation. Relayed operator choice.** Commission a
   trusted isolated builder attestation tied to the apply path.
   **Lead wording (only tightens).** Bind the reviewed flake tree and lock,
   selected host and architecture, evaluated result and resolved closure.
   Review signer, verifier and approval binding separately at their rule 3
   tiers. Disclose root-equivalent module activation and explicitly exclude
   Homebrew activation, pin and verify it, or surface it as unattested
   (tightened 2026-12-19: see
   [Operator rulings (2026-12-19)](#operator-rulings-2026-12-19) item 3, which
   makes **Unattested external installs** disclosure mandatory even for pinned
   casks).
   Existing [Q4 and Q6](schema-v4-reconciliation-2026-10-31.md#1-rulings-djbclark-2026-10-31-r-s3-3-and-r-s3-4-2026-11-01)
   keep current Nix goal data display-only and host-flake PR consent
   separate from a device approval record. Any change to that contract
   takes its own schema bump and design-ruling review.
4. **D4, workstation enrollment. Relayed operator choice.** Keep both
   operator Macs inventory-only. Rehearse delivery and recovery on a
   disposable VM or an approved spare. Real enrollment requires separate,
   explicit operator approval under
   [§14.1](architecture-DEFINITIVE-v3.md#14-premium-token-residue).
   Keep private Karabiner JSON outside every flake input and the Nix store.
   **Lead wording (only tightens).** Inventory-only means read-only and
   unprivileged, with no installs, live-file edits or owner data recorded.
   An approved spare is a non-production Mac explicitly approved by the
   operator for rehearsal. B6's State 1 root work remains VM-only.

The [pinned `darwin-rebuild switch`](https://github.com/nix-darwin/nix-darwin/blob/3e25052b70811deed83a9ac706827c04d653c9d0/pkgs/nix-tools/darwin-rebuild.sh#L149)
requires root, evaluates and builds the flake again, updates the system
profile, and activates the resulting closure. A preflight followed by that
command cannot enforce an exact approved closure. Under the conditional
2026-12-06 Darwin exact-closure D1 exception, design evaluation and build of
immutable, reviewed inputs without root. Hold the attested closure against
garbage collection through activation.
Design the privileged step to recheck owner approval and activate that exact closure
without evaluating or building a flake. A store-closure activation with
explicit profile management is a candidate that still needs a design
review. Serialize activation and verify both the profile and observed state.
The attested Nix closure holds the `Brewfile`. Homebrew casks, taps and any
Brew bootstrap run outside that closure; by default, cask and tap payloads are
fetched from the network at activation and unpinned by `flake.lock` (see
[Operator rulings (2026-12-19)](#operator-rulings-2026-12-19) item 3 for
Stage 10 immutable-tap and authoring-time lock targets).
Test rollback and record any preferences, mappings, services or Homebrew
installs it leaves behind. Rehearse with Brew cleanup and upgrades disabled.
Verify any setting that a generation stops declaring. An omitted defaults
key can persist and `cleanup = "none"` retains installed casks. Verify
keyboard mapping after disabled-mode activation and reboot. Recheck launchd
registration even when plist bytes match. The observed user-agent case is
tracked in [nix-darwin issue 1926](https://github.com/nix-darwin/nix-darwin/issues/1926).
If an interrupted activation advances the profile, compare the profile,
active closure and observed state before declaring recovery.

### Operator rulings (2026-12-19)

Recorded from the 2026-12-18/19 operator `/steps` walk prompted by the
operator's follow-up on [`frdminc/tendcf#4`](https://github.com/frdminc/tendcf/issues/4)
and backed by independent cross-family architecture consults (Claude Opus and
Codex Astra). Operator choices: (0/3) optional first-class `nix-darwin`; (1/3)
`"Lock planning invariants now & defer Stage 10 details"`; (2/3)
`"Authoring-time float + receipt ledger (default pinned, per-cask override)"`;
(3/3) `"Option A + opportunistic zero-bump prep lane"`. These lock planning
invariants now while deferring Stage 10 wire schema, any amendment to standing
`D3`, and preset migration details to the Stage 10 design review.

*Disambiguation of overloaded IDs across this corpus:*
- **`D1`:** (a) **Schema monotonicity `D1`** (`2026-12-01`, [`frdminc/tendcf#156`](https://github.com/frdminc/tendcf/issues/156)) governs strictly increasing family schema versions (defaulting to `v11` -> Android Stage 6 `v12` -> Darwin Slice 4 `v13+` under locked Branch A1, shifting monotonically per [`map §12` `2026-12-11` erratum item 4](architecture-DEFINITIVE-v3.md#12-platforms) if an earlier standalone bump lands); (b) **Darwin exact-closure `D1`** (`2026-12-06`, item 1 above) is the conditional Darwin-only exception to standing `D3` for exact-closure activation; (c) **Schema-v4 Nix-diff consent `D1`** (`2026-10-31`, [`schema-v4-reconciliation-2026-10-31.md`](schema-v4-reconciliation-2026-10-31.md#1-rulings-djbclark-2026-10-31-r-s3-3-and-r-s3-4-2026-11-01)) governs flake-lock and Nix diff consent authority.
- **`D3`:** (a) **Standing schema-v4 `D3`** (`2026-10-31`, [`schema-v4-reconciliation-2026-10-31.md`](schema-v4-reconciliation-2026-10-31.md#1-rulings-djbclark-2026-10-31-r-s3-3-and-r-s3-4-2026-11-01)) limits `tendcf` on any Nix host to reporting and refusal with `cf-execd` off; (b) **2026-12-06 chooser `D3`** (item 3 above) commissions trusted isolated builder attestation for native flakes.

1. **Optional first-class `nix-darwin` (never required).** `nix-darwin` is an
   optional host-level choice on macOS (useful for typed `system.defaults.*` /
   System Settings and declarative Brewfile intent). Plain Macs retain zero Nix
   runtime and continue using native `tendcf` launchd management (`B6`,
   [`map §12`](architecture-DEFINITIVE-v3.md#12-platforms)).
2. **Ownership split invariant & Stage 10 deferral (`Mode 1` first; `Mode 2`
   rejected as co-writer; `Mode 3` boundary preserved).**
   - Enforce a strict **single writer per resource family** across
     `system.defaults.*` / `system.keyboard.*`, Homebrew casks, launchd labels,
     and user-scope files, links, and capsules; validate non-overlap at compile
     time and again on device.
   - **Mode 1 is the initial planning target** for opt-in `nix-darwin` hosts:
     `nix-darwin` owns typed `system.defaults.*` / `system.keyboard.*` and
     Homebrew Brewfile intent (plus individually opted-in system daemons, which
     are root and stay VM-only under `B6` until real `D4` enrollment), while
     `tendcf` owns user LaunchAgents, capsules, dotfiles, and owner-supplied
     user-scope Karabiner JSON once enrolled (reserving `tendcf`'s scheduler
     and validator labels; any non-overlapping `nix-darwin` launchd agent scope
     is reviewed at Stage 10). Name one Brew executor per host; reject any
     second Brew reconciler.
   - **Mode 2 (`nix-darwin` + Home Manager co-writing user scope) is rejected
     for enforcement:** running root `darwin-rebuild` / Home Manager activation
     as a user-scope co-writer cannot preserve per-user consent diffs, `E9`
     privilege/persistence boundaries, `SafeguardPolicy`, or `N2`/`N6` briefing
     binding and display completeness. Hosts that already manage home via Nix
     stay on standing `D3` / `D12` passthrough-only (reporting and refusal,
     `cf-execd` off).
   - **Mode 3 (narrow `nix-darwin` defaults-only with `tendcf`-owned Homebrew)
     is deferred** while preserving its boundary (no conflicting Brew writer
     assumptions in Stage 10). Plain-Mac (zero-Nix) Homebrew cask management is
     likewise deferred with Mode 3.
   - **Deferred to the Stage 10 design review:** exact wire schema
     representation (Darwin Slice 4 family version), any dual-frontier-reviewed
     amendment to standing
     [`D3`](schema-v4-reconciliation-2026-10-31.md#1-rulings-djbclark-2026-10-31-r-s3-3-and-r-s3-4-2026-11-01)
     (required before `tendcf` writes non-Nix domains alongside `nix-darwin`, as
     the 2026-12-06 Darwin exact-closure `D1` exception covers exact-closure
     activation only), `brew.env` and Mode 1 receipt-ledger writer assignment,
     and owner-approved preset migration protocols. Until Stage 10 signs off on
     those designs, live operator Macs remain inventory-only (`D4`) and all
     mixed-writer Nix hosts remain observational/passthrough-only under
     standing `D3`.
3. **Homebrew casks — unattested external disclosure + authoring-time float +
   post-Stage-7 receipt ledger (default pinned, per-cask override).**
   - Keep Homebrew casks explicitly separated and surfaced under **Unattested
     external installs** in consent briefings (mandatory even for pinned casks,
     as attesting the `Brewfile` leaves network-fetched cask payloads outside
     the attested Nix closure).
   - On **Stage 10 enrolled hosts and rehearsal VMs only** (never live
     inventory-only or plain Macs; read-only probes pass
     `HOMEBREW_NO_AUTO_UPDATE=1` without writing host files), enforce
     `HOMEBREW_NO_AUTO_UPDATE=1` and `HOMEBREW_NO_INSTALL_UPGRADE=1` outside
     approved runs (via `brew.env` — exact writer assignment deferred to Stage
     10 — alongside immutable pinned taps and blanket upgrades, cleanup, and
     zap disabled) to block automatic tap/index refresh and implicit upgrades
     during `brew install`. Named installs and upgrades still require
     approved-run checks through the sole executor; any out-of-band manual or
     GUI `brew upgrade <cask>` remains unapproved drift surfaced by
     observation.
   - Support a global policy with per-cask override between **`pinned`**
     (default for new entries: retrievable reviewed definition and artifact,
     digest, and observable exact version; refuse unavailable pins or silent
     substitution) and **`floating`** (newest compatible version from an
     approved tap/channel).
   - **Authoring-time float only (never device-side Git, lock, or signed-release
     mutation):** a scheduled authoring-side CI job resolves floating casks into
     a signed lock-refresh PR flowing through normal baseline comparison,
     non-weakening checks, Job A -> Job B signing, and device consent
     (preserving proposer / release-signer / approval-signer separation;
     delegated AI decisions remain bounded by Design A `SafeguardPolicy`, and
     introducing a new privileged path requires direct owner approval).
   - **Post-Stage-7 device-observed receipt ledger:** once Stage 7 event-joined
     logging is live, the Stage 10-designated receipt writer durably records
     install intent and append-only outcomes for the sole Brew executor
     (joining host pseudonym, release and approval IDs, sequence, tap revision,
     token, mode, old/resolved/observed versions, artifact digest, and
     outcome), and a private authoring-side reconciler validates authenticated
     receipts to open versioned lock-refresh PRs for observed or self-updated
     versions without turning observations into automatic desired-state
     authorization. `doctor` remains strictly read-only.
4. **Sequencing (`Option A + opportunistic zero-bump prep lane`).**
   - Keep Phase 1 `U2` on plain `v11` user scope and keep `nix-darwin`
     activation in **Stage 10** after **Android Stage 6** under monotonic
     Schema `D1` (`frdminc/tendcf#156`; defaulting to Android `v12` -> Darwin
     Slice 4 `v13+` under locked Branch A1, shifting monotonically to
     `v13+`/`v14+` if one earlier standalone Branch A2 or rotation-only
     recovery bump lands first, or `v14+`/`v15+` if both do, per
     [`map §12` `2026-12-11` erratum item 4](architecture-DEFINITIVE-v3.md#12-platforms);
     priority stays tied to Android Stage 6 regardless of version number).
   - Permit an **opportunistic zero-bump prep lane** (finishing Slice 3,
     offline previews, read-only probes, collision fixtures, and trust/cask
     design docs) strictly when review pools are idle, never preempting `U2` or
     Android Stage 6 and never advancing a Darwin schema bump ahead of Android.

## Drift checks

Keep desired revision, active generation and per-resource drift distinct.
Current generation equality does not prove live state equality.

| Family | Observation | Coverage limit |
| --- | --- | --- |
| `system.defaults.*` | Read managed keys without cross-domain fallback. Preserve types, including nested plist values, where the probe supports lossless comparison. | Unset, read error and unsupported comparison are separate outcomes. A persisted value alone cannot establish what a running app has cached. |
| `system.keyboard.*` | Check the pinned version's concrete outputs and, for configured native remaps, the effective mapping for the intended device or user context. | A VM can exercise evaluation and supported outputs. Report physical hardware verification separately. |
| launchd agents | Check the installed plist and query launchd for the resolved label in the intended domain. Distinguish system-wide LaunchAgents in `/Library/LaunchAgents` from per-user files in `~/Library/LaunchAgents`. | Registration, plist integrity and one-shot job execution are separate. System daemons are outside this slice. |
| `homebrew.casks` | Query installed cask tokens from the configured Brew prefix as the intended user, with `HOMEBREW_NO_AUTO_UPDATE=1` (read-only; never mutates Git, locks, or receipts; durable receipt recording belongs strictly to the executor). | Current Slice 3 (`compiler/tendcf/darwin_drift.py`) checks token presence only. Once Stage 10 carries per-cask mode and resolved versions, compare both `pinned` and `floating` entries against the resolution bound to the **approved release being checked**, returning `unverified` when version evidence is unavailable; surface newer authoring lock-refresh proposals and post-Stage-7 authenticated receipts separately as evidence (never as the desired-state baseline). Keep absence distinct from an unreadable inventory. |
| Karabiner config | Compare managed profiles and rules from the owner-supplied file. Treat switching between supported profiles as runtime state. | Keep comparison local and report unreadable data separately. TCC, driver approval and device behavior need separate checks. |

Report each managed item as matching, drifted, or unverified with a reason.
Differentiate missing resources from probe failure. Produce deterministic
structured output and a short human summary. Include expected and observed
digests where values contain owner data. Keep a failed probe from turning into
a clean result or triggering repair.

## Operator Mac and Karabiner

The operator reports that their Mac has no native modifier remap and no
Nix or `darwin-rebuild`. All key remapping lives in Karabiner. Leave the
existing `~/.config/karabiner/karabiner.json` alone. On an approved receiving
Mac, use the native `karabiner-elements` Homebrew cask and have the owner
install the JSON from a protected file outside the Nix store. Leave native
key remapping disabled on these hosts and verify that the mapping is empty.
Preserve the main and rescue profiles and complex rules. Check
device selectors against each receiving Mac before enabling hardware-
specific rules.

Use an owner-readable and owner-writable copy in the user's real Karabiner
configuration directory. Rehearse mode `0600`, reload, backup and restore
with synthetic JSON on a VM. Karabiner watches the containing directory and
can write runtime state from its UI, including the selected profile. An
intentional switch to the rescue profile should leave managed rules matching.
Keep private bytes out of public and private flake sources, Nix derivations,
logs, build artifacts and the store. A private repository does not make its
Nix store copies private.

## References checked before drafting

- [nix-darwin option reference](https://nix-darwin.github.io/nix-darwin/manual/)
  and [pinned upstream activation entry point](https://github.com/nix-darwin/nix-darwin/blob/3e25052b70811deed83a9ac706827c04d653c9d0/pkgs/nix-tools/darwin-rebuild.sh).
- [Karabiner file placement and symlink behavior](https://karabiner-elements.pqrs.org/docs/manual/misc/configuration-file-path/)
  and [Homebrew cask](https://formulae.brew.sh/cask/karabiner-elements).
- [Existing macOS VM harness](../../deploy/darwin/state1-vm/README.md)
  and [plain-macOS VM evidence](https://github.com/frdminc/tendcf/pull/163).
