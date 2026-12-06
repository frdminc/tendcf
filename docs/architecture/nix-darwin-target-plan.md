# nix-darwin target implementation plan

2026-12-05 · State 2 macOS client work

## Goal and scope

Use an owner's existing nix-darwin flake to reproduce selected macOS settings
on another Mac. tendcf identifies the target and pinned desired state, previews
the change, and reports drift. The owner runs native activation separately.
Native option and module evaluation stays with nix-darwin. The first target covers
`system.defaults.*`, `system.keyboard.*`, launchd agents, and Homebrew casks.
A flake can use other nix-darwin modules verbatim. Live drift coverage is
explicit per resource.

The initial read-only slices follow the existing D12 passthrough direction in
[Linux targets §5](linux-targets.md#5-nix-ruling-2026-10-29) and the
[State 2 macOS client milestone](architecture-DEFINITIVE-v3.md#13-build-order).
[B6](../review-2026-11-13/14-synthesis-and-rulings.md)
governs the separate plain-macOS State 1 VM. Standing
[D3](schema-v4-reconciliation-2026-10-31.md#1-rulings-djbclark-2026-10-31-r-s3-3-and-r-s3-4-2026-11-01)
limits tendcf on a Nix host to reporting and refusal, with `cf-execd` off.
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
| 4. Activation design, pending rulings | Keep owner-invoked `darwin-rebuild` as the native path. If a D3 exception is ruled, design and prove an interface that activates the exact approved closure without root reevaluation. | Demonstrate the trust boundary in a disposable VM before implementing privileged apply. Test wrong host, moved input, failed build, interrupted activation, repeat activation and explicit rollback. Issue a success receipt only after verifying the generation and managed state. |
| 5. Two-Mac adoption, pending approval | Prepare read-only inventories and per-host previews. Rehearse the public flake with host overlays and separately delivered, owner-provided Karabiner JSON on a disposable VM. | Verify cask presence, reload, both profiles, backup and recovery in rehearsal. A receiving Mac needs separate operator approval before installation, activation or enrollment. TCC and physical key behavior require human verification. |

Slice 3 consumes the preview contract from slice 2. Slice 4 remains gated on
the rulings below. Use a claimed workspace per writer, focused checks through
`bgrun` before opening each PR, and CI first for heavy work. A Darwin VM supplies host evidence that
Linux CI and fake probes cannot. Record the applicable cross-family review
tier per PR. Design rulings and root, trust-root, key or handshake code take
two independent frontier reviews. Track shared golden-state testing with
[issue 164](https://github.com/frdminc/tendcf/issues/164).

## Target checks

The existing Linux [passthrough probe](nixos-passthrough-plan.md) provides the
ownership precedent. Here nix-darwin owns the resources it declares. Use the
existing label-wide launchd writer contract and reject overlaps between
writers. Inventory by label from the rendered plist because Nix attribute
names and launchd labels can differ. Record scope and UID in observations.
Treat an unavailable GUI session as an observation gap. Preserve tendcf's
reserved labels and existing independently owned resources.

Native evaluation can run Nix code, and builds can populate the Nix store.
The bounded D-b recipe import path uses `restrict-eval` and a 4,096-entry
tree limit. The pinned `nixpkgs` tree alone exceeds that limit. Pure flake
evaluation and a lock pin do not establish approval-grade provenance.
Treat supplied evaluation values and closure paths as unattested claims.

## Rulings required before privileged apply or schema changes

1. **D3 scope.** Decide whether to retain report-and-refuse or authorize a
   narrow Darwin exception for an owner-approved exact-closure apply.
2. **Launchd ownership.** Decide whether label-wide claims suffice. A
   domain-qualified claims design would need a separate contract and schema
   decision. Observations can record domains under either ownership model.
3. **Native evaluation and consent.** Decide what trusted evaluator, input
   review and result attestation are needed before an evaluation can inform
   apply. Any new approval binding for tree, lock, host, architecture and
   closure needs a separate decision under
   [Q4 and Q6](schema-v4-reconciliation-2026-10-31.md#1-rulings-djbclark-2026-10-31-r-s3-3-and-r-s3-4-2026-11-01).
   The current Nix goal data is display-only and the host-flake PR is the
   interim consent channel.
4. **Workstation enrollment.** Keep the primary Mac inventory-only pending
   the separate [§14.1 decision](architecture-DEFINITIVE-v3.md#14-premium-token-residue)
   and live operator approval. B6's State 1 root work remains VM-only.

The [pinned `darwin-rebuild switch`](https://github.com/nix-darwin/nix-darwin/blob/3e25052b70811deed83a9ac706827c04d653c9d0/pkgs/nix-tools/darwin-rebuild.sh#L149)
requires root, evaluates and builds the flake again, updates the system
profile, and activates the resulting closure. A preflight followed by that
command cannot enforce an exact approved closure. If an exception is ruled,
evaluate and build immutable, reviewed inputs without root. Hold the
attested closure against garbage collection through activation. Design the
privileged step to recheck owner approval and activate that exact closure
without evaluating or building a flake. A store-closure activation with
explicit profile management is a candidate that still needs a design
review. Serialize activation and verify both the profile and observed state.
Test rollback and record any preferences, mappings, services or Homebrew
installs it leaves behind. Rehearse with Brew cleanup and upgrades disabled.
Verify any setting that a generation stops declaring. An omitted defaults
key can persist and `cleanup = "none"` retains installed casks. Verify
keyboard mapping after disabled-mode activation and reboot. Recheck launchd
registration even when plist bytes match. The observed user-agent case is
tracked in [nix-darwin issue 1926](https://github.com/nix-darwin/nix-darwin/issues/1926).
If an interrupted activation advances the profile, compare the profile,
active closure and observed state before declaring recovery.

## Drift checks

Keep desired revision, active generation and per-resource drift distinct.
Current generation equality does not prove live state equality.

| Family | Observation | Coverage limit |
| --- | --- | --- |
| `system.defaults.*` | Read managed keys without cross-domain fallback. Preserve types, including nested plist values, where the probe supports lossless comparison. | Unset, read error and unsupported comparison are separate outcomes. A persisted value alone cannot establish what a running app has cached. |
| `system.keyboard.*` | Check the pinned version's concrete outputs and, for configured native remaps, the effective mapping for the intended device or user context. | A VM can exercise evaluation and supported outputs. Report physical hardware verification separately. |
| launchd agents | Check the installed plist and query launchd for the resolved label in the intended domain. Distinguish system-wide LaunchAgents in `/Library/LaunchAgents` from per-user files in `~/Library/LaunchAgents`. | Registration, plist integrity and one-shot job execution are separate. System daemons are outside this slice. |
| `homebrew.casks` | Query installed cask tokens from the configured Brew prefix as the intended user, with auto-update disabled. | Only compare versions when the desired state pins an observable version. Keep absence distinct from an unreadable inventory. |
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
