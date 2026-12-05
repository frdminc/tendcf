# nix-darwin target implementation plan

2026-12-05 · State 2 macOS client work

## Goal and scope

Use an owner's existing nix-darwin flake to reproduce selected macOS settings
on another Mac. tendcf identifies the target and pinned desired state, presents
the change, hands activation to nix-darwin, and reports drift. Native option
and module evaluation stays with nix-darwin. The first target covers
`system.defaults.*`, `system.keyboard.*`, launchd agents, and Homebrew casks.
A flake can use other nix-darwin modules verbatim. Live drift coverage is
explicit per resource.

This implements the existing D12 passthrough direction in
[Linux targets §5](linux-targets.md#5-nix-ruling-2026-10-29) and the
[State 2 macOS client milestone](architecture-DEFINITIVE-v3.md#13-build-order).
[B6](../review-2026-11-13/14-synthesis-and-rulings.md)
governs the separate plain-macOS State 1 VM. The schema already accepts
`nix-darwin` as a launchd unit writer. That claim alone neither identifies a
passthrough target nor grants activation authority. The existing `nix2cf`
frontend under `plugins/frontends/nix/` continues to evaluate Site Model
recipes for the compiler. The old standalone repository is archived.

Public code and tests use synthetic settings and host identities. On
2026-12-05 the operator chose
[`site-djbclark`](https://github.com/djbclark/site-djbclark) as the home of the
shared flake. The local reference checkout is `~/ops/site-public-djbclark`.
The [public flake scaffold](https://github.com/djbclark/site-djbclark/tree/a08ad70427804ff89501c65187ccc3c8a351fc15/macos/nix-darwin)
exports a Karabiner module and synthetic configurations. Real host overlays
and the personal Karabiner export remain private inputs. Installation and
changes to the operator's live files require operator approval.

## Slices and exit criteria

The [disposable Mac spike](nix-darwin-target-spike.md) records the first native
evaluation, activation, drift and rollback evidence.

| Slice | Work | Evidence required |
| --- | --- | --- |
| 1. Disposable Mac spike | Use a dedicated clone of a pinned vanilla Tart base. Make a locked synthetic flake with two explicit Darwin host names, one typed preference, one native keyboard option, one no-op launchd agent and one benign cask. Exercise native evaluation, build, switch, repeated switch and rollback. Reuse the existing Darwin harness patterns for pinned SSH and cleanup. | Record the Darwin and Nix versions, input lock and image digest, actual command results, generated service labels and paths, observation coverage, and any required user session or missing hardware. Prove that selecting an absent or wrong host aborts before activation. Record the spike in a one-page note. Use a `spike/*` branch that never merges. Any spike workflow has read-only repository permissions and uses no secrets. |
| 2. Target and plan | Bind an explicit host ID and architecture to a committed flake source tree, lock digest and `darwinConfigurations` key. Use native evaluation to derive a bounded, deterministic summary of the requested families plus the resolved system closure. Preserve source Nix modules unchanged. Reuse tendcf plan, release and consent primitives wherever they cover this boundary. | Eval/build produces the same binding for the same inputs. Missing host, changed input, ambiguous or mismatched selection, unpinned inputs, wrong platform and observer/writer collisions are diagnosed. Report effective option values with their types and origin when available. Review any necessary schema or trust-boundary change before adopting it. |
| 3. Observe | Compare the expected state with native read-only probes in the relevant identity and launchd domain, preserving the expected state's provenance in the report. | Inject drift into a managed preference, a launchd agent and a managed cask in the VM. Check each family before drift, after it, and after native switch. Record which changes remain drifted and require a reviewed reconciliation path before claiming repair. Unit-test typed comparisons, missing and unreadable observations, unsupported keys, timeouts, and duplicate labels across domains. Show that the observer leaves the checked state alone. |
| 4. Activate | Connect the approved target to an explicit `darwin-rebuild switch` path. Verify the exact selected input and closure immediately before native activation. Record the previous and resulting generations and verify the resulting generation and managed state. | VM tests cover wrong host, moved input, failed native build and interrupted or failed switch with no successful receipt, repeat switch, and explicit rollback. Dry run and drift reporting never invoke switch. The launcher uses no ambient flake selection, uncontrolled lock updates, or unattended privileged apply. Root and release/consent wiring takes its applicable independent frontier review before merge. |
| 5. Two-Mac adoption | Compose the public site flake with small private host overlays. Start from inventories, preserve Karabiner ownership, and show an owner-readable dry run per Mac. | Source inventory is read-only. The receiving Mac verifies expected settings, cask presence, both Karabiner profiles and relevant EventViewer behavior. Test rollback with known recovery access. Tendcf reports configurable evidence that still requires a human check, such as GUI permissions or a physical key. Live installation and activation wait for operator approval. |

Slices 2 and 3 can proceed independently once the spike establishes the
evaluation output and probe contract. Slice 4 consumes that contract. Use a
claimed workspace per writer, focused checks through `bgrun` before opening
each PR, and CI first for heavy work. A Darwin VM supplies host evidence that
Linux CI and fake probes cannot. Record the applicable cross-family review
tier per PR. Design rulings and root, trust-root, key or handshake code take
two independent frontier reviews. Track shared golden-state testing with
[issue 164](https://github.com/frdminc/tendcf/issues/164).

## Target and apply checks

The existing Linux [passthrough probe](nixos-passthrough-plan.md) provides the
ownership precedent. Here nix-darwin owns the resources it declares. Keep
launchd claims domain-qualified and detect overlap before a second writer
renders or activates an owned service. Inventory by label from the rendered
plist because Nix attribute names and launchd labels can differ. Treat an
unavailable GUI session as an observation gap. Background and GUI services
for different UIDs are separate observations. Preserve tendcf's reserved
labels and existing independently owned resources.

Validate build and activation behavior against the **locked** upstream
version. A build is activation-free but can evaluate code and populate the
Nix store. Keep native evaluation within the existing recipe/release
provenance boundary. In particular, arbitrary third-party flakes need the
existing import and review path, with separately staged inputs as required.
Bind approval to source, lock, selected host and resolved closure. Prevent a
re-evaluation or source replacement from switching to bytes other than those
approved. Serialize activation per host and verify the closure reached
afterwards. Establish how the pinned upstream tool supports this before
defining a privileged interface. Test rollback on the clone and record any
Homebrew installs, callbacks or preferences that generation rollback leaves
behind. Begin with Brew cleanup and upgrades disabled.

## Drift checks

Keep desired revision, active generation and per-resource drift distinct.
Current generation equality does not prove live state equality.

| Family | Observation | Coverage limit |
| --- | --- | --- |
| `system.defaults.*` | Compare only managed keys at the declared system, user or host scope with typed preference reads. | Unset, read error and unsupported mapping are separate outcomes. A persisted value alone cannot establish what a running app has cached. |
| `system.keyboard.*` | Check the pinned version's concrete outputs and, for configured native remaps, the effective mapping for the intended device or user context. | A VM can exercise evaluation and supported outputs. Report physical hardware verification separately. |
| launchd agents | Read the installed plist and query launchd for the resolved label in the intended UID/domain. | Registration and plist content are separate from whether a one-shot job is running. |
| `homebrew.casks` | Query installed cask tokens from the configured Brew prefix with auto-update disabled. | Only compare versions when the desired state pins an observable version. Unmanaged casks are outside the managed set. |
| Karabiner config | Compare the intended file content with the user's resolved config file using digests. | TCC, driver approval and per-device behavior require separate checks. |

Report each managed item as matching, drifted, or unverified with a reason.
Differentiate missing resources from probe failure. Produce deterministic
structured output and a short human summary. Include expected and observed
digests where values contain owner data. Keep a failed probe from turning into
a clean result or triggering repair.

## Operator Mac and Karabiner

The operator reports that their Mac has no native modifier remap and no
Nix or `darwin-rebuild`. All key remapping lives in Karabiner. Leave the
existing `~/.config/karabiner/karabiner.json` alone. On an opted-in receiving
Mac, use the native `karabiner-elements` Homebrew cask and install the
owner-provided JSON from the private flake. Leave native key-remap settings
unset or disabled on these hosts and verify that the native mapping is
empty. Preserve the main and rescue profiles and complex rules. Check
device selectors against each receiving Mac before enabling hardware-
specific rules.

Spike the Home Manager file approach and an owner-writable activation copy.
Karabiner watches the containing folder and may write its config from its UI,
so confirm reload behavior on a changed generation and choose one file
writer deliberately. Keep app-editable JSON in a user-owned real directory.
Test backup and restore on the receiving VM before choosing live migration.
Use synthetic JSON in fixtures and logs. Keep private source data outside
build artifacts or world-readable Nix store paths when it contains sensitive
values.

## References checked before drafting

- [nix-darwin option reference](https://nix-darwin.github.io/nix-darwin/manual/)
  and [upstream activation entry point](https://github.com/nix-darwin/nix-darwin/blob/master/pkgs/nix-tools/darwin-rebuild.sh).
- [Karabiner file placement and symlink behavior](https://karabiner-elements.pqrs.org/docs/manual/misc/configuration-file-path/)
  and [Homebrew cask](https://formulae.brew.sh/cask/karabiner-elements).
- [Existing macOS VM harness](../../deploy/darwin/state1-vm/README.md)
  and [plain-macOS VM evidence](https://github.com/frdminc/tendcf/pull/163).
