# nix-darwin target spike results

2026-12-05 · Disposable Apple Silicon Tart guest · macOS 27.2 (26B123) · Nix 2.35.6

The spike cloned the cached image
`ghcr.io/cirruslabs/macos-golden-gate-base@sha256:4859ea9483a1f6e377301f23a5243798044266a373fc36635e9dcd045e09292f`.
The State 1 VM harness pins a separate vanilla image.
The guest installed Nix from the upstream archive after SHA-256 verification.
The [synthetic flake and guest-generated lock](https://github.com/frdminc/tendcf/tree/1e87b18e54e23a834fa07aeeda76abe9c67a4698/examples/nix-darwin-spike)
pin nix-darwin 26.11 at `3e25052b70811deed83a9ac706827c04d653c9d0` and
nixpkgs at `8ffbc60b79e394393670d18a3c9a6b3d72aac6eb`. The lock digest
is `f59d8c849c55fd62b39f91c7300f0e20f7cd6140825c9fa19bb399cb57c2ca3e`.

| Check | Guest result |
| --- | --- |
| Evaluate and select | Native evaluation produced a boolean Dock preference, one keyboard mapping, the resolved agent label, and an evaluated cask record. The spike's host check refused the existing alternate key and rejected an absent key before native activation. |
| Build and first switch | `nix build` produced a system store path. The guest ran `darwin-rebuild switch --flake path:<fixture>#<target> --no-update-lock-file --no-write-lock-file`. `/run/current-system` pointed to the built closure. |
| Live observations | `defaults read-type` reported a boolean and the value was `1`. `hidutil` showed Caps Lock → left Control on the guest's keyboard devices. The generated plist at `~/Library/LaunchAgents/org.tendcf.spike.drift-probe.plist` carried that label. `launchctl print` found it in the guest user's active GUI domain. Homebrew installed Rectangle 2.0.4. |
| Drift and repair | Changing the Dock key to `0` left the closure unchanged. A repeat switch of the same locked fixture restored the key to `1`. |
| Second generation and rollback | A second generation for the same host changed the Dock key to `0` and removed the mapping from the desired state. `darwin-rebuild switch --rollback` switched from generation 2 to 1, restored the first closure and returned the Dock key to `1`. The launchd agent and cask were common to both generations. The rollback assertions covered the closure and Dock key. |
| Cleanup | The local governed run exited zero. The owned clone was stopped, deleted and absent from Tart inventory. |

The retained spike note gives the overall exit result. It leaves individual
command exit statuses, Homebrew bootstrap status and post-rollback keyboard
state unverified. The probe could bootstrap Brew if it was missing. The GUI
registration observation requires a logged-in GUI user. A headless clone
prepared with the State 1 SSH-only workflow may lack that domain.

For the [implementation plan](nix-darwin-target-plan.md), this establishes
separate evidence for the selected desired host, activated generation and
live values. The checked
[upstream switch implementation](https://github.com/nix-darwin/nix-darwin/blob/3e25052b70811deed83a9ac706827c04d653c9d0/pkgs/nix-tools/darwin-rebuild.sh)
updates the Nix profile before running activation. An interrupted or failed
activation can therefore leave the profile ahead of live state. The apply
design must keep those observations separate. The VM exercised native
switch. An approved-closure interface still needs a separate test.

## Follow-on evidence from unmerged branches

The [native evaluation check](https://github.com/frdminc/tendcf/actions/runs/47563174508)
fed four real nix-darwin option families and the evaluated closure into the
preview on `feat/nix-darwin-target-plan` at `75f8382`. The preview retains the
evaluation's unattested status. The workflow and fixture live on
`spike/nix-darwin-target`, which stays unmerged.

A [follow-up run](https://github.com/frdminc/tendcf/actions/runs/47672867142)
exercised the repaired preview at `b0671454`. Native Nix evaluation refused
the absent configuration key and produced the output path for the existing
host. The synthetic target, evaluation and preview are retained in the run's
`darwin-native-preview` artifact. The preview bound the same output path and
reported approval `none` and provenance `unattested-claim`. This Linux run
evaluated the closure path. The disposable Mac supplied the build and switch
evidence above.

The earlier observer run on a second disposable VM detected Dock and GUI
launchd registration drift with the active closure unchanged. The Homebrew
probe required a fix before it could verify cask absence or drift. The
repaired observer verified Dock, cask and GUI launchd registration drift
on a disposable VM. Reapply restored Dock and reinstalled Rectangle while
the observer still reported the unchanged LaunchAgent as unregistered. The
native activation gap is tracked [upstream](https://github.com/nix-darwin/nix-darwin/issues/1926).

The [observer branch](https://github.com/frdminc/tendcf/tree/ab09bf310d99ae980893afe64346791355e79159)
passed 74 focused tests. The corrected Homebrew probe confirmed the fixture
cask was absent in a fresh VM and successfully listed a nonempty cask
inventory in a read-only host check. No cask names from the host were
recorded. Keyboard verification covers the observed registry records and
does not identify a physical device. A full clean-after-repair run across
all families, activation failure handling, Karabiner reload, and
operator-approved enrollment remain acceptance work.
