# Disposable nix-darwin closure and Karabiner trials

2026-12-06. These trials ran in disposable macOS 27.2 arm64 Tart guests
using Nix 2.35.6, synthetic settings and no production credentials.

## Activate a built closure

The guest built two locked synthetic configurations as its login user and
retained both closures with Nix out-links. The fixture used one Dock
preference and disabled Homebrew. After moving the flake source aside,
`nix --offline store verify --recursive` verified both closures. In the guest,
the trial set the system profile and invoked each selected closure's pinned
[`darwin-rebuild activate`](https://github.com/nix-darwin/nix-darwin/blob/3e25052b70811deed83a9ac706827c04d653c9d0/pkgs/nix-tools/darwin-rebuild.sh#L212-L223).

| Step | System profile and active closure | Dock autohide |
| --- | --- | --- |
| Baseline | First closure | On |
| Replacement | Second closure | Off |
| Repeat | Second closure | Off |
| Explicit rollback | First closure | On |

A first harness attempt stopped after baseline activation because the guest
lacked `/usr/bin/realpath`. The corrected harness resolved the profile with a
physical directory lookup and passed all four steps in a fresh clone. The
trusted signer, attestation verification, device approval and interrupted
activation all need separate evidence and review before privileged apply.

## Rehearse the owner-provided file

The pinned [public example-arm configuration](https://github.com/djbclark/site-djbclark/tree/d5334e80d57bc7b1cd9f14015c45e289355f92ed/macos/nix-darwin)
installed Karabiner-Elements 16.3.0 by native switch. The login user installed
synthetic JSON as a regular mode-0600 file outside the flake and Nix store. The
CLI listed both profiles, selected Synthetic Rescue, and showed Synthetic
Default again after the original file was restored byte for byte. A second
guest repeated the file and cask checks. The resident console-user service
was unregistered and emitted zero reload events. The CLI uses its own
configuration monitor. Resident reload, TCC and physical key behavior need
separate verification in an approved environment.

Both rehearsals used synthetic data and left the operator's Macs at
inventory-only. All trial guests and temporary SSH credentials were removed.
