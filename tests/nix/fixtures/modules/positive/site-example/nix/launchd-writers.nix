# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Twin Pair 1 (site-example): launchd unit-writers registry.
{
  launchd.writers = {
    domain = {
      description = "The launchd label namespace on macOS";
    };
    entries = [
      {
        prefix = "com.djbclark.*";
        writer = "cfengine";
        repo = "site-shared";
        note = "Site services. Rendered from services.yml via nix2cf.";
      }
      {
        prefix = "com.tendcf.example.*";
        writer = "cfengine";
        repo = "tendcf";
        note = "Engine-owned example services. Fixture only.";
      }
      {
        label = "org.tendcf.execd";
        writer = "tendcf-install";
        repo = "tendcf";
        note = "tendcf's own root cf-execd LaunchDaemon installed by deploy/darwin/tendcf-install.sh.";
      }
      {
        prefix = "dev.mise.*";
        writer = "mise";
        note = "Toolchain shims only; mise does not own services (D13).";
      }
      {
        prefix = "org.nixos.*";
        writer = "nix-darwin";
        note = "Substrate only, and only if map §14.1 resolves toward nix-darwin (Step 7).";
      }
      {
        prefix = "com.apple.*";
        writer = "apple";
        note = "Not ours. Declared so it is not reported as an extra entry.";
      }
    ];
  };
}
