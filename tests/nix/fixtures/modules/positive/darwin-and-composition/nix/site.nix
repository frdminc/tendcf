# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Twin Pair 2 (darwin-and-composition): site entry composing base role,
# nix-darwin LaunchDaemon + user LaunchAgent, and host overlay modules.
{
  imports = [
    (import ./base-role.nix)
    (import ./user-agent.nix)
    (import ./host-override.nix)
  ];

  domains = {
    macos-services = {
      description = "Managed macOS launchd services for the edge host";
    };
  };

  bundles = {
    web-edge = {
      description = "Edge HTTP reverse proxy bundle";
      domain = "macos-services";
    };
    user-helpers = {
      description = "Background user helper agents";
      domain = "macos-services";
    };
  };

  launchd.writers = {
    domain = {
      description = "Launchd label namespace";
    };
    entries = [
      {
        prefix = "com.tendcf.example.*";
        writer = "cfengine";
        repo = "tendcf";
        note = "Fixture services rendered via nix2cf.";
      }
      {
        label = "org.tendcf.execd";
        writer = "tendcf-install";
        repo = "tendcf";
      }
    ];
  };
}
