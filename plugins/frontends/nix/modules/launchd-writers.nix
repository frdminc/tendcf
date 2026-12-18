# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# macOS launchd unit-writers registry options (`schema/launchd-writers.schema.json`).
tTypes:
{ lib, ... }:
let
  inherit (lib) mkOption types;

  writerSubmodule = types.submodule {
    options = {
      prefix = mkOption {
        type = types.nullOr tTypes.launchdPrefix;
        default = null;
        description = "Reverse-DNS label prefix ending in `.*` (mutually exclusive with `label`).";
      };
      label = mkOption {
        type = types.nullOr tTypes.launchdLabel;
        default = null;
        description = "Exact reverse-DNS launchd label (mutually exclusive with `prefix`).";
      };
      writer = mkOption {
        type = types.enum [
          "cfengine"
          "mise"
          "nix-darwin"
          "tendcf-install"
          "homebrew"
          "apple"
          "third-party"
        ];
        description = "Single tool permitted to write units under this prefix or label.";
      };
      repo = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Repository owning this writer's definitions.";
      };
      note = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional explanatory note.";
      };
    };
  };
in
{
  options = {
    launchd = {
      writers = {
        domain = mkOption {
          type = types.nullOr tTypes.domainCoverageSubmodule;
          default = null;
          description = "Domain coverage declaration for the launchd label namespace.";
        };

        entries = mkOption {
          type = types.listOf writerSubmodule;
          default = [ ];
          description = "Declared launchd unit-writer claims (`writers`).";
        };
      };
    };
  };
}
