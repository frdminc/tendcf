# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Interlock options for tendcf (`schema/common.schema.json#/$defs/interlock`).
# `blocks` ("enclosing-bundle") and `report` (true) are locked constants per D16(c).
tTypes:
{ lib, ... }:
let
  inherit (lib) mkOption types;

  preActionSubmodule = types.submodule {
    options = {
      command = mkOption {
        type = tTypes.interlockArgv;
        description = "Pre-action argv (command[0] absolute path, conservative ASCII alphabet).";
      };
      expectExit = mkOption {
        type = types.nullOr types.int;
        default = null;
        description = "Expected exit code (`pre_action.expect_exit`, defaults to 0 at compile time).";
      };
      timeoutSeconds = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        description = "Timeout in seconds (`pre_action.timeout_seconds`, >= 1).";
      };
    };
  };

  interlockSubmodule = types.submodule {
    options = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Whether this interlock is emitted on its enclosing bundle.";
      };
      bundle = mkOption {
        type = tTypes.identifier;
        description = "Enclosing bundle id declared under `bundles`.";
      };
      description = mkOption {
        type = types.nonEmptyStr;
        description = "Plain-language explanation for the human resolving a blocked bundle.";
      };
      preAction = mkOption {
        type = preActionSubmodule;
        description = "Precondition check executed before modifying the enclosing bundle.";
      };
      definesClass = mkOption {
        type = types.nullOr tTypes.cfengineClass;
        default = null;
        description = "CFEngine class defined when preAction succeeds (`defines_class`).";
      };
      blocks = mkOption {
        type = types.enum [ "enclosing-bundle" ];
        default = "enclosing-bundle";
        description = "Locked blast radius (D16(c)): always \"enclosing-bundle\".";
      };
      report = mkOption {
        type = types.enum [ true ];
        default = true;
        description = "Locked reporting invariant (D16(c)): always true.";
      };
    };
  };
in
{
  options = {
    interlocks = mkOption {
      type = types.attrsOfChecked {
        keyCheck = tTypes.isIdentifier;
        keyDescription = "lowercase kebab identifier (<= 64 chars)";
        elemType = interlockSubmodule;
      };
      default = { };
      description = "Bundle-scoped precondition interlocks (D16(c)).";
    };
  };
}
