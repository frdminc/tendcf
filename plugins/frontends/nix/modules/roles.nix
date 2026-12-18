# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Composable role options for tendcf (`schema/roles.schema.json`, R2).
tTypes:
{ lib, ... }:
let
  inherit (lib) mkOption types;

  roleSubmodule = types.submodule {
    options = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Whether this role is emitted into the Site Model.";
      };
      description = mkOption {
        type = types.nonEmptyStr;
        description = "Human-readable description of the role.";
      };
      main = mkOption {
        type = tTypes.hostName;
        description = "Host currently holding the role.";
      };
      backups = mkOption {
        type = types.nullOr (types.uniqueListOf tTypes.hostName);
        default = null;
        description = "Ordered list of backup hosts that can take over `main`.";
      };
      peers = mkOption {
        type = types.nullOr (types.uniqueListOf tTypes.hostName);
        default = null;
        description = "Peer hosts participating in the role without becoming `main`.";
      };
      trustTierRequired = mkOption {
        type = types.nullOr (types.enum [ "operator" "managed" "consented" ]);
        default = null;
        description = "Minimum host trust tier required (`trust_tier_required`).";
      };
      provides = mkOption {
        type = types.nullOr (types.uniqueListOf tTypes.token);
        default = null;
        description = "Capability tokens supplied by this role.";
      };
      requires = mkOption {
        type = types.nullOr (types.uniqueListOf tTypes.token);
        default = null;
        description = "Capability tokens required by this role.";
      };
    };
  };
in
{
  options = {
    roles = mkOption {
      type = types.attrsOfChecked {
        keyCheck = tTypes.isIdentifier;
        keyDescription = "lowercase kebab identifier (<= 64 chars)";
        elemType = roleSubmodule;
      };
      default = { };
      description = "Composable feature role declarations and host assignments.";
    };
  };
}
