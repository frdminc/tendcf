# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Shared tendcf Site Model schema types for the pure-Nix module frontend
# (`schema/common.schema.json`, `schema/services.schema.json`,
# `schema/roles.schema.json`, `schema/launchd-writers.schema.json`).
lib:
let
  inherit (lib) mkOption types;

  identifierPattern = "[a-z0-9][a-z0-9-]*";
  hostNamePattern = "[a-z0-9][a-z0-9._-]*";
  runsAsPattern = "[a-z_][a-z0-9_-]*";
  envKeyPattern = "[A-Z][A-Z0-9_]*";
  cfengineClassPattern = "[a-z][a-z0-9_]*";
  launchdLabelPattern = "[a-z][a-z0-9]*(\\.[A-Za-z0-9][A-Za-z0-9_-]*)+";
  launchdPrefixPattern = "[a-z][a-z0-9]*(\\.[A-Za-z0-9][A-Za-z0-9_-]*)+\\.\\*";
  systemdUnitPattern = "[A-Za-z0-9@._-]+\\.(service|timer|socket)";
  termuxServiceNamePattern = "[A-Za-z0-9._-]+";
  tokenPattern = "(service|port|path|class|package|device|network|secret):[^ \t\r\n]+";
  interlockArg0Pattern = "/[A-Za-z0-9._+@:=,/-]+";
  interlockArgPattern = "[A-Za-z0-9._+@:=,/-]+";

  isIdentifier = v:
    builtins.isString v
    && builtins.stringLength v <= 64
    && builtins.match identifierPattern v != null;

  isEnvKey = v:
    builtins.isString v
    && builtins.match envKeyPattern v != null;

  identifier = types.strMatchingBounded {
    pattern = identifierPattern;
    maxLength = 64;
    description = "lowercase kebab identifier (^[a-z0-9][a-z0-9-]*$, <= 64 chars)";
  };

  hostName = types.strMatchingBounded {
    pattern = hostNamePattern;
    maxLength = 64;
    description = "host name (^[a-z0-9][a-z0-9._-]*$, <= 64 chars)";
  };

  runsAs = types.strMatching runsAsPattern;
  envKey = types.strMatching envKeyPattern;
  cfengineClass = types.strMatching cfengineClassPattern;
  launchdLabel = types.strMatching launchdLabelPattern;
  launchdPrefix = types.strMatching launchdPrefixPattern;
  systemdUnit = types.strMatching systemdUnitPattern;
  termuxServiceName = types.strMatching termuxServiceNamePattern;

  token = types.strMatchingBounded {
    pattern = tokenPattern;
    maxLength = 200;
    description = "capability token (<kind>:<name>, <= 200 chars, no whitespace)";
  };

  envMap = types.attrsOfChecked {
    keyCheck = isEnvKey;
    keyDescription = "uppercase secretspec key name (^[A-Z][A-Z0-9_]*$)";
    elemType = envKey;
  };

  # Matches `common.schema.json#/$defs/interlock_argv`:
  # command[0] must start with `/` and every element uses the conservative ASCII alphabet.
  interlockArgv =
    let
      arg0Check = v: builtins.isString v && builtins.match interlockArg0Pattern v != null;
      argCheck = v: builtins.isString v && builtins.match interlockArgPattern v != null;
      base = types.nonEmptyListOf types.str;
    in
    {
      name = "interlockArgv";
      description = "non-empty interlock argv (absolute path command[0], conservative ASCII alphabet)";
      check = v:
        builtins.isList v
        && builtins.length v >= 1
        && arg0Check (builtins.head v)
        && builtins.all argCheck (builtins.tail v);
      merge = path: defs:
        let
          res = base.merge path defs;
          headArg = builtins.head res;
          tailArgs = builtins.tail res;
        in
        if !(arg0Check headArg) then
          builtins.throw "option '${lib.showPath path}' command[0] must be an absolute path matching /${interlockArg0Pattern}/, got \"${headArg}\""
        else if !(builtins.all argCheck tailArgs) then
          let
            bad = builtins.head (builtins.filter (a: !(argCheck a)) tailArgs);
          in
          builtins.throw "option '${lib.showPath path}' argument must match /${interlockArgPattern}/, got \"${bad}\""
        else
          res;
    };

  domainCoverageModule = {
    options = {
      description = mkOption {
        type = types.str;
        description = "Plain-language description of this device-state domain.";
      };
      comprehensive = mkOption {
        type = types.nullOr types.bool;
        default = null;
        description = "Whether the domain is comprehensive (omitted defaults to true in Site Model).";
      };
      optOutReason = mkOption {
        type = types.nullOr (types.enum [ "not-yet-migrated" "deliberately-unmanaged" ]);
        default = null;
        description = "Required when comprehensive = false; forbidden otherwise.";
      };
      note = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional explanatory note for the coverage declaration.";
      };
    };
  };

  domainCoverageSubmodule = types.submodule domainCoverageModule;

  # Validate and render a `domain_coverage` submodule to canonical Site Model JSON.
  renderDomainCoverage = label: dom:
    let
      isComprehensive = dom.comprehensive == null || dom.comprehensive == true;
    in
    if !isComprehensive && dom.optOutReason == null then
      builtins.throw "${label} sets comprehensive = false without optOutReason"
    else if isComprehensive && dom.optOutReason != null then
      builtins.throw "${label} sets optOutReason on a comprehensive domain"
    else
      { description = dom.description; }
      // lib.optionalAttr "comprehensive" dom.comprehensive
      // lib.optionalAttr "opt_out_reason" dom.optOutReason
      // lib.optionalAttr "note" dom.note;
in
{
  inherit
    isIdentifier
    isEnvKey
    identifier
    hostName
    runsAs
    envKey
    cfengineClass
    launchdLabel
    launchdPrefix
    systemdUnit
    termuxServiceName
    token
    envMap
    interlockArgv
    domainCoverageSubmodule
    renderDomainCoverage
    ;
}
