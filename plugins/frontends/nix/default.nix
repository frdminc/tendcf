# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Top-level entry point for tendcf's minimal pure-Nix module system
# (`plugins/frontends/nix/default.nix`, Stage 3 / Issue #218).
#
# Exports `lib`, `types`, `modules`, `evalModules`, `evalSite`,
# `evalServices`, `evalRoles`, and `evalLaunchdWriters`.
let
  lib = import ./lib/eval-modules.nix;
  tTypes = import ./lib/types.nix lib;

  servicesModule = import ./modules/services.nix tTypes;
  interlocksModule = import ./modules/interlocks.nix tTypes;
  rolesModule = import ./modules/roles.nix tTypes;
  launchdWritersModule = import ./modules/launchd-writers.nix tTypes;

  allModules = [
    servicesModule
    interlocksModule
    rolesModule
    launchdWritersModule
  ];

  renderInterlock = id: il:
    {
      inherit id;
      description = il.description;
      pre_action =
        { command = il.preAction.command; }
        // lib.optionalAttr "expect_exit" il.preAction.expectExit
        // lib.optionalAttr "timeout_seconds" il.preAction.timeoutSeconds;
      blocks = il.blocks;
      report = il.report;
    }
    // lib.optionalAttr "defines_class" il.definesClass;

  renderGenericService = domains: bundles: name: svc:
    let
      renderedLaunchd =
        if svc.launchd == null then null
        else
          { label = svc.launchd.label; }
          // lib.optionalAttr "domain" svc.launchd.domain
          // lib.optionalAttr "run_at_load" svc.launchd.runAtLoad
          // lib.optionalAttr "keep_alive" svc.launchd.keepAlive;
      renderedSystemd =
        if svc.systemd == null then null
        else { unit = svc.systemd.unit; };
      renderedTermux =
        if svc.termux == null then null
        else { service_name = svc.termux.serviceName; };
    in
    if !(builtins.hasAttr svc.domain domains) then
      builtins.throw "service '${name}' references unknown domain '${svc.domain}'"
    else if !(builtins.hasAttr svc.bundle bundles) then
      builtins.throw "service '${name}' references unknown bundle '${svc.bundle}'"
    else if svc.platform == "macos" && svc.launchd == null then
      builtins.throw "service '${name}' on platform 'macos' requires launchd configuration"
    else if svc.platform == "linux" && svc.systemd == null then
      builtins.throw "service '${name}' on platform 'linux' requires systemd configuration"
    else
      {
        inherit name;
        domain = svc.domain;
        bundle = svc.bundle;
        platform = svc.platform;
        runs_as = svc.user;
        command = svc.command;
        managed_by = svc.managedBy;
      }
      // lib.optionalAttr "description" svc.description
      // lib.optionalAttr "hosts" svc.hosts
      // lib.optionalAttr "role" svc.role
      // lib.optionalAttr "working_dir" svc.workingDirectory
      // lib.optionalAttr "env" svc.environment
      // lib.optionalAttr "launchd" renderedLaunchd
      // lib.optionalAttr "systemd" renderedSystemd
      // lib.optionalAttr "termux" renderedTermux
      // lib.optionalAttr "provides" svc.provides
      // lib.optionalAttr "requires" svc.requires
      // lib.optionalAttr "depends_on" svc.dependsOn
      // lib.optionalAttr "platform_notes" svc.platformNotes;

  renderDarwinService = isUserAgent: domains: bundles: name: entry:
    let
      sc = entry.serviceConfig;
      renderedLaunchd =
        { label = sc.Label; }
        // lib.optionalAttrs isUserAgent { domain = entry.launchdDomain; }
        // lib.optionalAttr "run_at_load" sc.RunAtLoad
        // lib.optionalAttr "keep_alive" sc.KeepAlive;
    in
    if !(builtins.hasAttr entry.domain domains) then
      builtins.throw "launchd service '${name}' references unknown domain '${entry.domain}'"
    else if !(builtins.hasAttr entry.bundle bundles) then
      builtins.throw "launchd service '${name}' references unknown bundle '${entry.bundle}'"
    else
      {
        inherit name;
        domain = entry.domain;
        bundle = entry.bundle;
        platform = "macos";
        runs_as = sc.UserName;
        command = sc.ProgramArguments;
        managed_by = entry.managedBy;
        launchd = renderedLaunchd;
      }
      // lib.optionalAttr "description" entry.description
      // lib.optionalAttr "hosts" entry.hosts
      // lib.optionalAttr "role" entry.role
      // lib.optionalAttr "working_dir" sc.WorkingDirectory
      // lib.optionalAttr "env" sc.EnvironmentVariables
      // lib.optionalAttr "provides" entry.provides
      // lib.optionalAttr "requires" entry.requires
      // lib.optionalAttr "depends_on" entry.dependsOn
      // lib.optionalAttr "platform_notes" entry.platformNotes;

  renderServicesDoc = cfg:
    let
      domainNames = builtins.attrNames cfg.domains;
      bundleNames = builtins.attrNames cfg.bundles;
      interlockNames = builtins.attrNames cfg.interlocks;

      renderedDomains =
        if domainNames == [ ] then
          builtins.throw "at least one domain must be declared under 'domains'"
        else
          builtins.mapAttrs
            (dName: dom: tTypes.renderDomainCoverage "domain '${dName}'" dom)
            cfg.domains;

      enabledInterlocks = builtins.concatMap (iid:
        let il = builtins.getAttr iid cfg.interlocks; in
        if !il.enable then [ ]
        else if !(builtins.hasAttr il.bundle cfg.bundles) then
          builtins.throw "interlock '${iid}' references unknown bundle '${il.bundle}'"
        else
          [ { inherit iid il; } ]
      ) interlockNames;

      renderedBundles =
        if bundleNames == [ ] then
          builtins.throw "at least one bundle must be declared under 'bundles'"
        else
          builtins.mapAttrs (bName: b:
            if !(builtins.hasAttr b.domain cfg.domains) then
              builtins.throw "bundle '${bName}' references unknown domain '${b.domain}'"
            else
              let
                bInterlocks = builtins.map
                  (entry: renderInterlock entry.iid entry.il)
                  (builtins.filter (entry: entry.il.bundle == bName) enabledInterlocks);
              in
              {
                description = b.description;
                domain = b.domain;
              }
              // lib.optionalAttrs (bInterlocks != [ ]) { interlocks = bInterlocks; }
          ) cfg.bundles;

      enabledGenericNames = builtins.filter
        (n: (builtins.getAttr n cfg.services).enable)
        (builtins.attrNames cfg.services);
      enabledDaemonNames = builtins.filter
        (n: (builtins.getAttr n cfg.launchd.daemons).enable)
        (builtins.attrNames cfg.launchd.daemons);
      enabledAgentNames = builtins.filter
        (n: (builtins.getAttr n cfg.launchd.user.agents).enable)
        (builtins.attrNames cfg.launchd.user.agents);

      allEnabledNames = enabledGenericNames ++ enabledDaemonNames ++ enabledAgentNames;

      checkUniqueServiceNames = builtins.foldl' (seen: n:
        if builtins.elem n seen then
          builtins.throw "duplicate service '${n}' declared across multiple namespaces (services / launchd.daemons / launchd.user.agents)"
        else
          seen ++ [ n ]
      ) [ ] allEnabledNames;

      genericList = builtins.map
        (n: renderGenericService cfg.domains cfg.bundles n (builtins.getAttr n cfg.services))
        enabledGenericNames;
      daemonList = builtins.map
        (n: renderDarwinService false cfg.domains cfg.bundles n (builtins.getAttr n cfg.launchd.daemons))
        enabledDaemonNames;
      agentList = builtins.map
        (n: renderDarwinService true cfg.domains cfg.bundles n (builtins.getAttr n cfg.launchd.user.agents))
        enabledAgentNames;

      allServices = builtins.sort
        (a: b: a.name < b.name)
        (genericList ++ daemonList ++ agentList);
    in
    builtins.seq (builtins.length enabledInterlocks) (builtins.seq checkUniqueServiceNames {
      contract_version = 4;
      domains = renderedDomains;
      bundles = renderedBundles;
      services = allServices;
    });

  renderRolesDoc = cfg:
    let
      enabledRoleNames = builtins.filter
        (n: (builtins.getAttr n cfg.roles).enable)
        (builtins.attrNames cfg.roles);
      renderedRoles =
        if enabledRoleNames == [ ] then
          builtins.throw "at least one enabled role must be declared under 'roles'"
        else
          builtins.listToAttrs (builtins.map (rName:
            let r = builtins.getAttr rName cfg.roles; in
            {
              name = rName;
              value =
                {
                  description = r.description;
                  main = r.main;
                }
                // lib.optionalAttr "backups" r.backups
                // lib.optionalAttr "peers" r.peers
                // lib.optionalAttr "trust_tier_required" r.trustTierRequired
                // lib.optionalAttr "provides" r.provides
                // lib.optionalAttr "requires" r.requires;
            }
          ) enabledRoleNames);
    in
    {
      contract_version = 1;
      roles = renderedRoles;
    };

  renderLaunchdWritersDoc = cfg:
    let
      lw = cfg.launchd.writers;
      renderedDomain =
        if lw.domain == null then
          builtins.throw "launchd.writers.domain must be set"
        else
          tTypes.renderDomainCoverage "launchd.writers.domain" lw.domain;
      renderedWriters =
        if lw.entries == [ ] then
          builtins.throw "launchd.writers.entries must contain at least one writer"
        else
          builtins.map (w:
            let
              hasPrefix = w.prefix != null;
              hasLabel = w.label != null;
            in
            if hasPrefix == hasLabel then
              builtins.throw "launchd.writers entry must declare exactly one of 'prefix' or 'label'"
            else if hasPrefix && w.writer == "tendcf-install" then
              builtins.throw "launchd.writers entry with writer = \"tendcf-install\" must use exact 'label', not 'prefix'"
            else
              { writer = w.writer; }
              // lib.optionalAttr "prefix" w.prefix
              // lib.optionalAttr "label" w.label
              // lib.optionalAttr "repo" w.repo
              // lib.optionalAttr "note" w.note
          ) lw.entries;
    in
    {
      contract_version = 2;
      domain = renderedDomain;
      writers = renderedWriters;
    };

  evalWithCore = { modules, specialArgs ? { } }:
    lib.evalModules {
      modules = allModules ++ modules;
      inherit specialArgs;
    };

  evalServices = args:
    let
      evaluated = evalWithCore args;
      rendered = renderServicesDoc evaluated.config;
    in
    builtins.deepSeq evaluated.config rendered;

  evalRoles = args:
    let
      evaluated = evalWithCore args;
      rendered = renderRolesDoc evaluated.config;
    in
    builtins.deepSeq evaluated.config rendered;

  evalLaunchdWriters = args:
    let
      evaluated = evalWithCore args;
      rendered = renderLaunchdWritersDoc evaluated.config;
    in
    builtins.deepSeq evaluated.config rendered;

  evalSite = args:
    let
      evaluated = evalWithCore args;
      cfg = evaluated.config;
      servicesDoc = renderServicesDoc cfg;
      rolesDoc = renderRolesDoc cfg;
      writersDoc = renderLaunchdWritersDoc cfg;
      checkServiceRoles = builtins.foldl' (_: svc:
        if !(builtins.hasAttr "role" svc) then
          true
        else if builtins.hasAttr svc.role rolesDoc.roles then
          true
        else
          builtins.throw "service '${svc.name}' references unknown or disabled role '${svc.role}'"
      ) true servicesDoc.services;
    in
    builtins.deepSeq cfg (builtins.seq checkServiceRoles {
      services = servicesDoc;
      roles = rolesDoc;
      launchd_writers = writersDoc;
    });
in
{
  inherit lib;
  types = tTypes;
  modules = {
    services = servicesModule;
    interlocks = interlocksModule;
    roles = rolesModule;
    launchdWriters = launchdWritersModule;
    all = allModules;
  };
  evalModules = lib.evalModules;
  inherit
    evalSite
    evalServices
    evalRoles
    evalLaunchdWriters
    ;
}
