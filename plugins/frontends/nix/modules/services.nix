# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Services, domains, bundles, and nix-darwin launchd options for tendcf (`B7`).
# Option names align with NixOS (`services.<name>.{enable,description,user,
# workingDirectory,environment}`, `systemd`) and nix-darwin
# (`launchd.daemons.<name>.serviceConfig`, `launchd.user.agents.<name>.serviceConfig`).
tTypes:
{ lib, ... }:
let
  inherit (lib) mkOption types;

  bundleSubmodule = types.submodule {
    options = {
      description = mkOption {
        type = types.nonEmptyStr;
        description = "Human-readable description of the bundle and its re-verification scope.";
      };
      domain = mkOption {
        type = tTypes.identifier;
        description = "Domain id declared under `domains` that owns this bundle.";
      };
    };
  };

  launchdServiceSubmodule = types.submodule {
    options = {
      label = mkOption {
        type = tTypes.launchdLabel;
        description = "Reverse-DNS launchd job label covered by launchd-writers.";
      };
      domain = mkOption {
        type = types.nullOr (types.enum [ "system" "user-gui" "user-background" ]);
        default = null;
        description = "Optional launchd domain (`system`, `user-gui`, or `user-background`).";
      };
      runAtLoad = mkOption {
        type = types.nullOr types.bool;
        default = null;
        description = "Whether launchd starts the job on load (`launchd.run_at_load`).";
      };
      keepAlive = mkOption {
        type = types.nullOr types.bool;
        default = null;
        description = "Whether launchd keeps the job alive (`launchd.keep_alive`).";
      };
    };
  };

  systemdServiceSubmodule = types.submodule {
    options = {
      unit = mkOption {
        type = tTypes.systemdUnit;
        description = "Systemd unit name (e.g. `caddy.service`).";
      };
    };
  };

  termuxServiceSubmodule = types.submodule {
    options = {
      serviceName = mkOption {
        type = tTypes.termuxServiceName;
        description = "Termux runit service name.";
      };
    };
  };

  serviceSubmodule = types.submodule {
    options = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Whether this service is emitted into the Site Model.";
      };
      description = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Human-readable service description.";
      };
      domain = mkOption {
        type = tTypes.identifier;
        description = "Domain id declared under `domains`.";
      };
      bundle = mkOption {
        type = tTypes.identifier;
        description = "Bundle id declared under `bundles`.";
      };
      platform = mkOption {
        type = types.enum [ "macos" "android" "linux" "any" ];
        description = "Target platform (`macos`, `android`, `linux`, or `any`).";
      };
      hosts = mkOption {
        type = types.nullOr (types.uniqueListOf tTypes.hostName);
        default = null;
        description = "Explicit hosts running this service (omit for role-bound services).";
      };
      role = mkOption {
        type = types.nullOr tTypes.identifier;
        default = null;
        description = "Role id from `roles` that places this service.";
      };
      user = mkOption {
        type = tTypes.runsAs;
        description = "Local OS user the service runs as (`runs_as`).";
      };
      command = mkOption {
        type = types.nonEmptyArgv;
        description = "Command argv list (never a shell string; atomic on merge).";
      };
      workingDirectory = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Working directory for the service (`working_dir`).";
      };
      environment = mkOption {
        type = types.nullOr tTypes.envMap;
        default = null;
        description = "Map of environment variable names to secretspec key names (`env`).";
      };
      managedBy = mkOption {
        type = types.enum [ "cfengine" "mise" "nix" "external" "unmanaged" ];
        default = "cfengine";
        description = "Tool responsible for the on-device unit (`managed_by`).";
      };
      launchd = mkOption {
        type = types.nullOr launchdServiceSubmodule;
        default = null;
        description = "macOS launchd supervisor settings (required when platform = \"macos\").";
      };
      systemd = mkOption {
        type = types.nullOr systemdServiceSubmodule;
        default = null;
        description = "Linux systemd supervisor settings (required when platform = \"linux\").";
      };
      termux = mkOption {
        type = types.nullOr termuxServiceSubmodule;
        default = null;
        description = "Android Termux runit supervisor settings.";
      };
      provides = mkOption {
        type = types.nullOr (types.uniqueListOf tTypes.token);
        default = null;
        description = "Capability tokens supplied by this service (D16(b)).";
      };
      requires = mkOption {
        type = types.nullOr (types.uniqueListOf tTypes.token);
        default = null;
        description = "Capability tokens required by this service (D16(b)).";
      };
      dependsOn = mkOption {
        type = types.nullOr (types.uniqueListOf tTypes.identifier);
        default = null;
        description = "Authored ordering dependencies on other service names (`depends_on`).";
      };
      platformNotes = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional platform-specific notes (`platform_notes`).";
      };
    };
  };

  # nix-darwin aligned `serviceConfig` submodule (`B7`).
  darwinServiceConfigSubmodule = types.submodule {
    options = {
      Label = mkOption {
        type = tTypes.launchdLabel;
        description = "Reverse-DNS launchd label (`launchd.label`).";
      };
      ProgramArguments = mkOption {
        type = types.nonEmptyArgv;
        description = "Command argv list (`command`; atomic on merge).";
      };
      UserName = mkOption {
        type = tTypes.runsAs;
        description = "Local OS user (`runs_as`).";
      };
      WorkingDirectory = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Working directory (`working_dir`).";
      };
      EnvironmentVariables = mkOption {
        type = types.nullOr tTypes.envMap;
        default = null;
        description = "Environment secretspec key map (`env`).";
      };
      RunAtLoad = mkOption {
        type = types.nullOr types.bool;
        default = null;
        description = "Whether launchd starts the job on load (`launchd.run_at_load`).";
      };
      KeepAlive = mkOption {
        type = types.nullOr types.bool;
        default = null;
        description = "Whether launchd keeps the job alive (`launchd.keep_alive`).";
      };
    };
  };

  mkDarwinLaunchdOptions = isUserAgent: {
    enable = mkOption {
      type = types.bool;
      default = true;
      description = "Whether this launchd job is emitted into the Site Model.";
    };
    description = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Human-readable service description.";
    };
    domain = mkOption {
      type = tTypes.identifier;
      description = "Domain id declared under `domains`.";
    };
    bundle = mkOption {
      type = tTypes.identifier;
      description = "Bundle id declared under `bundles`.";
    };
    hosts = mkOption {
      type = types.nullOr (types.uniqueListOf tTypes.hostName);
      default = null;
      description = "Explicit hosts running this job (omit for role-bound jobs).";
    };
    role = mkOption {
      type = types.nullOr tTypes.identifier;
      default = null;
      description = "Role id from `roles` that places this job.";
    };
    managedBy = mkOption {
      type = types.enum [ "cfengine" "mise" "nix" "external" "unmanaged" ];
      default = "cfengine";
      description = "Tool responsible for the on-device plist (`managed_by`).";
    };
    provides = mkOption {
      type = types.nullOr (types.uniqueListOf tTypes.token);
      default = null;
      description = "Capability tokens supplied by this job.";
    };
    requires = mkOption {
      type = types.nullOr (types.uniqueListOf tTypes.token);
      default = null;
      description = "Capability tokens required by this job.";
    };
    dependsOn = mkOption {
      type = types.nullOr (types.uniqueListOf tTypes.identifier);
      default = null;
      description = "Authored ordering dependencies on other service names.";
    };
    platformNotes = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional platform-specific notes.";
    };
    serviceConfig = mkOption {
      type = darwinServiceConfigSubmodule;
      description = "nix-darwin compatible launchd serviceConfig.";
    };
  } // lib.optionalAttrs isUserAgent {
    launchdDomain = mkOption {
      type = types.enum [ "user-gui" "user-background" ];
      default = "user-gui";
      description = "User launchd domain (`user-gui` or `user-background`).";
    };
  };

  darwinDaemonSubmodule = types.submodule {
    options = mkDarwinLaunchdOptions false;
  };

  darwinUserAgentSubmodule = types.submodule {
    options = mkDarwinLaunchdOptions true;
  };
in
{
  options = {
    domains = mkOption {
      type = types.attrsOfChecked {
        keyCheck = tTypes.isIdentifier;
        keyDescription = "lowercase kebab identifier (<= 64 chars)";
        elemType = tTypes.domainCoverageSubmodule;
      };
      default = { };
      description = "Coverage declarations per domain of device state (D16(d)).";
    };

    bundles = mkOption {
      type = types.attrsOfChecked {
        keyCheck = tTypes.isIdentifier;
        keyDescription = "lowercase kebab identifier (<= 64 chars)";
        elemType = bundleSubmodule;
      };
      default = { };
      description = "Grouping and re-verification scope declarations (D16(c)).";
    };

    services = mkOption {
      type = types.attrsOfChecked {
        keyCheck = tTypes.isIdentifier;
        keyDescription = "lowercase kebab identifier (<= 64 chars)";
        elemType = serviceSubmodule;
      };
      default = { };
      description = "Cross-platform tendcf service declarations (NixOS-aligned names).";
    };

    launchd = {
      daemons = mkOption {
        type = types.attrsOfChecked {
          keyCheck = tTypes.isIdentifier;
          keyDescription = "lowercase kebab identifier (<= 64 chars)";
          elemType = darwinDaemonSubmodule;
        };
        default = { };
        description = "macOS system LaunchDaemons (nix-darwin `launchd.daemons.<name>` aligned).";
      };

      user = {
        agents = mkOption {
          type = types.attrsOfChecked {
            keyCheck = tTypes.isIdentifier;
            keyDescription = "lowercase kebab identifier (<= 64 chars)";
            elemType = darwinUserAgentSubmodule;
          };
          default = { };
          description = "macOS user LaunchAgents (nix-darwin `launchd.user.agents.<name>` aligned).";
        };
      };
    };
  };
}
