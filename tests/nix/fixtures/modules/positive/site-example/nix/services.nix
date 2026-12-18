# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Twin Pair 1 (site-example): domains, bundles, and services using NixOS-aligned options.
{
  domains = {
    macos-launchd-services = {
      description = "launchd jobs on the operator's Mac under com.djbclark.* and com.tendcf.example.*";
    };
    macos-user-daemons = {
      description = "Third-party login items and vendor updaters";
      comprehensive = false;
      optOutReason = "deliberately-unmanaged";
      note = "Another tool's territory. Permanent, and this is the rare case.";
    };
    android-termux-services = {
      description = "Termux/tendcf-agent services on the fleet devices";
      comprehensive = false;
      optOutReason = "not-yet-migrated";
      note = "Transcribed at Step 2. This count is the backlog.";
    };
  };

  bundles = {
    edge-http = {
      description = "Public HTTP edge: nothing in it is modified unless the whole bundle re-verifies";
      domain = "macos-launchd-services";
    };
    fleet-vpn = {
      description = "VPN transport and the lockdown policy that depends on it";
      domain = "macos-launchd-services";
    };
  };

  services = {
    caddy = {
      description = "Site reverse proxy and HTTPS terminator";
      domain = "macos-launchd-services";
      bundle = "edge-http";
      platform = "macos";
      hosts = [ "mac" ];
      user = "djbclark";
      command = [ "/opt/homebrew/bin/caddy" "run" "--config" "/etc/caddy/Caddyfile" ];
      managedBy = "cfengine";
      launchd = {
        label = "com.djbclark.caddy";
        runAtLoad = true;
        keepAlive = true;
      };
      provides = [ "service:caddy" "port:443" "port:80" ];
      requires = [ "path:/etc/caddy/Caddyfile" "service:tailscaled" ];
      platformNotes = "Port allocations are site-private authorities, existence-checked at compile time.";
    };

    litellm-proxy = {
      description = "LLM gateway behind Caddy";
      domain = "macos-launchd-services";
      bundle = "edge-http";
      platform = "macos";
      role = "llm-gateway";
      user = "djbclark";
      command = [ "/opt/homebrew/bin/litellm" "--config" "/etc/litellm/config.yaml" ];
      environment = {
        LITELLM_MASTER_KEY = "LITELLM_MASTER_KEY";
        OPENAI_API_KEY = "OPENAI_API_KEY";
      };
      managedBy = "cfengine";
      launchd = {
        label = "com.djbclark.litellm";
      };
      provides = [ "service:litellm" "port:4000" ];
      requires = [ "service:caddy" "secret:LITELLM_MASTER_KEY" ];
    };

    tailscaled = {
      description = "Mesh VPN transport";
      domain = "macos-launchd-services";
      bundle = "fleet-vpn";
      platform = "macos";
      hosts = [ "mac" ];
      user = "root";
      command = [ "/usr/local/bin/tailscaled" ];
      managedBy = "cfengine";
      launchd = {
        label = "com.tendcf.example.tailscaled";
      };
      provides = [ "service:tailscaled" "network:tailnet" ];
    };
  };
}
