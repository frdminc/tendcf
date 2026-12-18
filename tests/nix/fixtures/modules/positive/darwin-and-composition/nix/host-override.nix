# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Host overlay module: overrides role assignment, appends backup host,
# forces KeepAlive, and conditionally attaches an interlock using fixed-point `config`.
{ config, lib, ... }:
{
  roles.web-edge = {
    main = "mac";
    backups = [ "vps-2" ];
  };

  launchd.daemons.caddy-edge.serviceConfig.KeepAlive = lib.mkForce true;

  interlocks = lib.mkIf (config.roles.web-edge.main == "mac") {
    edge-tls-ready = {
      bundle = "web-edge";
      description = "TLS certificates must be present before reloading the edge proxy.";
      preAction = {
        command = [ "/usr/local/bin/check-tls" "--bundle" "web-edge" ];
        expectExit = 0;
        timeoutSeconds = 20;
      };
      definesClass = "edge_tls_ready";
    };
  };
}
