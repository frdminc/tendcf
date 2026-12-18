# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Reusable base role module: declares `roles.web-edge` with defaults and its
# role-bound nix-darwin LaunchDaemon (`launchd.daemons.caddy-edge`).
{ lib, ... }:
{
  roles.web-edge = {
    description = "Public HTTPS edge reverse proxy role";
    main = lib.mkDefault "vps-1";
    backups = [ "vps-1" ];
    trustTierRequired = "managed";
    provides = [ "service:caddy-edge" ];
  };

  launchd.daemons.caddy-edge = {
    description = "Edge HTTPS proxy (nix-darwin LaunchDaemon)";
    domain = "macos-services";
    bundle = "web-edge";
    role = "web-edge";
    serviceConfig = {
      Label = "com.tendcf.example.caddy-edge";
      ProgramArguments = [ "/opt/homebrew/bin/caddy" "run" "--config" "/etc/caddy/Caddyfile" ];
      UserName = "djbclark";
      WorkingDirectory = "/var/lib/caddy";
      EnvironmentVariables = {
        CADDY_ADMIN_TOKEN = "CADDY_ADMIN_TOKEN";
      };
      RunAtLoad = true;
      KeepAlive = lib.mkDefault false;
    };
    provides = [ "service:caddy-edge" "port:443" ];
    requires = [ "path:/etc/caddy/Caddyfile" ];
  };
}
