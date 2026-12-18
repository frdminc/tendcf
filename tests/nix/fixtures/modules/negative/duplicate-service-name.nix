# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
{
  imports = [ (import ./_base.nix) ];
  services.caddy = {
    domain = "main-domain";
    bundle = "main-bundle";
    platform = "macos";
    hosts = [ "mac" ];
    user = "djbclark";
    command = [ "/usr/local/bin/caddy" ];
    launchd = { label = "com.tendcf.example.caddy"; };
  };
  launchd.daemons.caddy = {
    domain = "main-domain";
    bundle = "main-bundle";
    hosts = [ "mac" ];
    serviceConfig = {
      Label = "com.tendcf.example.caddy2";
      ProgramArguments = [ "/usr/local/bin/caddy" ];
      UserName = "djbclark";
    };
  };
}
