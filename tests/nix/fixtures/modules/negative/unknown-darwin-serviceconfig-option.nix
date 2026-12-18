# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
{
  imports = [ (import ./_base.nix) ];
  launchd.daemons.caddy = {
    domain = "main-domain";
    bundle = "main-bundle";
    hosts = [ "mac" ];
    serviceConfig = {
      Label = "com.tendcf.example.caddy";
      ProgramArguments = [ "/usr/local/bin/caddy" ];
      UserName = "djbclark";
      BogusKey = 1;
    };
  };
}
