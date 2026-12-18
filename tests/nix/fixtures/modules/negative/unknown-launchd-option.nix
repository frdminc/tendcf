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
    launchd = {
      label = "com.tendcf.example.caddy";
      bogusKey = true;
    };
  };
}
