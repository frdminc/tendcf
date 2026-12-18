# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
{
  imports = [ (import ./_base.nix) ];
  services.disabled-bad = {
    enable = false;
    domain = "main-domain";
    bundle = "main-bundle";
    platform = "macos";
    hosts = [ "mac" ];
    user = 123;
    command = [ "/usr/local/bin/bad" ];
    launchd = { label = "com.tendcf.example.bad"; };
  };
}
