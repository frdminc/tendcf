# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# User LaunchAgent module (`launchd.user.agents.<name>`), mkMerge, mkIf false,
# and enable = false omission checks.
{ lib, ... }:
{
  launchd.user.agents.ade-helper = {
    description = "User background helper agent";
    domain = "macos-services";
    bundle = "user-helpers";
    hosts = [ "mac" ];
    launchdDomain = "user-background";
    serviceConfig = {
      Label = "com.tendcf.example.ade-helper";
      ProgramArguments = [ "/usr/local/bin/ade-helper" "--daemon" ];
      UserName = "djbclark";
      RunAtLoad = true;
      KeepAlive = false;
    };
    provides = lib.mkMerge [
      [ "service:ade-helper" ]
      [ "port:9100" ]
    ];
  };

  # Disabled service: fully type-checked via deepSeq, omitted from rendered output.
  services.disabled-probe = {
    enable = false;
    description = "Disabled diagnostic probe";
    domain = "macos-services";
    bundle = "user-helpers";
    platform = "macos";
    hosts = [ "mac" ];
    user = "djbclark";
    command = [ "/usr/local/bin/probe" ];
    launchd = {
      label = "com.tendcf.example.disabled-probe";
    };
  };

  # Conditional mkIf false service: omitted from rendered output.
  services.conditional-off = lib.mkIf false {
    description = "Should never render";
    domain = "macos-services";
    bundle = "user-helpers";
    platform = "macos";
    hosts = [ "mac" ];
    user = "djbclark";
    command = [ "/usr/local/bin/never" ];
    launchd = {
      label = "com.tendcf.example.never";
    };
  };
}
