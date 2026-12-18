# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
{
  imports = [
    (import ./_base.nix)
    {
      services.demo = {
        domain = "main-domain";
        bundle = "main-bundle";
        platform = "linux";
        hosts = [ "vps-1" ];
        user = "demo";
        command = [ "/bin/one" ];
        systemd.unit = "demo.service";
      };
    }
    {
      services.demo = {
        command = [ "/bin/two" ];
      };
    }
  ];
}
