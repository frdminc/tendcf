# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
{
  imports = [
    (import ./_base.nix)
    {
      interlocks.vpn-check = {
        bundle = "main-bundle";
        description = "Check VPN status";
        preAction.command = [ "/bin/check1" ];
      };
    }
    {
      interlocks.vpn-check = {
        preAction.command = [ "/bin/check2" ];
      };
    }
  ];
}
