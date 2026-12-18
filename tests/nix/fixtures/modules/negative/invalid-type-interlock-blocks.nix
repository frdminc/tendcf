# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
{
  imports = [ (import ./_base.nix) ];
  interlocks.vpn-check = {
    bundle = "main-bundle";
    description = "VPN must be authenticated";
    preAction = {
      command = [ "/usr/local/bin/tailscale" "status" ];
    };
    blocks = "single-service";
  };
}
