# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Twin Pair 1 (site-example): bundle-scoped interlocks.
{
  interlocks = {
    tailscale-authenticated-before-lockdown = {
      bundle = "fleet-vpn";
      description = "The mesh VPN must be authenticated before always-on VPN lockdown may be enforced. Setting lockdown on a device whose VPN is unauthenticated severs every management path to it.";
      preAction = {
        command = [ "/usr/local/bin/tailscale" "status" "--json" ];
        expectExit = 0;
        timeoutSeconds = 15;
      };
      definesClass = "tailscale_authenticated";
    };
  };
}
