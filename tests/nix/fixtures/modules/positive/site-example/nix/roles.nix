# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Twin Pair 1 (site-example): composable role assignments.
{
  roles = {
    deploy = {
      description = "May originate a signed release deployment. Held by a host, not by a machine called 'the control node' (R2).";
      main = "mac";
      backups = [ "vps-1" ];
      trustTierRequired = "operator";
      provides = [ "class:deploy_authority" ];
    };

    llm-gateway = {
      description = "Runs the LLM proxy the rest of the site talks to";
      main = "mac";
      backups = [ "vps-1" ];
      trustTierRequired = "managed";
      provides = [ "service:litellm" ];
      requires = [ "network:tailnet" ];
    };

    observability-main = {
      description = "Authoritative metrics/log sink";
      main = "mac";
      backups = [ "vps-1" ];
      peers = [ "hd8" "p7a" ];
      trustTierRequired = "managed";
    };
  };
}
