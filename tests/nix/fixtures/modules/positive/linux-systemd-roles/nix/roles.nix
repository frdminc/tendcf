# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Twin Pair 3 (linux-systemd-roles): role definitions.
{
  roles = {
    metrics-sink = {
      description = "Primary telemetry collector and forwarder role";
      main = "vps-1";
      backups = [ "vps-2" ];
      peers = [ "mac" ];
      trustTierRequired = "managed";
      provides = [ "service:metrics-sink" ];
    };
  };
}
