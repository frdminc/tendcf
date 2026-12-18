# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Twin Pair 1 (site-example): modular Nix site entry composing roles, services,
# interlocks, and launchd-writers modules. FIXTURE, not site data (D21).
{
  imports = [
    (import ./roles.nix)
    (import ./services.nix)
    (import ./interlocks.nix)
    (import ./launchd-writers.nix)
  ];
}
