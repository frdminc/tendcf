# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
{
  imports = [
    (import ./_base.nix)
    {
      roles.deploy = {
        description = "Deploy authority";
        main = "mac";
      };
    }
    {
      roles.deploy = {
        main = "vps-1";
      };
    }
  ];
}
