# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
{
  imports = [ (import ./_base.nix) ];
  roles.escape = {
    description = builtins.readFile (builtins.fetchurl "https://example.com/index.html");
    main = "mac";
  };
}
