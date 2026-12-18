# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
let
  pkgs = import <nixpkgs> { };
in
{
  imports = [ (import ./_base.nix) ];
  roles.escape = {
    description = builtins.toString (builtins.hasAttr "hello" pkgs);
    main = "mac";
  };
}
