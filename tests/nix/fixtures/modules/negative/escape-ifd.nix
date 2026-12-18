# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
let
  d = derivation {
    name = "ifd-module-fixture";
    system = builtins.currentSystem;
    builder = "/bin/sh";
    args = [ "-c" "echo { main = \"mac\"; } > $out" ];
  };
in
{
  imports = [ (import ./_base.nix) ];
  roles.escape = {
    description = "IFD escape attempt";
    main = (import d).main;
  };
}
