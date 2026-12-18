# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
let
  nbsp = builtins.fromJSON "\"\\u00a0\"";
in
{
  imports = [ (import ./_base.nix) ];
  roles.bad-token = {
    description = "Role declaring a token with U+00A0 non-breaking space";
    main = "mac";
    provides = [ "service:a${nbsp}b" ];
  };
}
