# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Shared valid minimal Site Model base imported by negative module fixtures
# so each negative fixture fails solely because of its single injected defect.
{
  domains.main-domain = {
    description = "Base domain for negative module fixtures";
  };

  bundles.main-bundle = {
    description = "Base bundle for negative module fixtures";
    domain = "main-domain";
  };

  roles.base-role = {
    description = "Base role for negative module fixtures";
    main = "mac";
  };

  launchd.writers = {
    domain = {
      description = "Base launchd writers domain";
    };
    entries = [
      {
        prefix = "com.tendcf.example.*";
        writer = "cfengine";
      }
    ];
  };
}
