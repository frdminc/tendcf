# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Twin Pair 3 (linux-systemd-roles): NixOS-aligned systemd services,
# dependsOn, interlocks, and multi-host role assignment.
{
  imports = [
    (import ./roles.nix)
  ];

  domains = {
    linux-systemd-services = {
      description = "Managed systemd services on Linux servers";
    };
  };

  bundles = {
    metrics-stack = {
      description = "Metrics collector and forwarder bundle";
      domain = "linux-systemd-services";
    };
  };

  interlocks = {
    disk-writable-before-metrics = {
      bundle = "metrics-stack";
      description = "Metrics spool directory must be mounted writable before starting collectors.";
      preAction = {
        command = [ "/usr/bin/test" "-w" "/var/lib/metrics" ];
        expectExit = 0;
        timeoutSeconds = 10;
      };
      definesClass = "metrics_spool_writable";
    };
  };

  services = {
    metrics-collector = {
      description = "Collects host telemetry on the metrics-sink role holder";
      domain = "linux-systemd-services";
      bundle = "metrics-stack";
      platform = "linux";
      role = "metrics-sink";
      user = "metrics";
      command = [ "/usr/local/bin/metrics-collector" "--config" "/etc/metrics/collector.toml" ];
      workingDirectory = "/var/lib/metrics";
      environment = {
        METRICS_INGEST_KEY = "METRICS_INGEST_KEY";
      };
      systemd = {
        unit = "metrics-collector.service";
      };
      provides = [ "service:metrics-collector" "port:9400" ];
      requires = [ "secret:METRICS_INGEST_KEY" ];
    };

    metrics-forwarder = {
      description = "Forwards collected telemetry upstream";
      domain = "linux-systemd-services";
      bundle = "metrics-stack";
      platform = "linux";
      role = "metrics-sink";
      user = "metrics";
      command = [ "/usr/local/bin/metrics-forwarder" "--upstream" "https://sink.example.invalid" ];
      systemd = {
        unit = "metrics-forwarder.service";
      };
      dependsOn = [ "metrics-collector" ];
      provides = [ "service:metrics-forwarder" ];
      requires = [ "service:metrics-collector" ];
    };
  };

  launchd.writers = {
    domain = {
      description = "Placeholder launchd namespace for cross-platform site model";
      comprehensive = false;
      optOutReason = "not-yet-migrated";
    };
    entries = [
      {
        label = "org.tendcf.execd";
        writer = "tendcf-install";
        repo = "tendcf";
      }
    ];
  };
}
