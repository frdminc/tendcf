# Representative pure declarative Nix configuration fixture (synthetic, zero private data).
# Expresses a user-scope profile whose evaluated outputs are materialized under
# `files/` and `profile/` and translated into `user-scope.yml` + Schema v11 goal files.
# On live NixOS hosts, system services stay governed by Nix under the passthrough
# boundary (`supervisor: nixos`, `supervision.coverage: deliberately-unmanaged`).
{
  profileName = "fixture-nix-user-profile";
  nixConf = {
    experimentalFeatures = [ "nix-command" "flakes" ];
    sandbox = true;
    autoOptimiseStore = true;
    maxJobs = "auto";
  };
  files = {
    ".config/nix/nix.conf" = {
      source = "files/nix.conf";
      mode = "0644";
    };
    ".local/bin/nix-env-check" = {
      source = "files/nix-env-check";
      mode = "0755";
    };
  };
  profileSymlinks = {
    ".config/git/config" = "git/config";
    ".config/ripgrep/ripgreprc" = "ripgrep/ripgreprc";
    ".local/bin/profile-banner" = "bin/profile-banner";
  };
}
