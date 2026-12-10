{
  description = "Synthetic tendcf nix-darwin passthrough spike";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/8ffbc60b79e394393670d18a3c9a6b3d72aac6eb";
    nix-darwin.url = "github:nix-darwin/nix-darwin/3e25052b70811deed83a9ac706827c04d653c9d0";
    nix-darwin.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nix-darwin, ... }:
    let
      vm = hostName: enabled: nix-darwin.lib.darwinSystem {
        modules = [
          {
            networking.hostName = hostName;
            nixpkgs.hostPlatform = "aarch64-darwin";
            system.primaryUser = "admin";
            system.stateVersion = 6;

            system.defaults.dock.autohide = enabled;
            system.keyboard.enableKeyMapping = true;
            system.keyboard.remapCapsLockToControl = enabled;

            launchd.user.agents.tendcf-drift-probe.serviceConfig = {
              Label = "org.tendcf.spike.drift-probe";
              ProgramArguments = [ "/usr/bin/true" ];
              RunAtLoad = false;
            };

            homebrew = {
              enable = true;
              casks = [ "rectangle" ];
              onActivation = {
                autoUpdate = false;
                upgrade = false;
                cleanup = "none";
              };
            };
          }
        ];
      };
    in {
      darwinConfigurations = {
        tendcf-darwin-spike = vm "tendcf-darwin-spike" true;
        tendcf-darwin-alternate = vm "tendcf-darwin-alternate" false;
      };
    };
}
