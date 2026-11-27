{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = {
    self,
    nixpkgs
  }@inputs:

  let
    system = "x86_64-linux";
    pkgs = nixpkgs.legacyPackages.${system};
    cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
  in
  {
    packages.${system}.default = pkgs.rustPlatform.buildRustPackage {
      pname = "benchmark";
      version = cargoToml.package.version;

      src = self;

      cargoLock = {
        lockFile = ./Cargo.lock;
        outputHashes = {
          "libsignal-core-0.1.0" = "sha256-A8EAHHcBFSD4ZlvFig64g4+eoZQCuqE/qv509hA3I4s=";
        };
      };

      nativeBuildInputs = with pkgs; [ protobuf ];
    };

    devShells.${system}.default = pkgs.mkShell {
      buildInputs = with pkgs; [ cargo protobuf rustc rustfmt ];
      RUST_SRC_PATH = pkgs.rustPlatform.rustLibSrc;
    };
  };
}
