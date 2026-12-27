{
  description = "SerenLink: protocol, device engine, SignalK plugin and verifier";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
  # Official Rust binaries, for the plugin's shell only: nixpkgs has no cached standard library for
  # wasm32-wasip1, and would build LLVM for it.
  inputs.rust-overlay = {
    url = "github:oxalica/rust-overlay";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          # uv and python312 run the independent verifier's checks as CI does (scripts/ci-checks.sh);
          # uv must use this Python, since the builds it downloads do not run on NixOS.
          nativeBuildInputs = with pkgs; [ rustc cargo cargo-nextest clippy rustfmt rust-analyzer python3 python312 uv ];
          env = {
            RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
            RUST_BACKTRACE = "1";
            UV_PYTHON_DOWNLOADS = "never";
          };
        };

        # Builds and tests the SignalK plugin (crates/sl-plugin): the same Rust version with the WASI
        # target, a C compiler for WASI (ring and zstd are C), and Node for a real SignalK server.
        plugin =
          let
            rust = (rust-overlay.lib.mkRustBin { } pkgs).stable.${pkgs.rustc.version}.minimal.override {
              targets = [ "wasm32-wasip1" ];
            };
            wasi = pkgs.pkgsCross.wasi32.stdenv.cc;
          in pkgs.mkShell {
            nativeBuildInputs = [ rust wasi pkgs.nodejs_22 pkgs.python3 pkgs.binaryen ];
            env = {
              CC_wasm32_wasip1 = "${wasi}/bin/${wasi.targetPrefix}cc";
              AR_wasm32_wasip1 = "${wasi.bintools}/bin/${wasi.targetPrefix}ar";
            };
          };
      });
    };
}
