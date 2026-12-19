{
  description = "JANUS-AOT: Clean-room Apache-2.0 universal AOT binary recompiler across 33 CPU ISAs, 56 formats, and 144 targets";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        py = pkgs.python312;
        janus-aot = py.pkgs.buildPythonApplication {
          pname = "janus-aot";
          version = "1.4.0";
          pyproject = true;
          src = self;

          build-system = with py.pkgs; [ setuptools ];
          dependencies = with py.pkgs; [
            capstone
            pefile
          ];

          doCheck = false;

          meta = with pkgs.lib; {
            description = "Clean-room universal AOT kernel driver, firmware, and userland binary recompiler";
            homepage = "https://janusrecomp.org";
            license = licenses.asl20;
            mainProgram = "janus-aot";
          };
        };
      in
      {
        packages = {
          default = janus-aot;
          janus-aot = janus-aot;
        };

        apps.default = flake-utils.lib.mkApp {
          drv = janus-aot;
          name = "janus-aot";
        };

        devShells.default = pkgs.mkShell {
          packages = [
            janus-aot
            pkgs.llvmPackages_19.clang-unwrapped
            pkgs.llvmPackages_19.lld
            pkgs.binaryen
            pkgs.nodejs_22
            py.pkgs.pytest
          ];
        };
      });
}
