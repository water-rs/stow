{
  description = "Locked native Linux toolchains for stow CI builders";

  inputs = {
    # Pin stable NixOS 26.05 for unwrapped mold 2.41+.
    nixpkgs.url = "https://channels.nixos.org/nixos-26.05/nixexprs.tar.xz";
    # Pin NixOS 23.11 for prebuilt native GCC 12 + binutils on both
    # x86_64-linux and aarch64-linux: the glibc-2.28 sysroot ships Debian
    # buster's libstdc++ 8 headers, which use `__remove_cv` as an identifier
    # that GCC 13+ made a built-in trait (stow#693). GCC 12 was the default
    # stdenv compiler on 23.11, so both derivations are prebuilt on
    # cache.nixos.org.
    nixpkgs-gcc12.url = "https://channels.nixos.org/nixos-23.11/nixexprs.tar.xz";
  };

  outputs = { self, nixpkgs, nixpkgs-gcc12 }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          pkgsGcc12 = import nixpkgs-gcc12 { inherit system; };

          hostGcc12 = pkgsGcc12.gcc12.cc.out;
          hostBinutils = pkgsGcc12.binutils-unwrapped.out;
          mold = pkgs.mold-unwrapped.out;

          hostEntries = [
            # bindgen loads the host library even for Android and wasm.
            { name = "lib/libclang.so"; path = "${pkgs.llvmPackages.libclang.lib}/lib/libclang.so"; }
            { name = "bin/gcc-12"; path = "${hostGcc12}/bin/gcc"; }
            { name = "bin/g++-12"; path = "${hostGcc12}/bin/g++"; }
            { name = "bin/ar"; path = "${hostBinutils}/bin/ar"; }
            { name = "bin/as"; path = "${hostBinutils}/bin/as"; }
            { name = "bin/ld"; path = "${hostBinutils}/bin/ld"; }
            { name = "bin/ld.bfd"; path = "${hostBinutils}/bin/ld.bfd"; }
            { name = "bin/nm"; path = "${hostBinutils}/bin/nm"; }
            { name = "bin/objcopy"; path = "${hostBinutils}/bin/objcopy"; }
            { name = "bin/objdump"; path = "${hostBinutils}/bin/objdump"; }
            { name = "bin/ranlib"; path = "${hostBinutils}/bin/ranlib"; }
            { name = "bin/readelf"; path = "${hostBinutils}/bin/readelf"; }
            { name = "bin/strings"; path = "${hostBinutils}/bin/strings"; }
            { name = "bin/strip"; path = "${hostBinutils}/bin/strip"; }
          ];

          moldEntries = [
            { name = "bin/mold"; path = "${mold}/bin/mold"; }
            { name = "bin/ld.mold"; path = "${mold}/bin/mold"; }
          ];

          linux-host-toolchain = pkgsGcc12.linkFarm "stow-linux-host-toolchain" hostEntries;
          linux-x86_64-toolchain = pkgsGcc12.linkFarm "stow-linux-x86_64-toolchain" (hostEntries ++ moldEntries);
          linux-aarch64-toolchain = pkgsGcc12.linkFarm "stow-linux-aarch64-toolchain" (hostEntries ++ moldEntries);
        in
        {
          # Host-only GCC 12 + binutils for non-GNU Linux targets (Android, wasm32)
          # whose host proc-macros/build scripts still compile through the glibc-2.28 sysroot.
          inherit linux-host-toolchain;
          # Native x86_64-unknown-linux-gnu leg (and mock-e2e): native GCC 12 + binutils + mold.
          inherit linux-x86_64-toolchain;
          # Native aarch64-unknown-linux-gnu leg: native GCC 12 + binutils + mold.
          inherit linux-aarch64-toolchain;
          default = if system == "aarch64-linux" then linux-aarch64-toolchain else linux-x86_64-toolchain;
        }
      );

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShellNoCC {
            packages = [ self.packages.${system}.default ];
          };
        }
      );
    };
}
