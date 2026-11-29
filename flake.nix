{
  description = "Locked Linux host and cross toolchains for stow CI builders";

  inputs = {
    # Pin stable NixOS 26.05 for unwrapped mold 2.41+.
    nixpkgs.url = "https://channels.nixos.org/nixos-26.05/nixexprs.tar.xz";
    # Pin NixOS 23.11 for prebuilt host and aarch64 cross GCC 12 + binutils:
    # the glibc-2.28 sysroot ships Debian buster's libstdc++ 8 headers, which
    # use `__remove_cv` as an identifier that GCC 13+ made a built-in trait
    # (stow#693). GCC 12 was the default stdenv compiler on 23.11, so both
    # native and aarch64 cross derivations are prebuilt on cache.nixos.org.
    nixpkgs-gcc12.url = "https://channels.nixos.org/nixos-23.11/nixexprs.tar.xz";
  };

  outputs = { self, nixpkgs, nixpkgs-gcc12 }:
    let
      systems = [ "x86_64-linux" ];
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
          crossGcc12 = pkgsGcc12.pkgsCross.aarch64-multiplatform.buildPackages.gcc12.cc.out;
          crossBinutils = pkgsGcc12.pkgsCross.aarch64-multiplatform.buildPackages.binutils-unwrapped.out;

          hostEntries = [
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

          crossEntries = [
            { name = "bin/aarch64-linux-gnu-gcc-12"; path = "${crossGcc12}/bin/aarch64-unknown-linux-gnu-gcc"; }
            { name = "bin/aarch64-linux-gnu-g++-12"; path = "${crossGcc12}/bin/aarch64-unknown-linux-gnu-g++"; }
            { name = "bin/aarch64-linux-gnu-ar"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-ar"; }
            { name = "bin/aarch64-linux-gnu-as"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-as"; }
            { name = "bin/aarch64-linux-gnu-ld"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-ld"; }
            { name = "bin/aarch64-linux-gnu-ld.bfd"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-ld.bfd"; }
            { name = "bin/aarch64-linux-gnu-nm"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-nm"; }
            { name = "bin/aarch64-linux-gnu-objcopy"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-objcopy"; }
            { name = "bin/aarch64-linux-gnu-objdump"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-objdump"; }
            { name = "bin/aarch64-linux-gnu-ranlib"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-ranlib"; }
            { name = "bin/aarch64-linux-gnu-readelf"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-readelf"; }
            { name = "bin/aarch64-linux-gnu-strings"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-strings"; }
            { name = "bin/aarch64-linux-gnu-strip"; path = "${crossBinutils}/bin/aarch64-unknown-linux-gnu-strip"; }
          ];
          linux-host-toolchain = pkgsGcc12.linkFarm "stow-linux-host-toolchain" hostEntries;
          linux-x86_64-toolchain = pkgsGcc12.linkFarm "stow-linux-x86_64-toolchain" (hostEntries ++ moldEntries);
          linux-aarch64-toolchain = pkgsGcc12.linkFarm "stow-linux-aarch64-toolchain" (hostEntries ++ moldEntries ++ crossEntries);
        in
        {
          # Host-only GCC 12 + binutils for non-GNU Linux targets (Android, wasm32)
          # whose host proc-macros/build scripts still compile through the glibc-2.28 sysroot.
          inherit linux-host-toolchain;
          # Native x86_64-unknown-linux-gnu leg: host GCC 12 + binutils + mold.
          inherit linux-x86_64-toolchain;
          # Cross aarch64-unknown-linux-gnu leg (and mock-e2e): host + aarch64 GCC 12 + binutils + mold.
          inherit linux-aarch64-toolchain;
          default = linux-aarch64-toolchain;
        }
      );

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShellNoCC {
            packages = [ self.packages.${system}.linux-aarch64-toolchain ];
          };
        }
      );
    };
}
