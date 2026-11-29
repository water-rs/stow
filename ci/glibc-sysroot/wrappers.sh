#!/usr/bin/env bash
# Write the glibc-2.28 sysroot compiler wrappers into <sysroot-dir>/bin.
#
# Usage: ci/glibc-sysroot/wrappers.sh <sysroot-dir>
#
# PATH shims named after the canonical drivers — rustc's `cc`
# link driver, cc-rs's `cc`/`c++`/`gcc`/`g++` fallbacks, the
# aarch64 leg's `aarch64-linux-gnu-*` toolchain (the published
# compile key carries `linker=aarch64-linux-gnu-gcc` verbatim,
# so PATH must deliver it — a renamed linker would re-key every
# aarch64 unit). Each shim execs the real driver with the
# sysroot's dirs first (-B wins over Debian's host multiarch
# spec dirs, which -L and LIBRARY_PATH lose to) and its headers
# in scope (--sysroot): ≥2.38 headers redirect sscanf/strtol
# to `__isoc23_*` symbols 2.28 cannot serve.
#
# Two header paths the flag alone leaves open. A TU naming
# /usr/include literally (`-I` or `-isystem`, either argv
# form — real crates do this) parses host glibc headers and
# mixes them into sysroot code, so the shim retargets that
# exact path inside the sysroot and keeps `-idirafter
# /usr/include` as the last resort for headers the sysroot
# lacks (non-glibc dev libs the runner still owns). And gcc
# finds libstdc++ headers through its install prefix, not
# --sysroot — the runner's libstdc++ declares
# pthread_cond_clockwait (glibc 2.30+) that the buster
# pthread.h has no decl for — so C++ mode pins the era
# libstdc++ headers the debs ship via -nostdinc++ + explicit
# -I order (baked on for the C++ drivers; a C driver adds it
# only when a C++ TU shows up in argv, since -nostdinc++
# warns on every .c compile). The era headers pin the driver
# too: GCC 13 made `__remove_cv` a built-in trait name, and
# it is an ordinary identifier in libstdc++ 8 — under the
# runner's default every TU including <memory> fails to
# parse (stow#693), so each shim execs the GCC 12 driver of
# its kind. The link had the mirror defect: the driver
# resolves -lstdc++ from its own install dir ahead of the
# sysroot, and the runner's libstdc++.so needs glibc
# 2.33/2.34 symbols 2.28 cannot serve — so each arch gets a
# cxx-link/ directory holding only a libstdc++.so symlink at
# the sysroot's libstdc++.so.6, put first on the link path
# of every shim (a C driver links C++ objects too: rustc
# links through `cc`). That buys an object that needs nothing
# newer than GCC 8's runtime where it is finally linked — a
# C++ object archived into an rlib meets the consumer's own
# libstdc++ — at the cost of the C++20 library libstdc++ 8
# never shipped: a crate needing <format> fails to build and
# stays a cache miss.
#
# And --sysroot does not move every directory the driver
# searches by itself. A cross driver has a tool include
# directory — /usr/aarch64-linux-gnu/include, the runner's own
# cross glibc headers — that it searches before the sysroot's:
# readable, it puts those newer headers in front of the 2.28
# ones; unreadable, as in the build sandbox, gcc stops with
# "stdc-predef.h: Permission denied" and every C compile on
# the aarch64 leg failed (stow#691). So the shim drops the
# driver's whole default list (-nostdinc) and names what
# belongs on it: the compiler's own headers, asked of the
# driver when the shim is written, then the sysroot's.
#
# Everything else a build compiles against is the runner's: a
# -sys crate links a system library through pkg-config
# (openssl-sys, alsa-sys), and the sysroot ships glibc and the
# gcc-8 runtime alone. So after the sysroot's directories the
# shim searches the runner's in the same order — the multiarch
# include directory, then /usr/include, since Ubuntu keeps
# openssl/opensslconf.h apart from the rest of the OpenSSL
# headers (stow#729) — and puts /usr/lib/<triple> last on the
# link path. The sysroot's library directories are named with
# -L ahead of argv as well: a -L in argv — that fallback, or
# the one rustc forwards from a build script's pkg-config
# probe — is searched before the -B directories, and the link
# then took the runner's libc and its GLIBC_2.34 symbols. The
# runner's libraries need the runner's glibc in turn, which an
# executable link — a build script, a test — checks against
# the sysroot's 2.28 and refuses; the shim leaves those
# symbols to the loader (--allow-shlib-undefined, which a
# shared-object link does already), and that loader is the
# runner's, where they resolve. The cost of building against
# the runner's libraries is that a row carries their version:
# openssl-sys turns the OpenSSL release into cfg flags
# (ossl300, …) that are part of the compile key, so its rows
# serve only consumers whose library yields the same flags —
# the others miss and compile locally — and a linked output
# names the runner's sonames in NEEDED, as a local build
# against the same library would.
#
# Deterministic — written every run so a cache-restored
# sysroot and a fresh extract wire the same way. The native
# GCC 12 pair is required — a missing driver used to mean no
# shim, and a build then compiled against the host outside
# the sysroot — while the aarch64 pair stays optional (the
# x86_64 leg has no cross toolchain to ask) but lands both
# or neither.
#
# <system-libs-root> is the lock-extracted tree install.sh
# lands (stow#850): for each shim whose <triple> the root
# carries, the runner's last-resort dirs gain the root's own
# ahead of them — the -L sits after argv (a vendored lib
# keeps winning) but before /usr/lib/<triple>, and the
# -idirafter pair before the runner's. When the root has an
# arm64 half the script also writes the cross pkg-config
# pkgconf:arm64 used to provide, aarch64-linux-gnu-pkg-config,
# execing the native pkg-config with the root's arm64 .pc
# dirs as PKG_CONFIG_LIBDIR (the image's /usr/share/pkgconfig
# stays, as the personality's did).
set -euo pipefail

sysroot="${1:?usage: wrappers.sh <sysroot-dir> [<system-libs-root>]}"
syslibs="${2:-}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "$sysroot/bin"

# A driver the shim execs must exist on PATH: an absent one used to
# mean no shim, and a build then compiled against the
# runner's own toolchain outside the sysroot.
resolve_driver() {
    local name="$1" pkg="$2" path
    path="$(command -v "$name" || true)"
    if [ -z "$path" ] || [ ! -x "$path" ]; then
        echo "wrappers.sh: $name is not executable on PATH — provision the $pkg toolchain" >&2
        exit 1
    fi
    readlink -f "$path"
}

# <arch>/cxx-link holds symlinks for the era C++ and libgcc runtimes —
# libstdc++.so and libgcc_s.so at the sysroot's libraries — so the
# shims' -L resolves -lstdc++ and -lgcc_s there ahead of the driver's
# own install dir (which in Nix splits libgcc_s into a separate output).
# Rewritten every run like the shims.
cxx_link() {
    local arch="$1" triple="$2" stdcxx libgcc
    stdcxx="$sysroot/$arch/usr/lib/$triple/libstdc++.so.6"
    [ -e "$stdcxx" ] || {
        echo "wrappers.sh: $stdcxx does not exist — the sysroot is missing libstdc++6" >&2
        exit 1
    }
    libgcc="$sysroot/$arch/usr/lib/gcc/$triple/8/libgcc_s.so"
    [ -e "$libgcc" ] || {
        echo "wrappers.sh: $libgcc does not exist — the sysroot is missing libgcc-8-dev" >&2
        exit 1
    }
    rm -rf "$sysroot/$arch/cxx-link"
    mkdir -p "$sysroot/$arch/cxx-link"
    ln -s "$stdcxx" "$sysroot/$arch/cxx-link/libstdc++.so"
    ln -s "$libgcc" "$sysroot/$arch/cxx-link/libgcc_s.so"
}

# <arch>/tools holds the architecture's unwrapped assembler/linkers
# (as, ld, ld.bfd, and ld.mold when mold is provisioned) so `-B`
# resolves `-fuse-ld=mold` and default links without mutating /usr.
arch_tools() {
    local arch="$1" prefix="$2" tool src mold_bin
    rm -rf "$sysroot/$arch/tools"
    mkdir -p "$sysroot/$arch/tools"
    for tool in as ld ld.bfd; do
        src="$(command -v "${prefix}${tool}" || true)"
        if [ -n "$src" ] && [ -x "$src" ]; then
            ln -s "$(readlink -f "$src")" "$sysroot/$arch/tools/$tool"
        fi
    done
    mold_bin="$(command -v ld.mold || command -v mold || true)"
    if [ -n "$mold_bin" ] && [ -x "$mold_bin" ]; then
        ln -s "$(readlink -f "$mold_bin")" "$sysroot/$arch/tools/ld.mold"
    fi
}

# Write <arch>/glibc-2.28.specs when the driver bakes Nix store paths
# into its built-in specs or collect2's DEFAULT_LINKER:
# - Strip /nix/store/<hash> from `*link:` so PT_INTERP stays canonical
#   (`/lib64/ld-linux-x86-64.so.2`, `/lib/ld-linux-aarch64.so.1`).
# - When collect2 hardcodes a Nix `binutils-wrapper` DEFAULT_LINKER
#   (as Nixpkgs' cross-GCC does, which ignores `-B` and `-fuse-ld=mold`
#   and injects Nix rpaths), point `*linker:` at <arch>/linker so
#   `-fuse-ld=mold` and default links invoke the unwrapped tools in
#   <arch>/tools directly.
write_specs() {
    local real="$1" arch="$2"
    local specs="$sysroot/$arch/glibc-2.28.specs"
    local linker="$sysroot/$arch/linker"
    local link_spec collect2 need_specs=0

    rm -f "$specs" "$linker"
    link_spec="$("$real" -dumpspecs | awk '/^\*link:/{p=1; next} p{print; exit}')"
    if printf '%s\n' "$link_spec" | grep -q '/nix/store/'; then
        {
            echo '*link:'
            printf '%s\n' "$link_spec" | sed -E 's|/nix/store/[^/[:space:]]+||g'
            echo
        } >> "$specs"
        need_specs=1
    fi

    collect2="$("$real" -print-prog-name=collect2)"
    if [ -x "$collect2" ] && grep -aq 'binutils-wrapper' "$collect2"; then
        cat > "$linker" <<EOF
#!/usr/bin/env bash
set -euo pipefail
ld_name="ld"
ld_args=()
for arg in "\$@"; do
    case "\$arg" in
        -fuse-ld=*)
            ld_name="ld.\${arg#-fuse-ld=}"
            ;;
        -flto|-fno-lto|-flto=*)
            ;;
        *)
            ld_args+=("\$arg")
            ;;
    esac
done
ld_bin="$sysroot/$arch/tools/\$ld_name"
if [ ! -x "\$ld_bin" ]; then
    echo "linker: \$ld_bin is not executable" >&2
    exit 1
fi
exec "\$ld_bin" "\${ld_args[@]}"
EOF
        chmod +x "$linker"
        {
            echo '*linker:'
            echo "$linker"
            echo
        } >> "$specs"
        need_specs=1
    fi

    if (( need_specs )); then
        printf '%s' "-specs=$specs"
    fi
}

write_wrapper() {
    local shim="$1" real="$2" arch="$3" triple="$4" cxx="$5" specs_arg="$6"
    rm -f "$sysroot/bin/$shim"
    local own_include own_include_fixed limits_arg=""
    own_include="$("$real" -print-file-name=include)"
    # Upstream/Nix GCC places its own limits.h/syslimits.h in include-fixed/
    # alongside a fixincluded host pthread.h from glibc 2.38. Exposing the whole
    # include-fixed/ dir would shadow the sysroot's glibc-2.28 pthread.h, so
    # project only limits.h and syslimits.h into <arch>/gcc-limits when needed.
    if [ ! -e "$own_include/limits.h" ]; then
        own_include_fixed="$("$real" -print-file-name=include-fixed)"
        if [ -e "$own_include_fixed/limits.h" ]; then
            rm -rf "$sysroot/$arch/gcc-limits"
            mkdir -p "$sysroot/$arch/gcc-limits"
            ln -s "$own_include_fixed/limits.h" "$sysroot/$arch/gcc-limits/limits.h"
            if [ -e "$own_include_fixed/syslimits.h" ]; then
                ln -s "$own_include_fixed/syslimits.h" "$sysroot/$arch/gcc-limits/syslimits.h"
            fi
            limits_arg="-isystem $sysroot/$arch/gcc-limits"
        fi
    fi
    # The root's dirs precede the runner's last resorts only when
    # the root carries this shim's architecture.
    local ldir="" idirs=""
    if [ -n "$syslibs" ] && [ -d "$syslibs/usr/lib/$triple" ]; then
        ldir="-L$syslibs/usr/lib/$triple"
        idirs="-idirafter $syslibs/usr/include/$triple -idirafter $syslibs/usr/include"
    fi
    sed -e "s|@SYSROOT@|$sysroot|g" \
        -e "s|@OWN_INCLUDE@|$own_include|g" \
        -e "s|@OWN_LIMITS_ARG@|$limits_arg|g" \
        -e "s|@ARCH@|$arch|g" \
        -e "s|@TRIPLE@|$triple|g" \
        -e "s|@CXX@|$cxx|g" \
        -e "s|@REAL@|$real|g" \
        -e "s|@SPECS_ARG@|$specs_arg|g" \
        -e "s|@SYS_LIBS_LDIR@|$ldir|g" \
        -e "s|@SYS_LIBS_IDIRS@|$idirs|g" \
        "$here/wrapper.sh.in" > "$sysroot/bin/$shim"
    chmod +x "$sysroot/bin/$shim"
}

host_cc="$(resolve_driver gcc-12 gcc-12)"
host_cxx="$(resolve_driver g++-12 g++-12)"
cxx_link x86_64 x86_64-linux-gnu
arch_tools x86_64 ""
host_specs="$(write_specs "$host_cc" x86_64)"
write_wrapper cc  "$host_cc"  x86_64 x86_64-linux-gnu 0 "$host_specs"
write_wrapper c++ "$host_cxx" x86_64 x86_64-linux-gnu 1 "$host_specs"
write_wrapper gcc "$host_cc"  x86_64 x86_64-linux-gnu 0 "$host_specs"
write_wrapper g++ "$host_cxx" x86_64 x86_64-linux-gnu 1 "$host_specs"

cross_cc="$(command -v aarch64-linux-gnu-gcc-12 || true)"
cross_cxx="$(command -v aarch64-linux-gnu-g++-12 || true)"
if [ -n "$cross_cc" ] || [ -n "$cross_cxx" ]; then
    # Both or neither — a half-installed cross toolchain is a
    # broken sysroot, not a thinner one.
    cross_cc="$(resolve_driver aarch64-linux-gnu-gcc-12 gcc-12-aarch64-linux-gnu)"
    cross_cxx="$(resolve_driver aarch64-linux-gnu-g++-12 g++-12-aarch64-linux-gnu)"
    cxx_link aarch64 aarch64-linux-gnu
    arch_tools aarch64 "aarch64-linux-gnu-"
    cross_specs="$(write_specs "$cross_cc" aarch64)"
    write_wrapper aarch64-linux-gnu-gcc "$cross_cc"  aarch64 aarch64-linux-gnu 0 "$cross_specs"
    write_wrapper aarch64-linux-gnu-g++ "$cross_cxx" aarch64 aarch64-linux-gnu 1 "$cross_specs"
else
    rm -f "$sysroot/bin/aarch64-linux-gnu-gcc" "$sysroot/bin/aarch64-linux-gnu-g++"
fi

# The cross pkg-config the arm64 .pc files probe through —
# PKG_CONFIG_aarch64_unknown_linux_gnu names it in the job env —
# exists only when the root carries the arm64 half.
if [ -n "$syslibs" ] && [ -d "$syslibs/usr/lib/aarch64-linux-gnu" ]; then
    cat > "$sysroot/bin/aarch64-linux-gnu-pkg-config" <<EOF
#!/usr/bin/env bash
# Written by wrappers.sh (stow#850): what pkgconf:arm64's personality
# provided while the arm64 libraries were dpkg-installed — the arm64
# multiarch .pc dirs, now the lock root's, plus /usr/share/pkgconfig.
exec env PKG_CONFIG_LIBDIR="$syslibs/usr/lib/aarch64-linux-gnu/pkgconfig:$syslibs/usr/share/pkgconfig:/usr/share/pkgconfig" \
    pkg-config "\$@"
EOF
    chmod +x "$sysroot/bin/aarch64-linux-gnu-pkg-config"
else
    rm -f "$sysroot/bin/aarch64-linux-gnu-pkg-config"
fi