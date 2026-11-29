# ELF version audits the check-*.sh scripts share. Sourced, not
# run.

# True when version name $1 sorts strictly above the $2
# ceiling — `sort -V` orders the dotted fields.
version_over() {
    [ "$1" != "$2" ] \
        && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]
}

# The highest version name starting with $2 (GLIBC_, GLIBCXX_)
# that ELF $1 references; empty when it references none.
highest_version() {
    readelf -V "$1" | grep -o "$2[0-9][0-9.]*" | sort -Vu | tail -1 || true
}

# Refuse any /nix/store leak in PT_INTERP, DT_RPATH/DT_RUNPATH, or
# strings — target artifacts compiled through Nix-provisioned host
# tools must carry only canonical target interpreter paths and no
# build-host store paths.
audit_no_nix_leak() {
    local file="$1" arch="$2" step="$3"
    local interp expected_interp rpath
    interp="$(readelf -l "$file" | sed -n 's/.*\[Requesting program interpreter: \(.*\)\]/\1/p')"
    if [ -n "$interp" ]; then
        case "$arch" in
            x86_64)  expected_interp="/lib64/ld-linux-x86-64.so.2" ;;
            aarch64) expected_interp="/lib/ld-linux-aarch64.so.1" ;;
            *)       expected_interp="" ;;
        esac
        if [ -n "$expected_interp" ] && [ "$interp" != "$expected_interp" ]; then
            echo "elf-audit: $file ($step): PT_INTERP is $interp, expected $expected_interp" >&2
            return 1
        fi
    fi
    rpath="$(readelf -d "$file" | grep -E '\((RPATH|RUNPATH)\)' || true)"
    if printf '%s\n' "$rpath" | grep -q '/nix/store/'; then
        echo "elf-audit: $file ($step): DT_RPATH/DT_RUNPATH contains /nix/store: $rpath" >&2
        return 1
    fi
    if strings "$file" | grep -q '/nix/store/'; then
        echo "elf-audit: $file ($step): binary contains /nix/store strings" >&2
        return 1
    fi
}
