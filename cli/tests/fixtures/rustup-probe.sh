#!/bin/sh
set -eu
case "${0##*/}" in
    rustup)
        test "$1" = which && test "$2" = rustc
        read -r compiler < "$SELECTION"
        printf '%s\n' "$compiler"
        ;;
    rustc)
        read -r compiler < "$SELECTION"
        read -r version < "$compiler"
        printf '%s\n' "$1" >> "$PROBES"
        case "$1" in
            -vV) printf 'rustc %s (test)\nhost: test-host\nrelease: %s\n' "$version" "$version" ;;
            --print) test "$2" = sysroot && printf '%s\n' "$compiler" ;;
            *) exit 1 ;;
        esac
        ;;
    *) exit 1 ;;
esac
