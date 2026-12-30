#!/bin/sh
set -eu
case "${0##*/}" in
    outer) test "$1" = inner || exit 1; exec "$@" ;;
    inner) test "$1" = rustc || exit 1; exec "$@" ;;
    rustc)
        test "$1 $2 $3" = "--print cfg --target" || exit 1
        if test -f "$0.cfg"; then
            read -r PROBE_CFG < "$0.cfg"
        else
            test -f .cargo/config.toml || exit 1
        fi
        test "$PROBE_CFG" != fail || exit 1
        printf '%s\n' "$PROBE_CFG"
        ;;
    *) exit 1 ;;
esac
