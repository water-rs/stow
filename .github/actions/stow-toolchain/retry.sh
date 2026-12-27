#!/usr/bin/env bash
with_ghcr_retry() {
  local pattern='toomanyrequests|(^|[^[:xdigit:]])(429|502|503|504)([^[:xdigit:]]|$)|i/o timeout|connection reset'
  if [[ $1 == cosign && $2 == verify ]]; then
    # Consecutive lookups of the same digest can report either error.
    pattern="$pattern|^Error: (no signatures found|no valid bundles exist in registry)$"
  fi
  local attempt=1 delay=1 err_file
  err_file="$(mktemp)"
  local lookup=''
  if [[ $1 == cosign && $2 == sign ]]; then
    # The digest from this push may briefly be invisible to cosign's HEAD.
    local image="${!#}"
    lookup="HEAD https://${image%%/*}/v2/${image#*/}"
    lookup="${lookup/@//manifests/}: unexpected status code 404 "
  fi
  while true; do
    if "$@" 2>"$err_file"; then
      cat "$err_file" >&2
      rm -f "$err_file"
      return 0
    fi
    cat "$err_file" >&2
    # Seven attempts span GHCR's one-minute window (1+2+4+8+16+32s plus jitter).
    if [ "$attempt" -ge 7 ] || {
      ! grep -Eiq "$pattern" "$err_file" &&
        { [ -z "$lookup" ] || ! grep -Fq "$lookup" "$err_file"; }
    }; then
      rm -f "$err_file"
      return 1
    fi
    sleep "$((delay + RANDOM % 2))"
    attempt=$((attempt + 1))
    delay=$((delay * 2))
  done
}
