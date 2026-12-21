#!/usr/bin/env bash
# Pull a signed release component into the supplied directory.
set -euo pipefail

with_ghcr_retry() {
  local pattern='toomanyrequests|(^|[^[:xdigit:]])(429|502|503|504)([^[:xdigit:]]|$)|i/o timeout|connection reset'
  if [ "$1" = cosign ]; then
    # Consecutive lookups of the same digest can report either error.
    pattern="$pattern|^Error: (no signatures found|no valid bundles exist in registry)$"
  fi
  local attempt=1 delay=1 err_file
  err_file="$(mktemp)"
  while true; do
    if "$@" 2>"$err_file"; then
      cat "$err_file" >&2
      rm -f "$err_file"
      return 0
    fi
    cat "$err_file" >&2
    # Seven attempts span GHCR's one-minute window (1+2+4+8+16+32s plus jitter).
    if [ "$attempt" -ge 7 ] || ! grep -Eiq "$pattern" "$err_file"; then
      rm -f "$err_file"
      return 1
    fi
    sleep "$((delay + RANDOM % 2))"
    attempt=$((attempt + 1))
    delay=$((delay * 2))
  done
}

repo="ghcr.io/water-rs/stow-toolchain"
ref="$repo:$TOOLCHAIN_SHA-$1"
echo "$GHCR_TOKEN" | oras login ghcr.io \
  --username "$GITHUB_ACTOR" --password-stdin
digest="$(with_ghcr_retry oras manifest fetch --descriptor "$ref" | jq -er .digest)"
with_ghcr_retry cosign verify "$repo@$digest" \
  --certificate-identity-regexp '^https://github\.com/water-rs/stow/\.github/workflows/toolchain-publish\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-github-workflow-sha "$TOOLCHAIN_SHA" \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
with_ghcr_retry oras pull "$repo@$digest" --output "$2"
