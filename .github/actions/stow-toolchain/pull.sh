#!/usr/bin/env bash
# Pull a signed release component into the supplied directory.
set -euo pipefail

# shellcheck source=.github/actions/stow-toolchain/retry.sh
source "$(dirname "$0")/retry.sh"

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
