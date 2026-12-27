#!/usr/bin/env bash
set -euo pipefail

repository=ghcr.io/water-rs/stow-toolchain
ref="${repository}:${GITHUB_SHA}-$1"
layer="$2"

# shellcheck source=.github/actions/stow-toolchain/retry.sh
source "$(dirname "$0")/../.github/actions/stow-toolchain/retry.sh"

# Resolve the digest from this push. A tag lookup can lag the write or
# select another run's manifest. Discard stdout from failed retries.
push_manifest() {
  local result
  result="$(oras push --format json "$ref" "$layer")" || return 1
  jq -ejs '
    if length == 1 and (.[0].digest | test("^sha256:[0-9a-f]{64}\\z"))
    then .[0].digest
    else error("expected one pushed manifest digest")
    end
  ' <<<"$result"
}

echo "$GHCR_TOKEN" | oras login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
digest="$(with_ghcr_retry push_manifest)"
with_ghcr_retry cosign sign --yes "${repository}@${digest}"
echo "published ${ref} digest ${digest}"
