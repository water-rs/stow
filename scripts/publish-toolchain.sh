#!/usr/bin/env bash
set -euo pipefail

repository=ghcr.io/water-rs/stow-toolchain
ref="${repository}:${GITHUB_SHA}-$1"
layer="$2"

with_ghcr_retry() {
  local attempt=1 delay=1 err_file
  err_file="$(mktemp)"
  while true; do
    if "$@" 2>"$err_file"; then
      cat "$err_file" >&2
      rm -f "$err_file"
      return 0
    fi
    cat "$err_file" >&2
    # 7 attempts sleep 1+2+4+8+16+32 = 63s (+ jitter), spanning GHCR's
    # 60-second 44,000/minute sliding window.
    if [ "$attempt" -ge 7 ] || ! grep -Eiq 'toomanyrequests|429|502|503|504|i/o timeout|connection reset' "$err_file"; then
      rm -f "$err_file"
      return 1
    fi
    sleep "$((delay + RANDOM % 2))"
    attempt=$((attempt + 1))
    delay=$((delay * 2))
  done
}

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
