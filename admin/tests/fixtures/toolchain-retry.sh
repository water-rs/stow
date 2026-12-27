#!/usr/bin/env bash
# Exercise the actual publisher and downloader with a local registry transcript.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export GITHUB_ACTOR=test GHCR_TOKEN=test GITHUB_SHA=abc TOOLCHAIN_SHA=abc
export digest=sha256:4295025035040000000000000000000000000000000000000000000000000000
export repo=ghcr.io/water-rs/stow-toolchain
export log
log=$(mktemp)
trap 'rm -f "$log"' EXIT

oras() {
  echo "$1" >>"$log"
  case "$1" in
    login) cat >/dev/null ;;
    push|manifest) jq -nc --arg digest "$digest" '{digest:$digest}' ;;
    pull) [[ $2 == "$repo@$digest" ]] ;;
    *) exit 2 ;;
  esac
}
cosign() {
  echo "$1" >>"$log"
  case "$1" in
    sign) [[ $2 == --yes && $3 == "$repo@$digest" ]] || exit 2 ;;
    verify) [[ $2 == "$repo@$digest" ]] || exit 2 ;;
    *) exit 2 ;;
  esac
  if [[ $scenario == recover || $scenario == delayed_signature ]]; then
    if [[ $(grep -c "^$1$" "$log") == 2 ]]; then return 0; fi
  fi
  case "$scenario" in
    delayed_signature) echo 'Error: no signatures found' >&2 ;;
    unrelated) echo "HEAD https://ghcr.io/v2/elsewhere/manifests/$digest: unexpected status code 404 Not Found" >&2 ;;
    forbidden) echo "HEAD https://ghcr.io/v2/water-rs/stow-toolchain/manifests/$digest: unexpected status code 403 Forbidden" >&2 ;;
    *) echo "Error: signing [$repo@$digest]: signing digest: HEAD https://ghcr.io/v2/water-rs/stow-toolchain/manifests/$digest: unexpected status code 404 Not Found" >&2 ;;
  esac
  return 1
}
sleep() { echo delay >>"$log"; }
export -f oras cosign sleep
export scenario
for scenario in recover exhausted unrelated forbidden delayed_signature; do
  : >"$log"
  status=0
  if [[ $scenario == delayed_signature ]]; then
    bash .github/actions/stow-toolchain/pull.sh linux-arm64 out || status=$?
    [[ $status == 0 && $(xargs <"$log") == 'login manifest verify delay verify pull' ]]
    continue
  fi
  bash scripts/publish-toolchain.sh linux-arm64 layer || status=$?
  case "$scenario" in
    recover) [[ $status == 0 && $(xargs <"$log") == 'login push sign delay sign' ]] ;;
    exhausted) [[ $status == 1 && $(grep -c '^sign$' "$log") == 7 && $(grep -c '^push$' "$log") == 1 ]] ;;
    *) [[ $status == 1 && $(xargs <"$log") == 'login push sign' ]] ;;
  esac
done
