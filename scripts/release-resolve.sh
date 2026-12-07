#!/usr/bin/env bash
# Resolves the commit a push to main releases, or none.
#
# usage: scripts/release-resolve.sh <pushed-sha>
#
# A push to main releases only the merge of a release PR: a pull request from
# a `release-plz-*` branch opened by the release PR App. Its head commit H is
# what ships, and only when H is exactly one commit, the certified commit X,
# plus the version bump, with X carrying the `Certified` status the release
# gate's own `github-actions[bot]` wrote. Anything else that looks like a
# release but is not that fails; a push that is not a release PR's merge
# releases nothing.
#
# Writes `head=<H>` to $GITHUB_OUTPUT (empty when there is nothing to release).
#
# Environment:
#   GITHUB_REPOSITORY  owner/name of the repository
#   GH_TOKEN           token with contents, pull-requests and statuses read
#   GITHUB_API_URL     the REST API root, as Actions sets it
#   RELEASE_PR_AUTHOR  login of the App that opens release PRs, `<slug>[bot]`
#   GITHUB_OUTPUT      step output file
set -euo pipefail

pushed="${1:?usage: release-resolve.sh <pushed-sha>}"
: "${GITHUB_REPOSITORY:?}" "${GH_TOKEN:?}" "${RELEASE_PR_AUTHOR:?}" "${GITHUB_OUTPUT:?}" "${GITHUB_API_URL:?}"

# GET of a repository API path; fails on a non-2xx answer.
api() {
  curl -fsS \
    --header "Authorization: Bearer $GH_TOKEN" \
    --header "Accept: application/vnd.github+json" \
    "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/$1"
}

prs="$(api "commits/$pushed/pulls" \
  | jq -c --arg author "$RELEASE_PR_AUTHOR" '
      [.[] | select(.head.ref | startswith("release-plz-"))
           | select(.user.login == $author)
           | select(.base.ref == "main" and .merged_at != null)]')"
count="$(jq 'length' <<<"$prs")"
if [ "$count" -eq 0 ]; then
  echo "$pushed is not the merge of a release PR; nothing to release"
  echo "head=" >> "$GITHUB_OUTPUT"
  exit 0
fi
if [ "$count" -ne 1 ]; then
  echo "::error::$count release PRs are associated with $pushed" >&2
  exit 1
fi
head="$(jq -r '.[0].head.sha' <<<"$prs")"

# main takes merge commits only, so the second parent of the pushed commit is
# the PR's head: nothing was added to or dropped from the PR in the merge.
second="$(api "commits/$pushed" | jq -r '.parents[1].sha // empty')"
if [ "$second" != "$head" ]; then
  echo "::error::$pushed does not merge the release PR head $head (second parent: ${second:-none})" >&2
  exit 1
fi

parents="$(api "commits/$head" | jq -c '[.parents[].sha]')"
if [ "$(jq 'length' <<<"$parents")" -ne 1 ]; then
  echo "::error::release PR head $head must have exactly one parent (the certified commit); parents: $parents" >&2
  exit 1
fi
certified="$(jq -r '.[0]' <<<"$parents")"

# Determine which packages this release PR bumped: a PR bumping `stow-cli`
# alone may ship under `Certified (cli)` or `Certified`; any other package bump
# requires full `Certified`.
bumped_packages="$(python3 -I - "$certified" "$head" <<'PY'
import subprocess
import sys
import tomllib

base, head = sys.argv[1], sys.argv[2]
files = subprocess.run(
    ["git", "diff", "--no-renames", "--name-only", "-z", base, head],
    check=True,
    capture_output=True,
    text=True,
).stdout.split("\0")

def load_toml(rev: str, path: str) -> dict | None:
    res = subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True, text=True)
    if res.returncode != 0:
        return None
    return tomllib.loads(res.stdout)

bumped = []
for path in files:
    if not path or path.rsplit("/", 1)[-1] != "Cargo.toml":
        continue
    before = load_toml(base, path) or {}
    after = load_toml(head, path) or {}
    pkg_before = before.get("package", {})
    pkg_after = after.get("package", {})
    if pkg_after.get("name") and pkg_before.get("version") != pkg_after.get("version"):
        bumped.append(pkg_after["name"])
    ws_before = before.get("workspace", {}).get("package", {}).get("version")
    ws_after = after.get("workspace", {}).get("package", {}).get("version")
    if ws_before != ws_after:
        bumped.append("<workspace>")

print(" ".join(sorted(set(bumped))))
PY
)"
cli_only=false
if [ "$bumped_packages" = "stow-cli" ]; then
  cli_only=true
fi

# Newest first, 100 a page; every page is read, the Certified status may be
# on any of them.
ok=0
page=1
while :; do
  rows="$(api "commits/$certified/statuses?per_page=100&page=$page")"
  ok=$((ok + $(jq --arg cli_only "$cli_only" '[.[] | select(
      .state == "success"
      and .creator.login == "github-actions[bot]"
      and (.context == "Certified" or ($cli_only == "true" and .context == "Certified (cli)"))
  )] | length' <<<"$rows")))
  [ "$(jq 'length' <<<"$rows")" -lt 100 ] && break
  page=$((page + 1))
done
if [ "$ok" -eq 0 ]; then
  if [ "$cli_only" = "true" ]; then
    echo "::error::$certified, the parent of release PR head $head (stow-cli), has no Certified or Certified (cli) success status from github-actions[bot]" >&2
  else
    echo "::error::$certified, the parent of release PR head $head (packages: ${bumped_packages:-none}), has no Certified success status from github-actions[bot]" >&2
  fi
  exit 1
fi

echo "releasing $head (certified parent $certified, bumped: ${bumped_packages:-none})"
echo "head=$head" >> "$GITHUB_OUTPUT"
