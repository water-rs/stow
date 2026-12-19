#!/usr/bin/env bash
# The production wave's size (stow#775): how many distinct nodes the
# production preheat lanes submit, which the monthly projection
# (`stow-admin traffic-cost project`, the release gate's `Monthly
# projection` job) scales the Preheat cost job's measured per-node costs
# to.
#
#   1. build the admin and registry tools and make sure the rustup toolchain the
#      resolver pins to the stable version is installed
#   2. read the `limit` and `targets` input defaults of
#      .github/workflows/preheat-admin.yml — the wave production runs
#   3. run the two lanes preheat-admin.yml runs — `preheat
#      top-binaries` and `preheat projects submit` over the
#      reviewed preheat/projects.toml — plan-only and concurrently (they
#      are independent): without `--yes` a lane resolves and prints the
#      tasks it would submit. A fresh registry models a new stable
#      compiler with no published coverage. No edge or credential is used.
#   4. `stow-admin preheat cost production` counts the distinct task
#      identities across the lanes and writes
#      $WORK_DIR/production-wave.json; it fails when a lane exited
#      non-zero or planned nothing, because either understates the wave
#
# Why its own job: the dump download plus the resolve takes minutes for
# the binaries lane and up to 100 for the projects lane in production,
# and beside the Preheat cost job's wave it competed for the runner's
# CPUs until that job's timeout. Here nothing else runs.
#
# Every child is bounded by a deadline and killed with its process
# group on exit; a lane that passes its deadline exits 124, which the
# count refuses.
#
# Tunables (env):
#   STOW_PRODUCTION_WAVE_SHARD     all (default) or one release-gate matrix
#                                  shard; also selectable via --shard
#   STOW_PRODUCTION_WAVE_WORK_DIR  work dir instead of a fresh mktemp
#                                  (must be empty)
#   STOW_PRODUCTION_WAVE_LIMIT     --limit of `preheat top-binaries`
#                                  (default: the `limit` input's default
#                                  in preheat-admin.yml)
#   STOW_PRODUCTION_WAVE_TARGETS   comma-separated --targets of every lane
#                                  (default: the `targets` input's
#                                  default in preheat-admin.yml)
#   STOW_PRODUCTION_WAVE_DEADLINE  seconds each lane may take before it
#                                  is killed (default 5400)
#   STOW_RESOLVE_CARGO_HOME        the root every lane's resolve
#                                  CARGO_HOMEs live under — lane <NN>-<name>
#                                  resolves against <root>/<NN>-<name>, so
#                                  the lanes stay parallel; a root kept
#                                  between runs keeps the index and
#                                  .crate bodies (default:
#                                  $WORK_DIR/resolve-cargo, per-run
#                                  scratch)
#   STOW_E2E_TOOLCHAIN             rustup toolchain for the run (default:
#                                  stable)
set -euo pipefail
# Every lane in its own process group, so the cleanup trap can kill
# whole trees by PGID.
set -m

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREHEAT_ADMIN_WORKFLOW="$REPO_ROOT/.github/workflows/preheat-admin.yml"
LANE_DEADLINE="${STOW_PRODUCTION_WAVE_DEADLINE:-5400}"

# The release matrix owns the partition. Download artifacts into separate
# directories so a misplaced lane cannot overwrite the right lane.
matrix="$(yq -o=json -I=0 '.jobs.production-wave.strategy.matrix.shard' "$REPO_ROOT/.github/workflows/release-gate.yml")"
if [ "${1:-}" = --collect ]; then
    [ "$#" -eq 2 ] || { echo "expected --collect <wave directory>" >&2; exit 1; }
    exec python3 - "$2" "$matrix" <<'PY'
import json, sys
from pathlib import Path

root = Path(sys.argv[1])
artifacts = root / "artifacts"
expected = {f"production-wave-lane-{name}": f"{i:02}-{name}"
            for i, name in enumerate(json.loads(sys.argv[2]), 1)}
actual = {p.name for p in artifacts.iterdir()}
if actual != expected.keys():
    sys.exit(f"production wave artifact mismatch: {sorted(actual ^ expected.keys())}")
lanes = root / "lanes"
lanes.mkdir()
for artifact, name in expected.items():
    source = artifacts / artifact
    lane = source / name
    if list(source.iterdir()) != [lane]:
        sys.exit(f"{artifact} must contain only {name}")
    if (lane / "exit").read_text().strip() != "0" or not (lane / "plan.json").stat().st_size:
        sys.exit(f"{name} failed or has no plan")
    lane.rename(lanes / name)
PY
fi

SHARD="${STOW_PRODUCTION_WAVE_SHARD:-all}"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --shard)
            [ "$#" -ge 2 ] || { echo "[production-wave] ERROR: --shard requires a value" >&2; exit 1; }
            SHARD="$2"
            shift 2
            ;;
        --shard=*)
            SHARD="${1#--shard=}"
            shift
            ;;
        *)
            echo "[production-wave] ERROR: unknown argument: $1" >&2
            exit 1
            ;;
    esac
done
if [ "$SHARD" != all ]; then
    project_shards="$(jq -er --arg shard "$SHARD" '
        if index($shard) then length - 1 else error("unknown shard: " + $shard) end
    ' <<<"$matrix")"
fi

export RUSTUP_TOOLCHAIN="${STOW_E2E_TOOLCHAIN:-stable}"

if [ -n "${STOW_PRODUCTION_WAVE_WORK_DIR:-}" ]; then
    WORK_DIR="$STOW_PRODUCTION_WAVE_WORK_DIR"
    if [ -e "$WORK_DIR" ] && [ -n "$(ls -A "$WORK_DIR" 2>/dev/null)" ]; then
        echo "[production-wave] STOW_PRODUCTION_WAVE_WORK_DIR $WORK_DIR is not empty" >&2
        exit 1
    fi
    mkdir -p "$WORK_DIR"
    # Later steps run from other directories; pin a relative value.
    WORK_DIR="$(cd "$WORK_DIR" && pwd)"
else
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/stow-production-wave.XXXXXX")"
fi
LOG_DIR="$WORK_DIR/logs"
LANES_DIR="$WORK_DIR/lanes"
# The resolve root is created after the empty-WORK_DIR check above;
# STOW_RESOLVE_CARGO_HOME may point it at a directory kept between runs
# instead. Each lane gets its own
# subdirectory — the lanes run concurrently and a worker's resolve holds
# cargo's exclusive package-cache lock, so lanes sharing one home would
# serialize against each other.
RESOLVE_ROOT="${STOW_RESOLVE_CARGO_HOME:-$WORK_DIR/resolve-cargo}"
mkdir -p "$LOG_DIR" "$LANES_DIR" "$RESOLVE_ROOT"

# Console output remains available when a full filesystem cannot accept a
# diagnostic artifact. Keep each scan bounded; a failed scan must not replace
# the resolver's exit status.
disk_usage() {
    local phase="$1" status=0
    echo "[production-wave] disk usage: $phase"
    timeout --kill-after=5 30 df -B1 "$RESOLVE_ROOT" "${TMPDIR:-/tmp}" || status=$?
    echo "[production-wave] filesystem scan exited $status"
    status=0
    timeout --kill-after=5 30 du -x -B1 --max-depth=4 "$RESOLVE_ROOT" || status=$?
    echo "[production-wave] resolver directory scan exited $status"
    status=0
    timeout --kill-after=5 30 du -x -B1 --max-depth=1 "${TMPDIR:-/tmp}" || status=$?
    echo "[production-wave] source scratch scan exited $status"
}

LANE_PIDS=()
REGISTRY_PID=

die() {
    echo "[production-wave] ERROR: $*" >&2
    exit 1
}

log() {
    echo "[production-wave] $*"
}

# All PIDs below $1, recursively. Printed one per line.
descendants() {
    local child
    for child in $(pgrep -P "$1" 2>/dev/null); do
        descendants "$child"
        echo "$child"
    done
}

# `timeout` moves its command to a group of its own, so the lane's
# group alone would leave the resolve running: kill every descendant
# by PID as well.
cleanup() {
    local status=$?
    trap - EXIT INT TERM
    local victims=() pid kid
    for pid in ${LANE_PIDS[@]+"${LANE_PIDS[@]}"}; do
        for kid in $(descendants "$pid"); do
            victims+=("$kid")
        done
        victims+=("$pid")
        kill -- "-$pid" 2>/dev/null || true
    done
    if [ ${#victims[@]} -gt 0 ]; then
        kill "${victims[@]}" 2>/dev/null || true
        kill -9 "${victims[@]}" 2>/dev/null || true
    fi
    if [ -n "$REGISTRY_PID" ]; then
        kill "$REGISTRY_PID" 2>/dev/null || true
        wait "$REGISTRY_PID" 2>/dev/null || true
    fi
    disk_usage "exit-$status"
    log "logs: $LOG_DIR; lanes: $LANES_DIR"
    exit "$status"
}
trap cleanup EXIT INT TERM

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found on PATH: $1"
}

require_command cargo
require_command rustc
require_command rustup
require_command timeout
require_command yq

disk_usage start

# The production wave is the one preheat-admin.yml runs, so its defaults
# come from that file rather than a copy here. preheat-cron.yml
# dispatches it with the projects lane on, so both lanes count.
workflow_default() {
    yq ".on.workflow_dispatch.inputs.$1.default" "$PREHEAT_ADMIN_WORKFLOW"
}
LIMIT="${STOW_PRODUCTION_WAVE_LIMIT:-$(workflow_default limit)}"
TARGETS="${STOW_PRODUCTION_WAVE_TARGETS:-$(workflow_default targets | tr ' ' ',')}"
for value in "$LIMIT" "$TARGETS"; do
    case "$value" in
        "" | null) die "could not read the limit and targets from $PREHEAT_ADMIN_WORKFLOW" ;;
    esac
done
RUSTC_VERSION="$(rustc --version | awk '{print $2}')"
[ -n "$RUSTC_VERSION" ] || die "could not detect the rustc version"

# The resolver pins its rustc to the rustup toolchain named by the
# version (`rustup which --toolchain`), so a toolchain under that exact
# version must exist (scripts/mock-e2e.sh has the reasoning).
if ! RUSTUP_TOOLCHAIN="$RUSTC_VERSION" rustc --version >/dev/null 2>&1; then
    log "installing rustup toolchain '$RUSTC_VERSION' for the resolver's pin"
    rustup toolchain install --profile minimal "$RUSTC_VERSION" \
        || die "could not install rustup toolchain '$RUSTC_VERSION'"
fi

log "work dir: $WORK_DIR"
log "shard: $SHARD"
log "resolve root: $RESOLVE_ROOT"
log "rustc $RUSTC_VERSION; limit $LIMIT; targets $TARGETS; lane deadline ${LANE_DEADLINE}s"

cd "$REPO_ROOT"
source "$REPO_ROOT/scripts/gate-tools.sh"
gate_tools wave "$LOG_DIR/cargo-build.log" \
    || die "gate tools unavailable — see $LOG_DIR/cargo-build.log"

# Measure the full wave even when the deployed index is warm or still
# carries the previous release's format. The server reports its bound
# address on stdout, so parallel shards never share a port or a registry.
exec 3< <(exec "$BIN/stow-mock-registry" serve --registry-root "$WORK_DIR/registry" \
    --listen 127.0.0.1:0 2>"$LOG_DIR/registry.log")
REGISTRY_PID=$!
IFS= read -r -t 10 registry_addr <&3 || die "registry failed to start — see $LOG_DIR/registry.log"
exec 3<&-
export STOW_REGISTRY_BASE_URL="http://$registry_addr"

# One lane, plan-only: preheat-admin.yml's invocation without `--yes`.
# A lane's failure is recorded in its `exit` file, never fatal here — the
# count refuses it, naming the lane.
plan_lane() {
    local order="$1" lane="$2" status=0
    shift 2
    local dir="$LANES_DIR/$order-$lane"
    mkdir -p "$dir"
    STOW_RESOLVE_CARGO_HOME="$RESOLVE_ROOT/$order-$lane" \
        timeout --kill-after=30 "$LANE_DEADLINE" \
        "$BIN/stow-admin" --json preheat "$@" >"$dir/plan.json" 2>"$dir/stderr.log" || status=$?
    echo "$status" >"$dir/exit"
    log "lane $lane exited $status"
    [ "$status" -eq 0 ] || echo "[production-wave] lane $lane exited $status — see $dir/stderr.log" >&2
}

LANE_NAMES=()

start_lane() {
    plan_lane "$@" &
    LANE_PIDS+=("$!")
    LANE_NAMES+=("$2")
    log "started lane $2 (pid $!)"
}

write_projects_shard() {
    local shard_index="$1" shard_total="$2" out_file="$3"
    require_command python3
    python3 - "$shard_index" "$shard_total" "$REPO_ROOT/preheat/projects.toml" "$out_file" <<'PY'
import json, sys, tomllib
shard_idx = int(sys.argv[1]) - 1
shard_count = int(sys.argv[2])
with open(sys.argv[3], "rb") as f:
    data = tomllib.load(f)
projects = data.get("project", [])
selected = [p for i, p in enumerate(projects) if i % shard_count == shard_idx]
if not selected:
    sys.exit(f"projects shard {shard_idx + 1}/{shard_count} selected 0 projects")
with open(sys.argv[4], "w", encoding="utf-8") as out:
    for entry in selected:
        out.write("[[project]]\n")
        for key, value in entry.items():
            out.write(f"{key} = {json.dumps(value)}\n")
        out.write("\n")
PY
}

case "$SHARD" in
    all)
        start_lane 01 top-binaries top-binaries \
            --targets "$TARGETS" --rustc-version "$RUSTC_VERSION" --limit "$LIMIT"
        start_lane 02 projects projects submit \
            --file "$REPO_ROOT/preheat/projects.toml" \
            --targets "$TARGETS" --rustc-version "$RUSTC_VERSION"
        ;;
    top-binaries)
        start_lane 01 top-binaries top-binaries \
            --targets "$TARGETS" --rustc-version "$RUSTC_VERSION" --limit "$LIMIT"
        ;;
    projects-*)
        shard_num="${SHARD#projects-}"
        printf -v shard_order '%02d' "$((shard_num + 1))"
        shard_file="$WORK_DIR/projects-${shard_num}.toml"
        write_projects_shard "$shard_num" "$project_shards" "$shard_file"
        start_lane "$shard_order" "$SHARD" projects submit \
            --file "$shard_file" \
            --targets "$TARGETS" --rustc-version "$RUSTC_VERSION"
        ;;
esac

for i in "${!LANE_PIDS[@]}"; do
    wait "${LANE_PIDS[$i]}" || die "lane runner ${LANE_NAMES[$i]} failed"
done

"$BIN/stow-admin" preheat cost production \
    --lanes-dir "$LANES_DIR" \
    --out "$WORK_DIR/production-wave.json" \
    | tee "$LOG_DIR/production-wave.log" \
    || die "the production wave count failed — see $LANES_DIR/*/stderr.log"
log "production wave: $WORK_DIR/production-wave.json"
