#!/usr/bin/env bash
# Drive the docs/MOCK.md recipe end-to-end on loopback:
#
#   1. build the four host binaries and generate a P-256 PKCS#8 key pair
#   2. start stow-mock-registry (28123), the edge under `wrangler dev`
#      (workerd, 8788; bundle built by `skyzen build`), and
#      `stow-build serve` (28124), running the scheduler store reset
#      the deploy pipeline runs before the new build takes traffic
#   3. submit one small registry crate (itoa, latest 1.0.x, host target)
#      through `stow-admin` and wait for the scheduler to report
#      completion via the local CI's `workflow_run` webhook POST
#   4. export the signed artifact index from the registry's records
#      artifacts, publish it back, report each slice to the scheduler
#      gate (`stow-admin index export` + `index publish` +
#      `index report`, as index-publish.yml runs them), then run the same
#      wave by hand through
#      `stow-admin preheat manual` on a crate with a real dependency
#      (walkdir → same-file) so the operations-lane submit and the
#      scheduler's own dispatch chain are exercised, publishing the
#      slices after each layer so the slice report releases the next
#   5. `stow index refresh` + `stow check` a throwaway consumer crate in
#      mock-key verify mode and assert the dependency was served from the
#      cache via local index resolution and a direct digest pull
#   6. the host-side node pipeline (stow#774): `stow-admin preheat plan`
#      snafu-derive@0.9.2 for wasm32-unknown-unknown mints its proc-macro
#      tree as host-side tasks on the runner-family host triple; the
#      batch submits to the scheduler and builds wave by wave — each
#      time the queue drains to gated-but-pending the slices publish so
#      the next layer's gate opens — until every task reports; then the
#      catalog asserts every host dep registered under the host triple
#      at unit_side=host and none under wasm32, and a second consumer
#      (snafu-derive as a normal dependency, heck as a build dependency)
#      `stow check`s natively and under `--target wasm32` with cache
#      hits on every host dep on both invocations
#
# All state (keys, registry root, edge persist dir, stow cache, logs, the
# local-CI dispatch tree) lives under a single work dir so the run never
# touches the developer's real stow or cargo state. Every child process is
# killed on exit by PID — never by pattern.
#
# Tunables (env):
#   STOW_E2E_WORK_DIR        work dir instead of a fresh mktemp (CI log upload)
#   STOW_E2E_TOOLCHAIN       rustup toolchain for the run (default: stable)
#   STOW_E2E_READY_DEADLINE  seconds to wait for each service (default: 600)
#   STOW_E2E_TASK_DEADLINE   seconds to wait for the scheduler (default: 1200)
#   STOW_E2E_EDGE_PORT       port `wrangler dev` binds (default: 8788)
#   STOW_E2E_INSPECTOR_PORT  port the workerd inspector binds (default: 9229)
#   STOW_E2E_REGISTRY_PORT   port `stow-mock-registry serve` binds (default: 28123)
#   STOW_E2E_LOCAL_CI_PORT   port `stow-build serve` binds (default: 28124)
set -euo pipefail
# Job control gives every background service its own process group, so the
# cleanup trap can kill whole trees — including grandchildren like
# wrangler/workerd that outlive a dead supervisor — by PGID, never by name.
set -m

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

EDGE_PORT="${STOW_E2E_EDGE_PORT:-8788}"
INSPECTOR_PORT="${STOW_E2E_INSPECTOR_PORT:-9229}"
# Default ports sit below every OS's ephemeral range (Linux 32768-60999,
# macOS and Windows 49152-65535): inside it, any outbound socket on the
# runner can hold the port, and a loopback connect to a port nobody
# listens on can self-connect, so the in-use check below fired on a
# fresh runner. The overrides exist so two gates can run side by side
# on one machine; shifted runs should keep the same property.
REGISTRY_ADDR="127.0.0.1:${STOW_E2E_REGISTRY_PORT:-28123}"
LOCAL_CI_ADDR="127.0.0.1:${STOW_E2E_LOCAL_CI_PORT:-28124}"
EDGE_URL="http://127.0.0.1:${EDGE_PORT}"
SCHEDULER_URL="${EDGE_URL}/api/v1/scheduler"
# The trusted edge endpoints authenticate GitHub identity — no shared
# token exists. The operator's credential (GH_TOKEN/GITHUB_TOKEN, else
# `gh auth token`) is resolved once here because isolated_env swaps
# HOME/XDG_CONFIG_HOME, which would hide `gh`'s stored login.
EDGE_BEARER="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
if [ -z "$EDGE_BEARER" ]; then
    if command -v gh >/dev/null 2>&1; then
        EDGE_BEARER="$(gh auth token 2>/dev/null || true)"
    fi
fi
READY_DEADLINE="${STOW_E2E_READY_DEADLINE:-600}"
TASK_DEADLINE="${STOW_E2E_TASK_DEADLINE:-1200}"
TASK_CRATE=itoa
TASK_FEATURES='["default"]'
# The host-deps scenario's reproduction input: the proc-macro release
# whose host-side deps went unpublished in production (run 35995412018),
# at the failing task's target spelling.
HOST_DEPS_CRATE=snafu-derive
HOST_DEPS_VERSION=0.9.2
CONSUMER_TARGET=wasm32-unknown-unknown

# `stow-build` pins the task's rustc version via RUSTUP_TOOLCHAIN, so the
# whole run must use a toolchain whose `rustc --version` is itself a
# resolvable rustup toolchain name — a release, never a dated nightly.
export RUSTUP_TOOLCHAIN="${STOW_E2E_TOOLCHAIN:-stable}"

if [ -n "${STOW_E2E_WORK_DIR:-}" ]; then
    WORK_DIR="$STOW_E2E_WORK_DIR"
    if [ -e "$WORK_DIR" ] && [ -n "$(ls -A "$WORK_DIR" 2>/dev/null)" ]; then
        echo "[mock-e2e] STOW_E2E_WORK_DIR $WORK_DIR is not empty" >&2
        exit 1
    fi
    mkdir -p "$WORK_DIR"
    # Later steps run from other directories; pin a relative value.
    WORK_DIR="$(cd "$WORK_DIR" && pwd)"
    # The consumers are standalone projects: `cargo new` inside another
    # workspace joins it and rewrites that workspace's members.
    if (cd "$WORK_DIR" && cargo locate-project --workspace >/dev/null 2>&1); then
        echo "[mock-e2e] STOW_E2E_WORK_DIR $WORK_DIR is inside a cargo workspace" >&2
        exit 1
    fi
else
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/stow-mock-e2e.XXXXXX")"
fi
LOG_DIR="$WORK_DIR/logs"
mkdir -p "$LOG_DIR"

CHILD_PIDS=()
CHILD_NAMES=()

die() {
    echo "[mock-e2e] ERROR: $*" >&2
    exit 1
}

# All PIDs below $1, recursively. Printed one per line.
descendants() {
    local child
    for child in $(pgrep -P "$1" 2>/dev/null); do
        descendants "$child"
        echo "$child"
    done
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    [ -n "${MOCK_MANIFEST:-}" ] && rm -f "$MOCK_MANIFEST"
    local all_pids=() pid kids
    # The command `fg` is currently waiting on (or a substitution's
    # subshell) is a direct child too — kill it with the services so a
    # trap that fires mid-command tears down what it interrupted.
    for pid in $(pgrep -P $$ 2>/dev/null) ${FG_PID:-} ${CHILD_PIDS[@]+"${CHILD_PIDS[@]}"}; do
        # Process-group kill reaches grandchildren reparented after their
        # supervisor died; the descendant walk below is the fallback.
        kill -- "-$pid" 2>/dev/null || true
        kids="$(descendants "$pid")"
        # shellcheck disable=SC2206 # PIDs are plain words; splitting is intended
        [ -n "$kids" ] && all_pids+=($kids)
        all_pids+=("$pid")
    done
    if [ ${#all_pids[@]} -gt 0 ]; then
        kill "${all_pids[@]}" 2>/dev/null || true
        local deadline=$((SECONDS + 10))
        while [ "$SECONDS" -lt "$deadline" ]; do
            local alive=0
            for pid in "${all_pids[@]}"; do
                kill -0 "$pid" 2>/dev/null && alive=$((alive + 1)) || true
            done
            [ "$alive" -eq 0 ] && break
            sleep 1
        done
        kill -9 "${all_pids[@]}" 2>/dev/null || true
    fi
    for pid in ${CHILD_PIDS[@]+"${CHILD_PIDS[@]}"}; do
        kill -9 -- "-$pid" 2>/dev/null || true
    done
    # The detached miss drain logs beside each consumer's target dir,
    # not into LOG_DIR — pull it in so the uploaded artifact carries it
    # (stow#929).
    local drain_log drain_name consumer_dir
    for drain_log in "$WORK_DIR"/*/target/stow-drain.log*; do
        [ -f "$drain_log" ] || continue
        consumer_dir="$(basename "$(dirname "$(dirname "$drain_log")")")"
        drain_name="$(basename "$drain_log")"
        cp "$drain_log" "$LOG_DIR/${drain_name/stow-drain/stow-drain-$consumer_dir}" 2>/dev/null \
            || true
    done
    if [ "$status" -ne 0 ]; then
        # When the trap fires while a command's `>"$LOG_DIR/x.log" 2>&1`
        # redirect is still bound, stderr *is* one of the files below —
        # tailing it back into itself would grow without bound. Collect
        # into a file outside LOG_DIR first; a bare `cat` cannot loop.
        local dump="$WORK_DIR/cleanup-dump.txt" log
        echo "[mock-e2e] FAILED (exit $status) — log tails:" >"$dump"
        for log in "$LOG_DIR"/*.log; do
            [ -e "$log" ] || continue
            echo "===== $log =====" >>"$dump"
            tail -n 80 "$log" >>"$dump" 2>/dev/null || true
        done
        cat "$dump" >&2
    fi
    echo "[mock-e2e] logs: $LOG_DIR"
    exit "$status"
}
trap cleanup EXIT INT TERM

# Process-group leader of the long command the script is waiting on.
# Bash defers a trapped signal until the current foreground child
# returns, so a TERM landing during a minutes-long build or drive would
# never run the trap before the follow-up KILL. `fg` runs such commands
# as a background job and `wait`s on them — `wait` is interruptible, so
# the trap fires at once while the child is still alive for cleanup to
# kill (each `&` job is its own process group under `set -m`).
FG_PID=
fg() {
    "$@" &
    FG_PID=$!
    wait "$FG_PID"
}

# `fg` takes one command; a step that must run in another directory cds
# inside the job subshell first.
in_dir() {
    local dir="$1"
    shift
    ( cd "$dir" && "$@" )
}

# PID of the most recently started service.
SERVICE_PID=""

start_service() {
    local name="$1" log="$2"
    shift 2
    "$@" >"$log" 2>&1 &
    SERVICE_PID=$!
    CHILD_PIDS+=("$SERVICE_PID")
    CHILD_NAMES+=("$name")
    echo "[mock-e2e] started $name (pid $SERVICE_PID), log: $log"
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found on PATH: $1"
}

# Poll a readiness check with a wall-clock deadline. An optional owning PID
# as the third argument fails the wait early when that service has died.
wait_for() {
    local desc="$1" timeout="$2" owner_pid="$3"
    shift 3
    local deadline=$((SECONDS + timeout))
    while :; do
        check_children_alive
        if [ -n "$owner_pid" ] && ! kill -0 "$owner_pid" 2>/dev/null; then
            die "$desc: owning process $owner_pid exited before becoming ready"
        fi
        if "$@" >/dev/null 2>&1; then
            echo "[mock-e2e] $desc: ready"
            return 0
        fi
        [ "$SECONDS" -ge "$deadline" ] && die "timeout after ${timeout}s waiting for $desc"
        sleep 2
    done
}

# Any HTTP response proves the listener is up; used for endpoints whose
# routes are POST-only.
http_listening() {
    curl -s -o /dev/null --max-time 5 "$1"
}

check_children_alive() {
    local i
    for i in "${!CHILD_PIDS[@]}"; do
        kill -0 "${CHILD_PIDS[$i]}" 2>/dev/null || die "${CHILD_NAMES[$i]} exited unexpectedly"
    done
}

# Hermetic user-level state for consumer-side commands: a fresh HOME (which
# is what dirs::config_dir() derives from on macOS), XDG_CONFIG_HOME for
# Linux, and an empty CARGO_HOME so registry downloads stay in the work
# dir. RUSTUP_HOME points back at the real one — `stow-build` resolves
# `rustup_home()` from the real environment inside its sandbox, so the
# toolchain (and the version install above) must live there anyway.
# `ISOLATED_ENV` is set once `RUSTUP_HOME_REAL` is known, below.
# A `CARGO_PROFILE_*` override the calling job exports to speed up its own
# build is dropped: profile settings are part of a unit's identity, and the
# builder publishes under cargo's defaults, so a consumer that inherited
# one would compute a different key and miss for a reason unrelated to
# what this lane tests.
isolated_env() {
    local name
    local -a dropped=(-u CARGO_TARGET_DIR)
    for name in $(compgen -e); do
        case "$name" in
            CARGO_PROFILE_*) dropped+=(-u "$name") ;;
        esac
    done
    env "${dropped[@]}" "${ISOLATED_ENV[@]}" "$@"
}

# Every stow-cli call carries the full mock env — config, cache, verify
# mode, the run's edge URL, and the mock registry as the OCI base — so
# nothing falls back to the developer's real stow config.toml or to GHCR.
# `stow_cli check` inside the consumer crate dir with the index refresh
# interval disabled — the run's own publish pass just landed. Invoked
# through `fg` like the other long commands.
consumer_check() {
    ( cd "$CONSUMER" && STOW_INDEX_REFRESH_SECS=0 stow_cli check "$@" )
}

stow_cli() {
    isolated_env \
        STOW_EDGE_URL="$EDGE_URL" \
        STOW_VERIFY_MODE="mock-key" \
        STOW_CACHE_DIR="$WORK_DIR/stow-cache" \
        "$BIN/stow-cli" "$@"
}

# The export → publish → report → sync pass index-publish.yml drives,
# run per wave: `index export --out-dir` reads and verifies the records
# artifacts (mock-key trust) in one pass, then `index publish` delegates
# each slice's signed push to `stow-mock-registry publish-index`,
# `index report` feeds the scheduler gate's published_slice_rows, and
# Each pass's `new-records.json` delta folds into the cumulative
# catalog the assertions read. The out-dir is fixed across
# calls because its `.prev` sidecars are what the export reads to stamp
# each slice's next generation (a missing `.prev` is legal only at
# generation 1). $1 tags the per-wave log files.
publish_slices() {
    local tag="$1"
    isolated_env \
        "$BIN/stow-admin" index export \
        --out-dir "$WORK_DIR/index-export" \
        --rustc-version "$RUSTC_VERSION" \
        >"$LOG_DIR/index-export-$tag.log" 2>&1 \
        || die "stow-admin index export failed — see $LOG_DIR/index-export-$tag.log"
    # Publish the pass in two phases (`index.*` host-first, then `folded.*`)
    # and report all live slices in ONE call (stow#940).
    isolated_env \
        STOW_MOCK_PRIVATE_KEY_PATH="$WORK_DIR/keys/private.pem" \
        STOW_MOCK_REGISTRY_ROOT="$WORK_DIR/mock-registry" \
        "$BIN/stow-admin" index publish \
        --dir "$WORK_DIR/index-export" \
        >>"$LOG_DIR/index-publish-$tag.log" 2>&1 \
        || die "stow-admin index publish failed — see $LOG_DIR/index-publish-$tag.log"
    local index_files
    index_files="$(python3 -c 'import json,sys
for s in json.load(open(sys.argv[1])):
    if s["index_published"]:
        print(s["index_file"])' "$WORK_DIR/index-export/published.json")" \
        || die "reading $WORK_DIR/index-export/published.json failed"
    local report_files=()
    while read -r index_file; do
        [ -n "$index_file" ] && report_files+=(--file "$WORK_DIR/index-export/$index_file")
    done <<<"$index_files"
    isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc index-publish.yml)" \
        "$BIN/stow-admin" index report "${report_files[@]}" \
        >>"$LOG_DIR/index-report-$tag.log" 2>&1 \
        || die "stow-admin index report failed — see $LOG_DIR/index-report-$tag.log"
    # The records the pass newly folded accumulate into the catalog
    # file the assertions read — the e2e's view of what the signed
    # records say, replacing the old catalog queries.
    [ -f "$WORK_DIR/index-export/new-records.json" ] \
        || die "index export wrote no new-records.json"
    if [ -f "$WORK_DIR/catalog.json" ]; then
        jq -s ".[0].artifacts + .[1]" "$WORK_DIR/index-export/new-records.json" \
            "$WORK_DIR/catalog.json" >"$WORK_DIR/catalog.next.json" \
            || die "catalog merge failed"
        mv "$WORK_DIR/catalog.next.json" "$WORK_DIR/catalog.json"
    else
        jq .artifacts "$WORK_DIR/index-export/new-records.json" > "$WORK_DIR/catalog.json"
    fi
}

# Throwaway-consumer warm-up shared by both scenarios: `cargo fetch`
# fills the isolated CARGO_HOME the way any real consumer machine
# already is — stow's post-pin mirror analysis runs
# `cargo metadata --offline`, which needs the registry index and crate
# sources present locally, and on a truly cold cache stow degrades to
# plain cargo by design (the no-slowdown floor), which would silently
# skip the very path this lane exists to exercise. `stow setup` follows
# in the order a user runs it: on Linux it provisions mold and writes
# the linker selection into the isolated CARGO_HOME's config.toml, and
# a build without that selection refuses to start. $2 tags the logs.
prepare_consumer() {
    local dir="$1" tag="$2"
    (
        cd "$dir"
        isolated_env cargo fetch
    ) >"$LOG_DIR/consumer-fetch-$tag.log" 2>&1 \
        || die "cargo fetch failed — see $LOG_DIR/consumer-fetch-$tag.log"
    (
        cd "$dir"
        stow_cli setup
    ) >"$LOG_DIR/stow-setup-$tag.log" 2>&1 \
        || die "stow setup failed — see $LOG_DIR/stow-setup-$tag.log"
    [ -f "$WORK_DIR/cargo-home/config.toml" ] \
        || die "stow setup wrote no $WORK_DIR/cargo-home/config.toml"
}

# Detached journal work can still hold the state database after a check
# exits. Let SQLite wait for that transaction, with a bounded failure.
read_cache_stats() {
    sqlite3 -cmd '.timeout 5000' "$WORK_DIR/stow-cache/state-v3.sqlite3" "$@"
}

# crate_stats is the CLI's own evidence a unit was served from the
# signed slice rather than compiled: every named crate (canonical rustc
# spelling — dashes are underscores) must show at least $1 cumulative
# hits and zero errors.
assert_served() {
    local min_hits="$1" dep canonical hits errors
    shift
    local state_db="$WORK_DIR/stow-cache/state-v3.sqlite3"
    [ -f "$state_db" ] || die "stow state DB missing at $state_db"
    for dep in "$@"; do
        canonical="${dep//-/_}"
        hits="$(read_cache_stats "SELECT COALESCE(SUM(hits),0) FROM crate_stats WHERE crate_name='$canonical'")"
        errors="$(read_cache_stats "SELECT COALESCE(SUM(errors),0) FROM crate_stats WHERE crate_name='$canonical'")"
        echo "[mock-e2e] $dep: hits=$hits errors=$errors"
        [ "$hits" -ge "$min_hits" ] \
            || die "$dep was not served from the cache (hits=$hits, expected at least $min_hits)"
        [ "$errors" -eq 0 ] || die "$dep fetch recorded $errors errors"
    done
}


require_command cargo
require_command rustc
require_command rustup
require_command openssl
require_command curl
require_command jq
require_command sqlite3
require_command python3
require_command skyzen
require_command wrangler

[ -n "$EDGE_BEARER" ] || die \
    "no GitHub credential for the edge's trusted endpoints — set GH_TOKEN or run \`gh auth login\`"

# stow#955: reads keep the push credential, but a mutating route admits
# only the OIDC token of a workflow it names, run on main — `oidc <file>`
# signs one with the mock issuer the edge's key-set fetch reaches. The
# lifetime covers the longest lane a token is handed to.
oidc() {
    "$BIN/stow-mock-registry" oidc-token --workflow "$1" --lifetime-secs 7200
}

RUSTC_VERSION="$(rustc --version | awk '{print $2}')"
HOST_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
RUSTUP_HOME_REAL="$(rustup show home)"
# The environment every stow process of this run gets: its own home,
# config and cargo home, with the real rustup toolchains. Log assertions
# read tracing fields as text, so the caller's color policy cannot apply.
ISOLATED_ENV=(
    HOME="$WORK_DIR/home"
    XDG_CONFIG_HOME="$WORK_DIR/config"
    CARGO_HOME="$WORK_DIR/cargo-home"
    RUSTUP_HOME="$RUSTUP_HOME_REAL"
    STOW_REGISTRY_BASE_URL="http://${REGISTRY_ADDR}"
    STOW_MOCK_PUBLIC_KEY_PATH="$WORK_DIR/keys/public.pem"
    NO_COLOR=1
    CARGO_TERM_COLOR=never
)
[ -n "$RUSTC_VERSION" ] && [ -n "$HOST_TARGET" ] || die "could not detect rustc version/host"

# The build stage re-pins the task version as a rustup toolchain name
# (`RUSTUP_TOOLCHAIN=<semver>`), but a plain semver is only resolvable when
# a toolchain was installed under that version — `stable` alone leaves it
# unresolvable, and `rustup toolchain link` refuses channel-style names.
# Install the pinned release when missing. It lands in the real RUSTUP_HOME
# on purpose: `stow-build` resolves `rustup_home()` from the real
# environment inside the sandbox, so an isolated home would hide it.
if ! RUSTUP_TOOLCHAIN="$RUSTC_VERSION" rustc --version >/dev/null 2>&1; then
    echo "[mock-e2e] installing rustup toolchain '$RUSTC_VERSION' for the sandboxed build pin"
    rustup toolchain install --profile minimal "$RUSTC_VERSION" \
        || die "could not install rustup toolchain '$RUSTC_VERSION'"
fi
resolved="$(RUSTUP_TOOLCHAIN="$RUSTC_VERSION" rustc --version | awk '{print $2}')" \
    || die "rustup cannot resolve toolchain '$RUSTC_VERSION' (run under a release toolchain)"
[ "$resolved" = "$RUSTC_VERSION" ] \
    || die "RUSTUP_TOOLCHAIN=$RUSTC_VERSION resolved to rustc $resolved, expected $RUSTC_VERSION"

echo "[mock-e2e] work dir: $WORK_DIR"
echo "[mock-e2e] toolchain: $RUSTUP_TOOLCHAIN (rustc $RUSTC_VERSION, host $HOST_TARGET)"

# `skyzen build` compiles the edge to wasm32 on the run's toolchain, and
# the host-deps scenario's `--target wasm32` consumer check compiles the
# consumer crate for wasm32 — both need the std, and so does the pinned
# $RUSTC_VERSION toolchain the sandboxed builds re-resolve.
for toolchain in "$RUSTUP_TOOLCHAIN" "$RUSTC_VERSION"; do
    if ! rustup target list --installed --toolchain "$toolchain" \
        | grep -qx "$CONSUMER_TARGET"; then
        echo "[mock-e2e] installing $CONSUMER_TARGET for $toolchain"
        rustup target add --toolchain "$toolchain" "$CONSUMER_TARGET" \
            || die "could not install $CONSUMER_TARGET for $toolchain"
    fi
done

cd "$REPO_ROOT"
source "$REPO_ROOT/scripts/gate-tools.sh"
gate_tools mock "$LOG_DIR/cargo-build.log" fg \
    || die "gate tools unavailable — see $LOG_DIR/cargo-build.log"

# stow#523: typed demand-feed fixtures — the example writes the
# enqueue/queue document, per-hour provider documents, typed
# freeze bodies and the 512 KiB boundary pages the feed harness
# serves and posts below. `T05` starts hidden: the missing-fixture
# leg serves it back later.
fg "$BIN/examples/demand_feed_fixture" "$WORK_DIR/demand-fixtures" \
    || die "demand-feed fixture generation failed"
mv "$WORK_DIR/demand-fixtures/hours/2020-01-01T05.json" \
    "$WORK_DIR/demand-fixtures/2020-01-01T05.json"

# P-256 PKCS#8 key pair — the format sigstore accepts (docs/MOCK.md).
mkdir -p "$WORK_DIR/keys"
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK_DIR/keys/private.pem"
openssl pkcs8 -topk8 -nocrypt -in "$WORK_DIR/keys/private.pem" -out "$WORK_DIR/keys/private.pkcs8.pem"
mv "$WORK_DIR/keys/private.pkcs8.pem" "$WORK_DIR/keys/private.pem"
openssl ec -in "$WORK_DIR/keys/private.pem" -pubout -out "$WORK_DIR/keys/public.pem"

mkdir -p "$WORK_DIR/mock-registry" "$WORK_DIR/edge-state" "$WORK_DIR/local-ci" "$WORK_DIR/stow-cache" \
    "$WORK_DIR/home" "$WORK_DIR/config" "$WORK_DIR/cargo-home"

# Nothing may already hold our ports: a stale listener would make every
# readiness probe pass against the wrong service.
for port in "$EDGE_PORT" "$INSPECTOR_PORT" "${REGISTRY_ADDR##*:}" "${LOCAL_CI_ADDR##*:}"; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        die "port $port is already in use — refusing to probe a foreign service"
    fi
done

start_service mock-registry "$LOG_DIR/mock-registry.log" \
    "$BIN/stow-mock-registry" serve --registry-root "$WORK_DIR/mock-registry" --listen "$REGISTRY_ADDR" \
    --demand-fixtures "$WORK_DIR/demand-fixtures/hours"
# The version ping answers 401 + Bearer challenge, mirroring GHCR — that
# response is the readiness signal AND the auth handshake entry point.
mock_registry_ready() {
    [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://${REGISTRY_ADDR}/v2/")" = "401" ]
}
wait_for "mock registry /v2/" 60 "$SERVICE_PID" mock_registry_ready

# The mock manifest's loopback URLs (the registry and the local-CI
# dispatcher) bake into the edge bundle at `skyzen build` time, so a
# shifted port set needs a manifest rendered for it: a copy of
# Skyzen.mock.toml with the two port strings rewritten, living only
# for the build.
MOCK_MANIFEST="$REPO_ROOT/edge/Skyzen.mock.e2e-$$.toml"
sed -e "s/127\.0\.0\.1:28123/127.0.0.1:${REGISTRY_ADDR##*:}/g" \
    -e "s/127\.0\.0\.1:28124/127.0.0.1:${LOCAL_CI_ADDR##*:}/g" \
    "$REPO_ROOT/edge/Skyzen.mock.toml" >"$MOCK_MANIFEST"

# Build the edge bundle once, then run `wrangler dev --local` (workerd)
# directly — the same command `skyzen dev` would supervise, minus its
# file watcher. The watcher is unusable here: on Linux inotify reports
# every open of the watched Cargo.toml/src files as a change, so each
# rebuild re-triggers itself and readiness never arrives; this lane
# never edits sources, so watching buys nothing.
fg in_dir "$REPO_ROOT/edge" \
    skyzen build --provider cloudflare --manifest "$(basename "$MOCK_MANIFEST")" \
    >"$LOG_DIR/edge-build.log" 2>&1 \
    || die "skyzen build failed — see $LOG_DIR/edge-build.log"
rm -f "$MOCK_MANIFEST"
(
    cd "$REPO_ROOT/edge"
    exec wrangler dev --local --config .skyzen/gen/wrangler.toml \
        --port "$EDGE_PORT" --inspector-port "$INSPECTOR_PORT" \
        --persist-to "$WORK_DIR/edge-state"
) >"$LOG_DIR/edge.log" 2>&1 &
SERVICE_PID=$!
CHILD_PIDS+=("$SERVICE_PID")
CHILD_NAMES+=(edge)
echo "[mock-e2e] started edge (pid $SERVICE_PID), log: $LOG_DIR/edge.log"
# The scheduler Durable Object's schema exists only through the operator
# reset route — deployment work, never request work — so the mock plays
# the deploy's operator: wait only for the listener, then run
# `stow-admin scheduler reset --yes` before any scheduler traffic. A
# status read on an uninitialized store is a 500; the listener probe
# takes the route's response code as its ready signal.
wait_for "edge listener" "$READY_DEADLINE" "$SERVICE_PID" \
    http_listening "$SCHEDULER_URL/status"
fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
    "$BIN/stow-admin" scheduler reset --yes >"$WORK_DIR/scheduler-reset.log" 2>&1 \
    || die "stow-admin scheduler reset failed — see $WORK_DIR/scheduler-reset.log"
echo "[mock-e2e] $(cat "$WORK_DIR/scheduler-reset.log")"
wait_for "edge scheduler status" "$READY_DEADLINE" "$SERVICE_PID" \
    curl -fsS "$SCHEDULER_URL/status"

# stow#860: the uncached health probe answers 200 with its documented
# shape and `cache-control: no-store`; the status read carries
# `no-store` too, so neither can be replayed by Workers Cache.
curl -fsS -D "$WORK_DIR/health.headers" -o "$WORK_DIR/health.json" \
    "$SCHEDULER_URL/health" \
    || die "scheduler health did not answer 200"
jq -e '
    .worker == "ok" and .scheduler == "ok" and
    (.dispatch_frozen | type) == "boolean" and
    has("freeze_trigger") and has("last_run_update_age_seconds")
' "$WORK_DIR/health.json" >/dev/null \
    || die "scheduler health answer misses its shape: $(cat "$WORK_DIR/health.json")"
grep -qi '^cache-control:[[:space:]]*no-store' "$WORK_DIR/health.headers" \
    || die "scheduler health lacks cache-control: no-store"
curl -fsS -D "$WORK_DIR/status.headers" -o /dev/null "$SCHEDULER_URL/status" \
    || die "scheduler status did not answer 200"
grep -qi '^cache-control:[[:space:]]*no-store' "$WORK_DIR/status.headers" \
    || die "scheduler status lacks cache-control: no-store"

# --- stow#523: hourly demand feed ------------------------------------
# The real admin -> authenticated workerd -> scheduler DO -> #522
# demand backend the hourly GitHub cron runs. The mock registry's
# --demand-fixtures dir answers every `analytics_engine/sql` demand
# query with the verbatim fixture file for the requested hour and
# appends one {"hour","served"} JSONL record to
# demand-queries.log, so the harness proves which hours were queried
# and that frozen hours are never re-queried. Corrupt/truncated byte
# streams live only in the mock provider files — the real edge
# endpoint is never faked. All expected identities and demand deltas
# come from the generator's expectations.json, never retyped here.
FEED_ROUTE="$EDGE_URL/api/v1/admin/scheduler/demand-feed"
DEMAND_ROUTE="$EDGE_URL/api/v1/admin/scheduler/demand"
FIXTURES="$WORK_DIR/demand-fixtures"
QUERY_LOG="$WORK_DIR/mock-registry/demand-queries.log"
EXPECT_TASKS="$(jq 'length' "$FIXTURES/expectations.json")"

feed_post() { # sub-route, body-file -> response body (fails on non-2xx)
    curl -fsS -H "Authorization: Bearer $(oidc demand-feed.yml)" \
        -H "Content-Type: application/json" \
        -X POST --data-binary "@$2" "$FEED_ROUTE/$1"
}
feed_post_code() { # sub-route, body-file -> HTTP status only
    curl -s -o /dev/null -w '%{http_code}' \
        -H "Authorization: Bearer $(oidc demand-feed.yml)" \
        -H "Content-Type: application/json" \
        -X POST --data-binary "@$2" "$FEED_ROUTE/$1"
}
demand_post() { # body-file -> demand report body
    curl -fsS -H "Authorization: Bearer $(oidc demand-feed.yml)" \
        -H "Content-Type: application/json" \
        -X POST --data-binary "@$1" "$DEMAND_ROUTE"
}
feed_freeze() { # hour: real begin -> patched-generation pages -> complete
    local hour="$1" gen page
    gen="$(feed_post begin <(jq -nc --arg h "$hour" '{hour:$h}') \
        | tee -a "$LOG_DIR/feed-begin-$hour.json" | jq -r '.generation')"
    [ -n "$gen" ] && [ "$gen" != "null" ] || die "feed begin $hour returned no generation"
    for page in "$FIXTURES/pages/$hour"-page-*.json; do
        jq --argjson g "$gen" '.generation = $g' "$page" >"$WORK_DIR/feed-page.json"
        feed_post page "$WORK_DIR/feed-page.json" >/dev/null \
            || die "feed freeze $hour: page $(basename "$page") rejected"
    done
    jq --argjson g "$gen" '.generation = $g' \
        "$FIXTURES/pages/$hour-complete.json" >"$WORK_DIR/feed-page.json"
    feed_post complete "$WORK_DIR/feed-page.json" >/dev/null \
        || die "feed freeze $hour: complete rejected"
    rm -f "$WORK_DIR/feed-page.json"
}
feed_deliver_until() { # hour: native deliver POSTs until delivered
    local hour="$1" reply
    for _ in 1 2 3 4 5 6 7 8; do
        reply="$(feed_post deliver <(jq -nc --arg h "$hour" '{hour:$h}'))" \
            || die "feed deliver $hour rejected"
        echo "$reply" >>"$LOG_DIR/feed-deliver-$hour.jsonl"
        [ "$(jq -rn --arg r "$reply" '$r|fromjson|.state' 2>/dev/null \
            || echo fail)" = "delivered" ] && return 0
    done
    die "feed deliver $hour never reached delivered"
}
feed_cleanup() { # hour: existing cleanup op drains staged payload pages
    local hour="$1" reply retired=0
    for _ in 1 2 3 4 5 6 7 8; do
        reply="$(feed_post cleanup <(jq -nc --arg h "$hour" '{hour:$h}'))" \
            || die "feed cleanup $hour rejected"
        echo "$reply" >>"$LOG_DIR/feed-cleanup-$hour.jsonl"
        retired=$((retired + $(jq -r '.retired' <<<"$reply")))
        [ "$(jq -r '.remaining' <<<"$reply")" = "false" ] && { echo "$retired"; return 0; }
    done
    die "feed cleanup $hour never reported remaining=false"
}
feed_cli() { # out_file [cli args...] -> prints captured output, CLI exit preserved
    local out_file="$1"; shift
    isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc demand-feed.yml)" \
        "$BIN/stow-admin" scheduler demand-feed --json "$@" \
        >"$out_file" 2>&1
    local status=$?
    cat "$out_file"
    return "$status"
}
feed_status() {
    curl -fsS -H "Authorization: Bearer $EDGE_BEARER" "$FEED_ROUTE/status"
}
feed_watermark() { feed_status | jq -r '.watermark // "null"'; }
feed_unfinished() { feed_status | jq -r '.unfinished.hour // "null"'; }
feed_unfinished_field() { feed_status | jq -r ".unfinished.$1 // \"null\""; }
query_count() { [ -f "$QUERY_LOG" ] && wc -l <"$QUERY_LOG" || echo 0; }
expect_watermark() {
    [ "$(feed_watermark)" = "$1" ] \
        || die "feed watermark is $(feed_watermark), expected $1"
}
expect_unfinished() { # hour state staged_pages
    local u_hour u_state u_pages
    u_hour="$(feed_unfinished)"; u_state="$(feed_unfinished_field state)"
    u_pages="$(feed_unfinished_field staged_pages)"
    [ "$u_hour" = "$1" ] && [ "$u_state" = "$2" ] \
        || die "unfinished is $u_hour/$u_state, expected $1/$2"
    [ -z "${3-}" ] || [ "$u_pages" = "$3" ] \
        || die "unfinished staged_pages is $u_pages, expected $3"
}
expect_query_delta() { # expected_new_queries hour
    local count
    count="$(query_count)"
    [ "$count" -eq "$1" ] || die "provider query count is $count, expected $1"
    [ "$(jq -r '.hour' "$QUERY_LOG" | tail -1)" = "$2" ] \
        || die "last provider query was not for $2"
}

# Every fixture queue row, paged through typed QueueSelector task-id
# chunks the generator serialized with serde_html_form (the admin list
# ceiling is 500; sixty ids per call stays well under it and under URL
# length limits). Independent chunk fetches run under explicit bounded
# concurrency — four in flight, never nine serialized round trips —
# each to its own output file, then merged in input order with every
# failure propagated.
QUEUE_CONCURRENCY=4
fixture_rows() { # out-file: one merged JSON array of QueueTask rows
    # Only the readback children are waited on — an explicit
    # PID:index list, never a bare `wait` (which would hang on the
    # long-lived registry/edge/local-ci services) and never `wait -n`
    # (absent on macOS Bash 3.2). At the bound the oldest child is
    # reaped before the next spawn; each child's own exit status is
    # the evidence — a nonzero curl propagates with its error log.
    local out="$1" index=0 query chunk code pid oldest
    local -a pids=()
    : >"$out"
    rm -f "$WORK_DIR"/queue-part-* "$WORK_DIR"/queue-code-* "$WORK_DIR"/queue-err-*
    jq -r '.[]' "$FIXTURES/queue-selector-queries.json" \
        >"$WORK_DIR/queue-queries.txt"
    while IFS= read -r query; do
        curl -sS -o "$WORK_DIR/queue-part-$index.json" \
            -w '%{http_code}' \
            -H "Authorization: Bearer $EDGE_BEARER" \
            "$EDGE_URL/api/v1/admin/queue?$query" \
            >"$WORK_DIR/queue-code-$index" \
            2>"$WORK_DIR/queue-err-$index" &
        pids+=("$!:$index")
        index=$((index + 1))
        if [ "${#pids[@]}" -ge "$QUEUE_CONCURRENCY" ]; then
            oldest="${pids[0]}"
            pids=("${pids[@]:1}")
            if ! wait "${oldest%%:*}"; then
                die "queue readback chunk ${oldest##*:} failed — see $WORK_DIR/queue-err-${oldest##*:}"
            fi
        fi
    done <"$WORK_DIR/queue-queries.txt"
    for pid in "${pids[@]}"; do
        if ! wait "${pid%%:*}"; then
            die "queue readback chunk ${pid##*:} failed — see $WORK_DIR/queue-err-${pid##*:}"
        fi
    done
    # Merge in numeric request order — never a lexicographic glob.
    for ((chunk = 0; chunk < index; chunk++)); do
        code="$(cat "$WORK_DIR/queue-code-$chunk" 2>/dev/null || echo FAIL)"
        [[ "$code" =~ ^2 ]] \
            || die "queue readback chunk $chunk failed ($code): $(cat "$WORK_DIR/queue-err-$chunk" 2>/dev/null)"
        jq -e 'type == "array"' "$WORK_DIR/queue-part-$chunk.json" >/dev/null 2>&1 \
            || die "queue chunk $chunk is not a JSON array"
        jq -c '.[]' "$WORK_DIR/queue-part-$chunk.json" >>"$out"
    done
}
# task_id -> folded demand map for the fixture set.
fixture_values() { # out-file: {task_id: number}
    fixture_rows "$WORK_DIR/fixture-rows.jsonl"
    jq -s 'map({key: .task_id, value: .demand}) | from_entries' \
        "$WORK_DIR/fixture-rows.jsonl" >"$1"
}
# Assert the whole fixture set: every expected task present exactly
# once, every row non-dispatched.
assert_fixture_rows() {
    local rows uniq bad_status
    rows="$(jq -s 'length' "$WORK_DIR/fixture-rows.jsonl")"
    uniq="$(jq -s '[.[].task_id] | unique | length' "$WORK_DIR/fixture-rows.jsonl")"
    [ "$rows" = "$EXPECT_TASKS" ] && [ "$uniq" = "$EXPECT_TASKS" ] \
        || die "fixture queue rows: $rows rows / $uniq unique, expected $EXPECT_TASKS"
    bad_status="$(jq -s '[.[] | select(.status != "pending" and .status != "blocked")] | length' \
        "$WORK_DIR/fixture-rows.jsonl")"
    [ "$bad_status" = "0" ] \
        || die "fixture tasks must stay non-dispatched, got $bad_status rows outside pending/blocked"
}
# Exact per-task delta check against generated expectations:
# jq exits 0 only when EVERY row's (final - initial) equals the
# generated expected_delta — missing rows produce null and fail.
assert_all_deltas() { # init-map final-map [expectations-file]
    local exp="${3:-$FIXTURES/expectations.json}"
    jq -n --slurpfile init "$1" --slurpfile final "$2" \
        --slurpfile exp "$exp" '
        ($exp[0]) as $e |
        all($e[];
            (($final[0][.task_id] // null) != null) and
            (($init[0][.task_id] // null) != null) and
            (($final[0][.task_id] - $init[0][.task_id]) == .expected_delta))' \
        | grep -qx true \
        || die "fixture demand deltas mismatch — see $WORK_DIR/delta-diff.json"
}
delta_diff() { # init-map final-map [expectations-file] -> writes mismatch report
    local exp="${3:-$FIXTURES/expectations.json}"
    jq -n --slurpfile init "$1" --slurpfile final "$2" \
        --slurpfile exp "$exp" '
        ($exp[0]) | map(select(
            (($final[0][.task_id] // null) == null) or
            (($final[0][.task_id] - ($init[0][.task_id] // 0)) != .expected_delta)) |
            {task_id, crate_name, expected_delta,
             initial: $init[0][.task_id], final: $final[0][.task_id]})' \
        >"$WORK_DIR/delta-diff.json"
}
# Checkpoint the whole set right before a no-effect group.
values_checkpoint() { fixture_values "$WORK_DIR/values-prev.json"; }
# Whole-map equality for the "no demand effect" legs.
assert_values_unchanged() { # before-map
    fixture_values "$WORK_DIR/values-now.json"
    jq -n --slurpfile a "$1" --slurpfile b "$WORK_DIR/values-now.json" '$a[0] == $b[0]' \
        | grep -qx true || die "queue values changed across a no-effect leg"
}

# 1) Real queue tasks through the authenticated submit route: every
# distinct base dep the consumers reference plus 520 consumers sharing
# them as a real DAG. Under the in-memory graph every unpublished tree
# node is dispatchable work, so the `fixture-anchor-*` leaves the bases
# wait on are failed through the admin cancel route the moment the tree
# lands — terminal failures that park every dependent `blocked` (or
# pending behind a blocked base), the hold the old absent-dep rows had.
# Nothing fixture-side can dispatch under the ordinary gate; no dispatch
# setting changes.
echo "[mock-e2e] demand feed: submitting fixture queue tasks"
submit_code="$(curl -s -o "$LOG_DIR/submit-fixture.json" -w '%{http_code}' \
    -H "Authorization: Bearer $(oidc operations.yml)" -H "Content-Type: application/json" \
    -X POST --data-binary @"$FIXTURES/enqueue.json" \
    "$EDGE_URL/api/v1/scheduler/tasks/submit")"
[ "$submit_code" -ge 200 ] && [ "$submit_code" -lt 300 ] \
    || die "fixture submit failed ($submit_code): $(cat "$LOG_DIR/submit-fixture.json")"
# stow#955: an operator route refuses a user token, another workflow's
# token and the operations workflow's own token from another ref — each
# before the body is read.
for refused in "$EDGE_BEARER" "$(oidc preheat-admin.yml)" \
    "$("$BIN/stow-mock-registry" oidc-token --workflow operations.yml --ref refs/heads/feature)"; do
    refused_code="$(curl -s -o /dev/null -w '%{http_code}' \
        -H "Authorization: Bearer $refused" -H "Content-Type: application/json" \
        -X POST --data-binary @"$FIXTURES/anchor-selector.json" \
        "$EDGE_URL/api/v1/admin/queue/cancel")"
    [ "$refused_code" = 401 ] \
        || die "queue/cancel answered $refused_code to a credential it must refuse"
done
cancel_out="$(curl -s -o "$LOG_DIR/cancel-anchors.json" -w '%{http_code}' \
    -H "Authorization: Bearer $(oidc operations.yml)" -H "Content-Type: application/json" \
    -X POST --data-binary @"$FIXTURES/anchor-selector.json" \
    "$EDGE_URL/api/v1/admin/queue/cancel")"
[ "$cancel_out" -ge 200 ] && [ "$cancel_out" -lt 300 ] \
    || die "anchor cancel failed ($cancel_out): $(cat "$LOG_DIR/cancel-anchors.json")"
anchor_count="$(jq '.task_ids | length' "$FIXTURES/anchor-selector.json")"
[ "$(jq -r '.affected' "$LOG_DIR/cancel-anchors.json")" = "$anchor_count" ] \
    || die "anchor cancel touched $(cat "$LOG_DIR/cancel-anchors.json"), expected $anchor_count"
# The anchors sit in `failed` for the rest of the run: every
# `failed`-count poll below measures a delta over this baseline, never
# the absolute.
BASE_FAILED="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" | jq -r '.failed')"
[ "$BASE_FAILED" = "$anchor_count" ] \
    || die "status reports $BASE_FAILED failed tasks, expected the $anchor_count cancelled anchors"
fixture_rows "$WORK_DIR/fixture-rows.jsonl"
assert_fixture_rows
jq -s 'map({key: .task_id, value: .demand}) | from_entries' \
    "$WORK_DIR/fixture-rows.jsonl" >"$WORK_DIR/values-init.json"

# 5) Bootstrap gap scenario: freeze future T04 (3 pages) AND T00 with
# no watermark, deliver T00, then default CLI runs fill T01..T03 from
# the provider while T04's frozen bytes stay untouched; once T04 is
# canonical its original pages resume with no query.
echo "[mock-e2e] demand feed: freeze T00 + T04 (bootstrap, no watermark)"
feed_freeze 2020-01-01T00
feed_freeze 2020-01-01T04
feed_deliver_until 2020-01-01T00
expect_watermark 2020-01-01T00
expect_unfinished 2020-01-01T04 complete 3

echo "[mock-e2e] demand feed: canonical T01/T02/T03 fill under frozen T04"
q="$(query_count)"
feed_out="$LOG_DIR/demand-feed-01.json"
fg feed_cli "$feed_out" || die "demand-feed T01 failed -- see $feed_out"
[ "$(jq -r '.hour' "$feed_out")" = "2020-01-01T01" ] \
    && [ "$(jq -r '.state' "$feed_out")" = "delivered" ] \
    || die "demand-feed T01 unexpected report: $(cat "$feed_out")"
expect_watermark 2020-01-01T01
expect_unfinished 2020-01-01T04 complete 3
expect_query_delta $((q + 1)) 2020-01-01T01
feed_out="$LOG_DIR/demand-feed-02.json"
fg feed_cli "$feed_out" || die "demand-feed T02 failed -- see $feed_out"
expect_watermark 2020-01-01T02
expect_unfinished 2020-01-01T04 complete 3
expect_query_delta $((q + 2)) 2020-01-01T02

# Explicit leap past the canonical gap refuses before any query/write.
values_checkpoint
feed_out="$LOG_DIR/demand-feed-04-leap.json"
if fg feed_cli "$feed_out" --hour 2020-01-01T04; then
    die "demand-feed T04 should refuse while T03 is the canonical cursor"
fi
expect_query_delta $((q + 2)) 2020-01-01T02
expect_watermark 2020-01-01T02
assert_values_unchanged "$WORK_DIR/values-prev.json"

feed_out="$LOG_DIR/demand-feed-03.json"
fg feed_cli "$feed_out" || die "demand-feed T03 failed -- see $feed_out"
expect_watermark 2020-01-01T03
expect_query_delta $((q + 3)) 2020-01-01T03

q="$(query_count)"
feed_out="$LOG_DIR/demand-feed-04.json"
fg feed_cli "$feed_out" || die "demand-feed T04 resume failed -- see $feed_out"
[ "$(jq -r '.state' "$feed_out")" = "delivered" ] \
    || die "demand-feed T04: expected delivered, got $(cat "$feed_out")"
expect_watermark 2020-01-01T04
[ "$(query_count)" = "$q" ] \
    || die "frozen T04 resume must not re-query the provider"
expect_unfinished null null

# 2) Envelope bounds on the real DO stage route: a 1-entry page just
# under the 512KiB framing accepts; the same page just over refuses;
# a 257-entry page refuses on the entry bound alone. Rejections
# stage nothing — the durable status keeps only the accepted page.
echo "[mock-e2e] demand feed: T05 envelope + entry-count bounds"
values_checkpoint
gen="$(feed_post begin <(jq -nc '{hour:"2020-01-01T05"}') | jq -r '.generation')"
[ -n "$gen" ] && [ "$gen" != "null" ] || die "T05 begin returned no generation"
jq --argjson g "$gen" '.generation = $g' "$FIXTURES/boundary/under-page.json" \
    >"$WORK_DIR/feed-page.json"
under_code="$(feed_post_code page "$WORK_DIR/feed-page.json")"
[ "$under_code" -ge 200 ] && [ "$under_code" -lt 300 ] \
    || die "under-boundary page rejected ($under_code)"
jq --argjson g "$gen" '.generation = $g' "$FIXTURES/boundary/over-page.json" \
    >"$WORK_DIR/feed-page.json"
over_code="$(feed_post_code page "$WORK_DIR/feed-page.json")"
[ "$over_code" -ge 400 ] && [ "$over_code" -lt 500 ] \
    || die "oversize page must be refused 4xx, got $over_code"
jq --argjson g "$gen" '.generation = $g' "$FIXTURES/boundary/over-entries-page.json" \
    >"$WORK_DIR/feed-page.json"
entries_code="$(feed_post_code page "$WORK_DIR/feed-page.json")"
[ "$entries_code" -ge 400 ] && [ "$entries_code" -lt 500 ] \
    || die "257-entry page must be refused 4xx, got $entries_code"
expect_unfinished 2020-01-01T05 staging 1
assert_values_unchanged "$WORK_DIR/values-prev.json"

# 3) Provider HTTP error on the canonical hour: T05's fixture was
# hidden, so the resumed materialization rotates the staged boundary
# page, queries, and fails — demand values stay put.
q="$(query_count)"
feed_out="$LOG_DIR/demand-feed-05-missing.json"
if fg feed_cli "$feed_out"; then
    die "demand-feed T05 should fail while its fixture file is absent"
fi
expect_query_delta $((q + 1)) 2020-01-01T05
expect_watermark 2020-01-01T04
expect_unfinished 2020-01-01T05 staging
assert_values_unchanged "$WORK_DIR/values-prev.json"
mv "$FIXTURES/2020-01-01T05.json" "$FIXTURES/hours/2020-01-01T05.json"
feed_out="$LOG_DIR/demand-feed-05.json"
fg feed_cli "$feed_out" || die "demand-feed T05 retry failed -- see $feed_out"
expect_watermark 2020-01-01T05
expect_query_delta $((q + 2)) 2020-01-01T05

# Truncated stream, a late-invalid row (index 300, past the first
# page bound), then a declared-rows mismatch — the parser stages
# completed pages as it streams, so each failure leaves the hour
# staging with pages staged, the watermark unmoved, and zero demand
# effect. The cleanup report then drains the staged payload.
echo "[mock-e2e] demand feed: T06 failure classes"
valid06="$FIXTURES/hours/2020-01-01T06-valid.json"
values_checkpoint
size="$(wc -c <"$valid06")"
q="$(query_count)"
head -c $((size / 2)) "$valid06" >"$FIXTURES/hours/2020-01-01T06.json"
feed_out="$LOG_DIR/demand-feed-06-truncated.json"
if fg feed_cli "$feed_out"; then
    die "demand-feed T06 should fail on a truncated document"
fi
expect_query_delta $((q + 1)) 2020-01-01T06
expect_watermark 2020-01-01T05
expect_unfinished 2020-01-01T06 staging
assert_values_unchanged "$WORK_DIR/values-prev.json"

# 300 > 255, so page 0 already streamed to the DO: the failure leaves
# a genuine partial stage (exactly one page), never a freeze.
jq '.data[300].demand = "not-a-number"' "$valid06" >"$FIXTURES/hours/2020-01-01T06.json"
feed_out="$LOG_DIR/demand-feed-06-badrow.json"
if fg feed_cli "$feed_out"; then
    die "demand-feed T06 should fail on a late-invalid row"
fi
expect_query_delta $((q + 2)) 2020-01-01T06
expect_watermark 2020-01-01T05
expect_unfinished 2020-01-01T06 staging 1
assert_values_unchanged "$WORK_DIR/values-prev.json"

# `.rows` is checked at stream end, so all three pages of the 520-row
# document are already staged when the mismatch fails the run.
jq '.rows = 9999' "$valid06" >"$FIXTURES/hours/2020-01-01T06.json"
feed_out="$LOG_DIR/demand-feed-06-rowcount.json"
if fg feed_cli "$feed_out"; then
    die "demand-feed T06 should fail on a declared-rows mismatch"
fi
expect_query_delta $((q + 3)) 2020-01-01T06
expect_watermark 2020-01-01T05
expect_unfinished 2020-01-01T06 staging 3
assert_values_unchanged "$WORK_DIR/values-prev.json"

# Stale payload retirement follows the real contract: `cleanup` on a
# staging hour retires only pages whose generation is BELOW the
# current attempt — every earlier failed generation was already
# drained by the one bounded retire chunk each retry's `begin`
# performs. So cleanup against the live generation must retire 0 and
# report no remainder, while the 3 current-generation pages stay
# staged under the current attempt.
retired="$(feed_cleanup 2020-01-01T06)"
[ "$retired" = "0" ] \
    || die "cleanup on the live generation must retire 0 pages, retired=$retired"
expect_unfinished 2020-01-01T06 staging 3
gen_before="$(feed_unfinished_field generation)"

# An explicit begin rotates the generation: the new attempt's begin
# retires the obsolete prefix in its one bounded chunk — for this
# 3-page history the whole stale set fits inside it, so
# stale_pages_pending reports no remainder, and the follow-up cleanup
# finds nothing left to drain (begin-retire vs cleanup-drain are the
# two halves of the same bounded contract).
begin_reply="$(feed_post begin <(jq -nc '{hour:"2020-01-01T06"}'))" \
    || die "explicit T06 begin failed"
echo "$begin_reply" >"$LOG_DIR/feed-begin-06-rotate.json"
gen_after="$(jq -r '.generation' <<<"$begin_reply")"
[ "$gen_after" -gt "$gen_before" ] \
    || die "begin must rotate the T06 generation ($gen_before -> $gen_after)"
[ "$(jq -r '.stale_pages_pending' <<<"$begin_reply")" = "false" ] \
    || die "one bounded retire chunk must drain the 3-page obsolete set"
retired="$(feed_cleanup 2020-01-01T06)"
[ "$retired" = "0" ] \
    || die "cleanup after begin's drain must retire 0, retired=$retired"

cp "$valid06" "$FIXTURES/hours/2020-01-01T06.json"
feed_out="$LOG_DIR/demand-feed-06.json"
fg feed_cli "$feed_out" || die "demand-feed T06 retry failed -- see $feed_out"
expect_watermark 2020-01-01T06
expect_query_delta $((q + 4)) 2020-01-01T06
expect_unfinished null null

# Empty canonical hours walk begin -> complete -> delivered and move
# the watermark without touching the queue.
echo "[mock-e2e] demand feed: T07 + T08 empty hours"
values_checkpoint
q="$(query_count)"
feed_out="$LOG_DIR/demand-feed-07.json"
fg feed_cli "$feed_out" || die "demand-feed T07 failed -- see $feed_out"
expect_watermark 2020-01-01T07
expect_query_delta $((q + 1)) 2020-01-01T07
assert_values_unchanged "$WORK_DIR/values-prev.json"

# Leap refusal before any query, then the canonical fill.
feed_out="$LOG_DIR/demand-feed-09-leap.json"
if fg feed_cli "$feed_out" --hour 2020-01-01T09; then
    die "demand-feed T09 should refuse while T08 is canonical"
fi
expect_query_delta $((q + 1)) 2020-01-01T07
feed_out="$LOG_DIR/demand-feed-08.json"
fg feed_cli "$feed_out" || die "demand-feed T08 failed -- see $feed_out"
expect_watermark 2020-01-01T08
expect_query_delta $((q + 2)) 2020-01-01T08

# Schema-broken meta on the canonical hour, then the valid document.
values_checkpoint
cp "$FIXTURES/hours/2020-01-01T09.json" "$WORK_DIR/t09-valid.json"
jq '.meta = [{"bogus": true}]' "$WORK_DIR/t09-valid.json" \
    >"$FIXTURES/hours/2020-01-01T09.json"
feed_out="$LOG_DIR/demand-feed-09-broken.json"
if fg feed_cli "$feed_out"; then
    die "demand-feed T09 should refuse a schema-broken meta"
fi
expect_query_delta $((q + 3)) 2020-01-01T09
expect_watermark 2020-01-01T08
expect_unfinished 2020-01-01T09 staging
assert_values_unchanged "$WORK_DIR/values-prev.json"
mv "$WORK_DIR/t09-valid.json" "$FIXTURES/hours/2020-01-01T09.json"
feed_out="$LOG_DIR/demand-feed-09.json"
fg feed_cli "$feed_out" || die "demand-feed T09 retry failed -- see $feed_out"
expect_watermark 2020-01-01T09
expect_query_delta $((q + 4)) 2020-01-01T09
expect_unfinished null null

# 4) Lost-ACK resume: freeze T10's three pages via the typed routes,
# deliver exactly one page natively and keep the reply — the client
# died before seeing it. The provider file then turns corrupt; the
# real CLI resumes and delivers the two remaining frozen pages with
# zero new queries. Delivered-hour replays are terminal no-ops on
# both the feed route and the #522 demand route.
echo "[mock-e2e] demand feed: T10 freeze / lost-ACK resume"
feed_freeze 2020-01-01T10
fixture_values "$WORK_DIR/values-t10-before.json"
reply="$(feed_post deliver <(jq -nc '{hour:"2020-01-01T10"}'))" \
    || die "T10 single-page deliver failed"
echo "$reply" >"$LOG_DIR/feed-deliver-10-first.json"
[ "$(jq -r '.delivered_page' <<<"$reply")" = "0" ] \
    && [ "$(jq -r '.applied' <<<"$reply")" = "true" ] \
    && [ "$(jq -r '.remaining_pages' <<<"$reply")" = "2" ] \
    && [ "$(jq -r '.touched_tasks' <<<"$reply")" -gt 0 ] \
    || die "T10 first deliver unexpected: $reply"
# The first page's exact prefix effect: every task shows exactly the
# generated page-0 delta — including the untouched ones (zero).
fixture_values "$WORK_DIR/values-t10-page0.json"
delta_diff "$WORK_DIR/values-t10-before.json" "$WORK_DIR/values-t10-page0.json" \
    "$FIXTURES/t10-page0-expectations.json"
assert_all_deltas "$WORK_DIR/values-t10-before.json" "$WORK_DIR/values-t10-page0.json" \
    "$FIXTURES/t10-page0-expectations.json"
q="$(query_count)"
echo 'CORRUPTED upstream document' >"$FIXTURES/hours/2020-01-01T10.json"
feed_out="$LOG_DIR/demand-feed-10.json"
fg feed_cli "$feed_out" || die "demand-feed T10 resume failed -- see $feed_out"
[ "$(jq -r '.state' "$feed_out")" = "delivered" ] \
    && [ "$(jq -r '.staged_pages' "$feed_out")" = "0" ] \
    && [ "$(jq -r '.delivered_pages' "$feed_out")" = "2" ] \
    || die "demand-feed T10: expected delivered/0 staged/2 delivered, got $(cat "$feed_out")"
expect_watermark 2020-01-01T10
[ "$(query_count)" = "$q" ] \
    || die "frozen T10 resume must not query the (now corrupt) provider"
values_checkpoint
# The delivered hour's session is already expired by the resume's own
# cleanup — the replay still answers the terminal no-op, decided from
# the watermark the expiry leaves behind.
reply="$(feed_post deliver <(jq -nc '{hour:"2020-01-01T10"}'))" \
    || die "T10 delivered replay must be an accepted no-op"
echo "$reply" >>"$LOG_DIR/feed-deliver-10-first.json"
[ "$(jq -r '.state' <<<"$reply")" = "delivered" ] \
    && [ "$(jq -r '.delivered_page' <<<"$reply")" = "null" ] \
    && [ "$(jq -r '.applied' <<<"$reply")" = "false" ] \
    && [ "$(jq -r '.touched_tasks' <<<"$reply")" = "0" ] \
    && [ "$(jq -r '.remaining_pages' <<<"$reply")" = "0" ] \
    || die "T10 replay must be a delivered no-op, got $reply"
# The deterministic #522 batch id the first page already accepted:
# replaying it through the demand route writes nothing.
demand_reply="$(demand_post "$FIXTURES/pages/2020-01-01T10-demand-replay.json")" \
    || die "demand replay must be accepted"
echo "$demand_reply" >"$LOG_DIR/demand-replay-10.json"
[ "$(jq -r '.applied' <<<"$demand_reply")" = "false" ] \
    || die "demand replay must report applied=false, got $demand_reply"
assert_values_unchanged "$WORK_DIR/values-prev.json"

# Exact whole-set demand deltas: every one of the 528 fixture tasks
# (all 520 consumers AND every shared base closure) must show exactly
# its generated expected_delta — no spot checks.
echo "[mock-e2e] demand feed: exact whole-set demand deltas"
fixture_values "$WORK_DIR/values-final.json"
delta_diff "$WORK_DIR/values-init.json" "$WORK_DIR/values-final.json"
assert_all_deltas "$WORK_DIR/values-init.json" "$WORK_DIR/values-final.json"
fixture_rows "$WORK_DIR/fixture-rows.jsonl"
assert_fixture_rows

# The provider log: exact per-hour query counts — T00/T04/T10 never
# appear (frozen bytes), T05 twice (missing then valid), T06 four
# times (three failures + retry), T09 twice (broken meta + valid).
echo "[mock-e2e] demand feed: provider query log"
feed_hours="$(jq -r '.hour' "$QUERY_LOG" | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
expected_hours=" 1 2020-01-01T01; 1 2020-01-01T02; 1 2020-01-01T03; 2 2020-01-01T05; 4 2020-01-01T06; 1 2020-01-01T07; 1 2020-01-01T08; 2 2020-01-01T09;"
[ "$feed_hours" = "$expected_hours" ] \
    || die "unexpected provider-query timeline: $feed_hours"

# Consent + sampling stay pinned to the checked-in SQL: weighted
# `sum(_sample_interval * double1)` under deterministic full ordering
# with LIMIT ALL (no engine-side truncation), and consent enforced at
# write time (STOW_NO_ANALYTICS) — the query can only ever see
# identities from consenting rows.
grep -q '_sample_interval \* double1' "$REPO_ROOT/edge/templates/demand_feed.sql" \
    || die "demand feed query lost the weighted sampling estimate"
grep -q 'LIMIT ALL' "$REPO_ROOT/edge/templates/demand_feed.sql" \
    || die "demand feed query lost LIMIT ALL truncation guard"
grep -q 'STOW_NO_ANALYTICS' "$REPO_ROOT/edge/templates/demand_feed.sql" \
    || die "demand feed query lost the consent contract"
# Observability limit, stated honestly: public surfaces expose queue
# values only — aborted/prepared input is proven here as zero value
# effect, and accepted-vs-consumed under real dispatch remains
# measured only by the existing stow#522 native budget drives.

# stow#336: production links every Linux unit against the Debian buster
# (glibc 2.28) sysroot build-crate.yml provisions — the dispatched builds
# link the same way through the same scripts, into a cache dir keyed by
# the deb manifest's hash so each box installs it once. The stow
# binaries themselves were built before this and keep the host glibc;
# the sysroot env is exported only inside the server below.
SYSROOT=""
SYS_LIBS=""
if [ "$(uname -s)" = "Linux" ]; then
    SYSROOT="${XDG_CACHE_HOME:-$HOME/.cache}/stow/glibc-sysroot-$(sha256sum \
        "$REPO_ROOT/ci/glibc-sysroot-debs.txt" | cut -d' ' -f1)"
    if [ ! -d "$SYSROOT" ]; then
        "$REPO_ROOT/ci/glibc-sysroot/install.sh" "$SYSROOT" \
            || die "glibc sysroot install failed"
    fi
    # stow#850: the library root the aarch64 build provisions — the
    # lock's amd64 and arm64 debs extracted under one tree, verified
    # against the lock's sha256; the debs cache keyed by lock hash
    # like the sysroot's manifest does.
    SYS_LIBS="$WORK_DIR/stow-system-libs"
    "$REPO_ROOT/ci/system-libs/install.sh" aarch64-unknown-linux-gnu \
        "${XDG_CACHE_HOME:-$HOME/.cache}/stow/system-debs-$(sha256sum \
            "$REPO_ROOT/ci/system-libs/lock.txt" | cut -d' ' -f1)" \
        "$SYS_LIBS" || die "system-libs install failed"
    # The shims exec the GCC 12 pair, native and cross, plus mold —
    # provisioned by Nix in CI (stow#1756) or on demand locally when Nix
    # is installed.
    if ! command -v gcc-12 >/dev/null 2>&1 \
        || ! command -v g++-12 >/dev/null 2>&1 \
        || ! command -v aarch64-linux-gnu-gcc-12 >/dev/null 2>&1 \
        || ! command -v aarch64-linux-gnu-g++-12 >/dev/null 2>&1 \
        || ! command -v mold >/dev/null 2>&1; then
        if command -v nix >/dev/null 2>&1; then
            nix_tc="$(nix --extra-experimental-features 'nix-command flakes' \
                build --no-link --print-out-paths "$REPO_ROOT#linux-aarch64-toolchain")" \
                || die "nix build of linux-aarch64-toolchain failed"
            export PATH="$nix_tc/bin:$PATH"
        else
            die "missing GCC 12 / aarch64 cross toolchain / mold on PATH — provision via 'nix build .#linux-aarch64-toolchain' or run inside 'nix develop'"
        fi
    fi
    "$REPO_ROOT/ci/glibc-sysroot/wrappers.sh" "$SYSROOT" "$SYS_LIBS" \
        || die "glibc sysroot wrapper write failed"
    "$REPO_ROOT/ci/glibc-sysroot/check-cxx.sh" "$SYSROOT" \
        || die "C++ does not build through the glibc sysroot shims"
    "$REPO_ROOT/ci/glibc-sysroot/check-system-libs.sh" "$SYSROOT" "$SYS_LIBS" \
        || die "a system library does not build through the glibc sysroot shims"
fi

# The dispatch tree (.tmp/local-ci-dispatch) is written under the server's
# cwd; keep it inside the work dir. The builder keeps its own cache: a
# build's slice prefetch must not warm the consumer's cache — a slice it
# caches mid-publish is one the consumer's own ensure would reuse stale.
(
    cd "$WORK_DIR/local-ci"
    # The builds this server runs consume the mock registry and an
    # isolated stow cache, never GHCR or the developer's ~/.stow.
    [ -z "$SYSROOT" ] || eval "$("$REPO_ROOT/ci/glibc-sysroot/env.sh" "$SYSROOT" ${SYS_LIBS:+"$SYS_LIBS"})"
    exec env "${ISOLATED_ENV[@]}" \
        STOW_VERIFY_MODE="mock-key" \
        STOW_CACHE_DIR="$WORK_DIR/ci-cache" \
        SCHEDULER_URL="$SCHEDULER_URL" \
        STOW_EDGE_URL="$EDGE_URL" \
        STOW_GITHUB_WEBHOOK_SECRET="mock-github-webhook-secret" \
        GITHUB_APP_SLUG="mock-stow-ci" \
        STOW_MOCK_PRIVATE_KEY_PATH="$WORK_DIR/keys/private.pem" \
        STOW_MOCK_REGISTRY_ROOT="$WORK_DIR/mock-registry" \
        GH_TOKEN="$EDGE_BEARER" \
        "$BIN/stow-build" serve --listen "$LOCAL_CI_ADDR"
) >"$LOG_DIR/local-ci.log" 2>&1 &
SERVICE_PID=$!
CHILD_PIDS+=("$SERVICE_PID")
CHILD_NAMES+=(local-ci)
echo "[mock-e2e] started local-ci (pid $SERVICE_PID), log: $LOG_DIR/local-ci.log"
wait_for "local CI dispatch endpoint" 60 "$SERVICE_PID" \
    http_listening "http://${LOCAL_CI_ADDR}/dispatch"

# Latest non-yanked 1.0.x, read from the sparse index (one JSON line per
# release) rather than the rate-limited crates.io API.
TASK_VERSION="$(curl -fsS --max-time 30 -H 'User-Agent: stow-mock-e2e' \
    'https://index.crates.io/it/oa/itoa' \
    | jq -rs '[.[] | select(.yanked | not) | .vers | select(startswith("1.0."))]
              | sort_by(split(".") | map(tonumber)) | last // empty')"
[ -n "$TASK_VERSION" ] || die "no non-yanked itoa 1.0.x found on crates.io"
echo "[mock-e2e] submitting $TASK_CRATE $TASK_VERSION features=$TASK_FEATURES target=$HOST_TARGET rustc=$RUSTC_VERSION"

fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
    "$BIN/stow-admin" submit \
    --crate-name "$TASK_CRATE" \
    --version "$TASK_VERSION" \
    --features-json "$TASK_FEATURES" \
    --target "$HOST_TARGET" \
    --rustc-version "$RUSTC_VERSION" \
    --yes \
    >"$LOG_DIR/admin-submit.log" 2>&1 \
    || die "stow-admin submit failed — see $LOG_DIR/admin-submit.log"

# Poll the scheduler until the task completes, fails, or the deadline hits.
deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" 2>/dev/null || true)"
    if [ -n "$status_json" ]; then
        completed="$(jq -r '.completed' <<<"$status_json")"
        failed="$(( $(jq -r '.failed' <<<"$status_json") - BASE_FAILED ))"
        echo "[mock-e2e] scheduler: $status_json"
        [ "$completed" -ge 1 ] && break
        [ "$failed" -ge 1 ] && die "scheduler reported the task failed: $status_json"
    fi
    [ "$SECONDS" -ge "$deadline" ] && die "scheduler did not complete the task within ${TASK_DEADLINE}s (last status: ${status_json:-none})"
    sleep 5
done

# The consumer resolves artifacts through the signed local index, so the
# slices the runs' records feed must exist in the mock registry before
# `stow check` runs — the scheduler's merge decides coverage, so a
# covered graph queues no build once the slice report lands.
fg publish_slices "itoa"

# --- stow#1039: operator dispatch caps --------------------------------
# `dispatch-cap set` then `status` round-trips through the operations
# lane; an edge restart keeps the setting; a lowered cap claims nothing
# until the in-flight runs drain below it — and cancels none of them.
# The three feature-set spellings of the itoa task are the wave's only
# queue content; the queue was drained above and every task completes.
cap_json() {
    isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
        "$BIN/stow-admin" --json dispatch-cap "$@"
}

echo "[mock-e2e] dispatch-cap: status reads the deploy bindings"
cap_json status >"$WORK_DIR/dispatch-cap-status.json" 2>"$LOG_DIR/dispatch-cap-status.log" \
    || die "dispatch-cap status failed — see $WORK_DIR/dispatch-cap-status.json"
jq -e '.max_concurrent_jobs == 3 and .max_concurrent_macos_jobs == 11
       and (.setting | not)' "$WORK_DIR/dispatch-cap-status.json" >/dev/null \
    || die "dispatch-cap status before set: $(cat "$WORK_DIR/dispatch-cap-status.json")"

# Without `--yes` the command prints the plan and changes nothing.
cap_json set --jobs 2 >"$WORK_DIR/dispatch-cap-plan.json" 2>"$LOG_DIR/dispatch-cap-plan.log" \
    || die "dispatch-cap set (plan only) failed — see $WORK_DIR/dispatch-cap-plan.json"
jq -e '.dry_run == true and .plan.max_concurrent_jobs == 2' \
    "$WORK_DIR/dispatch-cap-plan.json" >/dev/null \
    || die "dispatch-cap set without --yes applied a change"
cap_json status | jq -e '.max_concurrent_jobs == 3' >/dev/null \
    || die "a plan-only set changed the caps"

# Two real tasks in flight, then the cap drops below them: both runs
# finish — none is cancelled — and later work runs one at a time.
# memchr carries the three distinct feature sets the cap test needs;
# itoa has only `[]` and `["no-panic"]`.
CAP_CRATE=memchr
CAP_VERSION="$(curl -fsS --max-time 30 -H 'User-Agent: stow-mock-e2e' \
    'https://index.crates.io/me/mc/memchr' \
    | jq -rs '[.[] | select(.yanked | not) | .vers | select(startswith("2."))]
              | sort_by(split(".") | map(tonumber)) | last // empty')"
[ -n "$CAP_VERSION" ] || die "no non-yanked memchr 2.x found on crates.io"
cap_submit() { # features-json out-log
    isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
        "$BIN/stow-admin" submit \
        --crate-name "$CAP_CRATE" --version "$CAP_VERSION" \
        --features-json "$1" --target "$HOST_TARGET" \
        --rustc-version "$RUSTC_VERSION" --yes >"$2" 2>&1
}
# The wave's completed baseline: the four cap-test tasks must each
# add one.
completed_base="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" | jq -r '.completed')"
fg cap_submit '["alloc"]' "$LOG_DIR/cap-submit-alloc.log" \
    || die "dispatch-cap submit alloc failed — see $LOG_DIR/cap-submit-alloc.log"
fg cap_submit '["std"]' "$LOG_DIR/cap-submit-std.log" \
    || die "dispatch-cap submit std failed — see $LOG_DIR/cap-submit-std.log"
deadline=$((SECONDS + 300))
while :; do
    inflight="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" \
        | jq -r '.dispatched + .running')"
    [ "$inflight" -ge 2 ] && break
    [ "$SECONDS" -ge "$deadline" ] \
        && die "dispatch-cap: only $inflight tasks in flight (status: $(curl -fsS --max-time 10 "$SCHEDULER_URL/status" || echo unreachable))"
    sleep 5
done

cap_json set --jobs 1 --macos 1 --yes >"$WORK_DIR/dispatch-cap-set.json" 2>"$LOG_DIR/dispatch-cap-set.log" \
    || die "dispatch-cap set failed — see $WORK_DIR/dispatch-cap-set.json"
jq -e '.dry_run == false and .result.max_concurrent_jobs == 1
       and .result.max_concurrent_macos_jobs == 1
       and .result.setting.actor != null' "$WORK_DIR/dispatch-cap-set.json" >/dev/null \
    || die "dispatch-cap set answer: $(cat "$WORK_DIR/dispatch-cap-set.json")"

# The two runs claimed before the set drain without being cancelled.
# They finish before the edge restarts: their `completed` webhooks are
# posted once, so a restart under them would lose the delivery.
deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" 2>/dev/null || true)"
    if [ -n "$status_json" ]; then
        [ "$(jq -r '.failed' <<<"$status_json")" -gt "$BASE_FAILED" ] \
            && die "dispatch-cap: a run claimed before the set failed: $status_json"
        [ "$(jq -r '.completed' <<<"$status_json")" -ge "$((completed_base + 2))" ] \
            && [ "$(jq -r '.dispatched + .running' <<<"$status_json")" -eq 0 ] && break
    fi
    [ "$SECONDS" -ge "$deadline" ] \
        && die "dispatch-cap: the pre-set runs never drained (status: $status_json)"
    sleep 5
done

# Nothing is in flight here, so no run's webhook meets the down edge.
# The setting is the scheduler's log, not the isolate's memory: a
# restart of the edge must keep it — the restart keeps the persisted
# DO store, never a scheduler reset.
echo "[mock-e2e] dispatch-cap: restarting the edge — the setting must survive"
edge_index=-1
for i in "${!CHILD_NAMES[@]}"; do
    [ "${CHILD_NAMES[$i]}" = edge ] && edge_index=$i
done
[ "$edge_index" -ge 0 ] || die "edge service not tracked"
kill -- "-${CHILD_PIDS[$edge_index]}" 2>/dev/null || true
sleep 2
kill -9 -- "-${CHILD_PIDS[$edge_index]}" 2>/dev/null || true
(
    cd "$REPO_ROOT/edge"
    exec wrangler dev --local --config .skyzen/gen/wrangler.toml \
        --port "$EDGE_PORT" --inspector-port "$INSPECTOR_PORT" \
        --persist-to "$WORK_DIR/edge-state"
# Appended to the one edge log every later check greps.
) >>"$LOG_DIR/edge.log" 2>&1 &
CHILD_PIDS[$edge_index]=$!
wait_for "edge listener (restart)" "$READY_DEADLINE" "${CHILD_PIDS[$edge_index]}" \
    http_listening "$SCHEDULER_URL/status"
wait_for "edge scheduler status (restart)" "$READY_DEADLINE" "${CHILD_PIDS[$edge_index]}" \
    curl -fsS "$SCHEDULER_URL/status"
cap_json status >"$WORK_DIR/dispatch-cap-restart.json" 2>"$LOG_DIR/dispatch-cap-restart.log" \
    || die "dispatch-cap status after restart failed"
jq -e '.max_concurrent_jobs == 1 and .max_concurrent_macos_jobs == 1
       and .setting.actor != null' "$WORK_DIR/dispatch-cap-restart.json" >/dev/null \
    || die "dispatch caps did not survive the restart: $(cat "$WORK_DIR/dispatch-cap-restart.json")"

# Under cap 1, two tasks submitted together run one at a time: the
# second stays queued while the first is in flight, and in-flight work
# never passes the cap.
pending_base="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" | jq -r '.pending')"
fg cap_submit '["use_std"]' "$LOG_DIR/cap-submit-usestd.log" \
    || die "dispatch-cap submit use_std failed — see $LOG_DIR/cap-submit-usestd.log"
fg cap_submit '["logging"]' "$LOG_DIR/cap-submit-logging.log" \
    || die "dispatch-cap submit logging failed — see $LOG_DIR/cap-submit-logging.log"
deadline=$((SECONDS + TASK_DEADLINE))
saw_capped_wait=false
while :; do
    check_children_alive
    status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" 2>/dev/null || true)"
    if [ -z "$status_json" ]; then
        sleep 2
        continue
    fi
    inflight="$(jq -r '.dispatched + .running' <<<"$status_json")"
    pending="$(jq -r '.pending' <<<"$status_json")"
    echo "[mock-e2e] dispatch-cap scheduler: $status_json"
    [ "$inflight" -gt 1 ] \
        && die "in-flight count $inflight exceeded cap 1: $status_json"
    [ "$inflight" -eq 1 ] && [ "$pending" -gt "$pending_base" ] && saw_capped_wait=true
    [ "$(jq -r '.completed' <<<"$status_json")" -ge "$((completed_base + 4))" ] && break
    [ "$(jq -r '.failed' <<<"$status_json")" -gt "$BASE_FAILED" ] \
        && die "dispatch-cap wave reported a failed task: $status_json"
    [ "$SECONDS" -ge "$deadline" ] \
        && die "dispatch-cap: the capped tasks never completed (status: $status_json)"
    sleep 2
done
$saw_capped_wait \
    || die "no task was seen queued behind an in-flight run under cap 1"

# Restore the binding values: a set has no clear, so the recorded
# setting names exactly what the bindings say — the later waves read
# the same caps either way.
cap_json set --jobs 3 --macos 11 --yes >"$WORK_DIR/dispatch-cap-restore.json" 2>"$LOG_DIR/dispatch-cap-restore.log" \
    || die "dispatch-cap restore failed — see $WORK_DIR/dispatch-cap-restore.json"
jq -e '.dry_run == false and .result.max_concurrent_jobs == 3
       and .result.max_concurrent_macos_jobs == 11' \
    "$WORK_DIR/dispatch-cap-restore.json" >/dev/null \
    || die "dispatch-cap restore answer: $(cat "$WORK_DIR/dispatch-cap-restore.json")"

# Exercise the consumer-facing commands before `check`: refresh pulls and
# verifies the signed slice, status reports the cached row set the
# resolver will read.
fg stow_cli index refresh >"$LOG_DIR/index-refresh.log" 2>&1 \
    || die "stow index refresh failed — see $LOG_DIR/index-refresh.log"
fg stow_cli index status >"$LOG_DIR/index-status.log" 2>&1 \
    || die "stow index status failed — see $LOG_DIR/index-status.log"
cat "$LOG_DIR/index-status.log"
grep -q "target: $HOST_TARGET" "$LOG_DIR/index-status.log" \
    || die "index status lists no slice for $HOST_TARGET"
grep -q "rustc-version: $RUSTC_VERSION" "$LOG_DIR/index-status.log" \
    || die "index status lists no slice for rustc $RUSTC_VERSION"
index_rows="$(awk '/^rows: /{print $2}' "$LOG_DIR/index-status.log" | head -1)"
[ "${index_rows:-0}" -ge 1 ] \
    || die "cached index slice is empty (rows=$index_rows) — export/publish lost the task row"

# The same wave, submitted by hand: `preheat manual` resolves the crate
# list in-process and submits one tree per source to the scheduler's
# operations lane (stow#880) — the scheduler then claims and dispatches
# to the local CI server, exactly as the stow-admin submit wave did.
# walkdir carries one unix dep (same-file), so each of the dev and
# release graphs holds two tasks. `--json` puts the submitted plan, task ids
# included, on stdout: the wait below follows exactly those ids.
printf 'walkdir\n' >"$WORK_DIR/manual-crates.txt"
fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
    STOW_MOCK_PRIVATE_KEY_PATH="$WORK_DIR/keys/private.pem" \
    STOW_MOCK_REGISTRY_ROOT="$WORK_DIR/mock-registry" \
    "$BIN/stow-admin" --json preheat manual \
    --crates "$WORK_DIR/manual-crates.txt" \
    --rustc-version "$RUSTC_VERSION" \
    --targets "$HOST_TARGET" \
    --yes \
    >"$WORK_DIR/preheat-manual.json" 2>"$LOG_DIR/preheat-manual.log" \
    || { cat "$LOG_DIR/preheat-manual.log"; die "stow-admin preheat manual failed — see $LOG_DIR/preheat-manual.log"; }
manual_ids="$(jq -c '[.plan[].nodes[].task_id] | unique' "$WORK_DIR/preheat-manual.json")" \
    || die "preheat manual printed no plan — see $WORK_DIR/preheat-manual.json"
manual_total="$(jq 'length' <<<"$manual_ids")"
jq -e '[.plan[].nodes[] | [.crate_name, (.profile // "dev")]] | sort ==
    [["same-file", "dev"], ["same-file", "release"], ["walkdir", "dev"], ["walkdir", "release"]]' \
    "$WORK_DIR/preheat-manual.json" >/dev/null \
    || die "manual wave must contain walkdir and same-file in both dev and release: $manual_ids"

# How the scheduler releases this wave, layer by layer:
#   - the submit claims nothing inline; it arms the alarm, whose pass
#     claims same-file (walkdir's edge to it is unmet) and posts it to
#     the local CI;
#   - same-file's completion only marks the node completed — walkdir's
#     edge is met by a slice report carrying same-file's shapes, never
#     by a finished run, so the wave stalls there until slices publish;
#   - the slice report flips that edge and runs a dispatch pass before
#     it answers, and the local CI lists a run before it answers the
#     dispatch, so walkdir's run exists by the time `index report`
#     returns.
# So: wait for the alarm's first layer, publish each settled layer,
# and require the next layer to be on /tasks right after its publish.
# The final publish folds walkdir's own records in.
MANUAL_DISPATCH_DEADLINE=60
manual_runs() {
    curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" \
        | jq -r --argjson ids "$manual_ids" '
            [.tasks[] | select(.task_id != null and (.task_id | IN($ids[])))] as $runs
            | [($runs | map(.task_id) | unique | length),
               ($runs | map(select(.conclusion == "success") | .task_id) | unique | length),
               ($runs | map(select(.status != "completed")) | length),
               ($runs | map(select(.conclusion != null and .conclusion != "success")) | length)]
            | map(tostring) | join(" ")'
}
manual_layer=0
manual_published=0
dispatch_deadline=$((SECONDS + MANUAL_DISPATCH_DEADLINE))
deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    runs="$(manual_runs)" || die "local CI /tasks read failed during the manual wave"
    read -r seen succeeded open bad <<<"$runs"
    [ "$bad" -eq 0 ] \
        || die "a manual-wave run did not conclude success: $(curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" \
            | jq -c --argjson ids "$manual_ids" '[.tasks[] | select(.task_id != null and (.task_id | IN($ids[])))]')"
    if [ "$open" -eq 0 ] && [ "$succeeded" -gt "$manual_published" ]; then
        manual_layer=$((manual_layer + 1))
        echo "[mock-e2e] manual wave: layer $manual_layer settled ($succeeded/$manual_total succeeded), publishing slices"
        fg publish_slices "manual-$manual_layer"
        manual_published="$succeeded"
        [ "$succeeded" -eq "$manual_total" ] && break
        runs="$(manual_runs)" || die "local CI /tasks read failed after the layer-$manual_layer publish"
        read -r seen succeeded open bad <<<"$runs"
        [ "$seen" -gt "$manual_published" ] \
            || die "manual wave stalled: the layer-$manual_layer slice report released none of the $((manual_total - manual_published)) gated task(s) (scheduler: $(curl -fsS --max-time 10 "$SCHEDULER_URL/status" || echo unreachable))"
        continue
    fi
    [ "$seen" -gt 0 ] || [ "$SECONDS" -lt "$dispatch_deadline" ] \
        || die "scheduler dispatched none of the manual wave's $manual_total task(s) within ${MANUAL_DISPATCH_DEADLINE}s of the submit (scheduler: $(curl -fsS --max-time 10 "$SCHEDULER_URL/status" || echo unreachable))"
    [ "$SECONDS" -lt "$deadline" ] \
        || die "manual wave unfinished after ${TASK_DEADLINE}s: $succeeded/$manual_total succeeded, $open run(s) still open"
    sleep 5
done

# The manual wave's publish must have landed a slice serving walkdir —
# assert the registry view directly so a pipeline-side wait bug cannot
# hide a lost publish.
# The mock registry, like GHCR, serves /v2 only to an anonymous bearer
# minted by its token endpoint.
registry_token="$(curl -fsS --max-time 10 \
    "http://${REGISTRY_ADDR}/token?service=${REGISTRY_ADDR}&scope=repository:water-rs/stow-cache-v2-${RUSTC_VERSION}:pull" \
    | jq -er .token)" \
    || die "mock registry token exchange failed"
curl -fsS --max-time 10 -H "Authorization: Bearer ${registry_token}" \
    "http://${REGISTRY_ADDR}/v2/water-rs/stow-cache-v2-${RUSTC_VERSION}/manifests/index.${HOST_TARGET}.${RUSTC_VERSION}" \
    -o /dev/null \
    || die "index slice index.${HOST_TARGET}.${RUSTC_VERSION} missing after the manual wave"

# stow#880 — one task id, one build, however many submissions.
# `preheat manual` resolves unicode-ident and submits it through the
# operations lane in both profiles; `stow-admin submit` posts the identical
# dev task right behind. The scheduler merges by task id, so the second
# submit inserts nothing and each profile has exactly one built run.
UNICODE_VERSION="$(curl -fsS --max-time 30 -H 'User-Agent: stow-mock-e2e' \
    'https://index.crates.io/un/ic/unicode-ident' \
    | jq -rs '[.[] | select(.yanked | not) | .vers] | sort_by(split(".") | map(tonumber)) | last // empty')"
[ -n "$UNICODE_VERSION" ] || die "no non-yanked unicode-ident found on crates.io"
echo "[mock-e2e] dual-submitter task: unicode-ident $UNICODE_VERSION (manual + scheduler)"
printf 'unicode-ident\n' >"$WORK_DIR/dual-crates.txt"
# The completed baseline precedes the first submit: the alarm that
# submit arms can dispatch and finish the task before a later sample.
status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status")" \
    || die "scheduler status read before the dual submit failed"
completed_before="$(jq -r '.completed' <<<"$status_json")"
isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
    STOW_MOCK_PRIVATE_KEY_PATH="$WORK_DIR/keys/private.pem" \
    STOW_MOCK_REGISTRY_ROOT="$WORK_DIR/mock-registry" \
    "$BIN/stow-admin" --json preheat manual \
    --crates "$WORK_DIR/dual-crates.txt" \
    --rustc-version "$RUSTC_VERSION" \
    --targets "$HOST_TARGET" \
    --yes \
    >"$WORK_DIR/preheat-manual-dual.json" 2>"$LOG_DIR/preheat-manual-dual.log" \
    || { cat "$LOG_DIR/preheat-manual-dual.log"; die "stow-admin preheat manual (dual) failed"; }
dual_ids="$(jq -ce '[.plan[].nodes[].task_id] | unique' "$WORK_DIR/preheat-manual-dual.json")"
jq -e '[.plan[].nodes[] | [.crate_name, (.profile // "dev")]] | sort ==
    [["unicode-ident", "dev"], ["unicode-ident", "release"]]' \
    "$WORK_DIR/preheat-manual-dual.json" >/dev/null \
    || die "dual wave must contain unicode-ident in both profiles"
dual_total="$(jq 'length' <<<"$dual_ids")"

# The identical task submitted the second way: the scheduler merges by
# task id, so the operations submit behind it inserts nothing and no
# second `workflow_dispatch` exists for the node.
fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
    "$BIN/stow-admin" submit \
    --crate-name "unicode-ident" \
    --version "$UNICODE_VERSION" \
    --features-json '[]' \
    --target "$HOST_TARGET" \
    --rustc-version "$RUSTC_VERSION" \
    --yes \
    >"$LOG_DIR/admin-submit-dual.log" 2>&1 \
    || { cat "$LOG_DIR/admin-submit-dual.log"; die "stow-admin submit (dual) failed"; }
grep -q "inserted 0" "$LOG_DIR/admin-submit-dual.log" \
    || { cat "$LOG_DIR/admin-submit-dual.log"; die "dual submit inserted a second task — the merge should hold one"; }

# Both profiles exist and settle — the alarm dispatches after the
# submit returns, so "no open run" alone holds before they exist.
deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    read -r dual_seen open_runs <<<"$(curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" \
        | jq -r --argjson ids "$dual_ids" '[.tasks[] | select(.task_id as $id | $ids | index($id))]
            | "\(length) \(map(select(.status != "completed")) | length)"')"
    [ "$dual_seen" -ge "$dual_total" ] && [ "$open_runs" -eq 0 ] && break
    [ "$SECONDS" -ge "$deadline" ] && die "dual task has $dual_seen run(s), $open_runs open, after ${TASK_DEADLINE}s"
    sleep 5
done

# The scheduler's own completion arrived over the run's webhook —
# completed covers both profiles and nothing failed.
deadline=$((SECONDS + 300))
while :; do
    status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" 2>/dev/null || true)"
    if [ -n "$status_json" ]; then
        echo "[mock-e2e] scheduler (dual): $status_json"
        [ "$(( $(jq -r '.failed' <<<"$status_json") - BASE_FAILED ))" -ge 1 ] \
            && die "scheduler failed the dual task: $status_json"
        [ "$(jq -r '.completed' <<<"$status_json")" -ge "$((completed_before + dual_total))" ] && break
    fi
    [ "$SECONDS" -ge "$deadline" ] && die "scheduler did not complete the dual task within 300s"
    sleep 5
done

dual_runs="$(curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" \
    | jq --argjson ids "$dual_ids" '[.tasks[] | select(.task_id as $id | $ids | index($id))]')"
dual_count="$(jq 'length' <<<"$dual_runs")"
dual_built="$(jq '[.[] | select(.built)] | length' <<<"$dual_runs")"
dual_failed="$(jq '[.[] | select(.conclusion != null and .conclusion != "success")] | length' <<<"$dual_runs")"
echo "[mock-e2e] dual task: $dual_count dispatches, $dual_built compiled, $dual_failed non-success"
jq -e --argjson ids "$dual_ids" '[.[].task_id] | sort == ($ids | sort)' <<<"$dual_runs" >/dev/null \
    || die "expected exactly one dispatch per dual-wave node: $dual_runs"
[ "$dual_built" -eq "$dual_total" ] \
    || die "dual wave compiled $dual_built times across $dual_count dispatches — expected $dual_total"
[ "$dual_failed" -eq 0 ] || die "a dual dispatch did not conclude success: $dual_runs"

# Throwaway consumer pinned to the exact version the scheduler just built.
# `stow status` below reads the config.toml `stow setup` writes.
CONSUMER="$WORK_DIR/itoa-consumer"
isolated_env cargo new --lib --vcs none "$CONSUMER" >"$LOG_DIR/consumer-new-itoa.log" 2>&1 \
    || die "cargo new failed — see $LOG_DIR/consumer-new-itoa.log"
printf 'itoa = "=%s"\n' "$TASK_VERSION" >>"$CONSUMER/Cargo.toml"
fg prepare_consumer "$CONSUMER" itoa

fg in_dir "$CONSUMER" stow_cli check >"$LOG_DIR/stow-check.log" 2>&1 \
    || die "stow check failed — see $LOG_DIR/stow-check.log"

fg in_dir "$CONSUMER" stow_cli status >"$LOG_DIR/stow-status.log" 2>&1 \
    || die "stow status failed — see $LOG_DIR/stow-status.log"
cat "$LOG_DIR/stow-status.log"

assert_served 1 "$TASK_CRATE"

# --- stow#881: a contained feature set is served from its published superset ---
#
# once_cell is a leaf (every dep is optional): `default = ["std"]`,
# `std = ["alloc"]`, `alloc = ["race"]`, so submitting
# `["default"]` resolves and publishes `["alloc","default","race","std"]`.
# The consumer asks for `features = ["alloc"]` with `default-features
# = false` — resolved `["alloc","race"]`, a strict subset with no row
# of its own — and must be served from the published container. The
# leg asserts the hit and that misses/local builds never moved.
SUPERSET_CRATE=once_cell
SUPERSET_VERSION="$(curl -fsS --max-time 30 -H 'User-Agent: stow-mock-e2e' \
    'https://index.crates.io/on/ce/once_cell' \
    | jq -rs '[.[] | select(.yanked | not) | .vers | select(test("^1\\.[0-9]+\\.[0-9]+$"))]
              | sort_by(split(".") | map(tonumber)) | last // empty')"
[ -n "$SUPERSET_VERSION" ] || die "no non-yanked once_cell 1.x found on crates.io"
echo "[mock-e2e] superset task: $SUPERSET_CRATE $SUPERSET_VERSION features=[\"default\"]"
status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" 2>/dev/null || true)"
superset_completed=0
[ -n "$status_json" ] \
    && superset_completed="$(jq -r '.completed' <<<"$status_json")"

fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
    "$BIN/stow-admin" submit \
    --crate-name "$SUPERSET_CRATE" \
    --version "$SUPERSET_VERSION" \
    --features-json '["default"]' \
    --target "$HOST_TARGET" \
    --rustc-version "$RUSTC_VERSION" \
    --yes \
    >"$LOG_DIR/admin-submit-superset.log" 2>&1 \
    || die "stow-admin submit (superset) failed — see $LOG_DIR/admin-submit-superset.log"

deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" 2>/dev/null || true)"
    if [ -n "$status_json" ]; then
        echo "[mock-e2e] scheduler (superset): $status_json"
        [ "$(( $(jq -r '.failed' <<<"$status_json") - BASE_FAILED ))" -ge 1 ] \
            && die "scheduler failed the superset task: $status_json"
        [ "$(jq -r '.completed' <<<"$status_json")" -gt "$superset_completed" ] && break
    fi
    [ "$SECONDS" -ge "$deadline" ] && die "scheduler did not complete the superset task within ${TASK_DEADLINE}s"
    sleep 5
done

fg publish_slices "superset"
fg stow_cli index refresh >"$LOG_DIR/index-refresh-superset.log" 2>&1 \
    || die "stow index refresh (superset) failed — see $LOG_DIR/index-refresh-superset.log"

superset_stats_before="$(read_cache_stats \
    "SELECT COALESCE(SUM(misses),0), COALESCE(SUM(local_dependency_builds),0) \
     FROM crate_stats WHERE crate_name='once_cell'")"
SUPERSET_CONSUMER="$WORK_DIR/once_cell-subset-consumer"
isolated_env cargo new --lib --vcs none "$SUPERSET_CONSUMER" \
    >"$LOG_DIR/consumer-new-subset.log" 2>&1 \
    || die "cargo new failed — see $LOG_DIR/consumer-new-subset.log"
printf 'once_cell = { version = "=%s", default-features = false, features = ["alloc"] }\n' \
    "$SUPERSET_VERSION" >>"$SUPERSET_CONSUMER/Cargo.toml"
fg prepare_consumer "$SUPERSET_CONSUMER" once_cell-subset

# The inexact leg's redemption evidence is the enqueue POST on the
# edge. The detached drain redeems the moment `stow check` exits, so the
# baseline is sampled before it — sampling after the check could already
# count the report's own POST (stow#929).
inexact_enqueues_before="$(grep -c 'POST /api/v1/enqueue' "$LOG_DIR/edge.log" 2>/dev/null || true)"
fg in_dir "$SUPERSET_CONSUMER" stow_cli check >"$LOG_DIR/stow-check-subset.log" 2>&1 \
    || die "stow check (subset) failed — see $LOG_DIR/stow-check-subset.log"

superset_stats_after="$(read_cache_stats \
    "SELECT COALESCE(SUM(hits),0), COALESCE(SUM(misses),0), COALESCE(SUM(local_dependency_builds),0) \
     FROM crate_stats WHERE crate_name='once_cell'")"
echo "[mock-e2e] once_cell subset serve: before={misses,local}=$superset_stats_before after={hits,misses,local}=$superset_stats_after"
[ "$(cut -d'|' -f1 <<<"$superset_stats_after")" -ge 1 ] \
    || die "subset consumer was not served once_cell from the superset ($superset_stats_after)"
[ "$(cut -d'|' -f2 <<<"$superset_stats_after")" = "$(cut -d'|' -f1 <<<"$superset_stats_before")" ] \
    || die "subset consumer recorded a miss — once_cell was compiled or reported ($superset_stats_after)"
[ "$(cut -d'|' -f3 <<<"$superset_stats_after")" = "$(cut -d'|' -f2 <<<"$superset_stats_before")" ] \
    || die "subset consumer built once_cell locally ($superset_stats_after)"

# --- stow#882: the inexact serve reports the exact chain ---
#
# The subset check served once_cell["alloc","race"] from the published
# ["alloc","default","race","std"] set — a hit, but inexact. The CLI
# reports the exact chain through the same PoW admission a miss takes;
# the scheduler queues it at very low priority, local CI builds it, and
# after republish the same consumer is served the exact artifact.
# The admission's redemption is the enqueue POST on the edge — the
# baseline was sampled before `stow check`, so the count after the leg
# proves exactly one report fired.
deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    exact_tasks="$(curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" 2>/dev/null \
        | jq '[.tasks[] | select(.task_id != null and (.task_id | test("once_cell")))] | length' 2>/dev/null || echo 0)"
    [ "${exact_tasks:-0}" -ge 2 ] && break
    [ "$SECONDS" -ge "$deadline" ] \
        && die "inexact report did not dispatch the exact once_cell task within ${TASK_DEADLINE}s (tasks=$exact_tasks)"
    sleep 5
done
[ "$(( $(grep -c 'POST /api/v1/enqueue' "$LOG_DIR/edge.log") - inexact_enqueues_before ))" -ge 1 ] \
    || die "no enqueue admission redeemed after the inexact serve — the report never posted"
echo "[mock-e2e] inexact report: exact once_cell task dispatched ($exact_tasks once_cell tasks)"

deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    open_runs="$(curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" \
        | jq '[.tasks[] | select(.status != "completed")] | length')"
    [ "$open_runs" -eq 0 ] && break
    [ "$SECONDS" -ge "$deadline" ] && die "exact chain still building after ${TASK_DEADLINE}s"
    sleep 5
done
fg publish_slices "inexact"
fg stow_cli index refresh >"$LOG_DIR/index-refresh-inexact.log" 2>&1 \
    || die "stow index refresh (inexact) failed — see $LOG_DIR/index-refresh-inexact.log"

# Rebuild the consumer cold: the analysis must now serve the exact
# ["alloc","race"] artifact — one more hit, no misses, no local builds,
# and no second inexact report (the exact set is published). `cargo
# clean` empties the build directory `stow setup` placed outside the
# target directory as well, so nothing compiled survives.
fg in_dir "$SUPERSET_CONSUMER" isolated_env cargo clean >"$LOG_DIR/superset-clean.log" 2>&1 \
    || die "cargo clean (superset consumer) failed — see $LOG_DIR/superset-clean.log"
enqueues_before_exact="$(grep -c 'POST /api/v1/enqueue' "$LOG_DIR/edge.log")"
fg in_dir "$SUPERSET_CONSUMER" stow_cli check >"$LOG_DIR/stow-check-exact.log" 2>&1 \
    || die "stow check (exact) failed — see $LOG_DIR/stow-check-exact.log"
exact_stats="$(read_cache_stats \
    "SELECT COALESCE(SUM(hits),0), COALESCE(SUM(misses),0), COALESCE(SUM(local_dependency_builds),0) \
     FROM crate_stats WHERE crate_name='once_cell'")"
echo "[mock-e2e] once_cell exact serve: after={hits,misses,local}=$exact_stats"
[ "$(cut -d'|' -f1 <<<"$exact_stats")" -ge 2 ] \
    || die "rebuilt consumer was not served the exact once_cell set ($exact_stats)"
[ "$(cut -d'|' -f2 <<<"$exact_stats")" = "$(cut -d'|' -f2 <<<"$superset_stats_after")" ] \
    || die "exact serve recorded a miss ($exact_stats)"
[ "$(cut -d'|' -f3 <<<"$exact_stats")" = "$(cut -d'|' -f3 <<<"$superset_stats_after")" ] \
    || die "exact serve built once_cell locally ($exact_stats)"
# A hit alone cannot tell the exact set from a superset: the absent
# report is the proof. The report rides the detached drain, so wait for
# every journal and drain claim to clear before counting — an exact
# build journals nothing and passes at once.
deadline=$((SECONDS + 60))
while compgen -G "$SUPERSET_CONSUMER/target/stow-misses.*" >/dev/null; do
    [ "$SECONDS" -ge "$deadline" ] && die "exact rebuild's miss journal did not drain within 60s"
    sleep 1
done
[ "$(( $(grep -c 'POST /api/v1/enqueue' "$LOG_DIR/edge.log") - enqueues_before_exact ))" -eq 0 ] \
    || die "exact serve posted another inexact report"

# --- byte path: bundles served by digest, Workers Cache in front of GHCR ---
#
# `stow check` already fetched itoa's bundle through
# GET /api/v1/bundles/{rustc_version}/{digest}; the assertions below pin the route's
# contract directly. The index layer blob lives in the same registry
# repository but the CLI pulled it straight from the registry, so the
# edge has never served it. The route's whole caching contract is the
# immutable Cache-Control it emits — Workers Cache, enabled only on the
# deployed manifest, replays repeat reads without the worker running —
# so the e2e asserts the header rather than a hit/miss, which local dev
# has no platform cache to produce. A digest the registry does not hold
# is a 404, a malformed digest is a 400 before any fetch, and the
# retired /api/v1/artifacts/… path is gone.
INDEX_SLICE="$WORK_DIR/index-export/index.${HOST_TARGET}.${RUSTC_VERSION}"
[ -f "$INDEX_SLICE" ] || die "exported index slice missing: $INDEX_SLICE"
INDEX_DIGEST="sha256:$(sha256sum "$INDEX_SLICE" | awk '{print $1}')"
[ -f "$WORK_DIR/mock-registry/blobs/${INDEX_DIGEST/:/_}" ] \
    || die "index blob not in the mock registry: $INDEX_DIGEST"

headers="$(curl -fsS -D - -o "$WORK_DIR/bundle.bin" \
    "$EDGE_URL/api/v1/bundles/$RUSTC_VERSION/$INDEX_DIGEST")"
grep -qi '^cache-control: *public, max-age=31536000, immutable' <<<"$headers" \
    || die "digest fetch did not emit the immutable cache contract: $headers"
cmp -s "$WORK_DIR/bundle.bin" "$INDEX_SLICE" \
    || die "digest fetch served bytes other than the blob"
echo "[mock-e2e] digest fetch: bytes plus immutable cache contract (expected)"

code="$(curl -s -o /dev/null -w '%{http_code}' \
    "$EDGE_URL/api/v1/bundles/$RUSTC_VERSION/sha256:0000000000000000000000000000000000000000000000000000000000000000")"
[ "$code" = "404" ] || die "unknown bundle digest returned $code, expected 404"
code="$(curl -s -o /dev/null -w '%{http_code}' "$EDGE_URL/api/v1/bundles/$RUSTC_VERSION/sha256:nothex")"
[ "$code" = "400" ] || die "malformed bundle digest returned $code, expected 400"
code="$(curl -s -o /dev/null -w '%{http_code}' \
    "$EDGE_URL/api/v1/artifacts/$HOST_TARGET/$RUSTC_VERSION/0000000000000000")"
[ "$code" = "404" ] || die "retired artifacts route returned $code, expected 404"
echo "[mock-e2e] digest byte path: 404 miss, 400 malformed, old route gone (expected)"

# The hit already proved the new path end-to-end: local index resolution
# plus a direct signed bundle pull. What remains on the edge is
# POST /api/v1/admissions. The edge keeps no catalog (stow#886): it
# mints one stateless admission for whatever tree a client reports,
# and the scheduler's merge decides coverage when the ticket is
# redeemed, so a covered node queues nothing then. itoa is covered —
# the scheduler just built it — and the CLI never reports it; posted
# directly, its expanded graph still mints exactly one ticket whose
# tree is that one leaf. `entries`
# carries the manifest's seed features (`["default"]`);
# `expanded_entries` carries the resolved feature set, which for
# itoa 1.0 is empty — its `default` feature declares nothing — plus
# `dependency_subgraph`, the node's #588 dependency context: itoa is
# a leaf, so its subgraph is `{n: []}` — the same leaf shape the CLI
# projects from `cargo --unit-graph`.
admissions="$(curl -fsS --max-time 30 -X POST "$EDGE_URL/api/v1/admissions" \
    -H 'content-type: application/json' \
    --data "$(jq -nc \
        --arg crate "$TASK_CRATE" \
        --arg version "$TASK_VERSION" \
        --arg target "$HOST_TARGET" \
        --arg rustc "$RUSTC_VERSION" \
        '{
            target: $target,
            rustc_version: $rustc,
            source: "cache_miss",
            entries: [{crate_name: $crate, version: $version, features: ["default"]}],
            expanded_entries: [{
                crate_name: $crate,
                version: $version,
                features: [],
                dependencies: [],
                dependency_subgraph: {n: []},
                profile: "dev",
                explicit_spelling: "keys-as-native"
            }]
        }')")"
[ "$(jq -r 'length' <<<"$admissions")" = "1" ] \
    || die "covered graph minted $(jq -r 'length' <<<"$admissions") admissions: $admissions"
jq -e --arg crate "$TASK_CRATE" \
    '.[0].tree.nodes | length == 1 and .[0].crate_name == $crate' <<<"$admissions" >/dev/null \
    || die "covered graph's admission tree is not the one leaf: $admissions"
echo "[mock-e2e] covered graph: 1 admission for the one leaf; coverage is the merge's (expected)"

# A real crate the cache never built mints exactly one admission too —
# proves the expansion + HMAC mint path live.
admissions="$(curl -fsS --max-time 30 -X POST "$EDGE_URL/api/v1/admissions" \
    -H 'content-type: application/json' \
    --data "$(jq -nc \
        --arg target "$HOST_TARGET" \
        --arg rustc "$RUSTC_VERSION" \
        '{
            target: $target,
            rustc_version: $rustc,
            source: "cache_miss",
            entries: [{crate_name: "libc", version: "0.2.177", features: ["default"]}],
            expanded_entries: [{
                crate_name: "libc",
                version: "0.2.177",
                features: ["default"],
                dependencies: [],
                dependency_subgraph: {n: []},
                profile: "dev",
                explicit_spelling: "keys-as-native"
            }]
        }')")"
[ "$(jq -r 'length' <<<"$admissions")" = "1" ] \
    || die "uncovered graph minted $(jq -r 'length' <<<"$admissions") admissions: $admissions"
jq -e '.[0].challenge | length > 0' <<<"$admissions" >/dev/null \
    || die "admission carries no PoW challenge: $admissions"
jq -e '.[0].tree.nodes[.[0].tree.roots[0]].crate_name == "libc"' <<<"$admissions" >/dev/null \
    || die "admission request does not echo the miss: $admissions"
echo "[mock-e2e] uncovered graph: 1 admission with PoW challenge (expected)"

echo "[mock-e2e] OK — $TASK_CRATE $TASK_VERSION served from the mock cache via the local index"

# --- stow#1009, stow#1653: remote and local build-script binaries ------
script_before="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status")"
script_target_completed=$(( $(jq -r '.completed' <<<"$script_before") + 2 ))
for spec in "serde_core 1.0.229" "typenum 1.16.0"; do
    read -r script_crate script_version <<<"$spec"
    fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
        "$BIN/stow-admin" submit --crate-name "$script_crate" --version "$script_version" \
        --features-json '[]' --target "$HOST_TARGET" --rustc-version "$RUSTC_VERSION" --yes \
        >>"$LOG_DIR/build-script-submit.log" 2>&1 \
        || die "build-script submit ($script_crate) failed — see $LOG_DIR/build-script-submit.log"
done
deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status")"
    [ "$(jq -r '.failed' <<<"$status_json")" -eq "$(jq -r '.failed' <<<"$script_before")" ] \
        || die "build-script task failed: $status_json"
    [ "$(jq -r '.completed' <<<"$status_json")" -ge "$script_target_completed" ] && break
    [ "$SECONDS" -lt "$deadline" ] || die "build-script task exceeded ${TASK_DEADLINE}s"
    sleep 5
done
fg publish_slices build-script
for script_crate in serde_core typenum; do
    jq -e --arg crate "$script_crate" \
        '[.[] | select(.crate_name == $crate and .artifact_kind == "BuildScript")] | length > 0' \
        "$WORK_DIR/catalog.json" >/dev/null \
        || die "$script_crate published no build-script artifact"
done
SCRIPT_CONSUMER="$WORK_DIR/build-script-consumer"
isolated_env cargo new --lib --vcs none "$SCRIPT_CONSUMER" >"$LOG_DIR/build-script-new.log" 2>&1
cat >>"$SCRIPT_CONSUMER/Cargo.toml" <<'EOF'
serde_core = { version = "=1.0.229", default-features = false }
typenum = { version = "=1.16.0", default-features = false }
EOF
fg prepare_consumer "$SCRIPT_CONSUMER" build-script
fg in_dir "$SCRIPT_CONSUMER" stow_cli index refresh >"$LOG_DIR/build-script-refresh.log" 2>&1
RUST_LOG=stow_cli=info fg in_dir "$SCRIPT_CONSUMER" stow_cli build -vv >"$LOG_DIR/build-script-remote.log" 2>&1 \
    || die "remote build-script consumer failed — see $LOG_DIR/build-script-remote.log"
for script_name in build_script_build build_script_main; do
    grep 'served rustc invocation from downloaded stow artifact cache' "$LOG_DIR/build-script-remote.log" \
        | grep "crate_name=$script_name" >/dev/null \
        || die "$script_name was not served remotely"
done
fg in_dir "$SCRIPT_CONSUMER" isolated_env cargo clean >"$LOG_DIR/build-script-clean.log" 2>&1
RUST_LOG=stow_cli=info fg in_dir "$SCRIPT_CONSUMER" stow_cli build -vv >"$LOG_DIR/build-script-local.log" 2>&1 \
    || die "local build-script consumer failed — see $LOG_DIR/build-script-local.log"
for script_name in build_script_build build_script_main; do
    grep 'served rustc invocation from local stow artifact cache' "$LOG_DIR/build-script-local.log" \
        | grep "crate_name=$script_name" >/dev/null \
        || die "$script_name was not served locally"
done
RUST_LOG=stow_cli=info fg in_dir "$SCRIPT_CONSUMER" stow_cli build -vv >"$LOG_DIR/build-script-fresh.log" 2>&1 \
    || die "fresh build-script consumer failed — see $LOG_DIR/build-script-fresh.log"
for fresh_line in 'Fresh serde_core v1.0.229' 'Fresh typenum v1.16.0'; do
    grep "$fresh_line" "$LOG_DIR/build-script-fresh.log" >/dev/null \
        || die "Cargo did not keep restored unit fresh ($fresh_line)"
done
# Cargo runs a build script as `build-script-<stem>` in the old layout and
# as `out/build_script_<stem>` in cargo 1.100's build-unit layout; match the
# closing backtick of Cargo's `Running \`…\`` block because a multi-line
# `CARGO_PKG_DESCRIPTION` puts `Running` and the executable on different lines.
for script_run in \
    '(build-script-build|/out/build_script_build)`$' \
    '(build-script-main|/out/build_script_main)`$'; do
    for stage in remote local; do
        runs="$(grep -cE "$script_run" "$LOG_DIR/build-script-$stage.log" || true)"
        [ "$runs" -eq 1 ] || die "$stage script restore ($script_run) ran $runs times instead of once"
    done
    if grep -qE "$script_run" "$LOG_DIR/build-script-fresh.log"; then
        die "Cargo reran the fresh build script ($script_run)"
    fi
done
echo "[mock-e2e] OK — default and custom-named build scripts served remotely and locally, then kept fresh by Cargo"

# --- stow#774: host-side nodes ------------------------------------------
#
# The post-0.6.0 production failure shape (run 35995412018): a proc-macro
# build compiled its host deps itself because no host-side node had
# published them. `preheat plan` resolves the published tarball
# in-process and prunes the batch against coverage computed from the
# published index slices — the same verified pull `index export` makes,
# so it takes the same mock env: the registry as the OCI base and the
# mock public key as the signature trust (stow#774: without them the
# coverage pull goes to the real GHCR and dies on the token exchange).
# wasm32 is the failing task's target spelling.
#
# The section is Linux-only: the wasm32 plan mints host-side tasks on
# the x86_64-linux-gnu runner family, and a linux-gnu task pins
# `-fuse-ld=mold` on its host-side links (the pin is part of the
# compile key). mold is ELF-only — a non-Linux local CI cannot link a
# linux-gnu task's host units, so the section is bounded to the
# platform the release gate's `mock-e2e` job runs on. The wasm32
# consumer repro at the end is chained on these waves' published
# artifacts, so it skips with them.
if [ "$(uname -s)" = "Linux" ]; then
fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$EDGE_BEARER" \
    "$BIN/stow-admin" --json preheat plan \
    "${HOST_DEPS_CRATE}@${HOST_DEPS_VERSION}" \
    --features-json '[]' \
    --target "$CONSUMER_TARGET" \
    --rustc-version "$RUSTC_VERSION" \
    >"$WORK_DIR/preheat-plan-host-deps.json" 2>"$LOG_DIR/preheat-plan-host-deps.log" \
    || die "stow-admin preheat plan failed — see $LOG_DIR/preheat-plan-host-deps.log"

# The JSON plan carries the resolved task batch per target; host-side
# nodes mint under the runner-family host triple, so the wasm32 plan's
# tasks are the snafu-derive host tree at host side.
plan_tasks="$(jq '[.targets[].tasks[]]' "$WORK_DIR/preheat-plan-host-deps.json")"
task_count="$(jq 'length' <<<"$plan_tasks")"
[ "$task_count" -ge 2 ] \
    || die "plan returned $task_count tasks — expected snafu-derive plus host deps"
echo "[mock-e2e] host-deps plan: $task_count tasks"
jq -r '.[] | "  \(.crate_name) \(.version) target=\(.target) host_side=\(.host_side) deps=\(.dependency_subgraph.root_deps | length)"' \
    <<<"$plan_tasks"

# Every task in this plan must be host-side on the host triple: a
# proc-macro's whole unit graph is host units.
host_side_count="$(jq '[.[] | select(.host_side == true)] | length' <<<"$plan_tasks")"
[ "$host_side_count" -eq "$task_count" ] \
    || die "plan minted non-host-side tasks: $(jq -c '[.[] | select(.host_side != true)]' <<<"$plan_tasks")"
HECK_VERSION="$(jq -r '.[] | select(.crate_name == "heck") | .version' <<<"$plan_tasks" | head -1)"
[ -n "$HECK_VERSION" ] \
    || die "plan has no heck task — snafu-derive's host dep was not minted"
jq -e ".[] | select(.crate_name == \"$HOST_DEPS_CRATE\")" <<<"$plan_tasks" >/dev/null \
    || die "plan has no $HOST_DEPS_CRATE task"
echo "[mock-e2e] heck version resolved by the plan: $HECK_VERSION"

# The demand-feed fixtures park on their failed anchors for the rest of
# the run — pending counts them forever — so the wave loop measures the
# batch as a delta over the status counts taken the moment before
# submit.
status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status")" \
    || die "scheduler status read before the host-deps submit failed"
read -r base_pending base_inflight base_failed <<<"$(jq -r \
    '[.pending, .dispatched + .running, .failed] | map(tostring) | join(" ")' \
    <<<"$status_json")"

# `/status` counts are the graph's current state: a node leaves it once
# its slice is published and reported, so the publish waves below drain
# `completed` as they land — it is not a cumulative counter. The batch's
# real completion record is the local CI's `GET /tasks`: every dispatch
# leaves a row keyed by its task id there for the rest of the run.
# Snapshot the ids present before the submit so the loop picks the
# batch out as the new ones.
pre_task_ids="$(curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" \
    | jq -c '[.tasks[].task_id | select(. != null)]')" \
    || die "local CI /tasks read before the host-deps submit failed"

# The submit route takes `Vec<SubmissionTree>`, so the batch goes
# through the trusted admin path — it resolves the same crate, target
# and rustc and runs `SubmissionTree::from_enqueue_requests` itself.
fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
    "$BIN/stow-admin" submit \
    --crate-name "$HOST_DEPS_CRATE" \
    --version "$HOST_DEPS_VERSION" \
    --features-json '[]' \
    --target "$CONSUMER_TARGET" \
    --rustc-version "$RUSTC_VERSION" \
    --yes \
    >"$LOG_DIR/admin-submit-host-deps.log" 2>&1 \
    || die "stow-admin submit (host-deps) failed — see $LOG_DIR/admin-submit-host-deps.log"
echo "[mock-e2e] host-deps submit: $(tail -3 "$LOG_DIR/admin-submit-host-deps.log")"

# --- build waves --------------------------------------------------------
#
# The gate opens a dependent only when the published index serves every
# shape its edge requires — host-side deps of a host-side owner need all
# four (both invocations, both kinds). Publish waves release the queue
# depth-first: each round drains the unblocked tasks, then runs the
# export/publish/report pass so the next layer can go.
deadline=$((SECONDS + TASK_DEADLINE))
wave=0
last_succeeded=-1
last_publish=0
while :; do
    check_children_alive
    status_json="$(curl -fsS --max-time 10 "$SCHEDULER_URL/status" 2>/dev/null || true)"
    runs_json="$(curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" 2>/dev/null || true)"
    if [ -z "$status_json" ] || [ -z "$runs_json" ]; then
        sleep 5
        continue
    fi
    read -r pending_n inflight_n failed_n <<<"$(jq -r \
        '[.pending, .dispatched + .running, .failed] | map(tostring) | join(" ")' \
        <<<"$status_json")"
    waiting=$((pending_n - base_pending))
    inflight=$((inflight_n - base_inflight))
    failed_n=$((failed_n - base_failed))
    # The batch's cumulative progress: the task ids the submit's runs
    # carry beyond the pre-submit snapshot, and how many of them a
    # successful run already covers. One task is one task id, however
    # many times it dispatched — the publish waves cannot drain this.
    read -r batch_n succeeded_n <<<"$(jq -r --argjson pre "$pre_task_ids" '
        [.tasks[] | .task_id | select(. != null) | select(. as $id | $pre | index($id) | not)] as $batch
        | [.tasks[] | select(.conclusion == "success") | .task_id
           | select(. as $id | $pre | index($id) | not)] as $done
        | "\($batch | unique | length) \($done | unique | length)"' \
        <<<"$runs_json")"
    echo "[mock-e2e] host-deps: $succeeded_n/$task_count succeeded, $batch_n dispatched, $waiting gated, $inflight in flight, $failed_n failed ($status_json)"
    [ "$failed_n" -eq 0 ] \
        || die "scheduler reported a failed host-deps task: $status_json"
    if [ "$waiting" -le 0 ] && [ "$inflight" -le 0 ]; then
        [ "$succeeded_n" -eq "$task_count" ] \
            || die "host-deps graph drained at $succeeded_n succeeded of $batch_n dispatched tasks, expected $task_count"
        break
    fi
    if [ "$waiting" -gt 0 ] && [ "$inflight" -le 0 ] \
        && { [ "$succeeded_n" -gt "$last_succeeded" ] || [ "$last_publish" -lt "$((SECONDS - 30))" ]; }; then
        # Every dispatched task reported; the pending set is gated on
        # the index — publish the slices so the next wave releases. The
        # second arm republishes while the queue sits idle-but-pending:
        # the DO's gate re-evaluates per generation, so a publish that
        # landed between evaluations is cheap insurance against a
        # missed wake.
        wave=$((wave + 1))
        echo "[mock-e2e] publishing slices (host-deps wave $wave)"
        fg publish_slices "host-deps-wave-$wave"
        last_succeeded="$succeeded_n"
        last_publish=$SECONDS
    fi
    [ "$SECONDS" -ge "$deadline" ] \
        && die "scheduler did not finish the host-deps graph within ${TASK_DEADLINE}s (last status: $status_json)"
    sleep 5
done
echo "[mock-e2e] all $task_count host-deps tasks completed — the own-node check passed on every build"

# One last pass so the final wave's records fold into the slices the
# consumer lanes fetch and the catalog reads below see every row —
# every CI_TARGET_TRIPLES member ends an export pass with a slice, so
# the wasm32 tag `index refresh --target` pulls exists even though no
# target-side node ever ran.
fg publish_slices "host-deps-final"

# --- catalog assertions --------------------------------------------------
#
# The folded records must register every host-side unit under the host
# triple with its stamped unit shape — side=host, both invocations
# (native, target), linked: cargo links host units in every phase, so
# check and build merge to one row each.
catalog="$WORK_DIR/catalog.json"
heck_shapes="$(jq -c "[.[] | select(.crate_name == \"heck\" and .target == \"$HOST_TARGET\" and .unit_shape.side == \"host\") | {invocation: .unit_shape.invocation, kind: .unit_shape.kind}] | unique" "$catalog")"
echo "[mock-e2e] heck host-side shapes: $heck_shapes"
[ "$(jq 'length' <<<"$heck_shapes")" = "2" ] \
    || die "heck host-side rows are not the two linked shapes: $heck_shapes"
for want in '{"invocation":"native","kind":"linked"}' '{"invocation":"target","kind":"linked"}'; do
    jq -e "index($want) != null" <<<"$heck_shapes" >/dev/null \
        || die "heck host-side rows miss shape $want"
done

# A host unit must never register under the task's *target* — the pre-#349
# bug shape that produced heck@wasm32 at the consumer's key.
[ "$(jq "[.[] | select(.crate_name == \"heck\" and .target == \"$CONSUMER_TARGET\")] | length" "$catalog")" = "0" ] \
    || die "heck registered under $CONSUMER_TARGET — the task-target registration bug is back"

# Every host dep lands under the host triple at host side.
for dep in "$HOST_DEPS_CRATE" proc-macro2 quote syn unicode-ident; do
    n="$(jq "[.[] | select(.crate_name == \"$dep\" and .target == \"$HOST_TARGET\" and .unit_shape.side == \"host\") | {i: .unit_shape.invocation, k: .unit_shape.kind}] | unique | length" "$catalog")"
    [ "$n" = "2" ] || die "$dep covers $n host shapes under $HOST_TARGET, expected 2"
done
echo "[mock-e2e] catalog: all host deps register 2 linked shapes under $HOST_TARGET, none under $CONSUMER_TARGET"

# The proc-macro unit's honest floor — measured by the sysrooted build
# the way production links — must sit at or under the index's published
# baseline: an above-baseline row publishes but `index report` excludes
# it, so the lanes below would find snafu-derive unservable forever.
# Versions order numerically, not as strings (2.4 < 2.34), so the
# highest floor is picked with `sort -V`. The floor exists only where
# the build linked an ELF — the sysroot runs on Linux alone.
if [ "$(uname -s)" = "Linux" ]; then
    floor="$(jq -r "[.[] | select(.crate_name == \"$HOST_DEPS_CRATE\" and .min_glibc != null) | .min_glibc] | .[]" "$catalog" | sort -V | tail -1)"
    [ -n "$floor" ] \
        || die "$HOST_DEPS_CRATE's linked unit registered no glibc floor — the sysroot build did not measure it"
    [ "$(printf '%s\n2.28\n' "$floor" | sort -V | tail -1)" = "2.28" ] \
        || die "$HOST_DEPS_CRATE's glibc floor $floor exceeds the 2.28 baseline — the build linked outside the sysroot"
fi

# --- consumer repro ------------------------------------------------------
#
# A consumer whose build compiles snafu-derive's host units itself is
# exactly the failure shape. `stow check` serves each unit from the index
# slice of the platform its rustc invocation records — host units come
# from the host slice at the invocation spelling's own key.
#
# The consumer's own `stow check` fetches its slices — the wasm32 check
# ensures the wasm32 AND the host slice it resolves host units from.
# Nothing refreshes the host slice by hand: this lane would mask a
# consumer that never fetches it (stow#367). `index status` asserts the
# fetch happened once the builds ran.
fg stow_cli index refresh --target "$CONSUMER_TARGET" >"$LOG_DIR/index-refresh-wasm32.log" 2>&1 \
    || die "stow index refresh ($CONSUMER_TARGET) failed — see $LOG_DIR/index-refresh-wasm32.log"

# A consumer pinned to the exact versions the scheduler just built —
# snafu-derive as an ordinary dependency makes cargo compile the whole
# proc-macro tree as host units of the consumer's build.
CONSUMER="$WORK_DIR/snafu-consumer"
isolated_env cargo new --lib --vcs none "$CONSUMER" >"$LOG_DIR/consumer-new-snafu.log" 2>&1 \
    || die "cargo new failed — see $LOG_DIR/consumer-new-snafu.log"
# snafu-derive as a normal dependency compiles as the consumer's
# proc-macro host unit; heck under [build-dependencies] compiles as the
# build script's host unit — the two consumer spellings a host-side node
# serves. A declared-but-unused dep still compiles.
printf 'snafu-derive = "=%s"\n\n[build-dependencies]\nheck = "=%s"\n' "$HOST_DEPS_VERSION" "$HECK_VERSION" \
    >>"$CONSUMER/Cargo.toml"
printf 'fn main() {}\n' >"$CONSUMER/build.rs"
fg prepare_consumer "$CONSUMER" snafu

# The host slice this run already cached for itoa is still inside the
# CLI's refresh interval, and it predates every host-deps record: both
# consumer checks revalidate the tag's digest so they see the slices the
# host-deps waves just published. They still fetch the slices themselves.
# Native consumer: host units at the native invocation spelling.
fg consumer_check >"$LOG_DIR/stow-check-native.log" 2>&1 \
    || die "native stow check failed — see $LOG_DIR/stow-check-native.log"
assert_served 1 "$HOST_DEPS_CRATE" heck proc-macro2 quote syn unicode-ident

# wasm32 consumer: the production spelling — host units at the --target
# invocation's own key. The served artifacts land in the same build's own
# target dir, so the second check re-serves them, not re-compiles.
fg consumer_check --target "$CONSUMER_TARGET" >"$LOG_DIR/stow-check-wasm32.log" 2>&1 \
    || die "wasm32 stow check failed — see $LOG_DIR/stow-check-wasm32.log"
assert_served 2 "$HOST_DEPS_CRATE" heck proc-macro2 quote syn unicode-ident

# The wasm32 check had to fetch the host slice itself — assert it landed.
fg stow_cli index status >"$LOG_DIR/index-status-host-deps.log" 2>&1 \
    || die "stow index status failed — see $LOG_DIR/index-status-host-deps.log"
cat "$LOG_DIR/index-status-host-deps.log"
grep -q "target: $HOST_TARGET" "$LOG_DIR/index-status-host-deps.log" \
    || die "index status lists no slice for $HOST_TARGET"
grep -q "target: $CONSUMER_TARGET" "$LOG_DIR/index-status-host-deps.log" \
    || die "index status lists no slice for $CONSUMER_TARGET"

echo "[mock-e2e] OK — $HOST_DEPS_CRATE $HOST_DEPS_VERSION's host deps built as host-side nodes, gated on published shapes, and served a native and a $CONSUMER_TARGET consumer with the own-node check passing on every task"
else
echo "[mock-e2e] skipping stow#774 host-side node legs on $(uname -s) — linux-gnu host units need mold"
fi

# --- oversized slice report (stow#1081) ---------------------------------
#
# The last export pass is behind us, so the registry takes one more
# signed slice the scheduler has never been told about: the catalog's
# real records re-keyed onto a CI target no scenario above builds, each
# copy under its own dependency context, until the slice's full
# membership serializes to well over the edge's 2 MiB request body and
# over one report part. `index reconcile` finds it unreported and must
# post it in parts the scheduler stages and applies with the last one;
# a single POST of it answered 413, and the client saw a stream reset.
# The scheduler then holds the slice at its published generation.
OVERSIZED_TARGET="aarch64-apple-ios"
OVERSIZED_ROWS=12000
jq --arg target "$OVERSIZED_TARGET" --argjson rows "$OVERSIZED_ROWS" '
    [.[] | select((.bundle_digest // "") != "")] as $base
    | [range($rows) as $i
        | $base[$i % ($base | length)]
        | .target = $target
        | .dependency_task_ids = ["oversized-report-\($i)"]]
    | {artifacts: ., local_programs: []}' \
    "$WORK_DIR/catalog.json" >"$WORK_DIR/oversized-records.json" \
    || die "building the oversized slice's records failed"
isolated_env "$BIN/stow-mock-registry" index-from-records \
    --records "$WORK_DIR/oversized-records.json" \
    --registry-root "$WORK_DIR/mock-registry" \
    --private-key "$WORK_DIR/keys/private.pem" \
    >"$LOG_DIR/oversized-index.log" 2>&1 \
    || die "publishing the oversized slice failed — see $LOG_DIR/oversized-index.log"
isolated_env \
    STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc index-publish.yml)" \
    "$BIN/stow-admin" index reconcile --rustc-version "$RUSTC_VERSION" \
    >"$LOG_DIR/index-reconcile-oversized.log" 2>&1 \
    || die "stow-admin index reconcile failed on the oversized slice — see $LOG_DIR/index-reconcile-oversized.log"
cat "$LOG_DIR/index-reconcile-oversized.log"
oversized_generation="$(curl -fsS --max-time 30 "$EDGE_URL/api/v1/admin/status" \
    -H "authorization: Bearer $EDGE_BEARER" \
    | jq -r --arg target "$OVERSIZED_TARGET" --arg rustc "$RUSTC_VERSION" \
        '[.index_slices[] | select(.target == $target and .rustc_version == $rustc)] | .[0].generation // "none"')"
[ "$oversized_generation" = "1" ] \
    || die "the scheduler holds the oversized slice at generation $oversized_generation, expected 1"
echo "[mock-e2e] OK — a $OVERSIZED_ROWS-row slice report over the request-body limit reconciled in parts and the scheduler holds it at generation $oversized_generation"

# A real registry source failure stays failed after a cache-free replay.
fg isolated_env STOW_EDGE_URL="$EDGE_URL" GH_TOKEN="$(oidc operations.yml)" \
    "$BIN/stow-admin" submit --crate-name uuid --version 1.29.0 \
    --features-json '["rng","v4"]' --target wasm32-unknown-unknown \
    --rustc-version "$RUSTC_VERSION" --yes \
    >"$LOG_DIR/source-failure-submit.log" 2>&1 \
    || die "source-failure submit failed — see $LOG_DIR/source-failure-submit.log"
deadline=$((SECONDS + TASK_DEADLINE))
while :; do
    check_children_alive
    source_runs="$(curl -fsS --max-time 10 "http://${LOCAL_CI_ADDR}/tasks" \
        | jq '[.tasks[] | select((.task_id // "") | startswith("uuid-1.29.0-"))]')"
    source_run="$(jq -r '[.[] | select(.status == "completed" and .conclusion == "failure")][0].workflow_run_id // empty' <<<"$source_runs")"
    [ -n "$source_run" ] && break
    [ "$SECONDS" -ge "$deadline" ] && die "source failure did not complete: $source_runs"
    sleep 5
done
curl -fsS --max-time 10 \
    "http://${LOCAL_CI_ADDR}/repos/water-rs/stow/actions/runs/$source_run/attempts/1/jobs" \
    >"$WORK_DIR/source-failure-jobs.json"
jq -e '[.jobs[] | select(.name == "verify source failure" and .conclusion == "success")] | length == 1' \
    "$WORK_DIR/source-failure-jobs.json" >/dev/null \
    || die "source failure had no successful independent replay — see $WORK_DIR/source-failure-jobs.json"
echo "[mock-e2e] OK — uuid wasm source failure reproduced independently and remained a failed run"
