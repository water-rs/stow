# End-to-end mock recipe

For local development you can run the entire pipeline against three
local processes — no Cloudflare account, no GitHub Actions, no real
GHCR — by chaining `stow-mock-registry`, a Wrangler dev edge, and the
`stow-build` local-CI dispatch endpoint.

## One-command run

`scripts/mock-e2e.sh` is the canonical way to run this recipe. It does
the whole thing unattended — builds the binaries, generates the P-256
key pair, starts all three services, submits one `itoa` task through
`stow-admin`, waits out the scheduler, exports and publishes the signed
index slice, refreshes it into the CLI's local index, and `stow check`s a
throwaway consumer crate in mock-key mode until the artifact is served
from the cache. It then exercises the host-side node pipeline:
`snafu-derive`'s proc-macro tree submits as host-side tasks gated on
published slices, builds wave by wave with an export → publish → report →
sync pass between layers, and serves a second consumer both natively and
under `--target wasm32-unknown-unknown`. A final step publishes a
12,000-row slice (the catalog's records re-keyed onto an unused CI target)
and runs `index reconcile`, whose full report is over the edge's request
body and one report part, so it posts in parts and the scheduler must
hold the slice afterwards. For the edge it runs
`skyzen build` once and supervises
`wrangler dev` itself, because `skyzen dev`'s file watcher rebuilds in
a loop on Linux — inotify reports opens of the watched manifest and
sources as changes, so every rebuild re-triggers itself. Everything
lives under one throwaway work dir (keys, registry root, edge state,
stow cache, logs), so it never touches your real stow or cargo state,
and every child is reaped by PID on exit:

```sh
scripts/mock-e2e.sh
```

The script prints its log directory at the end and dumps every log on
failure. Every port it binds is an environment override —
`STOW_E2E_EDGE_PORT`, `STOW_E2E_INSPECTOR_PORT`,
`STOW_E2E_REGISTRY_PORT`, `STOW_E2E_LOCAL_CI_PORT` — with the recipe's
values as defaults, so a second run can share the machine by shifting
the set (the edge bundle's loopback URLs are rendered to match at
`skyzen build` time). CI runs it in the release gate (`mock-e2e` in
`.github/workflows/release-gate.yml`) — on every certification, that
is the nightly on `main`'s head and a dispatch naming a commit; a pull
request runs only `Test` — which is what keeps the trusted build path —
dispatch → build → publish → CLI cache hit — continuously tested on a
clean runner.

## Traffic cost

`scripts/traffic-cost.sh` runs the same three services against the
production-shaped scheduler fixture instead of a single crate, and
answers whether launch user traffic fits the Cloudflare allowance
without overloading the scheduler. In one stack start it:

1. seeds the fixture at two sizes (`STOW_TRAFFIC_SIZES`, defaulting to `100000`
   and `480000` queue rows) and runs every
   scheduler drive (`edge/src/scheduler/drives.rs`) through the Durable
   Object's budget probe, reading workerd's billed `rowsRead` and
   `rowsWritten`. After the large-fixture population pass it restarts the
   edge over the persisted store, wakes the scheduler with a status
   read and judges V8's traced collections and the wake's Wasm linear
   memory (`stow-admin traffic-cost restart`): the JavaScript heap in
   use stays within 24 MiB of an empty scheduler's, and linear memory
   exceeds the graph storage the wake accounts for by at most 10 MiB;
2. measures Worker CPU per traffic lane with the isolate's V8 CPU
   profiler, reached through `wrangler dev --inspector-port`
   (`stow-admin traffic-cost cpu`), and gates each lane on its CPU
   over a fixed reference workload profiled in the same isolate before
   and after the lanes, so a slower or faster runner cancels out;
3. drives every lane at the launch model's peak rate for thirty
   minutes (`stow-admin traffic-cost peak`);
4. runs the drives again on the loaded fixture;
5. judges the run (`stow-admin traffic-cost verdict`): row budgets,
   growth with stored rows, and peak serialized Durable Object wall.

The monthly projection uses 90% of the Durable Object request allowance
and 80% of every other allowance. It runs in the release gate's separate `Monthly projection` job (`stow-admin
traffic-cost project`): it prices user traffic from this run's
`reports/budget-small.json`, `budget-after.json` and `worker-cpu.json`
at the launch model's rates, then adds the preheat the Preheat cost job
measured — see below.

Between steps it waits until the dispatch stub reports no build run in
progress, so a dispatch callback from one step never lands in the next
step's measurement, and it stops the services in reverse start order.
Every lane stays on the machine, and the run needs no GitHub
credential: its edge calls carry a token the mock registry mints. The
tunables are listed in `docs/ENVIRONMENT.md`. CI runs it as the release gate's `Traffic cost`
job and uploads `reports/` on every run.

```sh
scripts/traffic-cost.sh
```

The rest of this doc is the manual recipe the script automates, with
the topology and verification details behind it. Follow it when you
want the services left running, a larger preheat than a single crate,
or a real consumer project instead of the throwaway one.

## Preheat cost

`scripts/preheat-cost.sh` runs a whole preheat wave on the same three
services and prices it in the rows the scheduler Durable Object is
billed for (stow#773). The production lanes — `preheat
top-binaries` and `preheat projects submit` over `preheat/projects.toml`
— submit the real resolved graph across every CI target while the
wave runs; every dispatch is a real `stow-build build` and publish
validation whose rustc invocations a mock compiler answers with empty
outputs (`STOW_BUILD_MOCK_COMPILE`, compiled in only with the
`mock-compile` feature) and answers as the host of the runner the
task's target is dispatched to, so one machine builds every target's
host-side nodes as its runner would; publish rounds release the graph layer by
layer; then the same lists are resubmitted the way the daily cron
does, repeating the resubmit until a pass inserts nothing (the lanes
resolve online, so a release published meanwhile gives a pass new
nodes; each such drift pass is built and reported, never priced) and
measuring that last pass. The edge runs the budget-probe manifest at production's
dispatch caps and cost multiplier, and its probe ledger (`stow-admin
preheat cost ledger`) is read at every lane and round boundary and on
both sides of every edge restart, so the report carries the ledger
across a restart.

`stow-admin preheat cost report` turns the run into
`preheat-cost-report.json` — per event kind (submit, alarm dispatch,
completion, slice report) per layer, wave and resubmit totals, nodes
per target, wall time — and fails when the last resubmit pass rebuilds
or inserts anything, any pass rebuilds a node an earlier phase planned, a
per-event cost grows from the first layer to the last past the
scheduler-budget tolerance, a fixed-size event exceeds its drive
budget, a node is dispatched before its dependencies are published, a
submitted node never publishes, the object answers `overloaded`, a
build is dispatched while the edge restarts, or a
lane's submit fails. The monthly projection scales wave and resubmit
totals to `production-wave.json` and their monthly cadence, combines
them with user traffic, and checks the total against 90% of the Durable
Object request allowance and 80% of every other monthly allowance. The runtime daily breaker remains a separate guard. The full wave is CI-sized; locally, reduce
it:

```sh
STOW_PREHEAT_COST_TARGETS="$(rustc -vV | sed -n 's/^host: //p')" \
STOW_PREHEAT_COST_LIMIT=3 STOW_PREHEAT_COST_PROJECTS=2 \
  scripts/preheat-cost.sh
```

`docs/ENVIRONMENT.md` lists every tunable.

## Production wave

The monthly projection needs the production wave's size, and counting
it needs no mock stack. `scripts/production-wave.sh` runs the two
production lanes — `preheat top-binaries` and `preheat
projects submit` — at `preheat-admin.yml`'s default limit and targets,
concurrently and plan-only: without `--yes` a lane resolves and prints
the tasks it would submit and never connects to an edge, so nothing is
enqueued. `stow-admin preheat cost production` then counts the distinct
task identities across the lanes into `production-wave.json`, and fails
when a lane exited non-zero or planned nothing. It is the release
gate's own `Production wave` job because production's resolve takes up
to 100 minutes (the projects lane) and would otherwise compete with the
Preheat cost job's wave for the runner.

```sh
scripts/production-wave.sh
```

## Monthly projection

The release gate's `Monthly projection` job divides the Preheat cost
report's per-node `Submit` and `SliceReport` counts, SQL rows, and
Worker CPU by the reduced wave's node count and multiplies by the
production count: one wave per stable rustc release (`[cadence]` in
`launch-model.toml`, counted from Rust's release history by `stow-admin
launch-model export`) plus one resubmit per day (with daily churn),
added to each product's traffic before comparing with its allowance:
90% for Durable Object requests and 80% for every other metered
dimension — Worker requests, Worker CPU, Durable Object rows, and
Durable Object duration. `stow-admin traffic-cost project` takes the
report as `--preheat` and the count as `--production`, and evaluates
both an average month and a worst-case 2-release (31-day) month, plus
the watchdog hourly pace (`cf.*.hourly`, 200% steady peak / 300% wave
burst) and the deduplicated production wave's wasm32 resident-graph
memory against the 85 MB hard wake ceiling.

Durable Object duration models preheat wave drain under the production
concurrency and dispatch-rate caps (`500` total / `60` macOS /
`150/min`) plus non-preheat Poisson traffic occupancy (including
Cloudflare's ~10 s idle hibernation tail), capped at the physical
31-day single-object ceiling (`342,835.2 GB-s`) and gated at the 80%
(`320,000 GB-s`) line matching `watchdog`'s `cf.do.duration_gb_s`.
Wall-clock wave alarm passes are derived from modeled wave drain
seconds divided by `STOW_BATCH_SETTLE_INTERVAL_SECS` (`30 s`) rather
than linearly scaled from the reduced mock wave.

## Release flow

`scripts/release-flow-e2e.sh` runs the release flow
([`DEPLOYMENT.md`](DEPLOYMENT.md#releases)) with no GitHub: `stow-build
serve` also answers the GitHub REST and GraphQL endpoints release-plz and
the two release scripts call, under `/api/v3/` and `/api/graphql` (the
paths release-plz uses for an `http://` repository URL that is not
github.com), over one bare git repository per `owner/repo` under the
directory `STOW_MOCK_GIT_ROOT` names — pull requests, commit statuses,
branch and tag refs, annotated tags and the `createCommitOnBranch`
mutation (`ci/src/local_release.rs`). A request authenticates as
`Authorization: Bearer mock-token:<login>` and acts as that login, which
is how the PR's author and a status's creator are told apart. The server
is the dispatch server too and still asks for its usual settings; the
release flow only has to supply them.

The script seeds a throwaway crate with a released `v0.1.0` and a feature
commit since, and then:

1. runs `scripts/release-pr.sh` at the head X: asserts the release PR is
   the App's, against `main`, one commit on X, and that X carries a
   `Certified` success status created by `github-actions[bot]`;
2. lands a commit on `main` after the certification and merges the PR
   (merge commit, the only method the mock allows, as `main`'s ruleset);
3. runs `scripts/release-resolve.sh` on the merge, which must name the PR's
   head H, then `release-plz release` (`git_only`) checked out at H:
   asserts tag `v<bumped version>` is at H, H's parent is X, and the later
   commit is not in the release;
4. opens a second release PR, pushes one more commit to its branch and
   merges it: `release-resolve.sh` must fail, because the head's parent
   carries no `Certified` status.

It needs `release-plz`, `git` 2.38 or newer, `curl` and `jq` on `PATH`.
CI runs it as the release gate's `release-flow` leg; locally,
`STOW_GATE_BIN_DIR` may name a directory holding a built `stow-build`
instead of building the production tools. The variables are in
[`ENVIRONMENT.md`](ENVIRONMENT.md#scriptsrelease-flow-e2esh).

## Prerequisites

```sh
brew install hyperfine sqlite3
npm i -g wrangler@4    # or use the version pinned in skyzen/cli
cargo install wasm-bindgen-cli --version 0.2.120  # match Cargo.lock
cargo install --git https://github.com/zen-rs/skyzen --rev 4fb35244c2e89ab508d685cf76c8e0312108744c skyzen-cli  # the commit in Cargo.lock; provides `skyzen dev`/`deploy`/`provision`/`secret`
```

You also need a sigstore-loadable PEM key pair. ECDSA P256 in PKCS#8
form works; macOS's default `openssl ec` produces SEC1 PEM that
sigstore rejects, so convert:

```sh
mkdir -p /tmp/stow-bench/keys
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/stow-bench/keys/private.pem
openssl pkcs8 -topk8 -nocrypt -in /tmp/stow-bench/keys/private.pem -out /tmp/stow-bench/keys/private.pkcs8.pem
mv /tmp/stow-bench/keys/private.pkcs8.pem /tmp/stow-bench/keys/private.pem
openssl ec -in /tmp/stow-bench/keys/private.pem -pubout -out /tmp/stow-bench/keys/public.pem
```

Build the workspace binaries once:

```sh
cd /path/to/stow
cargo build --release -p stow-cli --features mock-verify -p stow-build --features mock-verify -p stow-mock-registry -p stow-admin
```

## Topology

```
┌──────────────────────────────┐    POST /api/v1/scheduler/tasks/submit
│ stow-admin (host)            │────────────────────────────────────────┐
└──────────────────────────────┘                                        │
         │ POST /api/v1/admin/index/published (index report)      ▼
┌──────────────────────────────┐  POST {STOW_LOCAL_CI_URL}/dispatch  ┌──────────────┐
│ wrangler dev (port 8788)     │────────────────────────────────────►│ stow-build   │
│ stow-edge wasm + miniflare   │  GET .../actions/workflows/.../runs │ local CI     │
│ Durable Object               │◄────────────────────────────────────│ port 28124   │
└──────────┬───────────────────┘                                     └─────┬────────┘
           │ GET /api/v1/bundles/{rustc_version}/{digest} (bundle bytes), POST /api/v1/admissions │ bundles + records
           ▲                                                               │ sigstore push
┌──────────┴───────────────────┐                                           ▼
│ stow-cli (consumer machine)  │  OCI pulls: signed index.* slices ┌──────────────────┐
│ index slice cached locally   │◄──────────────────────────────────│ stow-mock-registry│
└──────────────────────────────┘                                   │ port 28123 (serve)│
                                                                   └──────────────────┘
```

The trust path is unchanged from production: stow-build signs and
pushes the bundle and the records artifact to the mock registry — it
never calls the edge — and the scheduler alarm polls the local CI's
workflow-runs API (`STOW_BATCH_SETTLE_INTERVAL_SECS = 1` in mock) to
settle completions in batch. `stow-admin index report` then
tells the scheduler which identities each published slice serves.

The edge's mutating routes take only a workflow's OIDC token run on
the edge's own release tag, so the mock registry is also the GitHub Actions OIDC issuer:
`serve` publishes its key set at `/.well-known/jwks` (the edge fetches
it through `STOW_GITHUB_API_URL`, never the real GitHub), and
`oidc-token` signs a token for one workflow run:

```sh
target/release/stow-mock-registry oidc-token --workflow operations.yml \
    [--ref refs/tags/v<version>] [--actor <login>] [--lifetime-secs 600]
```

`--workflow` names the file under `.github/workflows/` that the route
lists (`operations.yml`, `demand-feed.yml`, `index-publish.yml`, …);
`--ref` defaults to `refs/tags/` and the release tag of the build, `--actor` to `stow-mock-operator`,
and `--lifetime-secs` to 600 — a real token lives minutes and
`stow-admin` re-mints it per request, so a script handing one token to a
long lane sets the lane's length. The token goes in `GH_TOKEN` (or
`GITHUB_TOKEN`): a token that parses as a JWT makes `stow-admin` call
the edge directly instead of dispatching `operations.yml`, which it
refuses against a loopback edge. The same token authenticates the read
routes, so the scripts need no push credential for them.

## Bring services up

Open three terminals (or use `tmux`/background processes).

**Terminal 1 — mock OCI registry:**

```sh
mkdir -p /tmp/stow-bench/mock-registry
target/release/stow-mock-registry serve --registry-root /tmp/stow-bench/mock-registry
```

Verify: `curl -i http://127.0.0.1:28123/v2/` returns `401 Unauthorized`
with a `WWW-Authenticate` Bearer challenge — that is how the version ping
behaves on GHCR, and how `oci-client` discovers the token realm.

The mock speaks GHCR's anonymous token exchange, so the pull path is
exercised end to end: `/v2/…` requests without a bearer get `401` plus a
`WWW-Authenticate` challenge pointing at
`http://127.0.0.1:28123/token`, `GET /token?service=…&scope=…` mints a
bearer (kept in server memory with a 300 s expiry), and only requests
carrying a registry-issued token are served.

**Terminal 2 — edge worker:**

`skyzen dev` rebuilds the wasm and starts Wrangler. Pin `--port 8788` so
it matches the scheduler URL and env vars used everywhere below (extra
args are forwarded to `wrangler dev`). To run Wrangler manually instead,
use the prebuilt artifacts skyzen leaves under `edge/`:

```sh
cd edge
skyzen build --provider cloudflare --manifest Skyzen.mock.toml
skyzen dev --provider cloudflare --manifest Skyzen.mock.toml --port 8788 \
    --persist-to /tmp/stow-bench/edge-state
# OR:
wrangler --config /path/to/edge/.skyzen/gen/wrangler.toml dev --local --port 8788 \
    --persist-to /tmp/stow-bench/edge-state
```

The scheduler Durable Object
keeps its own SQLite store, and request code never creates it — the
reset is operations work. Run the same operator reset `stow-admin`
offers, in a fourth shell once Wrangler is listening (any HTTP response
is enough — the scheduler routes are 500s until the schema exists):

```sh
# Prints `scheduler store reset — <n> objects dropped` and stamps the
# configured dispatch floor.
STOW_EDGE_URL=http://127.0.0.1:8788 \
GH_TOKEN="$(target/release/stow-mock-registry oidc-token --workflow operations.yml)" \
    target/release/stow-admin scheduler reset --yes
```

Verify: `curl http://127.0.0.1:8788/api/v1/scheduler/status` returns
`{"release_tag":"...","scheduler":{...}}` — a 500 error before reset means
the scheduler store has not been initialized yet.

**Terminal 3 — local CI dispatch endpoint:**

```sh
STOW_MOCK_PRIVATE_KEY_PATH=/tmp/stow-bench/keys/private.pem \
STOW_MOCK_REGISTRY_ROOT=/tmp/stow-bench/mock-registry \
target/release/stow-build serve --listen 127.0.0.1:28124
```

Verify: the log prints `local CI server listening listen=127.0.0.1:28124`.

## Configure the CLI

```sh
mkdir -p ~/Library/Application\ Support/stow  # macOS path; ~/.config/stow on Linux
cat > ~/Library/Application\ Support/stow/config.toml <<EOF
edge_url = "http://127.0.0.1:8788"
registry_base_url = "http://127.0.0.1:28123"
verify_mode = "mock-key"   # needs a stow-cli built with --features mock-verify
mock_public_key_path = "/tmp/stow-bench/keys/public.pem"
EOF
```

`registry_base_url` redirects the CLI's index-slice pulls at the mock.
Bundle bytes stream through the mock edge, whose `GHCR_BASE_URL`
(`edge/Skyzen.mock.toml`) points at the same mock registry; the edge is
asked for admissions only when the index reports a miss.

## Populate the cache

**Top binaries** — the top-N crates whose default version ships a binary
target and no library, ranked by the last 90 days of
`version_downloads` in the crates.io database dump (fetched once), each
resolved as a name source through the
crate lane (each one's bundled `Cargo.lock` is dropped like every lane's,
so tasks land on the latest semver-compatible versions):

```sh
STOW_EDGE_URL=http://127.0.0.1:8788 \
GH_TOKEN="$(target/release/stow-mock-registry oidc-token \
    --workflow operations.yml --lifetime-secs 7200)" \
target/release/stow-admin preheat top-binaries \
  --targets aarch64-apple-darwin --rustc-version 1.91.1 --limit 100 --yes
```

Watch the queue drain:

```sh
watch -n 2 "curl -sS http://127.0.0.1:8788/api/v1/scheduler/status"
```

Each task spawns a `cargo build` that captures every transitive rustc
invocation; expect 30 s – 2 min per task on a fast machine. Top-100
binary preheat compiles thousands of crates; let it run on dedicated
CPU.

## Verify

The populated records feed the signed index the CLI resolves against —
export the slice out of the registry's records artifacts and publish it
back into the mock registry (mock-key mode delegates the signed pushes to
`stow-mock-registry publish-index` and `publish-folded`):

```sh
target/release/stow-admin index export \
  --out-dir /tmp/stow-bench/index-export --rustc-version 1.91.1
STOW_MOCK_PRIVATE_KEY_PATH=/tmp/stow-bench/keys/private.pem \
STOW_MOCK_REGISTRY_ROOT=/tmp/stow-bench/mock-registry \
target/release/stow-admin index publish \
  --dir /tmp/stow-bench/index-export
STOW_EDGE_URL=http://127.0.0.1:8788 \
GH_TOKEN="$(target/release/stow-mock-registry oidc-token --workflow index-publish.yml)" \
target/release/stow-admin index report \
  --file /tmp/stow-bench/index-export/index.aarch64-apple-darwin.1.91.1
```

Then refresh the consumer-side cache and run `stow check` against a
popular project:

```sh
git clone --depth 1 https://github.com/BurntSushi/ripgrep /tmp/stow-bench/ripgrep
rustup run stable stow index refresh   # pulls + verifies the signed slice
rustup run stable stow index status    # target/rustc/rows/manifest-digest
rustup run stable stow check --silent-compatible-upgrades \
  --manifest-path /tmp/stow-bench/ripgrep/Cargo.toml
stow status   # rust-cache: N hits, M misses (X.X% hit rate), 0 errors
```

A row only hits when the cached artifact's `dependency_c_metadata_json`
matches the consumer's resolved graph — which is why the wave preheats
binary closures rather than standalone-built libraries. After `preheat
top-binaries --limit 100`, many real-project lockfiles overlap enough
with the binary closures that the wrapper's exact-key path starts
hitting.

## Forced eviction

`scripts/eviction-check.sh` kills the local workerd while a dispatch
pass is posting its claims, restarts it over the same persisted
Durable Object storage and asserts the woken scheduler lost no task
and dispatched none twice. It needs the host binaries built
(`cargo build -p stow-admin -p stow-build -p stow-mock-registry`) and
the edge bundle (`skyzen build --provider cloudflare --manifest
edge/Skyzen.mock.toml`).

## Tearing down

The mock registry, wrangler, and stow-build endpoints are plain
processes; `kill <pid>` is enough. State on disk
(`/tmp/stow-bench/{mock-registry,edge-state}`) persists across restarts;
delete those directories to start fresh.
## Scheduled events

The edge's Cron Trigger (`[cloudflare.triggers]` in the manifests,
stow#1100) dispatches the periodic workflows (`watchdog.yml`, `preheat-cron.yml`,
`index-publish-cron.yml`, `demand-feed.yml`, `build-failure-digest.yml`,
`release-gate.yml`, `preheat-projects.yml`, `preheat-missed.yml`). On the mock
stack the `scheduled` handler posts the same dispatch to
`STOW_LOCAL_CI_URL`, where `stow-build serve` records it for
`GET /periodic`; `wrangler dev --test-scheduled` fires one on demand with
`curl "http://127.0.0.1:8788/__scheduled?cron=*/15+*+*+*+*"`. The edge idle
suite (`edge/tests/idle/scheduled.test.ts`) fires scheduled events against
the real workerd build and asserts exactly the due workflows are dispatched.
