# AGENTS.md

The single source of repository instructions; `CLAUDE.md` is a symlink to it.

## Model

- stow is a graph of library and macro crates. A node is one crate at one identity: crate, version, feature set, target, rustc, profile, side, and the digest of its resolved dependency subgraph. A crate's build-script binary is an output of that crate's node, keyed by the host it runs on. Project binaries, projects and workspaces are never nodes; they only name crates.
- A crates.io crate's compile is a pure function of its identity. A crate that clearly breaks this is reported as uncacheable, never cached.
- Every source of work names crates; the resolver (`stow-resolver`, run in the lanes, never the edge) turns names into nodes at the identities consumers compile. Edges are build order: a build compiles its own node and is served the rest, and compiling anything else is a defect except a dependency recorded as a nonrelocatable proc macro, which completes without publishing its program and is compiled by its consumers.
- A node's identity is the one a real consumer's build computes. Versions converge on the latest semver-compatible release.
- Feature sets are never unioned. A set contained in another set of the same crate, version, target and side is served by the smallest containing set, ties broken by the sorted list; CI and the CLI apply the same rule, and the CLI moves to another set only once the whole chain its build needs under that choice is published.
- One task is one `build-crate.yml` run; dispatch is never batched.
- Deduplication is node identity; no mechanism is added on top of it.

## Architecture

- The edge is the public API entry point and keeps no database. It streams bundles from GHCR with an immutable `Cache-Control`, so the Workers cache serves every repeat; caches crates.io answers in the Cache API; and forwards admissions, human requests, index reports, enterprise occupancy snapshots, and operator routes to the scheduler. The site (`site/`, `stow-site`) is a Cloudflare Pages project on `stow.waterui.dev`; the Worker route is `stow.waterui.dev/api/*`, so page edits deploy with `deploy-site.yml` and never touch the Worker.
- The CLI resolves every key against the signed index it pulls from GHCR. Its dependency graph leaves the machine only as the misses and inexact hits it reports.
- `build-crate.yml` builds one node in an untrusted job with no credentials and publishes it from a trusted job that re-validates its dependency closure. A task carries its node and its dependency subtree, which pins what it is built against.
- `index-publish.yml` folds the signed records into signed per-target, per-rustc index slices in GHCR, reports each slice to the scheduler, and uploads the slim per-target lookup JSON for the current stable rustc to the public `stow-lookup` R2 bucket (`stow-index.waterui.dev`) that `stow.waterui.dev` reads directly.
- The CI interface reports how many `build-crate.yml` runs are queued and running per runner family, and submits one task as one run. It is FIFO and never reorders. Only operations tooling and the scheduler use it.
- The scheduler is one instance holding the dependency graph in memory. It persists only an append-only log, snapshots and the dependency digests of nodes with queue state, appends an event before acknowledging it, and merges each submitted dependency tree by task id. It learns run state in batch inside its alarm pass (`STOW_BATCH_SETTLE_INTERVAL_SECS`) by listing active and completed GitHub Actions runs, verifying signed GHCR records on `success`, and checking `verify source failure` on failures; when idle, no alarm fires. External enterprise runner occupancy is polled every 30 minutes (`enterprise-occupancy.yml`) and posted as a single snapshot.
- Priority lives only in the scheduler: a node's rank is its priority times the time it has waited. Its entry points are:
  - operations, at a priority the caller sets;
  - the stow CLI, behind proof of work, at a very low default priority: on a cache miss, and on a hit served by a superset instead of the exact feature set, which queues the exact chain;
  - stow.waterui.dev, at 30× the CLI's priority;
  - preheat, which submits one dependency tree per source.
- Preheat resolves on GitHub-hosted runners and submits to the scheduler. It runs on its schedule and on each new stable Rust release, which a newreleases.io webhook reports and preheat confirms against the official channel manifest.
- The edge writes usage statistics to Analytics Engine. A point carries no IP address, request id, dependency graph or lockfile; installs are counted by a daily-salted hash that cannot be joined across days; small counts are never published; `STOW_NO_ANALYTICS=1` writes nothing.

## Trust

- GitHub-hosted CI is the only builder and crates.io the only metadata source. The build path never calls the edge.
- GHCR records signed by the pinned builder identity are the only record store; every other store is a mirror of them, and every reader verifies the signature before trusting a row.
- The edge is untrusted serving infrastructure.
- Build isolation is best effort, not an absolute guarantee; the developer's experience comes first.
- The known isolation weakness is artifact poisoning of the local cache; it may be closed later. Documents state the limits of isolation honestly.

## Rules

- Determine cache eligibility automatically from verified build inputs, outputs and dependencies. Compile locally when safe reuse cannot be established. Never hardcode package exceptions. Operators must never manually determine or override cache eligibility.
- A wrapper is a thin client, without exception: it asks the daemon, runs its compiler and exits with it. Every decision, lookup, store and record lives in the daemon, and no wrapper works without one. This rule is never broken.
- Every residual cost is the product: remove a cost before presenting it as a trade-off, and never narrow a feature to avoid one.
- Durable Object requests stay under 90% of their monthly Workers Paid allowance; every other metered Cloudflare resource stays under 80%.
- Fail fast on inconsistent identity or schema; no fallbacks.
- Code is written against the current schema, format and signing identity of each store alone, and never keeps a path that reads, writes or accepts an older one. A change to any of them is a one-time migration the operator runs: a migration tool that converts the existing data and is removed once it has run, or a reset of the store refilled from the signed records or the next wave.
- Request code and the alarm never create, alter or backfill anything. Their cost scales with the event, never with stored data; idle cost is zero; independent outbound calls run concurrently under a stated bound; no runner is held by waiting. Each scheduler route and the alarm has a drive in `edge/src/scheduler/drives.rs`, gated by `scripts/traffic-cost.sh`, and a change on those paths states its cost.
- Use a native Cloudflare or GitHub feature before building infrastructure, and name the ones checked when none fits.
- On Linux, mold is the linker on both sides of the cache, with no fallback. Never state which linker a target uses by default.
- A performance claim is measured on what the developer pays repeatedly, on a project large enough for the effect to exist, and is not generalized past what was measured.
- A fix that names a defect class finds and lists every other instance in the same PR.
- `CI_TARGET_TRIPLES` is never expanded for one project.
- Every alert, breaker trip and watchdog report sends an email from `alerts@stow.waterui.dev` once per open fault kind until it resolves (and on resolution) and keeps an `incident`-labelled issue; either channel failing never stops the other. Exception: the daily failed-build digest keeps only its `Daily failed builds` issue — no mail.

## Documents

- `README.md` is for users only; operator material lives in `docs/`.
- A document names only commands, flags and variables that exist, and `docs/ENVIRONMENT.md` lists every variable stow reads.

## Validation

- A change is verified on the local mock stack. Production is never used to confirm a change, not even with a short load test.
- Lint on stable. `stow-edge` is linted for the host and for `wasm32-unknown-unknown`; a function alive only through host tests is dead and is removed.
- Local Wrangler failures are not evidence against repository logic without proof.
