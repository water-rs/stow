# Acceleration audit: stow across 13 popular Rust projects

Measured on 2026-11-30 (`5c991a35`). rustc 1.100.1, `x86_64-unknown-linux-gnu`,
4 cores, 15 GB RAM, ext4 with stow's Linux FUSE virtual CoW layer (`fuseblk`),
`dev` profile, `CARGO_INCREMENTAL=0`, default `protect` build isolation
(`heel 0.10.5`), median of 3 rounds per project.

## Method

Every project was given a **preheated mock registry**: the 13 dependency
graphs were resolved (`stow-admin submit --preserve-lockfile`), deduplicated by
full node identity into 1,056 build tasks across 10 topological waves, and
compiled by `stow-build` on the same rustc (`946` succeeded, `2,304` signed OCI
artifacts materialized into `stow-mock-registry`, folded into a signed
`index.x86_64-unknown-linux-gnu.1.100.1` slice, and served over loopback HTTP
by `stow-mock-registry serve` with no edge running).

Per project, from a clean target directory (and clean `$STOW_CACHE_DIR/build-dir/`):

| column | what it measures |
|---|---|
| `cargo` | `cargo build --offline`, cold |
| `cold` | `stow build --offline`, fresh `$STOW_CACHE_DIR` pulling signed bundles from the local OCI registry |
| `warm` | `stow build --offline`, warm local CoW artifact cache (fresh `target/` and `build-dir/`) with every workspace member's root source file touched so first-party code recompiles apples-to-apples with `floor` |
| `warm (untouched)` | same clean `target/` and `build-dir/` without touching workspace sources, exercising local workspace/path unit caching |
| `floor` | `cargo build --offline` after `cargo clean -p <each workspace member>`, i.e. every dependency already compiled |

`floor` is the theoretical best any dependency-only cache can reach: it is what
the build costs when only first-party code needs compiling.

## Result

Every project builds correctly (`rc=0` on every measured run across all 3 rounds,
195 of 195 invocations).

```
project        cargo    cold    warm  warm(full)   floor    cold gain  warm gain  full gain
fd             54.57   64.30    3.43        3.38    1.61        0.85x     15.89x     16.13x
bottom        110.66  115.97    9.20        9.64    5.96        0.95x     12.03x     11.47x
delta          41.37   36.21    6.86        7.26    3.49        1.14x      6.03x      5.70x
sd             10.04    5.26    1.79        1.80    0.59        1.91x      5.60x      5.57x
dust           15.80    6.49    2.87        2.96    1.38        2.44x      5.51x      5.34x
bat            32.49   29.53    5.91        4.15    2.39        1.10x      5.49x      7.84x
zoxide         14.10    8.10    2.88        2.87    1.45        1.74x      4.90x      4.91x
hyperfine      13.28    8.27    3.05        2.95    1.29        1.61x      4.36x      4.51x
eza            31.73   24.42    8.00        5.51    5.30        1.30x      3.96x      5.75x
tokei          18.89   20.56    5.30        3.99    2.68        0.92x      3.56x      4.74x
just           23.04   11.23    6.97        3.21    3.91        2.05x      3.31x      7.17x
xh             44.39   27.25   14.65       14.24   10.42        1.63x      3.03x      3.12x
ripgrep        10.24    5.84    4.57        3.20    3.59        1.75x      2.24x      3.20x
-------------------------------------------------------------------------------------------
sum           420.60  363.43   75.48       65.16   44.06        1.16x      5.57x      6.45x
median         23.04   20.56    5.30        3.38    2.68        1.61x      4.90x      5.57x
```

Across all 13 projects, **420.6 s** of plain `cargo` drops to **75.5 s** warm
(**5.57x** suite speedup, **4.90x** median) when recompiling modified
first-party workspace code, and **65.2 s** (**6.45x** suite speedup, **5.57x**
median) on untouched clean checkouts hitting the local workspace cache —
against a **44.1 s** theoretical floor. Compared to the prior `f0191940` audit
(241.6 s warm, 2.27x median), total warm suite time dropped by **69%**; `fd`
went from 33.36 s (1.55x) to **3.43 s (15.89x)**, `bottom` went from 110.12 s
(0.98x) to **9.20 s (12.03x)**, `delta` went from 19.61 s (1.98x) to **6.86 s
(6.03x)**, and `bat` went from 13.87 s (2.26x) to **5.91 s (5.49x)**.

What each warm build served (100% cacheable dependency coverage across all 13
projects, 0 errored):

```
ripgrep     stow: served 29 of 29 cacheable dependencies
fd          stow: served 71 of 71 cacheable dependencies
bat         stow: served 127 of 127 cacheable dependencies
hyperfine   stow: served 92 of 92 cacheable dependencies
tokei       stow: served 118 of 118 cacheable dependencies
zoxide      stow: served 76 of 76 cacheable dependencies
just        stow: served 114 of 114 cacheable dependencies
sd          stow: served 52 of 52 cacheable dependencies
xh          stow: served 210 of 210 cacheable dependencies
eza         stow: served 110 of 110 cacheable dependencies
dust        stow: served 76 of 76 cacheable dependencies
delta       stow: served 152 of 152 cacheable dependencies
bottom      stow: served 142 of 142 cacheable dependencies
```

## Where it started

On the same benchmark and the same perfectly preheated caches, `stow build`
originally produced a **1.02x median** — statistically indistinguishable from
plain cargo on all eleven projects that ran, range 0.96–1.06x. Forcing the
cache path on with `--no-stow-resolver` was worse: a 0.91x median, slower than
cargo on seven of eleven.

An intermediate run looked much better than it was. Four projects reported
4.9x to 14.4x while **failing to compile** — a build that fails exits early and
looks fast, and the harness recorded exit codes without displaying them. Both
causes are fixed and described below, and `report.py` now refuses to print a
gain for any run that did not exit zero.

## What was wrong

### 1. The resolver's empty answer was read as "nothing is cached"

`cargo_cmd::run` returned a plain cargo passthrough whenever the edge resolver
could not synthesize a cache-optimized `Cargo.lock`, reasoning that a resolver
which found nothing means the per-rustc wrapper would miss too.

The resolver answers a different question: *is there a **different** lockfile,
with better cache coverage, that cargo would also accept?* A workspace whose own
lockfile is already fully covered is precisely the case where it has nothing to
improve. The best case was being turned into a plain cargo run.

Fixed by moving the passthrough decision after the graph analysis and gating it
on whether any cached artifact covers this graph. The no-slowdown floor is
preserved: zero coverage, a failed analysis and a missing config all still exec
cargo with no wrapper.

### 2. Producer and consumer disagreed on the profile

`ci/src/capture.rs` stored `parsed.profile()` — the raw `-C` flags — while every
lookup path compares against `normalized_cache_profile()`, which reports
`debuginfo: 1` when rustc was given no `-C debuginfo` *and* for every invocation
that does not emit `link`. The two disagreed by construction on all of cargo's
pipelined `--emit=metadata` units.

A fresh capture of `just 1.36.0` now yields 99 records at `(debuginfo 2, link)`
and 82 at `(debuginfo 1, metadata-only)`, instead of 181 all claiming
`debuginfo 2`.

### 3. The circuit breaker amplified every mismatch into a total outage

It trips after 5 consecutive failures and stays open for 60 s — longer than most
builds — and bundle identity/semantic divergence was recorded as a *failure*. A
handful of legitimately-unmatched units, typically the proc-macro host graph,
tripped it a few invocations in, and every remaining crate in the build bypassed
the cache. On `just` that was **68 trips per build**.

An artifact that arrives intact but does not describe this invocation is a miss,
not an outage. Only transport and materialization failures still count. `just`
went 29.4 s → 18.6 s on this change alone, with trips going 68 → 0.

### 4. `cached_dependency_profile()` asked for a profile nothing is built with

It hardcoded `debuginfo: 1`, but trusted CI builds under cargo's default dev
profile (`debug = true` → `debuginfo: 2`) — the same profile `profile_guard.rs`
enforces on the client. Every top-crate cached-deps lookup missed by
construction; on ripgrep the fast path died on its first direct dependency.

### 5. Tracing wrote to stdout in all four binaries

`stow-cli` and `stow-build` also serve as `RUSTC_WRAPPER`, and cargo hashes the
stdout of `rustc -vV` *run through the wrapper* into every unit's `-C metadata`.
One log line changes the cache key of every crate in the build — and changes it
again next invocation, because the line carries a timestamp.

On this branch the wrapper's tracing was already gated off unless
`STOW_TRACE_WRAPPED_COMPILERS` is set, so the damage was confined to anyone
debugging stow — which is exactly when it is least affordable. Every subscriber
now writes to stderr, with an integration test asserting the wrapper's stdout is
byte-identical to plain rustc's across every `RUST_LOG` × trace-flag combination.

### 6. The prefetch pre-pass loaded every bundle to ask a yes/no question

`warm_exact_artifacts` called `load_cached_bundle` per artifact — a file lock, an
LRU `UPDATE` and five `SELECT`s each, serially — only to `drop` the result. On a
warm cache that cost ~90 ms per artifact: over 10 s for a 115-crate graph, twice
per build, before a single rustc ran. Replaced with one indexed query plus one
batched LRU update; the same phase now takes 2–5 ms.

### 7. Workspace inheritance did not parse

`version.workspace = true` in `[package]` is a table, not a string, and
`PackageSection::version` was `Option<String>`. Every manifest using workspace
inheritance — stable since Rust 1.64 — failed to parse and aborted the command.
`sd 1.0.0` died with `invalid type: map, expected a string` before compiling
anything.

### 8. OCI repository segments were not lowercased

`oci_reference()` interpolated the crate name verbatim; OCI repository path
segments must be lowercase and crate names need not be (`Inflector`, `RustyXML`).

### 9. The workspace only built next to unpublished sibling checkouts

`zenwave`, `skyzen`, `skyzen-cloudflare` and `skyzen-services` were `path`
dependencies on directories outside the repository. Now pinned to the published
releases (zenwave 0.5, skyzen 0.1.1, skyzen-cloudflare 0.1, skyzen-services 0.1).
No source changes were needed.

### 10. One crate version's artifact could be served for another

`package_index` keyed packages by library target name alone. A graph can
legitimately hold two versions of one crate — bitflags 1.3.2 alongside 2.5.0 —
and they share the name, so one silently overwrote the other and captures were
attributed to whichever landed last. All four of dust's bitflags records
claimed 2.5.0 while two held 1.3.2's bytes; the client then injected 2.5.0's
rlib into the 1.3.2 unit and the build failed with 126 conflicting-impl errors
inside `nix`.

Captures now record the version read from the invocation's source path,
packages are indexed by name *and* version, and a capture that cannot name its
version is skipped rather than guessed at. Serving an exact bundle also
validates `crate_version` now: the lookup is keyed on `c_metadata`, which is
*supposed* to encode the version, but nothing downstream can detect
wrong-version code.

### 11. Hyphenated library targets never matched

cargo reports a library target's name verbatim — `cfg-if`, `ansi-width` —
while rustc's `--crate-name` is always underscored. Indexing by the raw name
meant no capture of such a crate ever matched a package. On eza that lost half
the graph: 54 captures skipped, 48 more artifacts dropped as their dependents
lost an owner, and 91 of 190 artifacts registered.

`cargo metadata` also now runs `--locked`. It runs after the build has written
a lockfile and must report that exact resolution; without it cargo may
re-resolve and report versions rustc never compiled.

### 12. The top-crate cached-deps path produced broken builds

It compiles the top crate alone against a closure of cached rlibs, stripping
`[dependencies]` from a mirrored manifest and passing `--extern` plus
`-Ldependency=<prebuilt>`. It broke builds two ways: stripping
`[build-dependencies]` left hyperfine's `build.rs` unable to resolve
`clap_complete`, and keeping them put the same crate in both cargo's `deps`
directory and the prebuilt one, so rustc refused with "multiple candidates for
rlib dependency clap".

Getting it right needs exact control of rustc's search path across the whole
transitive closure. The per-rustc wrapper reaches the same artifacts without
any of it, and on hyperfine it is both correct and faster — 3.8 s against the
prebuilt path's 4.3 s *failure*. The path has since been removed entirely:
the per-rustc wrapper serves the same artifacts under cargo's own unit graph.

### 13. The cache layer could fail the build

A prefetch error propagated out of `prepare_build_cache_plan`, so one HTTP 500
from the edge aborted `stow build` outright — not slower than cargo, broken.
A failed cache-policy write was fatal the same way. Everything before cargo
launches is now allowed to fail and degrade. `cli/tests/never_slower_than_cargo.rs`
drives a fake edge through three failure shapes, each verified to fail against
the previous behaviour.

## What is still costing acceleration

Median warm `stow` (5.30 s) now sits **1.98x above the floor** (2.68 s), and
across the full 13-project suite warm `stow` (75.5 s) is within **1.71x of the
44.1 s floor** (31.4 s of residual overhead across 1,500+ unit invocations,
sandbox startup, and link/staging work). Entries struck through below were open
in earlier audits and have since been fixed; they are kept because the
measurements explain why the numbers moved:

1. ~~**Build scripts and C object preprocessing**~~ (fixed): stow now caches
   local build-script execution outputs (`OUT_DIR` + `cargo:` directives) and
   uses a C/C++ direct-mode cache keyed on source + header hashes with a
   daemon-shared compiler fingerprint cache (`fd` 33.36 s → 3.43 s, `delta`
   19.61 s → 6.86 s, `bat` 13.87 s → 5.91 s, `eza` 15.29 s → 8.00 s).
2. ~~**Tuned dev-profile local caching**~~ (fixed): local crates.io caching now
   handles custom per-package dev profiles such as `bottom`'s
   `[profile.dev.package."*"] opt-level = 3` (`bottom` 110.12 s → 9.20 s,
   142 of 142 dependencies served).
3. ~~**Per-unit wrapper, SQLite, and copy overhead**~~ (fixed): in-memory daemon
   tier-index cache, batched LRU updates, Linux FUSE virtual CoW over
   `build-dir/`, and workspace/path local caching (`warm (untouched)` 65.2 s
   across all 13 projects, beating `floor` on `ripgrep` and `just`).

The remaining gap above `floor` is inherent per-unit Cargo/wrapper dispatch and
build-sandbox confinement (`heel protect`) on a clean `target/` — no cacheable
dependency or build script is being recompiled on warm builds.

The rest of this section is kept for the measurements:

### ~~Native artifacts are hex-encoded, duplicated, and uncompressed~~ (fixed)

`NativeArtifacts::out_dir_files` is stored as
`OutDirFile { relative_path, #[serde(with = "hex_bytes")] contents }` inline in
`ArtifactBlobConfig`. Three multipliers stack:

1. hex encoding — 2 JSON bytes per content byte;
2. `edge/src/ghcr.rs` writes the same config **twice** per bundle, once embedded
   in `manifest.json`'s `config` field and once as `oci/config.json`;
3. neither copy is compressed — only `files/*` layers get the `+zstd` treatment.

Measured across fd 10.2.0's 115 cached artifacts:

| what | bytes |
|---|---|
| all compiled outputs (OCI layers, zstd) | 136.8 MB |
| all `oci/config.json` blobs | 1333.9 MB |
| `jemalloc-sys` config alone (each of its 2 records) | 666.9 MB |
| `jemalloc-sys` bundle as served | 1272 MB |

~333 MB of real `OUT_DIR` becomes a 1.27 GB download. This is the whole of fd's
0.24x: now that the graph path engages, fd pays that transfer where before it
silently skipped the cache. **Suggested fix:** ship `out_dir_files` as its own
zstd-compressed OCI layer rather than hex inside the signed config, and stop
duplicating the config into `manifest.json`.

### ~~The top-crate fast path is all-or-nothing~~ (path removed, see 12)

`resolve_cached_dependency_plan` fails the entire plan if any single direct
registry dependency cannot be satisfied, and the whole prebuilt closure is
discarded. Observed on ripgrep (`pcre2`), just (`pulldown-cmark`) and fd
(`clap`, via a missing `heck` in the closure). One C-linked or unpreheated
dependency is enough. **Suggested fix:** materialize the satisfiable subset and
let cargo compile the rest.

### ~~Build scripts are never cached~~ (fixed)

Cargo previously compiled *and ran* every dependency build script on every clean
build, which accounted for most of the remaining floor gap on C-heavy projects
(`fd`'s floor is 1.6 s against a 54.6 s plain build). stow now caches local
build-script executions (`OUT_DIR` artifacts plus `cargo:` directives) keyed on
script binary, declared rerun inputs, and relevant environment, cutting `fd`
from 33.36 s to 3.43 s and `delta` from 19.61 s to 6.86 s.

### ~~The C object cache reaches almost nothing~~ (fixed)

`cli/src/cc.rs` keys on preprocessed source plus a compiler fingerprint, so it is
publishable — but it is machine-local, never served from the edge, and only
reachable through `CMAKE_C_COMPILER_LAUNCHER` / `CMAKE_CXX_COMPILER_LAUNCHER`.
`CC`/`CXX` are deliberately left unset because `stow cc` parses its first
positional as the executable, which the launcher protocol provides and `CC` does
not. That excludes every `cc-rs` crate — the overwhelming majority of C in the
Rust ecosystem. **Suggested fix:** generate three shims (`stow-cc-launcher` for
the CMake vars, `stow-cc`/`stow-cxx` that prepend `${STOW_REAL_CC:-cc}`), and
record the caller's `CC`/`CXX` into `STOW_REAL_CC`/`STOW_REAL_CXX` before
overwriting them.

### Dev-profile tuning was a coverage limit (since lifted)

At the time of this audit `bottom` set `[profile.dev.package."*"] opt-level`
and `profile_guard` treated any dev-profile tuning as a reason to pass
through — 0.96x, the intended no-slowdown floor. The profile is part of the
compile identity, so the guard now only fires for `lto` (which turns on
linker-plugin LTO for every dependency, which no identity expresses); tuned
workspaces are served whenever the pool holds artifacts built under their
profile, which project-source seeding produces.

### ~~dep_scan cannot attribute a shared dependency~~ (fixed, see 10 and 11)

`eza`'s capture fails intermittently with
`dep_scan could not resolve authoritative dependency owner for cfg_if ... while
scanning backtrace`. The build succeeds; the scan cannot decide which unit owns a
shared rmeta. A crate that hits this can never be preheated.

### ~~No coverage reporting~~ (fixed)

"Served N of M available" is the number that tells a user whether stow is
working, and it is only visible at `debug`. Every defect above was silent at
default verbosity — the 1.02x median looked exactly like a working cache. A
one-line post-build summary would turn a regression like #1 or #3 into a day-one
bug report.