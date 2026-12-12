# Acceleration audit: stow across 13 popular Rust projects

Measured on 2026-12-11 (`f93a6151`). rustc 1.100.1, `x86_64-unknown-linux-gnu`,
4 cores, 15.6 GB RAM, ext4 with stow's Linux FUSE virtual CoW layer (`fuse.stow`),
`dev` profile, `CARGO_INCREMENTAL=0`, default `protect` build isolation
(`heel 0.10.9`), median of 3 rounds per project.

## Method

Every project was given a **preheated mock registry**: the 13 dependency
graphs were resolved (`stow-admin submit --preserve-lockfile`), deduplicated by
full node identity into 1,056 build tasks across 10 topological waves, and
compiled by `stow-build` on the same rustc (`1,056` succeeded, `2,792` signed OCI
artifacts materialized into `stow-mock-registry`, folded into a signed
`index.x86_64-unknown-linux-gnu.1.100.1` slice, and served over loopback HTTP
by `stow-mock-registry serve` with no edge running).

Per project, from a clean target directory (and clean `$STOW_CACHE_DIR/build-dir/`):

| column | what it measures |
|---|---|
| `cargo` | `cargo build --offline`, cold |
| `cold` | `stow build --offline`, fresh `$STOW_CACHE_DIR` pulling signed bundles from the local OCI registry |
| `warm` | `stow build --offline`, warm local CoW artifact cache (fresh `target/` and `build-dir/`) with every workspace member's root source file touched so first-party code recompiles apples-to-apples with `floor` |
| `warm (untouched)` | the same clean `target/` and `build-dir/` without touching workspace sources, exercising local workspace/path unit caching |
| `floor` | `cargo build --offline` after `cargo clean -p <each workspace member>`, i.e. every dependency already compiled |

`floor` is the theoretical best any dependency-only cache can reach: it is what
the build costs when only first-party code needs compiling.

A build that fails exits early and can look fast. `report.py` therefore refuses
to print a gain for a run that did not exit zero; all 195 measured
invocations below exited zero. Gains are computed from unrounded medians, so
recomputing them from the displayed two-decimal times can differ in the last
place.

## Result

| project | cargo | cold | warm | warm (untouched) | floor | cold gain | warm gain | untouched gain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fd | 52.28 | 61.84 | 3.01 | 2.97 | 1.58 | 0.85x | 17.36x | 17.61x |
| bottom | 108.06 | 113.72 | 8.14 | 8.25 | 5.77 | 0.95x | 13.27x | 13.10x |
| delta | 38.61 | 36.36 | 5.94 | 6.00 | 3.23 | 1.06x | 6.50x | 6.44x |
| bat | 30.81 | 32.85 | 4.78 | 3.73 | 2.27 | 0.94x | 6.45x | 8.25x |
| sd | 9.77 | 3.44 | 1.59 | 1.58 | 0.60 | 2.84x | 6.14x | 6.17x |
| dust | 14.66 | 5.92 | 2.56 | 2.56 | 1.27 | 2.48x | 5.73x | 5.74x |
| zoxide | 13.12 | 4.77 | 2.57 | 2.57 | 1.34 | 2.75x | 5.10x | 5.10x |
| hyperfine | 12.83 | 8.67 | 2.76 | 2.75 | 1.23 | 1.48x | 4.64x | 4.67x |
| eza | 30.71 | 26.64 | 7.12 | 4.96 | 5.34 | 1.15x | 4.32x | 6.20x |
| tokei | 17.53 | 20.55 | 4.80 | 3.54 | 2.51 | 0.85x | 3.66x | 4.96x |
| just | 21.72 | 9.67 | 6.08 | 2.68 | 3.78 | 2.25x | 3.57x | 8.10x |
| xh | 42.52 | 24.12 | 13.96 | 13.84 | 10.19 | 1.76x | 3.05x | 3.07x |
| ripgrep | 9.94 | 5.66 | 4.47 | 3.07 | 3.52 | 1.76x | 2.23x | 3.24x |
| **sum** | **402.56** | **354.21** | **67.77** | **58.49** | **42.63** | **1.14x** | **5.94x** | **6.88x** |
| **median** | **21.72** | **20.55** | **4.78** | **3.07** | **2.51** | **1.48x** | **5.10x** | **6.17x** |

Across all 13 projects, **402.6 s** of plain `cargo` drops to **67.8 s** warm
(**5.94x** suite speedup, **5.10x** median) when recompiling modified
first-party workspace code, and **58.5 s** (**6.88x** suite speedup, **6.17x**
median) on untouched clean checkouts hitting the local workspace cache —
against a **42.6 s** theoretical floor.

Every warm run served all cacheable dependencies recorded for that project.
`warm (untouched)` also served first-party workspace or path units where those
units were cacheable; the per-project coverage strings are preserved in
`docs/bench/results.jsonl`.

## What is still costing acceleration

### Cold-path coverage is uneven

The cold column is not yet a uniform win. Its median gain is **1.48x**, but the
suite gain is **1.14x**, and four projects are slower than plain cargo on a cold
local cache: `fd` at **0.85x**, `tokei` at **0.85x**, `bat` at **0.94x**, and
`bottom` at **0.95x**.

The measurement combines two cold-path costs and does not allocate time between
them:

1. first-use artifact materialization into a fresh local cache; and
2. incomplete cold coverage.

The coverage gaps are visible in the recorded output. `bottom`'s cold run
served **0 of 142** cacheable dependencies, `tokei` served **37 of 118**, `bat`
served **105 of 124**, and `delta` served **127 of 150**, whereas `ripgrep`,
`zoxide`, `just`, `sd`, and `dust` already served every cacheable dependency on
cold builds. On C-heavy projects (`fd`, `bat`, `delta`), the first-use cold
build still compiles native C dependencies locally before the warm build-script
and C object caches can reuse them. The warm columns therefore describe repeated
development, not the cost a first-time consumer pays.

### Warm builds still pay per-unit orchestration overhead

Warm `stow` is **67.8 s** across the suite against a **42.6 s** floor, or
**1.59x** the floor in aggregate. The median warm project is **4.78 s** against
a **2.51 s** floor, **1.90x** the floor.

Since the warm runs already serve every cacheable dependency, this remaining
gap is the cost around the compilation units rather than missing dependency
artifacts: cargo and wrapper dispatch, daemon work, sandbox startup under
`heel protect`, and link/staging work on a clean `target/`. This audit does not
split the 25.1 s aggregate gap among those components.

## Reproducing

`docs/bench/README.md` describes the harness, `docs/bench/projects.txt` the 13
projects, and `docs/bench/results.jsonl` the recorded per-project measurements
and coverage strings. `docs/bench/report.py` renders the plain/cold/warm/floor
table and refuses to treat a nonzero exit code as a win.
