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
| fd | 54.57 | 64.30 | 3.43 | 3.38 | 1.61 | 0.85x | 15.89x | 16.13x |
| bottom | 110.66 | 115.97 | 9.20 | 9.64 | 5.96 | 0.95x | 12.03x | 11.47x |
| delta | 41.37 | 36.21 | 6.86 | 7.26 | 3.49 | 1.14x | 6.03x | 5.70x |
| sd | 10.04 | 5.26 | 1.79 | 1.80 | 0.59 | 1.91x | 5.60x | 5.57x |
| dust | 15.80 | 6.49 | 2.87 | 2.96 | 1.38 | 2.44x | 5.51x | 5.34x |
| bat | 32.49 | 29.53 | 5.91 | 4.15 | 2.39 | 1.10x | 5.49x | 7.84x |
| zoxide | 14.10 | 8.10 | 2.88 | 2.87 | 1.45 | 1.74x | 4.90x | 4.91x |
| hyperfine | 13.28 | 8.27 | 3.05 | 2.95 | 1.29 | 1.61x | 4.36x | 4.51x |
| eza | 31.73 | 24.42 | 8.00 | 5.51 | 5.30 | 1.30x | 3.96x | 5.75x |
| tokei | 18.89 | 20.56 | 5.30 | 3.99 | 2.68 | 0.92x | 3.56x | 4.74x |
| just | 23.04 | 11.23 | 6.97 | 3.21 | 3.91 | 2.05x | 3.31x | 7.17x |
| xh | 44.39 | 27.25 | 14.65 | 14.24 | 10.42 | 1.63x | 3.03x | 3.12x |
| ripgrep | 10.24 | 5.84 | 4.57 | 3.20 | 3.59 | 1.75x | 2.24x | 3.20x |
| **sum** | **420.60** | **363.43** | **75.48** | **65.16** | **44.06** | **1.16x** | **5.57x** | **6.45x** |
| **median** | **23.04** | **20.56** | **5.30** | **3.38** | **2.68** | **1.61x** | **4.90x** | **5.57x** |

Across all 13 projects, **420.6 s** of plain `cargo` drops to **75.5 s** warm
(**5.57x** suite speedup, **4.90x** median) when recompiling modified
first-party workspace code, and **65.2 s** (**6.45x** suite speedup, **5.57x**
median) on untouched clean checkouts hitting the local workspace cache —
against a **44.1 s** theoretical floor.

Every warm run served all cacheable dependencies recorded for that project.
`warm (untouched)` also served first-party workspace or path units where those
units were cacheable; the per-project coverage strings are preserved in
`docs/bench/results.jsonl`.

## What is still costing acceleration

### Cold-path coverage is uneven

The cold column is not yet a uniform win. Its median gain is **1.61x**, but the
suite gain is only **1.16x**, and three projects are slower than plain cargo or
approximately tied with it: `fd` at **0.85x**, `bottom` at **0.95x**, and
`tokei` at **0.92x**.

The measurement combines two cold-path costs and does not allocate time between
them:

1. first-use artifact materialization into a fresh local cache; and
2. incomplete cold coverage.

The coverage gaps are visible in the recorded output. `bottom`'s cold run
served **0 of 142** cacheable dependencies, `tokei` served **36 of 118**, and
`delta` served **129 of 152**. `xh` and `eza` each encountered cached artifacts
built with `debuginfo=1` where the build asked for `debuginfo=2`. On C-heavy
projects the cold run also recorded no reusable C objects (`fd` 0 of 186, `bat`
0 of 244, `delta` 0 of 243), so their first-use path still paid that local
compile time before the warm cache could reuse it. The warm columns therefore
describe repeated development, not the cost a first-time consumer pays.

### Warm builds still pay per-unit orchestration overhead

Warm `stow` is **75.5 s** across the suite against a **44.1 s** floor, or
**1.71x** the floor in aggregate. The median warm project is **5.30 s** against
a **2.68 s** floor, **1.98x** the floor.

Since the warm runs already serve every cacheable dependency, this remaining
gap is the cost around the compilation units rather than missing dependency
artifacts: cargo and wrapper dispatch, daemon work, sandbox startup under
`heel protect`, and link/staging work on a clean `target/`. This audit does not
split the 31.4 s aggregate gap among those components.

## Baseline

The first audit of this harness measured a **1.02x median** for warm `stow` —
statistically indistinguishable from plain cargo — and **0.91x** when the cache
path was forced. The same warm suite now measures a **4.90x median** with
complete warm dependency coverage; the analysis above is limited to costs that
remain in the current measurement.

## Reproducing

`docs/bench/README.md` describes the harness, `docs/bench/projects.txt` the 13
projects, and `docs/bench/results.jsonl` the recorded per-project measurements
and coverage strings. `docs/bench/report.py` renders the plain/cold/warm/floor
table and refuses to treat a nonzero exit code as a win.
