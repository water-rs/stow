# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.39.1](https://github.com/water-rs/stow/compare/types/v0.39.0...types/v0.39.1) - 2027-01-01

### Fixed

- *(admin)* refresh the index after partial rebuilds
- *(scheduler)* shrink queued submissions without changing their content

## [0.39.0](https://github.com/water-rs/stow/compare/types/v0.38.0...types/v0.39.0) - 2027-01-01

### Fixed

- *(types)* [**breaking**] expire consumer evidence when a signed dependency changes
- *(cli)* verify direct linker input contents before cache lookup

### Other

- Merge remote-tracking branch 'origin/main' into fix/dependency-2580

## [0.38.0](https://github.com/water-rs/stow/compare/types/v0.37.2...types/v0.38.0) - 2026-12-31

### Fixed

- *(types)* [**breaking**] retain script feature cfgs when reconstructing compiler keys
- *(types)* merge repeated observations of registry features
- *(types)* preserve trait contracts when substituting feature sets

### Other

- Merge pull request #2555 from water-rs/fix/scriptcfg-2548
- Merge pull request #2536 from water-rs/fix/evidence-2535

## [0.37.2](https://github.com/water-rs/stow/compare/types/v0.37.1...types/v0.37.2) - 2026-12-30

### Fixed

- verify proc macro debug files for each Cargo invocation

## [0.37.1](https://github.com/water-rs/stow/compare/types/v0.37.0...types/v0.37.1) - 2026-12-30

### Fixed

- *(types)* follow library module paths before substituting features
- *(index)* reject consumers of locally compiled proc macros

### Other

- Merge pull request #2497 from water-rs/fix/local-consumer-2496

## [0.37.0](https://github.com/water-rs/stow/compare/types/v0.36.2...types/v0.37.0) - 2026-12-29

### Added

- *(types)* [**breaking**] bind Cargo unit settings to task and compiler identities

### Fixed

- *(types)* [**breaking**] bind unsupported library outputs to the verified task graph
- *(build)* supply and check the debug members of preheat libraries
- *(cli)* [**breaking**] preserve native profile sharing and recover the owning debug objects

### Other

- Merge pull request #2481 from water-rs/fix/host-debug-2474
- *(edge)* pack resident node fields and graph lookup slots
- Merge main and retain source evidence for configured units

## [0.36.1](https://github.com/water-rs/stow/compare/types/v0.36.0...types/v0.36.1) - 2026-12-27

### Fixed

- *(ci)* identify divergent native inputs without exposing build-script values

## [0.36.0](https://github.com/water-rs/stow/compare/types/v0.35.2...types/v0.36.0) - 2026-12-27

### Added

- *(types)* [**breaking**] bind conflicting Rust metadata to repeated compiler units
- *(types)* [**breaking**] verify embedded Cargo output paths from published bytes
- *(stow-types)* [**breaking**] bind conflicting generated inputs to verified task records

### Fixed

- *(ci)* verify conflicting inputs from repeated captures of one compile key
- *(index)* prevent local proc macros from resurfacing through older bundles
- *(stow-types)* [**breaking**] capture the native archives selected by the compiler
- *(stow-types)* [**breaking**] gate consumers of signed local proc macros by task identity
- *(stow-cli)* [**breaking**] apply signed task evidence before serving or recording a unit
- *(types)* match conflicting native captures before dispatch

### Other

- *(types)* [**breaking**] replace the final package exclusion with verified expansion evidence
- *(types)* [**breaking**] use observed generated and native conflicts instead of package lists
- *(types)* [**breaking**] retire the one-time local root split request
- *(types)* [**breaking**] remove the compiler-specific package failure catalog
- Merge pull request #2353 from water-rs/fix/capture-inputs

## [0.35.2](https://github.com/water-rs/stow/compare/types/v0.35.1...types/v0.35.2) - 2026-12-25

### Fixed

- *(types)* skip 22 unpublishable Rust 1.100.1 library configurations

## [0.35.1](https://github.com/water-rs/stow/compare/types/v0.35.0...types/v0.35.1) - 2026-12-25

### Fixed

- *(types)* keep conflicting Rust 1.99.1 libgit2 captures local on macOS ARM64
- *(types)* keep Windows ARM64 pq-sys release captures local
- *(types)* keep three Linux x64 dev captures local on Rust 1.100.1
- *(types)* keep conflicting host and target captures local on Rust 1.100.1
- *(types)* exclude conflicting Windows x64 release archives
- *(ci)* keep the stable checks green on Rust 1.101

### Other

- Merge pull request #2334 from water-rs/fix/pq-win-arm
- Merge pull request #2326 from water-rs/fix/native-targets
- Merge pull request #2328 from water-rs/fix/linux-dev-inputs
- Merge pull request #2316 from water-rs/fix/capture-scope-2315
- Merge pull request #2310 from water-rs/fix/windows-release-inputs
- Merge pull request #2302 from water-rs/fix/macos-aws-captures

## [0.35.0](https://github.com/water-rs/stow/compare/types/v0.34.1...types/v0.35.0) - 2026-12-24

### Fixed

- *(types)* keep the conflicting vendored D-Bus build local on Linux x64
- *(types)* scope Linux D-Bus and AWS-LC exclusions to conflicting captures
- *(types)* combine Linux pg_query targets after merging the ARM64 rule
- *(types)* exclude three conflicting native dev captures on Linux and Windows
- *(cache)* keep unbound output selection stable across repacks
- *(types)* keep six conflicting Windows and Linux captures local
- *(types)* keep conflicting Windows x64 zlib, aws-lc and SQLite builds local
- *(types)* exclude divergent ring and libgit2-sys host archives
- *(types)* keep conflicting Windows and macOS dev inputs local

### Other

- Merge pull request #2288 from water-rs/fix/linux-native-inputs-2287
- Merge pull request #2274 from water-rs/fix/stable-twin-selection
- Merge pull request #2258 from water-rs/fix/windows-native-capture-variants
- Merge pull request #2255 from water-rs/fix/host-native-archive-mismatches
- Merge pull request #2243 from water-rs/fix/nghttp2-linux-capture
- Merge pull request #2242 from water-rs/fix/feature-cfg-order
- Merge pull request #2240 from water-rs/fix/exact-native-conflicts
- Merge pull request #2232 from water-rs/fix/native-capture-eligibility
- Merge pull request #2228 from water-rs/fix/zlib-ng-native-captures

## [0.34.1](https://github.com/water-rs/stow/compare/types/v0.34.0...types/v0.34.1) - 2026-12-24

### Fixed

- *(types)* share verified Windows exclusions across both MSVC targets
- *(stow-types)* keep unsupported Opus and Swift builds local on Apple targets
- *(types)* keep divergent Windows x64 bzip2 and zstd captures local

### Other

- Merge pull request #2220 from water-rs/fix/windows-x64-captures
- *(types)* separate Arborium grammar selection and capture boundary cases
- Merge pull request #2210 from water-rs/fix/apple-dev-build-inputs

## [0.34.0](https://github.com/water-rs/stow/compare/types/v0.33.3...types/v0.34.0) - 2026-12-23

### Fixed

- *(types)* [**breaking**] journal failed dispatches alongside successful bindings
- *(types)* [**breaking**] retire queued script owners against complete signed replacements
- *(types)* preserve per-root dependency slots in waiting script migrations

### Other

- Merge pull request #2202 from water-rs/fix/cache-2201
- Merge pull request #2199 from water-rs/fix/cache-2194

## [0.33.3](https://github.com/water-rs/stow/compare/types/v0.33.2...types/v0.33.3) - 2026-12-23

### Fixed

- *(types)* merge converging script repairs by resolved task ID

## [0.33.2](https://github.com/water-rs/stow/compare/types/v0.33.1...types/v0.33.2) - 2026-12-23

### Fixed

- *(types)* scope waiting script pins to each root

## [0.33.1](https://github.com/water-rs/stow/compare/types/v0.33.0...types/v0.33.1) - 2026-12-23

### Fixed

- *(types)* omit local-only libraries from public task graphs
- *(scheduler)* scan queued script contexts and repin waiting graphs in place

### Other

- Merge pull request #2175 from water-rs/fix/cache-2172

## [0.33.0](https://github.com/water-rs/stow/compare/types/v0.32.0...types/v0.33.0) - 2026-12-22

### Fixed

- *(stow-types)* [**breaking**] fence retries of missing signed outputs to the completed run
- *(stow-types)* [**breaking**] exclude ARM64 library configurations with unshareable generated inputs
- *(stow-types)* [**breaking**] retain queued dependencies of local-only script migration roots

## [0.32.0](https://github.com/water-rs/stow/compare/types/v0.31.0...types/v0.32.0) - 2026-12-22

### Fixed

- *(stow-types)* [**breaking**] migrate queued roots to shared build-script identities

## [0.31.0](https://github.com/water-rs/stow/compare/types/v0.30.1...types/v0.31.0) - 2026-12-21

### Fixed

- *(types)* [**breaking**] keep non-reproducible Windows blake3 archives local
- *(types)* [**breaking**] exclude assembler libraries that embed build paths

### Other

- Merge pull request #2134 from water-rs/fix/windows-blake3
- Merge pull request #2126 from water-rs/fix/assembler-paths

## [0.30.1](https://github.com/water-rs/stow/compare/types/v0.30.0...types/v0.30.1) - 2026-12-21

### Fixed

- *(types)* relocate individual Cargo metadata search paths
- *(types)* compare forwarded native metadata relative to the Cargo profile

## [0.30.0](https://github.com/water-rs/stow/compare/types/v0.29.2...types/v0.30.0) - 2026-12-21

### Fixed

- *(types)* [**breaking**] capture and restore complete mixed library output sets

## [0.29.2](https://github.com/water-rs/stow/compare/types/v0.29.1...types/v0.29.2) - 2026-12-21

### Other

- Merge pull request #2089 from water-rs/release-plz-2026-12-20T22-37-47Z

## [0.29.1](https://github.com/water-rs/stow/compare/types/v0.29.0...types/v0.29.1) - 2026-12-20

### Fixed

- *(scheduler)* let unrendered workflow claims expire without counting them twice
- *(scheduler)* reconcile signed rebuild members independently

### Other

- *(ci)* pack full member keys in signed rebuild titles
- share runner setup for independent signed rebuild tasks

## [0.29.0](https://github.com/water-rs/stow/compare/types/v0.28.0...types/v0.29.0) - 2026-12-19

### Fixed

- *(types)* [**breaking**] retain withdrawn compile keys and script owners in the signed index

### Other

- Merge pull request #2067 from water-rs/fix/withdrawn-host-variants

## [0.28.0](https://github.com/water-rs/stow/compare/types/v0.27.0...types/v0.28.0) - 2026-12-18

### Fixed

- *(edge)* shrink resident dependency and owner indices without changing snapshots
- *(types)* [**breaking**] expose queue invocation requirements for publication drift checks

## [0.27.0](https://github.com/water-rs/stow/compare/types/v0.26.0...types/v0.27.0) - 2026-12-17

### Fixed

- *(types)* [**breaking**] retire the verified backlog migration

## [0.26.0](https://github.com/water-rs/stow/compare/types/v0.25.0...types/v0.26.0) - 2026-12-17

### Fixed

- *(scheduler)* compress backlog parts and verify the live conversion
- *(ci)* verify bundle withdrawals from a pinned release asset
- *(types)* trace inactive resolution conflicts to active pins
- *(types)* [**breaking**] resolve inactive yanked parents against pinned children

### Other

- Merge pull request #2008 from water-rs/fix/inactive-pins

## [0.25.0](https://github.com/water-rs/stow/compare/types/v0.24.0...types/v0.25.0) - 2026-12-16

### Fixed

- *(types)* [**breaking**] check runner hosts and resolve historical graphs for the current runner
- *(scheduler)* propagate target spellings across shared and retained dependencies
- *(types)* skip directory aliases and absent non-archives in library searches
- *(stow-types)* resolve library aliases inside native search directories

### Other

- Merge pull request #1988 from water-rs/fix/native-aliases

## [0.24.0](https://github.com/water-rs/stow/compare/types/v0.23.0...types/v0.24.0) - 2026-12-15

### Fixed

- *(stow-types)* retire unbound leaves consistently across markers and index readers
- *(stow-build)* preserve rustc response arguments through identity rewriting
- *(stow-types)* [**breaking**] retire unbound records and recover their signed task graphs
- *(stow-types)* [**breaking**] bind native inputs and dependency outputs to public artifacts
- *(cache)* bind Rust hits to verbatim archives, expanded inputs and visible crate paths

## [0.23.0](https://github.com/water-rs/stow/compare/types/v0.22.6...types/v0.23.0) - 2026-12-12

### Added

- *(ci)* decouple component versions and scope release certification on demand

### Fixed

- *(operations)* withdraw invalid bundles from indexes and build markers
- *(stow-types)* [**breaking**] bind shared artifacts to compiler and build script inputs
- *(types,edge,site)* [**breaking**] project terminal Failed task state and gate request submission until features load
- *(cli)* resolve Linux build-script confinement, direct dep-info, OUT_DIR env-deps, and cdylib caching
- *(types,cli)* allow Cargo -vv --cap-lints warn for public cache serving
- *(cli)* harden remote bucket portability, multi-tier consistency, and confined build-script caching
- *(cli)* capture and replay rustc unused_extern JSON on cache hits

### Other

- Merge pull request #1928 from water-rs/fix/1922-out-dir-protocol-bucket-schema
- Merge remote-tracking branch 'origin/main' into fix/1881-bucket-portability-and-build-script-cache
- decouple local/bucket rustc fingerprints, isolate clippy-driver cache, and replay full stderr
- make rustc arg parsing fail-closed and harden public serve gates
- Track rustc env-deps in cache and spill long Windows rustc argv to @rsp

## [0.22.6](https://github.com/water-rs/stow/compare/types/v0.22.5...types/v0.22.6) - 2026-12-04

### Fixed

- *(ci)* enforce 80% DO duration, 2-release, hourly pace, and 544k memory gates

## [0.22.5](https://github.com/water-rs/stow/compare/types/v0.22.4...types/v0.22.5) - 2026-12-03

### Other

- *(edge)* settle Actions runs in batch alarms instead of workflow_run webhooks
- *(scheduler,admin)* replace enterprise workflow_job webhook with 30m occupancy polling

## [0.22.3](https://github.com/water-rs/stow/compare/types/v0.22.2...types/v0.22.3) - 2026-12-02

### Fixed

- *(scheduler)* keep snapshot chunks under V8 NEW_SPACE limit (112 KiB)
- *(edge,types)* admit preheat-missed on submit-ids and align self-twin coherence

### Other

- Merge pull request #1808 from water-rs/perf/worker-cpu-and-webhook-lower-bound
- Merge pull request #1809 from water-rs/perf/do-snapshot-write-read-lower-bound
- *(scheduler)* cut DO snapshot writes, reads, and alarm churn without schema changes

## [0.22.0](https://github.com/water-rs/stow/compare/types/v0.21.17...types/v0.22.0) - 2026-11-30

### Added

- [**breaking**] build aarch64-unknown-linux-gnu natively on Linux ARM64 runners
- *(scheduler,admin)* reconcile in-flight/published drift, probe lost deliveries, and make Cloudflare allowances runtime settings

### Fixed

- *(edge,admin)* defer backoff nodes, price snapshots/wakes/churn, deduplicate alerts, and fix idle startup timeout
- *(scheduler,admin)* gate wake_plan during enterprise yield and price workflow_job traffic ([#1750](https://github.com/water-rs/stow/pull/1750))

### Other

- Merge remote-tracking branch 'origin/main' into fix/cli-remaining-issues
- Merge remote-tracking branch 'origin/main' into perf/cli-cold-prefetch-and-buildscript
- Merge pull request #1779 from water-rs/feat/prerelease-toolchain-preheat
- Merge remote-tracking branch 'origin/main' into feat/prerelease-toolchain-preheat
- Merge pull request #1776 from water-rs/chore/remove-resign-tool
- *(ci,admin,oci)* remove one-time re-sign tool and refs/heads/main signing identity

## [0.21.17](https://github.com/water-rs/stow/compare/types/v0.21.16...types/v0.21.17) - 2026-11-28

### Fixed

- *(cli)* normalize OUT_DIR in C cache keys and remove try_stow_resolver pre-Cargo stalls

## [0.21.14](https://github.com/water-rs/stow/compare/types/v0.21.13...types/v0.21.14) - 2026-11-27

### Added

- *(scheduler)* dynamically yield runner slots to enterprise workflow_job webhooks ([#1697](https://github.com/water-rs/stow/pull/1697))
- *(lookup)* serve slim site lookup index from R2 and drop edge index proxy

### Fixed

- *(edge,cli,types)* reject non-stable rustc admissions and reap frozen in-flight leases

### Other

- Merge pull request #1715 from water-rs/fix/reject-nightly-enqueue-and-frozen-inflight
- Merge pull request #1684 from water-rs/release-plz-2026-11-23T08-01-57Z

## [0.21.13](https://github.com/water-rs/stow/compare/types/v0.21.12...types/v0.21.13) - 2026-11-24

### Fixed

- *(oci)* strip legacy non-canonical copies in resign and retry Rekor 429

## [0.21.11](https://github.com/water-rs/stow/compare/types/v0.21.10...types/v0.21.11) - 2026-11-22

### Added

- *(edge)* serve the site from Cloudflare Pages (stow#1648)

### Fixed

- *(types)* keep paired and private no_std cfg fallbacks additive in non_additive scanner (closes #1673)
- *(types,cli)* preserve additive build-script cfgs while enforcing link-lib and link-arg equality on supersets
- *(types,resolver,admin,cli)* exclude non-additive features and mismatched build-script inputs from superset serving (closes #1668)
- *(cost)* drop the site lane's CPU budget and test references

### Other

- Merge pull request #1649 from water-rs/feat/1648-site-on-pages

## [0.21.10](https://github.com/water-rs/stow/compare/types/v0.21.9...types/v0.21.10) - 2026-11-21

### Other

- *(oci)* inline records signatures and share empty bundle config (stow#1627)

## [0.21.9](https://github.com/water-rs/stow/compare/types/v0.21.8...types/v0.21.9) - 2026-11-21

### Fixed

- *(scheduler)* stream multi-part slice deltas instead of full resyncs ([#1614](https://github.com/water-rs/stow/pull/1614)) ([#1615](https://github.com/water-rs/stow/pull/1615))

### Other

- Merge pull request #1616 from water-rs/dev

## [0.21.8](https://github.com/water-rs/stow/compare/types/v0.21.7...types/v0.21.8) - 2026-11-20

### Added

- *(edge)* refuse miss reports from CLIs below a minimum version ([#1607](https://github.com/water-rs/stow/pull/1607))

### Fixed

- *(index)* stream slice decompression under a 4 GiB bound ([#1609](https://github.com/water-rs/stow/pull/1609)) ([#1611](https://github.com/water-rs/stow/pull/1611))

### Other

- Merge pull request #1613 from water-rs/dev

## [0.21.7](https://github.com/water-rs/stow/compare/types/v0.21.6...types/v0.21.7) - 2026-11-18

### Fixed

- keep every dispatched closure's context one build mints ([#1597](https://github.com/water-rs/stow/pull/1597))
- *(scheduler)* freeze dispatch when a refused dispatch finds build-crate.yml not active ([#1596](https://github.com/water-rs/stow/pull/1596))
- *(scheduler)* refuse a closure holding a target-side node at another triple ([#1595](https://github.com/water-rs/stow/pull/1595))
- *(types)* keep a native host subtree out of a cross-target closure ([#1594](https://github.com/water-rs/stow/pull/1594))

### Other

- Merge pull request #1601 from water-rs/dev
- *(scheduler)* plant the delta report's fan-in and derive the snapshot bound from it ([#1600](https://github.com/water-rs/stow/pull/1600))

## [0.21.6](https://github.com/water-rs/stow/compare/types/v0.21.5...types/v0.21.6) - 2026-11-17

### Fixed

- *(index)* replay a lost slice report from the generation the scheduler holds ([#1582](https://github.com/water-rs/stow/pull/1582))

### Other

- Merge pull request #1583 from water-rs/dev

## [0.21.5](https://github.com/water-rs/stow/compare/types/v0.21.4...types/v0.21.5) - 2026-11-16

### Fixed

- *(ci)* measure the promoted candidate only once the Scheduler runs its code ([#1575](https://github.com/water-rs/stow/pull/1575)) ([#1576](https://github.com/water-rs/stow/pull/1576))

### Other

- Merge pull request #1577 from water-rs/dev

## [0.21.4](https://github.com/water-rs/stow/compare/types/v0.21.3...types/v0.21.4) - 2026-11-16

### Added

- *(scheduler)* bound the fleet's dispatch rate with an operator setting ([#1571](https://github.com/water-rs/stow/pull/1571))

### Other

- Merge pull request #1572 from water-rs/dev

## [0.21.2](https://github.com/water-rs/stow/compare/types/v0.21.1...types/v0.21.2) - 2026-11-15

### Fixed

- *(edge)* leave the freeze-clear, cap-set and queue-mutation dispatch to the alarm ([#1536](https://github.com/water-rs/stow/pull/1536))

### Other

- Merge pull request #1547 from water-rs/dev

## [0.21.1](https://github.com/water-rs/stow/compare/types/v0.21.0...types/v0.21.1) - 2026-11-14

### Fixed

- *(edge)* answer the status route's release tag from the edge, not the scheduler object ([#1528](https://github.com/water-rs/stow/pull/1528))

### Other

- Merge pull request #1534 from water-rs/dev

## [0.21.0](https://github.com/water-rs/stow/compare/types/v0.20.0...types/v0.21.0) - 2026-11-14

### Added

- [**breaking**] release from a certified commit and scope production identity to release tags ([#1518](https://github.com/water-rs/stow/pull/1518))

## [0.20.0](https://github.com/water-rs/stow/compare/stow-types-v0.19.0...stow-types-v0.20.0) - 2026-11-13

### Added

- *(scheduler)* [**breaking**] bound the graph's memory with incremental lines and an overflow backlog ([#1506](https://github.com/water-rs/stow/pull/1506))

### Fixed

- refuse a closure holding two semver-compatible versions of one crate ([#1488](https://github.com/water-rs/stow/pull/1488))

## [0.19.0](https://github.com/water-rs/stow/compare/stow-types-v0.18.0...stow-types-v0.19.0) - 2026-11-12

### Fixed

- support cargo 1.100's build-unit layout ([#1490](https://github.com/water-rs/stow/pull/1490))

## [0.18.0](https://github.com/water-rs/stow/compare/stow-types-v0.17.0...stow-types-v0.18.0) - 2026-11-12

### Fixed

- *(scheduler)* refuse a task whose closure disagrees at claim instead of dispatching it ([#1482](https://github.com/water-rs/stow/pull/1482))

## [0.17.0](https://github.com/water-rs/stow/compare/stow-types-v0.16.0...stow-types-v0.17.0) - 2026-11-12

### Fixed

- move a node to its serving feature set only when the spliced subtree agrees ([#1471](https://github.com/water-rs/stow/pull/1471))

## [0.16.0](https://github.com/water-rs/stow/compare/stow-types-v0.15.1...stow-types-v0.16.0) - 2026-11-11

### Fixed

- *(ci)* serve a build only from the nodes its task pins ([#1416](https://github.com/water-rs/stow/pull/1416))
- *(admin)* repeat the preheat cost resubmit until a pass inserts nothing ([#1408](https://github.com/water-rs/stow/pull/1408))

### Other

- *(types)* [**breaking**] move the preheat cost report into stow-admin ([#1436](https://github.com/water-rs/stow/pull/1436))

## [0.15.0](https://github.com/water-rs/stow/compare/stow-types-v0.14.0...stow-types-v0.15.0) - 2026-11-10

### Added

- report scheduler backlog by compilation target ([#1212](https://github.com/water-rs/stow/pull/1212))

### Fixed

- *(admin)* bound Durable Object duration by its billing ceiling ([#1396](https://github.com/water-rs/stow/pull/1396))
- *(admin)* hold the wake and the snapshot write to their budgets in the traffic verdict ([#1388](https://github.com/water-rs/stow/pull/1388))
- *(scheduler)* honor CI rate-limit recovery across restarts ([#1355](https://github.com/water-rs/stow/pull/1355))
- measure fixed preheat trigger CPU ([#1354](https://github.com/water-rs/stow/pull/1354))
- *(edge)* observe mock scheduler processing intervals ([#1305](https://github.com/water-rs/stow/pull/1305))
- account for preheat workflow lifecycle CPU ([#1286](https://github.com/water-rs/stow/pull/1286))
- apply traffic capacity overrides to the mock scheduler ([#1215](https://github.com/water-rs/stow/pull/1215))

### Other

- *(scheduler)* keep the published masks in a table and only their changes in memory ([#1389](https://github.com/water-rs/stow/pull/1389))
- *(scheduler)* cap snapshot rows at 64 KiB and page the wake's log tail ([#1382](https://github.com/water-rs/stow/pull/1382))
- *(scheduler)* shrink node and queue-state records and move digests to storage ([#1381](https://github.com/water-rs/stow/pull/1381))
- *(ci)* join status listings through shared pagination ([#1352](https://github.com/water-rs/stow/pull/1352))
- *(edge)* measure the human request lifecycle on native mocked egress ([#1340](https://github.com/water-rs/stow/pull/1340))
- measure health and index lifecycle CPU ([#1276](https://github.com/water-rs/stow/pull/1276))
- keep routine dispatch diagnostics at debug level ([#1232](https://github.com/water-rs/stow/pull/1232))

## [0.14.0](https://github.com/water-rs/stow/compare/stow-types-v0.13.1...stow-types-v0.14.0) - 2026-11-01

### Added

- cache build-script binaries and declare local proc macros ([#1146](https://github.com/water-rs/stow/pull/1146))
- *(ci)* exclude independently reproduced source failures from the breaker ([#1143](https://github.com/water-rs/stow/pull/1143))
- cache release library builds at an operator-set lower priority ([#1133](https://github.com/water-rs/stow/pull/1133))
- [**breaking**] make the profile a typed field of every node's identity and task id ([#1132](https://github.com/water-rs/stow/pull/1132))

### Fixed

- restrict sandbox grants to toolchain executable settings ([#1145](https://github.com/water-rs/stow/pull/1145))

## [0.13.0](https://github.com/water-rs/stow/compare/stow-types-v0.12.1...stow-types-v0.13.0) - 2026-10-30

### Other

- drive the remaining scheduled workflows from the edge Cron Trigger ([#1122](https://github.com/water-rs/stow/pull/1122))

## [0.12.0](https://github.com/water-rs/stow/compare/stow-types-v0.11.0...stow-types-v0.12.0) - 2026-10-30

### Added

- *(edge)* dispatch the watchdog and the daily preheat from the Worker's Cron Trigger ([#1102](https://github.com/water-rs/stow/pull/1102))
- *(watchdog)* alert on a stale preheat and on stalled builds ([#1101](https://github.com/water-rs/stow/pull/1101))

## [0.11.0](https://github.com/water-rs/stow/compare/stow-types-v0.10.0...stow-types-v0.11.0) - 2026-10-29

### Added

- *(bundle)* store each node as one zstd stream and repack published bundles in place ([#1080](https://github.com/water-rs/stow/pull/1080))

### Fixed

- *(scheduler)* send full slice reports in parts the scheduler stages and applies with the last ([#1082](https://github.com/water-rs/stow/pull/1082))

## [0.10.0](https://github.com/water-rs/stow/compare/stow-types-v0.9.2...stow-types-v0.10.0) - 2026-10-29

### Added

- *(scheduler)* operators set the dispatch caps at runtime ([#1056](https://github.com/water-rs/stow/pull/1056))
- *(cli)* key remote git units and extra codegen flags in the local cache ([#1043](https://github.com/water-rs/stow/pull/1043))

### Fixed

- *(index)* recover index publish and report from partial failure ([#1069](https://github.com/water-rs/stow/pull/1069))
- *(cli)* key optimized check defaults, keep option order, recompute semantic candidate keys ([#1065](https://github.com/water-rs/stow/pull/1065))
- *(ci)* read rustc outputs through no-follow handles bound to their digests ([#1064](https://github.com/water-rs/stow/pull/1064))
- *(ci)* pack OUT_DIR through no-follow handles bound to capture digests ([#1062](https://github.com/water-rs/stow/pull/1062))
- *(watchdog)* judge usage on the billing month and trip only what the cost needs ([#1055](https://github.com/water-rs/stow/pull/1055))

## [0.9.0](https://github.com/water-rs/stow/compare/stow-types-v0.8.2...stow-types-v0.9.0) - 2026-10-28

### Added

- route every operator mutation through one traced workflow on main ([#1020](https://github.com/water-rs/stow/pull/1020))

## [0.8.2](https://github.com/water-rs/stow/compare/stow-types-v0.8.1...stow-types-v0.8.2) - 2026-10-28

### Fixed

- *(admin)* bound scheduler submit bodies by bytes ([#975](https://github.com/water-rs/stow/pull/975))

## [0.8.0](https://github.com/water-rs/stow/compare/stow-types-v0.7.0...stow-types-v0.8.0) - 2026-10-26

### Added

- *(edge)* uncached scheduler health endpoint ([#916](https://github.com/water-rs/stow/pull/916))
- [**breaking**] rank the preheat binary lane by 90-day downloads from the db dump ([#915](https://github.com/water-rs/stow/pull/915))
- [**breaking**] report inexact superset hits so the exact chain builds ([#913](https://github.com/water-rs/stow/pull/913))
- [**breaking**] serve a contained feature set from its smallest published superset ([#910](https://github.com/water-rs/stow/pull/910))
- [**breaking**] preheat reaches builds only through the scheduler ([#908](https://github.com/water-rs/stow/pull/908))
- [**breaking**] rank scheduler work by priority times time waited ([#906](https://github.com/water-rs/stow/pull/906))
- [**breaking**] run the scheduler on an in-memory graph with a flat log and snapshots ([#901](https://github.com/water-rs/stow/pull/901))
- [**breaking**] one CI interface for build occupancy and task submission ([#899](https://github.com/water-rs/stow/pull/899))
- [**breaking**] derive every cost limit from one 80% allowance line ([#897](https://github.com/water-rs/stow/pull/897))
- privacy-preserving usage statistics in Analytics Engine ([#896](https://github.com/water-rs/stow/pull/896))

### Fixed

- *(scheduler)* [**breaking**] keep the day meter exact across a wake ([#941](https://github.com/water-rs/stow/pull/941))
- read a missing cache package as the empty index ([#939](https://github.com/water-rs/stow/pull/939))
- *(preheat-cost)* carry the probe ledger across edge restarts ([#934](https://github.com/water-rs/stow/pull/934))
- [**breaking**] give an outcome-3 host node an edge to its same-feature target twin ([#930](https://github.com/water-rs/stow/pull/930))
- [**breaking**] record each row's direct child task ids and join substitution by task id ([#925](https://github.com/water-rs/stow/pull/925))
- repair the release gate legs the scheduler redesign broke ([#921](https://github.com/water-rs/stow/pull/921))
- *(admin)* settle a job row on its conclusion ([#864](https://github.com/water-rs/stow/pull/864))

### Other

- Cut a preheat wave to about one scheduler request per node ([#950](https://github.com/water-rs/stow/pull/950))
- [**breaking**] stop using D1 ([#905](https://github.com/water-rs/stow/pull/905))
- [**breaking**] dispatch every task as its own build-crate.yml run ([#894](https://github.com/water-rs/stow/pull/894))

## [0.7.0](https://github.com/water-rs/stow/compare/stow-types-v0.6.0...stow-types-v0.7.0) - 2026-10-22

### Added

- dispatch builds as batched matrix runs ([#835](https://github.com/water-rs/stow/pull/835))
- *(admin)* count preheat waves and daily resubmits in the monthly projection ([#828](https://github.com/water-rs/stow/pull/828))
- *(cli)* experimental heel sandbox around the user's cargo build ([#783](https://github.com/water-rs/stow/pull/783))
- *(admin)* daily digest of failed builds on the Daily failed builds issue ([#781](https://github.com/water-rs/stow/pull/781))
- *(cli)* read cargo's unit graph instead of hand-walking cargo metadata ([#551](https://github.com/water-rs/stow/pull/551)) ([#566](https://github.com/water-rs/stow/pull/566))
- *(scheduler)* deliver hourly sampled demand through a durable feed ([#563](https://github.com/water-rs/stow/pull/563))
- *(scheduler)* rank demand by build cost and enforce admission floor ([#534](https://github.com/water-rs/stow/pull/534))
- [**breaking**] the edge resolves nothing; delete stow-resolve and the Worker resolver ([#519](https://github.com/water-rs/stow/pull/519))
- resolve human requests in an Actions job; the edge resolves nothing on the request lane ([#516](https://github.com/water-rs/stow/pull/516))
- gate every change on its projected cost at launch traffic ([#505](https://github.com/water-rs/stow/pull/505))
- [**breaking**] preheat the cache from GHCR, with records as the only record source ([#477](https://github.com/water-rs/stow/pull/477))
- *(edge)* [**breaking**] dispatch freeze on systematic failure + self-metered cost trip ([#279](https://github.com/water-rs/stow/pull/279)) ([#470](https://github.com/water-rs/stow/pull/470))
- *(admin)* [**breaking**] resolve graphs natively with the cargo library in stow-admin ([#468](https://github.com/water-rs/stow/pull/468))
- *(edge,admin)* replace the panic switch with zone WAF maintenance rules ([#453](https://github.com/water-rs/stow/pull/453)) ([#469](https://github.com/water-rs/stow/pull/469))

### Fixed

- *(scheduler)* classify skipped legs whose job names GitHub left unrendered ([#840](https://github.com/water-rs/stow/pull/840))
- *(scheduler)* stop rewriting queue indexes on every transition ([#812](https://github.com/water-rs/stow/pull/812))
- *(scheduler)* decide the shape repair at the slice report, not the alarm ([#802](https://github.com/water-rs/stow/pull/802))
- *(edge,cli)* coverage counts a node only under its own dependency context ([#801](https://github.com/water-rs/stow/pull/801))
- *(scheduler)* a deduplicated submit writes no rows; drop request_count ([#791](https://github.com/water-rs/stow/pull/791))
- *(admin,edge)* resync a lagging slice with a full report on a generation conflict ([#782](https://github.com/water-rs/stow/pull/782))
- *(admin)* wait out GitHub's primary rate limit instead of failing ([#768](https://github.com/water-rs/stow/pull/768))
- split the public cache into one GHCR package per rustc version ([#763](https://github.com/water-rs/stow/pull/763))
- move the cache to the stow-cache-2 package generation and drop registry gc (stow#758) ([#759](https://github.com/water-rs/stow/pull/759))
- identities and shapes are required everywhere; index format 5; registry gc (stow#730) ([#753](https://github.com/water-rs/stow/pull/753))
- target-side nodes whose --extern closure holds a proc-macro publish the explicit --target shape (stow#736) ([#752](https://github.com/water-rs/stow/pull/752))
- *(types)* a shadow edge names only a same-feature twin (stow#722) ([#737](https://github.com/water-rs/stow/pull/737))
- *(ci)* a Windows task's C is compiled for its target, and no artifact carries another machine's objects ([#713](https://github.com/water-rs/stow/pull/713))
- *(admin)* a bound run whose title GitHub has not rendered yet is pending ([#707](https://github.com/water-rs/stow/pull/707))
- *(ci)* name a records artifact after the build that published it ([#663](https://github.com/water-rs/stow/pull/663))
- *(admin)* a unit published by two nodes keeps a row for each ([#665](https://github.com/water-rs/stow/pull/665))
- *(admin)* let the wave driver's GitHub reads wait out an outage ([#648](https://github.com/water-rs/stow/pull/648))
- *(ci)* label published rows with the cargo unit's feature set ([#611](https://github.com/water-rs/stow/pull/611)) ([#614](https://github.com/water-rs/stow/pull/614))
- *(types)* split a registry package dir on the first hyphen that leaves a semver ([#612](https://github.com/water-rs/stow/pull/612)) ([#613](https://github.com/water-rs/stow/pull/613))
- carry resolved dependency identity through the cache graph ([#594](https://github.com/water-rs/stow/pull/594))
- serve and publish crates whose [lib] name differs from the package name ([#583](https://github.com/water-rs/stow/pull/583))
- *(ci)* label published artifacts with the feature set rustc compiled ([#581](https://github.com/water-rs/stow/pull/581))
- *(edge)* report the scheduler budget's wall time instead of gating on it ([#580](https://github.com/water-rs/stow/pull/580))
- fence bounded build retries by execution generation ([#532](https://github.com/water-rs/stow/pull/532))
- *(cli)* retry transient failures when downloading mold ([#514](https://github.com/water-rs/stow/pull/514))
- *(resolver)* tasks resolve the deduped dependency identity a consumer's build computes ([#507](https://github.com/water-rs/stow/pull/507))
- decode Analytics Engine's quoted 64-bit integers with the column's type ([#497](https://github.com/water-rs/stow/pull/497))
- retry transient failures in the GitHub client and the registry session ([#490](https://github.com/water-rs/stow/pull/490))
- *(resolver)* [**breaking**] drop a crate's bundled lockfile like every other lane ([#484](https://github.com/water-rs/stow/pull/484))
- *(edge)* [**breaking**] drop the CI completion route and the probes of retired routes ([#479](https://github.com/water-rs/stow/pull/479))
- *(scheduler)* [**breaking**] bound every scheduler request and alarm pass to its event, gated by workerd's billed counters ([#472](https://github.com/water-rs/stow/pull/472))
- *(scheduler)* [**breaking**] move schema migrations off request code onto an operator route ([#459](https://github.com/water-rs/stow/pull/459))
- *(ci)* [**breaking**] cut build-wave latency and the failures behind it ([#462](https://github.com/water-rs/stow/pull/462))
- [**breaking**] host-side units are nodes of their own, built at the keys consumers compute ([#368](https://github.com/water-rs/stow/pull/368))

### Other

- add the Preheat cost test to the release gate ([#825](https://github.com/water-rs/stow/pull/825))
- one Traffic cost test with Worker CPU gated ([#792](https://github.com/water-rs/stow/pull/792))
- remove all migration code; a schema change is an operator reset ([#746](https://github.com/water-rs/stow/pull/746))
- *(edge)* maintain each queue node's unpublished-deps counter ([#529](https://github.com/water-rs/stow/pull/529))
- Bound scheduler dispatch and idle alarms; keep workerd gates event-scoped ([#528](https://github.com/water-rs/stow/pull/528))
- *(edge)* [**breaking**] serve bundles by digest without the D1 catalog lookup ([#467](https://github.com/water-rs/stow/pull/467))

## [0.6.0](https://github.com/water-rs/stow/compare/stow-types-v0.5.0...stow-types-v0.6.0) - 2026-09-24

### Added

- *(scheduler)* [**breaking**] release a dependent only when its dependencies are servable ([#341](https://github.com/water-rs/stow/pull/341))
- *(edge)* [**breaking**] resolve crate names into graph nodes inside the worker, with cargo's own resolver ([#337](https://github.com/water-rs/stow/pull/337))
- *(edge)* answer "is this crate cached?" in the browser from the index slice ([#329](https://github.com/water-rs/stow/pull/329))

### Fixed

- [**breaking**] Linux ELF artifacts link against a glibc 2.28 floor, and the index carries each row's min_glibc ([#350](https://github.com/water-rs/stow/pull/350))
- [**breaking**] build-order edges point at dependencies; host units and misses carry the identity their compile used ([#349](https://github.com/water-rs/stow/pull/349))
- *(ci)* [**breaking**] a build compiles its own crate or it fails — delete the dependency salvage ([#344](https://github.com/water-rs/stow/pull/344))
- *(preheat)* pace crates.io, mint OIDC per submit, accept cargo's feature grammar, resolve projects in the worker ([#339](https://github.com/water-rs/stow/pull/339))

## [0.5.0](https://github.com/water-rs/stow/compare/stow-types-v0.4.1...stow-types-v0.5.0) - 2026-09-22

### Added

- [**breaking**] every name source resolves into crate tasks through cargo metadata ([#310](https://github.com/water-rs/stow/pull/310))
- *(ci)* [**breaking**] build the cache with the cache ([#309](https://github.com/water-rs/stow/pull/309))
- *(ci)* [**breaking**] publish the dependencies a failed build compiled ([#307](https://github.com/water-rs/stow/pull/307))
- *(types)* [**breaking**] key a linked unit on its link options instead of refusing it ([#304](https://github.com/water-rs/stow/pull/304))
- *(cli)* pair stow with mold on Linux ([#281](https://github.com/water-rs/stow/pull/281))

### Other

- [**breaking**] a build task is one library or macro crate ([#305](https://github.com/water-rs/stow/pull/305))

## [0.4.1](https://github.com/water-rs/stow/compare/stow-types-v0.4.0...stow-types-v0.4.1) - 2026-09-21

### Fixed

- *(cli)* a prefetched candidate that describes another compile is not an error ([#256](https://github.com/water-rs/stow/pull/256))

## [0.4.0](https://github.com/water-rs/stow/compare/stow-types-v0.3.1...stow-types-v0.4.0) - 2026-09-21

### Fixed

- *(edge)* a malformed query string is a 400, not "no filter at all" ([#246](https://github.com/water-rs/stow/pull/246))
- *(preheat)* run the unattended top-100 wave, and name it for what it does ([#245](https://github.com/water-rs/stow/pull/245))

## [0.3.0](https://github.com/water-rs/stow/compare/stow-types-v0.2.0...stow-types-v0.3.0) - 2026-09-21

### Fixed

- *(cli)* compare bundle configs structurally, not byte-for-byte ([#236](https://github.com/water-rs/stow/pull/236))

## [0.2.0](https://github.com/water-rs/stow/compare/stow-types-v0.1.0...stow-types-v0.2.0) - 2026-09-21

### Added

- [**breaking**] resolve artifacts against the local signed index ([#225](https://github.com/water-rs/stow/pull/225))
- *(admin)* [**breaking**] operations CLI ([#221](https://github.com/water-rs/stow/pull/221))
- *(stats)* privacy-preserving usage statistics and a public /stats page ([#220](https://github.com/water-rs/stow/pull/220))
- *(index)* typed artifact index, admin export, signed publish workflow ([#218](https://github.com/water-rs/stow/pull/218))
- *(edge)* [**breaking**] bind artifact registration to the dispatched task's closure ([#219](https://github.com/water-rs/stow/pull/219))
- *(edge)* anonymous-traffic circuit breaker (panic switch) ([#217](https://github.com/water-rs/stow/pull/217))
- *(scheduler)* cap dispatch per runner family and start Windows legs first ([#215](https://github.com/water-rs/stow/pull/215))
- [**breaking**] publish bundles from the trusted CI job and stream them from the edge ([#212](https://github.com/water-rs/stow/pull/212))
- *(edge)* log every miss to Analytics Engine; persist only admitted misses in D1 ([#209](https://github.com/water-rs/stow/pull/209))
- assemble crate requests from what crates.io publishes ([#93](https://github.com/water-rs/stow/pull/93))
- Turnstile-admitted human request lane on the scheduler ([#72](https://github.com/water-rs/stow/pull/72))

### Fixed

- *(edge)* fetch bundle manifests by digest and verify them ([#208](https://github.com/water-rs/stow/pull/208))
- *(identity)* fold build-script cfgs and embed-bitcode into the compile key ([#206](https://github.com/water-rs/stow/pull/206))
- *(cli)* serve tuned dev profiles; strip joins the compile identity ([#201](https://github.com/water-rs/stow/pull/201))
- *(scheduler)* complete only the reported attempt ([#197](https://github.com/water-rs/stow/pull/197))
- refuse to queue a target no CI runner can build ([#106](https://github.com/water-rs/stow/pull/106))
- [**breaking**] store every artifact as a tag of one GHCR package ([#89](https://github.com/water-rs/stow/pull/89))
- never record rustc invocations that carry no -C metadata ([#83](https://github.com/water-rs/stow/pull/83))

### Other

- Drop Intel Mac, x86 Android, and 32-bit Android targets ([#146](https://github.com/water-rs/stow/pull/146))
- Replace shared scheduler/register secrets with GitHub identity auth ([#133](https://github.com/water-rs/stow/pull/133))
- Cache waterui's full dependency closure on all twelve targets ([#104](https://github.com/water-rs/stow/pull/104))

## [0.1.0](https://github.com/water-rs/stow/releases/tag/stow-types-v0.1.0) - 2026-09-18

### Added

- pull GHCR bundles through the anonymous registry token exchange ([#51](https://github.com/water-rs/stow/pull/51))
- gate miss enqueue behind challenge + proof-of-work ([#50](https://github.com/water-rs/stow/pull/50))
- migrate edge worker to skyzen 0.3 and add deploy workflow ([#42](https://github.com/water-rs/stow/pull/42))
- run untrusted cargo builds inside a heel sandbox with IPC capture ([#38](https://github.com/water-rs/stow/pull/38))
- local artifact cache for remote-miss registry crates ([#37](https://github.com/water-rs/stow/pull/37))
- split trusted CI into an untrusted build job and a credentialed publish job ([#24](https://github.com/water-rs/stow/pull/24))
- complete native and cc caching pipeline
- add signed artifact verification pipeline
- *(edge)* stream bundled artifact payloads

### Fixed

- treat cargo's -Z embed-metadata as compile identity, not custom codegen ([#45](https://github.com/water-rs/stow/pull/45))
- bind production identity to water-rs/stow and stow.waterui.dev ([#20](https://github.com/water-rs/stow/pull/20))
- make published crates publishable to crates.io ([#19](https://github.com/water-rs/stow/pull/19))
- verify signed bundles offline

### Other

- update dependencies ([#56](https://github.com/water-rs/stow/pull/56))
- mock end-to-end lane for the trusted build path ([#49](https://github.com/water-rs/stow/pull/49))
- test on Windows and check the edge worker for wasm32 ([#29](https://github.com/water-rs/stow/pull/29))
- clippy-clean stow-types, stow-shim, stow-admin, stow-mock-registry ([#34](https://github.com/water-rs/stow/pull/34))
- Carry the native OUT_DIR as its own compressed layer
- Fix three defects that suppress cache hits and stall the build
- Refactor Trust Boundaries And Improve Cache Pipeline
- checkpoint stow cache acceleration work
- Thread full artifact identity through pipeline; add admin crate
- migrate error handling from eyre to thiserror
- Audit codebase: fix correctness bugs, remove hidden fallbacks, enforce CI trust path
- Refactor stow local cache state around sqlx
- Checkpoint current stow cache pipeline and mock registry work
- Fix exact artifact identity and cache key stability
- Implement edge graph analysis and local artifact cache
- Respect crate-type in artifact cache pipeline
- Add edge worker, scheduler DO, and types crate
- initial commit
