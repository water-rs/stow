# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.33.1](https://github.com/water-rs/stow/compare/stow-cli/v0.33.0...stow-cli/v0.33.1) - 2027-01-01

### Fixed

- *(cli)* keep header readers busy behind a slow input
- *(cli)* overlap independent reads in cold Linux header scans
- *(cli)* bound cold lookups ahead of sandbox startup
- *(cli)* bind Linux build script keys to header and pkg-config contents

### Other

- Merge pull request #2615 from water-rs/fix/origins-2613
- Merge pull request #2618 from water-rs/fix/cold-2617
- Merge pull request #2612 from water-rs/fix/header-content-2609

## [0.33.0](https://github.com/water-rs/stow/compare/stow-cli/v0.32.0...stow-cli/v0.33.0) - 2027-01-01

### Fixed

- *(cli)* [**breaking**] verify native archive conflicts against signed dependencies
- *(cli)* keep idle FIFOs from blocking the Linux sandbox
- *(cli)* bind predicted coverage to the requested Cargo units

### Other

- Merge pull request #2604 from water-rs/fix/native-evidence-2602
- Merge pull request #2598 from water-rs/fix/landlock-2596

## [0.32.0](https://github.com/water-rs/stow/compare/stow-cli/v0.31.1...stow-cli/v0.32.0) - 2027-01-01

### Fixed

- *(cli)* [**breaking**] verify rejected dependency inputs across isolated builds
- *(cli)* verify direct linker input contents before cache lookup

### Other

- Merge remote-tracking branch 'origin/main' into fix/dependency-2580

## [0.31.1](https://github.com/water-rs/stow/compare/stow-cli/v0.31.0...stow-cli/v0.31.1) - 2026-12-31

### Fixed

- *(cli)* keep one download deadline across probes and prefetch handoffs

## [0.31.0](https://github.com/water-rs/stow/compare/stow-cli/v0.30.3...stow-cli/v0.31.0) - 2026-12-31

### Fixed

- *(types)* [**breaking**] retain script feature cfgs when reconstructing compiler keys
- *(cli)* leave room for nested macOS daemon sockets
- *(cli)* preserve macOS trust roots in sandboxed tests

### Other

- Merge pull request #2555 from water-rs/fix/scriptcfg-2548
- Merge pull request #2538 from water-rs/fix/socket-2537

## [0.30.3](https://github.com/water-rs/stow/compare/stow-cli/v0.30.2...stow-cli/v0.30.3) - 2026-12-30

### Other

- Merge pull request #2520 from water-rs/fix/macro-2519

## [0.30.2](https://github.com/water-rs/stow/compare/stow-cli/v0.30.1...stow-cli/v0.30.2) - 2026-12-30

### Fixed

- *(cli)* bound pipe writes and restore wrapper timeouts after handoff
- *(cli)* answer daemon clients while closing cache directories

### Other

- Merge pull request #2515 from water-rs/fix/drain-2512

## [0.30.1](https://github.com/water-rs/stow/compare/stow-cli/v0.30.0...stow-cli/v0.30.1) - 2026-12-30

### Fixed

- *(cli)* bind C and C++ cache writes to the planned compiler and miss
- *(cli)* scope feature analysis and predictions to the CLI release
- *(index)* reject consumers of locally compiled proc macros

### Other

- Merge pull request #2508 from water-rs/fix/cc-report-2506
- Merge pull request #2497 from water-rs/fix/local-consumer-2496

## [0.30.0](https://github.com/water-rs/stow/compare/stow-cli/v0.29.7...stow-cli/v0.30.0) - 2026-12-29

### Added

- *(cli)* resolve effective unit profiles and restore archived debug files

### Fixed

- *(types)* [**breaking**] bind unsupported library outputs to the verified task graph
- *(cli)* [**breaking**] preserve native profile sharing and recover the owning debug objects

### Other

- Merge pull request #2481 from water-rs/fix/host-debug-2474
- *(cli)* compile signed fixtures under their public filenames
- Merge main and retain source evidence for configured units

## [0.29.7](https://github.com/water-rs/stow/compare/stow-cli/v0.29.6...stow-cli/v0.29.7) - 2026-12-29

### Fixed

- *(cli)* bind materialized dependencies to their verified output digests
- *(cli)* handle contention on the first cache database open
- *(cli)* count concurrent cache failures and profile rejections atomically

### Other

- Merge pull request #2460 from water-rs/fix/windows-output-stamps-2457
- Merge pull request #2453 from water-rs/fix/atomic-counters-2450

## [0.29.6](https://github.com/water-rs/stow/compare/stow-cli/v0.29.5...stow-cli/v0.29.6) - 2026-12-28

### Fixed

- *(cli)* stop build-script replay when output restoration fails

### Other

- Merge pull request #2440 from water-rs/fix/out-dir-rollback-2439

## [0.29.5](https://github.com/water-rs/stow/compare/stow-cli/v0.29.4...stow-cli/v0.29.5) - 2026-12-28

### Fixed

- bind public cache reuse and index export to the exact compiler build

## [0.29.4](https://github.com/water-rs/stow/compare/stow-cli/v0.29.3...stow-cli/v0.29.4) - 2026-12-28

### Fixed

- *(cli)* lease the workspace placed by setup across cache changes
- *(cli)* reap build-script sandboxes off daemon workers

## [0.29.3](https://github.com/water-rs/stow/compare/stow-cli/v0.29.2...stow-cli/v0.29.3) - 2026-12-28

### Fixed

- *(stow-cli)* read eviction dependencies through the WAL readers

### Other

- Merge pull request #2407 from water-rs/fix/fixture-build-paths
- Merge pull request #2405 from water-rs/fix/leased-cleanup
- Merge pull request #2404 from water-rs/fix/eviction-readers
- *(stow-cli)* fetch the protected eviction graph one level at a time

## [0.29.2](https://github.com/water-rs/stow/compare/stow-cli/v0.29.1...stow-cli/v0.29.2) - 2026-12-27

### Fixed

- *(cli)* batch share refreshes and reject stale eviction measurements

### Other

- Merge pull request #2383 from water-rs/fix/native-replay
- Merge pull request #2390 from water-rs/fix/stale-share-refresh

## [0.29.1](https://github.com/water-rs/stow/compare/stow-cli/v0.29.0...stow-cli/v0.29.1) - 2026-12-27

### Fixed

- *(msvc)* carry the host Visual Studio generator into both sandboxes

### Other

- Merge pull request #2379 from water-rs/fix/msvc-generator-env

## [0.29.0](https://github.com/water-rs/stow/compare/stow-cli/v0.28.4...stow-cli/v0.29.0) - 2026-12-27

### Added

- *(types)* [**breaking**] verify embedded Cargo output paths from published bytes

### Fixed

- *(stow-cli)* [**breaking**] verify sandboxed macro expansions before local reuse
- *(cli)* scope local program and task evidence to the matching compiler
- *(cli)* enforce signed local-build decisions on installed and staged dependencies
- *(cli)* reject unbound dependencies before fetching sibling outputs
- *(cli)* serialize driver and wrapper installs of verified slices
- *(cli)* scan direct includes from the hashed source and header bytes
- *(cli)* coalesce automatic build directory sweeps per cache directory
- *(cli)* keep connection timings out of cached compiler diagnostics

### Other

- *(stow-cli)* drive dependency probes through the in-flight ordering fixtures
- *(types)* [**breaking**] replace the final package exclusion with verified expansion evidence
- *(types)* [**breaking**] remove the compiler-specific package failure catalog
- Merge verified slice installation and C++ input snapshots into automatic eligibility
- Merge pull request #2372 from water-rs/fix/cc-manifest-snapshot
- *(cli)* wait for the private daemon to exit before resuming Cargo

## [0.28.4](https://github.com/water-rs/stow/compare/stow-cli/v0.28.3...stow-cli/v0.28.4) - 2026-12-25

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.28.3](https://github.com/water-rs/stow/compare/stow-cli/v0.28.2...stow-cli/v0.28.3) - 2026-12-25

### Fixed

- *(cli)* cancel in-flight build scripts when their session ends
- *(cache)* require every Rust library output before serving a hit
- *(ci)* keep the stable checks green on Rust 1.101

### Other

- Merge pull request #2340 from water-rs/fix/stop-script-on-session-end
- Merge pull request #2324 from water-rs/fix/expansion-passes
- *(cli)* skip LLVM optimization passes in local expansion probes

## [0.28.2](https://github.com/water-rs/stow/compare/stow-cli/v0.28.1...stow-cli/v0.28.2) - 2026-12-24

### Fixed

- *(cli)* reuse verified slices after filtering ineligible libraries
- *(cache)* keep unbound output selection stable across repacks

### Other

- Merge pull request #2300 from water-rs/fix/filtered-index-memo

## [0.28.1](https://github.com/water-rs/stow/compare/stow-cli/v0.28.0...stow-cli/v0.28.1) - 2026-12-24

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.28.0](https://github.com/water-rs/stow/compare/stow-cli/v0.27.7...stow-cli/v0.28.0) - 2026-12-23

### Fixed

- *(types)* [**breaking**] scope native input exclusions to the exact compiler and unit

## [0.27.7](https://github.com/water-rs/stow/compare/stow-cli/v0.27.6...stow-cli/v0.27.7) - 2026-12-23

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.27.6](https://github.com/water-rs/stow/compare/stow-cli/v0.27.5...stow-cli/v0.27.6) - 2026-12-23

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.27.5](https://github.com/water-rs/stow/compare/stow-cli/v0.27.4...stow-cli/v0.27.5) - 2026-12-23

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.27.4](https://github.com/water-rs/stow/compare/stow-cli/v0.27.3...stow-cli/v0.27.4) - 2026-12-22

### Fixed

- *(cli)* preserve macOS trust roots and Metal lookup in sandboxed builds

## [0.27.3](https://github.com/water-rs/stow/compare/stow-cli/v0.27.2...stow-cli/v0.27.3) - 2026-12-22

### Fixed

- *(cli)* report projected index coverage without overstating gains

## [0.27.2](https://github.com/water-rs/stow/compare/stow-cli/v0.27.1...stow-cli/v0.27.2) - 2026-12-22

### Other

- Merge pull request #2147 from water-rs/fix/fuse-descriptor-2146

## [0.27.1](https://github.com/water-rs/stow/compare/stow-cli/v0.27.0...stow-cli/v0.27.1) - 2026-12-22

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.27.0](https://github.com/water-rs/stow/compare/stow-cli/v0.26.2...stow-cli/v0.27.0) - 2026-12-21

### Fixed

- *(types,resolver)* [**breaking**] preserve Cargo library outputs in task projection
- *(types)* [**breaking**] exclude assembler libraries that embed build paths

## [0.26.2](https://github.com/water-rs/stow/compare/stow-cli/v0.26.1...stow-cli/v0.26.2) - 2026-12-21

### Other

- Merge pull request #2119 from water-rs/fix/builder-registry-retries

## [0.26.1](https://github.com/water-rs/stow/compare/stow-cli/v0.26.0...stow-cli/v0.26.1) - 2026-12-21

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.26.0](https://github.com/water-rs/stow/compare/stow-cli/v0.25.2...stow-cli/v0.26.0) - 2026-12-21

### Fixed

- *(types)* [**breaking**] capture and restore complete mixed library output sets

### Other

- Merge pull request #2102 from water-rs/fix/mixed-library-outputs
- Merge pull request #2094 from water-rs/release-plz-2026-12-21T00-30-20Z

## [0.25.2](https://github.com/water-rs/stow/compare/stow-cli/v0.25.1...stow-cli/v0.25.2) - 2026-12-21

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.25.1](https://github.com/water-rs/stow/compare/stow-cli/v0.25.0...stow-cli/v0.25.1) - 2026-12-20

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.25.0](https://github.com/water-rs/stow/compare/stow-cli/v0.24.4...stow-cli/v0.25.0) - 2026-12-19

### Fixed

- *(types)* [**breaking**] retain withdrawn compile keys and script owners in the signed index
- *(cli)* reserve staging paths exclusively across writers

### Other

- Merge pull request #2067 from water-rs/fix/withdrawn-host-variants

## [0.24.4](https://github.com/water-rs/stow/compare/stow-cli/v0.24.3...stow-cli/v0.24.4) - 2026-12-18

### Fixed

- *(cli)* verify staged outputs and preserve every source during bundle repair

### Other

- *(cli)* measure Linux script progress from child creation

## [0.24.3](https://github.com/water-rs/stow/compare/stow-cli/v0.24.2...stow-cli/v0.24.3) - 2026-12-17

### Other

- updated the following local packages: stow-types, stow-shim, stow-oci

## [0.24.2](https://github.com/water-rs/stow/compare/stow-cli/v0.24.1...stow-cli/v0.24.2) - 2026-12-17

### Fixed

- *(cli)* invalidate Linux build-script fingerprints on filesystem changes
- *(types)* remap compiler output directories in debug information

### Other

- Merge pull request #2030 from water-rs/fix/header-invalidation

## [0.24.1](https://github.com/water-rs/stow/compare/stow-cli/v0.24.0...stow-cli/v0.24.1) - 2026-12-16

### Fixed

- *(stow-cli)* resolve miss graphs under the runner host and original Cargo invocation

### Other

- Merge pull request #1988 from water-rs/fix/native-aliases
- Merge pull request #1993 from water-rs/fix/drain-host
- *(cli)* seal the runner probe to its own stow home

## [0.24.0](https://github.com/water-rs/stow/compare/stow-cli/v0.23.3...stow-cli/v0.24.0) - 2026-12-15

### Fixed

- select signed dependency outputs for the consuming Cargo invocation
- *(stow-cli)* cancel scripts on peer resets and verify locally stored public outputs
- *(stow-types)* retire unbound leaves consistently across markers and index readers
- *(stow-cli)* preserve virtual source paths in expansion metadata
- *(stow-types)* [**breaking**] retire unbound records and recover their signed task graphs
- *(stow-cli)* [**breaking**] verify compiler inputs, signed slices and the served dependency closure

### Other

- *(cli)* bind the mock index to the sample bundle output

## [0.23.3](https://github.com/water-rs/stow/compare/stow-cli/v0.23.2...stow-cli/v0.23.3) - 2026-12-13

### Fixed

- *(cli)* keep build shims and sessions out of Cargo targets

### Other

- *(cli)* mark CMake as code in the runner comment

## [0.23.2](https://github.com/water-rs/stow/compare/stow-cli/v0.23.1...stow-cli/v0.23.2) - 2026-12-13

### Fixed

- *(cli)* handle Windows delete-pending lease opens and stabilize lease test
- *(cli)* keep unlinked files private to each draining FUSE mount
- *(cli)* honor build isolation and serve Linux FUSE outside the daemon
- *(cache)* bind Rust hits to verbatim archives, expanded inputs and visible crate paths

### Other

- Merge pull request #1967 from water-rs/fix/build-dir-lease
- *(cli)* distinguish first script readiness from stalled execution
- *(cli)* separate Linux header preparation from script progress checks
- Merge main to exercise the Linux build script lifecycle tests
- *(cli)* map the expanded Windows checkout path passed to rustc

## [0.23.1](https://github.com/water-rs/stow/compare/stow-cli/v0.23.0...stow-cli/v0.23.1) - 2026-12-12

### Other

- Merge pull request #1951 from water-rs/release-plz-2026-12-12T09-24-44Z

## [0.23.0](https://github.com/water-rs/stow/compare/stow-cli/v0.22.20...stow-cli/v0.23.0) - 2026-12-12

### Fixed

- *(cli)* keep slow query text in the daemon log by default
- *(cli)* share proc macro and linked library closure copies
- *(cli)* share verified closure libraries across per-unit outputs
- *(stow-cli)* [**breaking**] bind installed entries to the signed bundle digest and track computed paths
- *(stow-types)* [**breaking**] bind shared artifacts to compiler and build script inputs

### Other

- *(cli)* use the enclosing modules’ visibility for closure copies

## [0.22.20](https://github.com/water-rs/stow/compare/stow-cli/v0.22.19...stow-cli/v0.22.20) - 2026-12-12

### Fixed

- *(cli)* fall back to passthrough when confined build script emits cargo::error=
- *(shim,cli)* gate daemon heel sandbox and cargo spawns through ExecWriteGate
- *(cli)* unify build_script_cache StatKey onto hardened FileStatKey
- *(cli)* run dep-info probes in wrapper sandbox, guard E0761 snapshots, and harden Windows FileStatKey
- *(cli)* keep dep-info snapshot env_deps aligned with local_fingerprint
- *(cli)* bind bucket object key prefixes to manifest schema versions
- *(cli)* require explicit InvocationEnv snapshot and bump daemon protocol floor to 8
- *(cli)* pin local rustc cache entries when outputs embed raw OUT_DIR

### Other

- Merge pull request #1938 from water-rs/fix/build-script-cargo-error-passthrough
- *(cli)* isolate probe session facts and strip Windows verbatim prefix
- Merge pull request #1928 from water-rs/fix/1922-out-dir-protocol-bucket-schema
- *(cli)* expose output source and snapshot env_deps and split OUT_DIR env-dep tests

## [0.22.19](https://github.com/water-rs/stow/compare/stow-cli/v0.22.18...stow-cli/v0.22.19) - 2026-12-11

### Fixed

- *(cli)* isolate HOME, XDG, and session env vars in confined build-script sandbox

## [0.22.18](https://github.com/water-rs/stow/compare/stow-cli/v0.22.17...stow-cli/v0.22.18) - 2026-12-10

### Fixed

- *(cli)* preserve local provenance on direct fast-miss and fix Windows dep-info test
- *(cli)* resolve Linux build-script confinement, direct dep-info, OUT_DIR env-deps, and cdylib caching

## [0.22.17](https://github.com/water-rs/stow/compare/stow-cli/v0.22.16...stow-cli/v0.22.17) - 2026-12-10

### Fixed

- *(cli)* start Windows daemon directly in non-interactive logon sessions

## [0.22.16](https://github.com/water-rs/stow/compare/stow-cli/v0.22.15...stow-cli/v0.22.16) - 2026-12-10

### Fixed

- *(cli)* test Windows AppContainer grant on system directories

## [0.22.15](https://github.com/water-rs/stow/compare/stow-cli/v0.22.14...stow-cli/v0.22.15) - 2026-12-10

### Fixed

- *(cli)* hydrate cold CARGO_HOME and newly synthesized pins before offline unit-graph

## [0.22.14](https://github.com/water-rs/stow/compare/stow-cli/v0.22.13...stow-cli/v0.22.14) - 2026-12-09

### Other

- Merge pull request #1907 from water-rs/release-plz-2026-12-09T20-53-17Z

## [0.22.13](https://github.com/water-rs/stow/compare/stow-cli/v0.22.12...stow-cli/v0.22.13) - 2026-12-09

### Fixed

- *(cli)* fix non-admin Windows setup, expand response files in output_roots, and gate remap-path-prefix on bucket cache

## [0.22.12](https://github.com/water-rs/stow/compare/stow-cli/v0.22.11...stow-cli/v0.22.12) - 2026-12-09

### Fixed

- *(cli,shim)* coordinate executable writes with daemon child spawns to prevent Linux ETXTBSY

## [0.22.11](https://github.com/water-rs/stow/compare/stow-cli/v0.22.10...stow-cli/v0.22.11) - 2026-12-09

### Fixed

- *(cli)* persist finalized mirror lockfiles, gate upgrade coverage, symlink .git, skip yanked upgrades, and cap predict counts
- *(cli)* memoize slice toolchain checks, verify argv features, and resolve identical native twins
- *(cli)* accept Cargo string debuginfo levels in --unit-graph profiles
- *(cli)* use write pool for SQLite updates in artifact cache and circuit reset

### Other

- Merge pull request #1896 from water-rs/fix/launch-perf-soundness-and-upgrades
- *(cli)* preserve host OS env vars in offline_pinned_mirror_context on Windows

## [0.22.10](https://github.com/water-rs/stow/compare/stow-cli/v0.22.9...stow-cli/v0.22.10) - 2026-12-08

### Fixed

- *(types,cli)* allow Cargo -vv --cap-lints warn for public cache serving
- *(cli)* ignore CoreFoundation kCFPreferencesAnyApplication Seatbelt probe
- *(cli)* propagate tracing span across build-script blocking tasks
- *(cli)* align confinement grants and fingerprint test with #1881
- *(cli)* harden remote bucket portability, multi-tier consistency, and confined build-script caching

### Other

- Merge remote-tracking branch 'origin/main' into fix/1881-bucket-portability-and-build-script-cache
- *(cli)* check remote crates-io entry dir under public c_metadata in setup_fetches_slice
- decouple local/bucket rustc fingerprints, isolate clippy-driver cache, and replay full stderr
- Merge remote-tracking branch 'origin/main' into fix/1878-rustc-fail-closed-public-gates
- Merge remote-tracking branch 'origin/main' into fix/1878-rustc-fail-closed-public-gates
- make rustc arg parsing fail-closed and harden public serve gates

## [0.22.9](https://github.com/water-rs/stow/compare/stow-cli/v0.22.8...stow-cli/v0.22.9) - 2026-12-08

### Fixed

- *(cli)* capture and replay rustc unused_extern JSON on cache hits

## [0.22.8](https://github.com/water-rs/stow/compare/stow-cli/v0.22.7...stow-cli/v0.22.8) - 2026-12-07

### Fixed

- *(cli)* satisfy Linux clippy pedantic lints in fuse_cow
- *(cli)* detect and recover stale Linux FUSE mounts across restart, gc, and clean

### Other

- Merge pull request #1866 from water-rs/fix/1865-action-cache-schema-key

## [0.22.7](https://github.com/water-rs/stow/compare/stow-cli/v0.22.6...stow-cli/v0.22.7) - 2026-12-07

### Added

- *(ci)* decouple component versions and scope release certification on demand

### Fixed

- *(cli)* re-resolve external rerun-if-changed symlinks and stat inode keys
- *(daemon)* fix Linux pattern binding in endpoint_watch
- *(daemon)* exit cleanly when Unix run directory or socket is removed

### Other

- Compact InvocationEnv vars and handle early daemon rejection on oversized pipelined frames
- Track rustc env-deps in cache and spill long Windows rustc argv to @rsp
- Merge pull request #1853 from water-rs/fix/1844-cc-cache-soundness
- Merge pull request #1852 from water-rs/fix/1846-cargo-selector-args
- Merge pull request #1851 from water-rs/fix/1845-build-script-rerun-symlinks
- Merge pull request #1841 from water-rs/fix/1839-daemon-exit-on-unlinked-endpoint

## [0.22.4](https://github.com/water-rs/stow/compare/v0.22.3...v0.22.4) - 2026-12-02

### Other

- Merge pull request #1813 from water-rs/release-plz-2026-12-02T00-43-59Z

## [0.22.3](https://github.com/water-rs/stow/compare/v0.22.2...v0.22.3) - 2026-12-02

### Fixed

- *(cli)* bump heel for loopback NO_PROXY in test sandboxes
- *(action,cli)* fix local-only installer config handling and held slice expiry

## [0.22.2](https://github.com/water-rs/stow/compare/v0.22.1...v0.22.2) - 2026-12-01

### Added

- *(cli)* add two-tier heel test sandboxing for cargo test and nextest

### Fixed

- *(cli)* harden Linux pure test sandbox, keep target table order, and seal test cargo
- *(cli)* remove legacy ancestor .cargo/config.toml cleanup

## [0.22.1](https://github.com/water-rs/stow/compare/v0.22.0...v0.22.1) - 2026-12-01

### Fixed

- *(release)* bump heel to 0.10.7 for aarch64-musl and fix bash 3.2 array expansion

## [0.22.0](https://github.com/water-rs/stow/compare/v0.21.17...v0.22.0) - 2026-11-30

### Added

- *(ci,admin,cli)* preheat upcoming stable toolchains from dev-static pre-release with provisional index isolation and commit-pinned promotion

### Fixed

- *(cli)* validate on-disk slice pointer before reusing daemon HeldSlices
- *(cli)* skip live service managers for isolated HOME/XDG unit directories
- *(cli)* call SYS_renameat2 directly for musl compatibility
- *(cli)* handle musl statfs.f_type width in fuse_cow and reclaimable
- *(cli)* clear stow RUSTC_WRAPPER on internal cargo --unit-graph and harden daemon stop
- *(cli,shim)* preserve wrapped build-script mtime, fix Linux FUSE inode reuse race, and skip unit-graph lookup for path crates
- *(cli)* remove unused PathBuf import in index_schedule tests
- *(cli)* use platform-absolute temp paths in systemd schedule tests and avoid cmd.exe parens block in fake rustc.cmd
- *(cli)* enable askama on all platforms for systemd templates and expose daemon::windows crate-internally
- *(cli)* gate macOS launch_agent usage and cross-OS lint attrs in index_schedule/commands
- *(cli)* populate provisional and rustc_full_version in test ArtifactIndexHeader literals after #1779
- *(cli)* prevent lockfile resolver downgrades and coverage regressions
- *(cli,ci)* upgrade heel to 0.10.5 to fix Linux ptrace zombie deadlock
- *(cli,ci)* use heel 0.10.3 with subreaper process isolation
- *(cli)* use the published heel credential reset fix

### Other

- *(deps)* bump heel to 0.10.6 for Linux musl builds
- *(linux)* ship static musl CLI and CI toolchain binaries
- Merge remote-tracking branch 'origin/main' into fix/cli-remaining-issues
- Merge remote-tracking branch 'origin/main' into perf/cli-cold-prefetch-and-buildscript
- Merge pull request #1779 from water-rs/feat/prerelease-toolchain-preheat
- Merge remote-tracking branch 'origin/main' into feat/prerelease-toolchain-preheat
- Merge remote-tracking branch 'origin/main' into perf/cc-direct-mode-cache
- *(cli)* cache C/C++ compiler fingerprints and direct-mode header manifests in daemon
- *(cli,ci)* upgrade to heel 0.10.4 and expose audit_file_read_denials
- Merge pull request #1748 from water-rs/fix/use-heel-0.10.2
- *(cli)* observe the SQLite lock outside the sandbox

## [0.21.17](https://github.com/water-rs/stow/compare/v0.21.16...v0.21.17) - 2026-11-28

### Fixed

- *(cli)* normalize OUT_DIR in C cache keys and remove try_stow_resolver pre-Cargo stalls

## [0.21.16](https://github.com/water-rs/stow/compare/v0.21.15...v0.21.16) - 2026-11-28

### Fixed

- *(cli,oci)* require OCI MANIFEST_UNKNOWN envelope on cold missing index tag (stow#1736)
- *(release,cli,ci)* restore workspace version lockstep and handle new-rustc index rollout (stow#1736)

## [0.21.15](https://github.com/water-rs/stow/compare/v0.21.14...v0.21.15) - 2026-11-27

### Fixed

- *(cli)* release idle staging locks before version purge on Windows
- *(cli)* skip unused FUSE build-dir mount and reacquire purged staging dirs

## [0.21.14](https://github.com/water-rs/stow/compare/v0.21.13...v0.21.14) - 2026-11-27

### Added

- *(cli)* bound build-dir space, attribute plain cargo at open, and add stow gc ([#1724](https://github.com/water-rs/stow/pull/1724))
- *(cli)* add Linux FUSE virtual CoW layer for non-CoW build-dir
- *(cli)* interactive setup plan/confirmation and grouped status output
- *(action)* persist local and local-crates-io tiers in GitHub Actions Cache (stow#1652)

### Fixed

- *(cli)* mark stow-cli dist = true for cargo-dist plan
- *(release)* tag stow-cli without crates.io publish and gate publishable manifests
- *(edge,cli,types)* reject non-stable rustc admissions and reap frozen in-flight leases
- *(cli)* match build-dir records by path, not string ([#1708](https://github.com/water-rs/stow/pull/1708))
- *(cli)* sweep build directories through hash shards ([#1708](https://github.com/water-rs/stow/pull/1708))
- *(cli)* allow non-macos/windows lint on planned_daemon_service and use native path separator in setup plan test
- *(cli)* isolate cargo_home in stale_project_configs walk
- *(cli)* set 30s SQLite busy_timeout on state and tier catalog DBs
- *(cli)* retry Windows sharing violation when removing state-v3.sqlite3
- *(cli)* make stow clean recover state db first and skip locked build-dirs
- *(cli)* satisfy Linux clippy lints in owner and serve
- *(cli)* prevent daemon EMFILE crashes and reduce per-session FDs

### Other

- release v0.21.14
- Merge pull request #1715 from water-rs/fix/reject-nightly-enqueue-and-frozen-inflight
- *(cli)* keep daemon alive across build-dir assertions in workspace_build_dir
- Merge pull request #1705 from water-rs/feat/setup-status-ux

## [0.21.13](https://github.com/water-rs/stow/compare/v0.21.12...v0.21.13) - 2026-11-24

### Other

- update Cargo.lock dependencies

## [0.21.12](https://github.com/water-rs/stow/compare/v0.21.11...v0.21.12) - 2026-11-23

### Other

- update Cargo.lock dependencies

## [0.21.11](https://github.com/water-rs/stow/compare/v0.21.10...v0.21.11) - 2026-11-22

### Added

- *(cli)* split artifact cache into crates-io, local-crates-io, and local tiers (stow#1651)

### Fixed

- *(types,cli)* preserve additive build-script cfgs while enforcing link-lib and link-arg equality on supersets
- *(types,resolver,admin,cli)* exclude non-additive features and mismatched build-script inputs from superset serving (closes #1668)
- *(cli)* serve graph-validated feature supersets on demand (closes #1665)
- *(cli)* stat SQLite files on Unix without dropping POSIX fcntl locks
- *(cli)* require exact crate version in wrapper semantic lookup (stow#1656)
- *(cli)* gate macOS-only test helper resident_logical

### Other

- *(cli)* extract feature validation helper and group slice lookup args
- Merge remote-tracking branch 'origin/main' into fix/pinned-mirror-build-dir
- Merge pull request #1663 from water-rs/fix/semantic-exact-version-1656
- Merge pull request #1655 from water-rs/feat/three-tier-cache-1651
- *(cli)* drain daemon before renaming tier directory on Windows

## [0.21.10](https://github.com/water-rs/stow/compare/v0.21.9...v0.21.10) - 2026-11-21

### Added

- *(cli)* add stow setup --no-build-dir and interactive skill install (stow#1637)

### Fixed

- *(cli)* evaluate stow-resolver lockfile synthesis in stow predict (stow#1630)
- *(cli)* move mirror prefetch to daemon and cache pinned resolver seed (stow#1631)

### Other

- Merge pull request #1633 from water-rs/fix/async-prefetch-warm-resolver-1631

## [0.21.9](https://github.com/water-rs/stow/compare/v0.21.8...v0.21.9) - 2026-11-21

### Other

- update Cargo.lock dependencies

## [0.21.8](https://github.com/water-rs/stow/compare/v0.21.7...v0.21.8) - 2026-11-20

### Added

- *(edge)* refuse miss reports from CLIs below a minimum version ([#1607](https://github.com/water-rs/stow/pull/1607))

### Other

- Merge pull request #1613 from water-rs/dev

## [0.21.7](https://github.com/water-rs/stow/compare/v0.21.6...v0.21.7) - 2026-11-18

### Fixed

- keep every dispatched closure's context one build mints ([#1597](https://github.com/water-rs/stow/pull/1597))

### Other

- Merge pull request #1599 from water-rs/dev

## [0.21.6](https://github.com/water-rs/stow/compare/v0.21.5...v0.21.6) - 2026-11-17

### Other

- update Cargo.lock dependencies

## [0.21.5](https://github.com/water-rs/stow/compare/v0.21.4...v0.21.5) - 2026-11-16

### Other

- update Cargo.lock dependencies

## [0.21.4](https://github.com/water-rs/stow/compare/v0.21.3...v0.21.4) - 2026-11-16

### Other

- update Cargo.lock dependencies

## [0.21.3](https://github.com/water-rs/stow/compare/v0.21.2...v0.21.3) - 2026-11-15

### Other

- update Cargo.lock dependencies

## [0.21.2](https://github.com/water-rs/stow/compare/v0.21.1...v0.21.2) - 2026-11-15

### Added

- *(cli)* collect build directories whose workspace is gone or idle ([#1548](https://github.com/water-rs/stow/pull/1548))
- *(cli)* place each workspace's build directory under stow's cache ([#1543](https://github.com/water-rs/stow/pull/1543))
- *(cli)* count reclaimable bytes against the local cache cap ([#1542](https://github.com/water-rs/stow/pull/1542))

### Other

- Merge pull request #1552 from water-rs/dev

## [0.21.1](https://github.com/water-rs/stow/compare/v0.21.0...v0.21.1) - 2026-11-14

### Other

- Merge pull request #1534 from water-rs/dev
- *(cli)* wait for the retired Windows daemon to exit instead of checking once ([#1530](https://github.com/water-rs/stow/pull/1530))

## [0.21.0](https://github.com/water-rs/stow/compare/v0.20.0...v0.21.0) - 2026-11-14

### Added

- [**breaking**] release from a certified commit and scope production identity to release tags ([#1518](https://github.com/water-rs/stow/pull/1518))

## [0.20.0](https://github.com/water-rs/stow/compare/stow-cli-v0.19.0...stow-cli-v0.20.0) - 2026-11-13

### Fixed

- refuse a closure holding two semver-compatible versions of one crate ([#1488](https://github.com/water-rs/stow/pull/1488))
- *(cli)* answer a client that reaches the Windows pipe as the drain ends ([#1499](https://github.com/water-rs/stow/pull/1499))

## [0.19.0](https://github.com/water-rs/stow/compare/stow-cli-v0.18.0...stow-cli-v0.19.0) - 2026-11-12

### Fixed

- support cargo 1.100's build-unit layout ([#1490](https://github.com/water-rs/stow/pull/1490))

## [0.18.0](https://github.com/water-rs/stow/compare/stow-cli-v0.17.0...stow-cli-v0.18.0) - 2026-11-12

### Other

- update Cargo.lock dependencies

## [0.17.0](https://github.com/water-rs/stow/compare/stow-cli-v0.16.0...stow-cli-v0.17.0) - 2026-11-12

### Added

- *(cli)* [**breaking**] replace the daemon in place when stow is upgraded ([#1479](https://github.com/water-rs/stow/pull/1479))
- *(cli)* [**breaking**] run plain cargo builds as sessions of the daemon and remove standalone mode ([#1476](https://github.com/water-rs/stow/pull/1476))
- *(cli)* [**breaking**] run stow build, check and test as sessions of the daemon ([#1464](https://github.com/water-rs/stow/pull/1464))

### Fixed

- *(cli)* treat a read racing a replace on Windows as no evidence ([#1473](https://github.com/water-rs/stow/pull/1473))
- move a node to its serving feature set only when the spliced subtree agrees ([#1471](https://github.com/water-rs/stow/pull/1471))

## [0.16.0](https://github.com/water-rs/stow/compare/stow-cli-v0.15.1...stow-cli-v0.16.0) - 2026-11-11

### Added

- *(cli)* add the per-user daemon, its single-instance start path and the macOS login trigger ([#1437](https://github.com/water-rs/stow/pull/1437))

### Fixed

- *(cli)* never replace a served output that already holds its bytes ([#1462](https://github.com/water-rs/stow/pull/1462))
- *(cli)* retry a bundle download the edge cut short ([#1461](https://github.com/water-rs/stow/pull/1461))
- *(cli)* resolve a build's toolchain once and check requests against it ([#1451](https://github.com/water-rs/stow/pull/1451))
- *(cli)* place a served output by rename, not remove-then-create ([#1447](https://github.com/water-rs/stow/pull/1447))
- *(cli)* keep the state database out of the sandboxed C wrapper ([#1445](https://github.com/water-rs/stow/pull/1445))
- *(cli)* say why a sandboxed cargo could not be executed ([#1441](https://github.com/water-rs/stow/pull/1441)) ([#1443](https://github.com/water-rs/stow/pull/1443))
- *(cli)* print why each errored unit was not served ([#1439](https://github.com/water-rs/stow/pull/1439)) ([#1440](https://github.com/water-rs/stow/pull/1440))
- *(cli)* answer a compile report with a receipt and run its bookkeeping after the facade exits ([#1434](https://github.com/water-rs/stow/pull/1434))
- move to heel 0.9.7 so build scripts can canonicalize on Windows ([#1424](https://github.com/water-rs/stow/pull/1424))
- *(ci)* give a cross MSVC task its target's linker environment ([#1423](https://github.com/water-rs/stow/pull/1423))

### Other

- *(cli)* commit the git-checkout fixture under the ambient signing setting ([#1429](https://github.com/water-rs/stow/pull/1429))

## [0.15.1](https://github.com/water-rs/stow/compare/stow-cli-v0.15.0...stow-cli-v0.15.1) - 2026-11-10

### Other

- update Cargo.lock dependencies

## [0.15.0](https://github.com/water-rs/stow/compare/stow-cli-v0.14.0...stow-cli-v0.15.0) - 2026-11-10

### Fixed

- finish stale drain cleanup outside the network timeout ([#1253](https://github.com/water-rs/stow/pull/1253))
- publish explicit build-script shapes for native nodes ([#1228](https://github.com/water-rs/stow/pull/1228))

### Other

- *(cli)* move registry source parsing off async tasks ([#1369](https://github.com/water-rs/stow/pull/1369))
- *(cli)* read coverage totals and error names together ([#1346](https://github.com/water-rs/stow/pull/1346))
- *(cli)* overlap registry sources with Cargo launch preparation ([#1268](https://github.com/water-rs/stow/pull/1268))

## [0.14.0](https://github.com/water-rs/stow/compare/stow-cli-v0.13.1...stow-cli-v0.14.0) - 2026-11-01

### Added

- cache build-script binaries and declare local proc macros ([#1146](https://github.com/water-rs/stow/pull/1146))
- [**breaking**] make the profile a typed field of every node's identity and task id ([#1132](https://github.com/water-rs/stow/pull/1132))
- *(cli)* [**breaking**] switch each cache layer through the [cache] table and flags ([#1128](https://github.com/water-rs/stow/pull/1128))

### Fixed

- restrict sandbox grants to toolchain executable settings ([#1145](https://github.com/water-rs/stow/pull/1145))

## [0.13.1](https://github.com/water-rs/stow/compare/stow-cli-v0.13.0...stow-cli-v0.13.1) - 2026-10-30

### Other

- update Cargo.lock dependencies

## [0.13.0](https://github.com/water-rs/stow/compare/stow-cli-v0.12.1...stow-cli-v0.13.0) - 2026-10-30

### Other

- update Cargo.lock dependencies

## [0.12.1](https://github.com/water-rs/stow/compare/stow-cli-v0.12.0...stow-cli-v0.12.1) - 2026-10-30

### Other

- update Cargo.lock dependencies

## [0.12.0](https://github.com/water-rs/stow/compare/stow-cli-v0.11.0...stow-cli-v0.12.0) - 2026-10-30

### Other

- update Cargo.lock dependencies

## [0.11.0](https://github.com/water-rs/stow/compare/stow-cli-v0.10.0...stow-cli-v0.11.0) - 2026-10-29

### Added

- *(bundle)* store each node as one zstd stream and repack published bundles in place ([#1080](https://github.com/water-rs/stow/pull/1080))
- *(cli)* one cache_mode in the global config; local and off modes make no network request ([#1077](https://github.com/water-rs/stow/pull/1077))

## [0.10.0](https://github.com/water-rs/stow/compare/stow-cli-v0.9.2...stow-cli-v0.10.0) - 2026-10-29

### Added

- *(cli)* isolation levels for build scripts and proc macros ([#1073](https://github.com/water-rs/stow/pull/1073))
- *(cli)* key remote git units and extra codegen flags in the local cache ([#1043](https://github.com/water-rs/stow/pull/1043))

### Fixed

- *(cli)* key optimized check defaults, keep option order, recompute semantic candidate keys ([#1065](https://github.com/water-rs/stow/pull/1065))
- *(cli)* key C/C++ objects on line markers, file identity and debug cwd ([#1057](https://github.com/water-rs/stow/pull/1057))
- *(cli)* merge further bundles of one compile key into its local entry ([#1054](https://github.com/water-rs/stow/pull/1054))

## [0.9.2](https://github.com/water-rs/stow/compare/stow-cli-v0.9.1...stow-cli-v0.9.2) - 2026-10-28

### Fixed

- *(cli)* fetch the host index slice during setup ([#1036](https://github.com/water-rs/stow/pull/1036))

## [0.9.1](https://github.com/water-rs/stow/compare/stow-cli-v0.9.0...stow-cli-v0.9.1) - 2026-10-28

### Other

- update Cargo.lock dependencies

## [0.9.0](https://github.com/water-rs/stow/compare/stow-cli-v0.8.2...stow-cli-v0.9.0) - 2026-10-28

### Other

- update Cargo.lock dependencies

## [0.8.2](https://github.com/water-rs/stow/compare/stow-cli-v0.8.1...stow-cli-v0.8.2) - 2026-10-28

### Other

- *(deps)* replace reflink with reflink-copy ([#983](https://github.com/water-rs/stow/pull/983))

## [0.8.1](https://github.com/water-rs/stow/compare/stow-cli-v0.8.0...stow-cli-v0.8.1) - 2026-10-27

### Other

- *(cli)* give stub-edge tests a stub-sized request timeout ([#962](https://github.com/water-rs/stow/pull/962))

## [0.8.0](https://github.com/water-rs/stow/compare/stow-cli-v0.7.0...stow-cli-v0.8.0) - 2026-10-26

### Added

- [**breaking**] report inexact superset hits so the exact chain builds ([#913](https://github.com/water-rs/stow/pull/913))
- [**breaking**] serve a contained feature set from its smallest published superset ([#910](https://github.com/water-rs/stow/pull/910))
- [**breaking**] run the scheduler on an in-memory graph with a flat log and snapshots ([#901](https://github.com/water-rs/stow/pull/901))
- privacy-preserving usage statistics in Analytics Engine ([#896](https://github.com/water-rs/stow/pull/896))

### Fixed

- read a missing cache package as the empty index ([#939](https://github.com/water-rs/stow/pull/939))
- *(cli)* keep an inexact or miss report the drain could not redeem ([#938](https://github.com/water-rs/stow/pull/938))
- [**breaking**] give an outcome-3 host node an edge to its same-feature target twin ([#930](https://github.com/water-rs/stow/pull/930))
- [**breaking**] record each row's direct child task ids and join substitution by task id ([#925](https://github.com/water-rs/stow/pull/925))
- *(oci)* load the Sigstore trust root through sigstore-trust-root ([#873](https://github.com/water-rs/stow/pull/873))

## [0.7.0](https://github.com/water-rs/stow/compare/stow-cli-v0.6.0...stow-cli-v0.7.0) - 2026-10-22

### Added

- *(cli)* grant the sandbox toolchain once through a stable identity ([#822](https://github.com/water-rs/stow/pull/822))
- *(cli)* experimental heel sandbox around the user's cargo build ([#783](https://github.com/water-rs/stow/pull/783))
- *(cli)* read cargo's unit graph instead of hand-walking cargo metadata ([#551](https://github.com/water-rs/stow/pull/551)) ([#566](https://github.com/water-rs/stow/pull/566))
- *(edge)* serve cacheable GETs through Workers Cache; adopt native platform features ([#454](https://github.com/water-rs/stow/pull/454)) ([#498](https://github.com/water-rs/stow/pull/498))
- [**breaking**] preheat the cache from GHCR, with records as the only record source ([#477](https://github.com/water-rs/stow/pull/477))
- *(admin)* [**breaking**] resolve graphs natively with the cargo library in stow-admin ([#468](https://github.com/water-rs/stow/pull/468))

### Fixed

- *(deps)* take heel 0.5.1 from crates.io and drop the git patch ([#845](https://github.com/water-rs/stow/pull/845))
- *(cli)* bind cached artifacts to the dependency instances they were compiled against ([#838](https://github.com/water-rs/stow/pull/838))
- *(cli)* create the target directory before granting it to the sandbox ([#824](https://github.com/water-rs/stow/pull/824))
- concurrent slice refreshes no longer make a build compile its closure ([#819](https://github.com/water-rs/stow/pull/819))
- *(cli)* a cold project's serve map names index units from the lockfile ([#808](https://github.com/water-rs/stow/pull/808))
- *(edge,cli)* coverage counts a node only under its own dependency context ([#801](https://github.com/water-rs/stow/pull/801))
- *(cli)* a miss on a slice whose fetch is pending retries the fetched answer ([#799](https://github.com/water-rs/stow/pull/799))
- *(cli)* hold denied units until the fetched slice commits their policy markers ([#794](https://github.com/water-rs/stow/pull/794))
- split the public cache into one GHCR package per rustc version ([#763](https://github.com/water-rs/stow/pull/763))
- move the cache to the stow-cache-2 package generation and drop registry gc (stow#758) ([#759](https://github.com/water-rs/stow/pull/759))
- identities and shapes are required everywhere; index format 5; registry gc (stow#730) ([#753](https://github.com/water-rs/stow/pull/753))
- target-side nodes whose --extern closure holds a proc-macro publish the explicit --target shape (stow#736) ([#752](https://github.com/water-rs/stow/pull/752))
- *(cli)* key local-build markers by the artifact and count units sent local behind one ([#742](https://github.com/water-rs/stow/pull/742))
- *(cli)* a cold-cache lookup waits for the build's slice fetch (stow#735) ([#739](https://github.com/water-rs/stow/pull/739))
- *(cli)* time only the wait in the close-beside-a-read test (stow#728) ([#731](https://github.com/water-rs/stow/pull/731))
- *(ci)* the builder's prefetch stages its candidates concurrently ([#720](https://github.com/water-rs/stow/pull/720))
- *(cli)* wrapper shims live per cargo home and stow binary, and a wrapper refuses another build's supervisor ([#714](https://github.com/water-rs/stow/pull/714))
- *(cli)* the close truncates a state-database WAL grown past its bound ([#710](https://github.com/water-rs/stow/pull/710))
- *(cli)* the trust root loads beside the pulls that need it, not ahead of cargo ([#706](https://github.com/water-rs/stow/pull/706))
- *(cli)* one counted outcome per rustc invocation ([#703](https://github.com/water-rs/stow/pull/703))
- *(cli)* the trace file records stow's spans whatever RUST_LOG is ([#700](https://github.com/water-rs/stow/pull/700))
- *(cli)* every stow process closes the state database before it exits ([#686](https://github.com/water-rs/stow/pull/686))
- *(cli)* a stow command stops a drain's derivation before its own cargo starts ([#684](https://github.com/water-rs/stow/pull/684))
- *(cli)* stop capturing, unpacking and loading build-script products ([#680](https://github.com/water-rs/stow/pull/680))
- *(cli)* remove the symlink materialization mode ([#679](https://github.com/water-rs/stow/pull/679))
- *(cli)* a drain drops a miss group whose project no longer hashes to its recorded key ([#677](https://github.com/water-rs/stow/pull/677))
- *(cli)* no cargo build is assembled before the mold selection resolves ([#675](https://github.com/water-rs/stow/pull/675))
- *(cli)* a failing build returns its exit status to its owners ([#668](https://github.com/water-rs/stow/pull/668))
- *(cli)* take stow's own work out of the window before cargo's first unit ([#621](https://github.com/water-rs/stow/pull/621))
- *(cli)* reclaim the staging a cut-off store leaves in the cache ([#662](https://github.com/water-rs/stow/pull/662))
- *(cli)* drain every supervisor connection before the build exits ([#661](https://github.com/water-rs/stow/pull/661))
- *(cli)* a build prints cargo's output and the summary line, nothing else ([#646](https://github.com/water-rs/stow/pull/646))
- *(cli)* return when cargo does, and keep a build's scratch files in one directory it removes ([#654](https://github.com/water-rs/stow/pull/654))
- *(cli)* store a flight's end when nobody is subscribed yet ([#643](https://github.com/water-rs/stow/pull/643))
- *(cli)* leave cargo's records alone when a unit is served ([#639](https://github.com/water-rs/stow/pull/639))
- *(cli)* recognise a never-cacheable unit before resolving its identity ([#636](https://github.com/water-rs/stow/pull/636))
- *(cli)* carry build-sized tables in files, not environment strings ([#631](https://github.com/water-rs/stow/pull/631))
- *(cli)* store every compiled unit before the build exits ([#628](https://github.com/water-rs/stow/pull/628))
- *(cli)* keep the mold selection when setup runs again ([#629](https://github.com/water-rs/stow/pull/629))
- *(cli)* serve locally stored units without a cached unit graph ([#626](https://github.com/water-rs/stow/pull/626))
- *(cli)* look up and report a unit at its resolved cargo feature set ([#615](https://github.com/water-rs/stow/pull/615)) ([#622](https://github.com/water-rs/stow/pull/622))
- carry resolved dependency identity through the cache graph ([#594](https://github.com/water-rs/stow/pull/594))
- *(ci)* stage consumption from the build's own cargo unit graph ([#590](https://github.com/water-rs/stow/pull/590))
- serve and publish crates whose [lib] name differs from the package name ([#583](https://github.com/water-rs/stow/pull/583))
- *(admin,cli)* classify HTTP statuses zenwave returns as errors, starting with the watchdog incident label ([#569](https://github.com/water-rs/stow/pull/569))
- *(cli)* take the rustc and mold probes off the pre-cargo critical path ([#515](https://github.com/water-rs/stow/pull/515))
- *(cli)* retry transient failures when downloading mold ([#514](https://github.com/water-rs/stow/pull/514))
- satisfy the lints Rust 1.99 adds ([#513](https://github.com/water-rs/stow/pull/513))
- *(oci)* sign a manifest before its tag points at it ([#483](https://github.com/water-rs/stow/pull/483))
- *(edge)* [**breaking**] drop the CI completion route and the probes of retired routes ([#479](https://github.com/water-rs/stow/pull/479))
- *(cli)* carry the invocation's OUT_DIR across the supervisor socket ([#476](https://github.com/water-rs/stow/pull/476))
- *(scheduler)* [**breaking**] bound every scheduler request and alarm pass to its event, gated by workerd's billed counters ([#472](https://github.com/water-rs/stow/pull/472))
- *(ci)* [**breaking**] cut build-wave latency and the failures behind it ([#462](https://github.com/water-rs/stow/pull/462))
- [**breaking**] a served unit is one its slice vouches for, and a dependency side the resolver never wrote is not trusted ([#374](https://github.com/water-rs/stow/pull/374))
- [**breaking**] host-side units are nodes of their own, built at the keys consumers compute ([#368](https://github.com/water-rs/stow/pull/368))

### Other

- add the Preheat cost test to the release gate ([#825](https://github.com/water-rs/stow/pull/825))
- *(cli)* order the facade and stub-census tests by release, not by sleeps ([#811](https://github.com/water-rs/stow/pull/811))
- *(cli)* keep the serve tests' fresh slice fresh on slow runners ([#807](https://github.com/water-rs/stow/pull/807))
- *(cli)* run every stow-cli test against its own homes ([#804](https://github.com/water-rs/stow/pull/804))
- remove all migration code; a schema change is an operator reset ([#746](https://github.com/water-rs/stow/pull/746))
- *(cli)* sample the never-slower gate's window from builds stopped at their first unit ([#671](https://github.com/water-rs/stow/pull/671))
- *(cli)* assert the admission drain's bound in attempts, not seconds ([#672](https://github.com/water-rs/stow/pull/672))
- *(cli)* persist a cache entry's metadata in one transaction ([#620](https://github.com/water-rs/stow/pull/620))
- *(cli)* take the state DB open, rustc probes and Windows shim compare off cargo's critical path ([#518](https://github.com/water-rs/stow/pull/518))
- *(cli)* decide serves from a once-per-build map, not a per-invocation round trip ([#509](https://github.com/water-rs/stow/pull/509))
- *(deps)* bump sigstore from 0.13.0 to 0.14.0 ([#503](https://github.com/water-rs/stow/pull/503))
- *(edge)* [**breaking**] serve bundles by digest without the D1 catalog lookup ([#467](https://github.com/water-rs/stow/pull/467))

## [0.6.0](https://github.com/water-rs/stow/compare/stow-cli-v0.5.0...stow-cli-v0.6.0) - 2026-09-24

### Added

- [**breaking**] one-line install and global setup — stow setup writes the user cargo config, stow update self-updates ([#333](https://github.com/water-rs/stow/pull/333))

### Fixed

- [**breaking**] Linux ELF artifacts link against a glibc 2.28 floor, and the index carries each row's min_glibc ([#350](https://github.com/water-rs/stow/pull/350))
- [**breaking**] build-order edges point at dependencies; host units and misses carry the identity their compile used ([#349](https://github.com/water-rs/stow/pull/349))
- *(oci)* [**breaking**] a registry session that honours GHCR's rate limit and pushes in the fewest requests ([#343](https://github.com/water-rs/stow/pull/343))

## [0.5.0](https://github.com/water-rs/stow/compare/stow-cli-v0.4.1...stow-cli-v0.5.0) - 2026-09-22

### Added

- [**breaking**] preheating is an operator privilege — remove the user-facing stow preheat ([#313](https://github.com/water-rs/stow/pull/313))
- *(cli)* [**breaking**] mold is mandatory on Linux — stow setup installs it, builds refuse without it ([#311](https://github.com/water-rs/stow/pull/311))
- *(ci)* [**breaking**] build the cache with the cache ([#309](https://github.com/water-rs/stow/pull/309))
- *(types)* [**breaking**] key a linked unit on its link options instead of refusing it ([#304](https://github.com/water-rs/stow/pull/304))
- *(cli)* pair stow with mold on Linux ([#281](https://github.com/water-rs/stow/pull/281))

### Fixed

- *(cli)* count a cache hit on every path that serves one ([#283](https://github.com/water-rs/stow/pull/283))

### Other

- [**breaking**] a build task is one library or macro crate ([#305](https://github.com/water-rs/stow/pull/305))

## [0.4.1](https://github.com/water-rs/stow/compare/stow-cli-v0.4.0...stow-cli-v0.4.1) - 2026-09-21

### Added

- *(cli)* say so when no index covers the toolchain ([#263](https://github.com/water-rs/stow/pull/263))
- *(cli)* the rustc wrapper is a facade over a per-build supervisor ([#251](https://github.com/water-rs/stow/pull/251))
- *(cli)* name the crates whose cached artifacts could not be used ([#255](https://github.com/water-rs/stow/pull/255))

### Fixed

- *(cli)* a build's concurrent hits all reach stats.json ([#262](https://github.com/water-rs/stow/pull/262))
- *(cli)* a prefetched candidate that describes another compile is not an error ([#256](https://github.com/water-rs/stow/pull/256))
- *(cli)* add every column the schema declares, not one table's ([#252](https://github.com/water-rs/stow/pull/252))
- *(cli)* run commands on a thread whose stack size is stated ([#254](https://github.com/water-rs/stow/pull/254))

### Other

- *(cli)* fetch the prefetch plan wide enough to saturate the link ([#259](https://github.com/water-rs/stow/pull/259))
- *(shim)* the Unix wrappers are the runtime, not scripts that exec it ([#257](https://github.com/water-rs/stow/pull/257))
- *(cli)* load the Sigstore trust root once, not once per artifact ([#253](https://github.com/water-rs/stow/pull/253))

## [0.4.0](https://github.com/water-rs/stow/compare/stow-cli-v0.3.1...stow-cli-v0.4.0) - 2026-09-21

### Fixed

- *(preheat)* run the unattended top-100 wave, and name it for what it does ([#245](https://github.com/water-rs/stow/pull/245))

## [0.3.1](https://github.com/water-rs/stow/compare/stow-cli-v0.3.0...stow-cli-v0.3.1) - 2026-09-21

### Fixed

- stop a stale edge row and a mixed graph from breaking builds ([#242](https://github.com/water-rs/stow/pull/242))

## [0.3.0](https://github.com/water-rs/stow/compare/stow-cli-v0.2.0...stow-cli-v0.3.0) - 2026-09-21

### Fixed

- *(cli)* compare bundle configs structurally, not byte-for-byte ([#236](https://github.com/water-rs/stow/pull/236))

## [0.2.0](https://github.com/water-rs/stow/compare/stow-cli-v0.1.0...stow-cli-v0.2.0) - 2026-09-21

### Added

- [**breaking**] resolve artifacts against the local signed index ([#225](https://github.com/water-rs/stow/pull/225))
- *(stats)* privacy-preserving usage statistics and a public /stats page ([#220](https://github.com/water-rs/stow/pull/220))
- *(cli)* compile mock-key verification behind the mock-verify feature ([#204](https://github.com/water-rs/stow/pull/204))
- preheat the cache from stow predict and a Preheat workflow ([#74](https://github.com/water-rs/stow/pull/74))

### Fixed

- *(identity)* fold build-script cfgs and embed-bitcode into the compile key ([#206](https://github.com/water-rs/stow/pull/206))
- *(cli)* serve tuned dev profiles; strip joins the compile identity ([#201](https://github.com/water-rs/stow/pull/201))
- *(cli)* install the rustc wrapper under the user's data directory ([#199](https://github.com/water-rs/stow/pull/199))
- retry crate downloads with backoff and put timeouts on every CLI edge request ([#198](https://github.com/water-rs/stow/pull/198))
- *(cli)* pass unknown rustc args through and never strip manifests through the mirror symlink ([#196](https://github.com/water-rs/stow/pull/196))
- make predict actually redeem its minted miss admissions ([#160](https://github.com/water-rs/stow/pull/160))
- [**breaking**] store every artifact as a tag of one GHCR package ([#89](https://github.com/water-rs/stow/pull/89))
- follow cargo's workspace membership rules in the CLI ([#80](https://github.com/water-rs/stow/pull/80))
- Windows wrappers are executables, not batch files ([#78](https://github.com/water-rs/stow/pull/78))
- stow predict exits non-zero when prediction is unavailable; preheat fetches the registry first ([#77](https://github.com/water-rs/stow/pull/77))

### Other

- Cache waterui's full dependency closure on all twelve targets ([#104](https://github.com/water-rs/stow/pull/104))

## [0.1.0](https://github.com/water-rs/stow/releases/tag/stow-cli-v0.1.0) - 2026-09-18

### Added

- gate miss enqueue behind challenge + proof-of-work ([#50](https://github.com/water-rs/stow/pull/50))
- local artifact cache for remote-miss registry crates ([#37](https://github.com/water-rs/stow/pull/37))
- composite action that installs stow-cli and wires the wrappers ([#35](https://github.com/water-rs/stow/pull/35))
- split trusted CI into an untrusted build job and a credentialed publish job ([#24](https://github.com/water-rs/stow/pull/24))
- complete native and cc caching pipeline
- add signed artifact verification pipeline
- *(cli)* consume cached artifact bundles in rustc wrapper
- *(ci)* push planned artifacts to ghcr
- *(cli)* add edge artifact fetch command
- implement cloudflare edge watcher and build skeleton

### Fixed

- make the stale-marker materialization test independent of filesystem timestamp granularity ([#52](https://github.com/water-rs/stow/pull/52))
- treat cargo's -Z embed-metadata as compile identity, not custom codegen ([#45](https://github.com/water-rs/stow/pull/45))
- bind Sigstore verification to the Rekor entry and its integrated time ([#27](https://github.com/water-rs/stow/pull/27))
- write requested depfile on C/C++ cache hits ([#21](https://github.com/water-rs/stow/pull/21))
- reject undeclared bundle entries and rooted cache paths ([#23](https://github.com/water-rs/stow/pull/23))
- bind production identity to water-rs/stow and stow.waterui.dev ([#20](https://github.com/water-rs/stow/pull/20))
- make published crates publishable to crates.io ([#19](https://github.com/water-rs/stow/pull/19))
- *(cli)* bypass rustc probe invocations
- verify signed bundles offline

### Other

- update dependencies ([#56](https://github.com/water-rs/stow/pull/56))
- mock end-to-end lane for the trusted build path ([#49](https://github.com/water-rs/stow/pull/49))
- lint gates: clippy-clean stow-edge, workspace clippy + rustfmt in CI ([#54](https://github.com/water-rs/stow/pull/54))
- clippy-clean stow-cli for the workspace lint gate ([#43](https://github.com/water-rs/stow/pull/43))
- test on Windows and check the edge worker for wasm32 ([#29](https://github.com/water-rs/stow/pull/29))
- clippy-clean stow-types, stow-shim, stow-admin, stow-mock-registry ([#34](https://github.com/water-rs/stow/pull/34))
- Turn the prebuilt-deps path off by default
- Never attribute one crate version's artifact to another
- Never let the cache layer fail the build
- Wire CC and CXX through compiler-shaped shims
- Bound the pre-cargo phase and report what the cache served
- Carry the native OUT_DIR as its own compressed layer
- Support workspace inheritance in the manifest parser
- Stop identity mismatches from disabling the cache for the whole build
- Let graph analysis, not the resolver, decide the cargo passthrough
- Fix three defects that suppress cache hits and stall the build
- Refactor Trust Boundaries And Improve Cache Pipeline
- accelerate top-crate cached dependency checks
- checkpoint stow cache acceleration work
- Thread full artifact identity through pipeline; add admin crate
- migrate error handling from eyre to thiserror
- Replace cargo metadata with lockfile-based workspace dependency parsing.
- Bump state DB to v3 and update gitignore for test artifacts
- Refactor stow local cache state around sqlx
- Fix manifest-path check when invoked outside workspace
- Stream artifact fetch and use zenwave timeout middleware
- Rewrite native metadata paths during cache injection
- Handle C compiler response files in cc cache wrapper
- Reduce cache-hit overhead in stow check path
- Checkpoint current stow cache pipeline and mock registry work
- Fix exact artifact identity and cache key stability
- Protect stow cache against multi-process version races
- Implement edge graph analysis and local artifact cache
- Respect crate-type in artifact cache pipeline
- initial commit
