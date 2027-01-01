# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.38.1](https://github.com/water-rs/stow/compare/v0.38.0...v0.38.1) - 2027-01-01

### Fixed

- *(build)* fetch locked inputs for nested Cargo metadata
- *(build)* retry interrupted sparse index reads during lock resolution

### Other

- Merge pull request #2621 from water-rs/fix/nested-2620

## [0.38.0](https://github.com/water-rs/stow/compare/v0.37.1...v0.38.0) - 2027-01-01

### Fixed

- *(scheduler)* shrink queued submissions without changing their content
- *(cli)* [**breaking**] verify native archive conflicts against signed dependencies
- *(admin)* refresh the index after partial rebuilds

## [0.37.1](https://github.com/water-rs/stow/compare/v0.37.0...v0.37.1) - 2027-01-01

### Fixed

- *(edge)* retain later script attempts for untouched misses

### Other

- Merge pull request #2586 from water-rs/fix/untouched-2584

## [0.37.0](https://github.com/water-rs/stow/compare/v0.36.1...v0.37.0) - 2027-01-01

### Fixed

- *(edge)* restore withdrawn script replacements held by consumers
- *(build)* check dependency evidence against the publisher’s Cargo phase
- *(cli)* [**breaking**] verify rejected dependency inputs across isolated builds
- *(types)* [**breaking**] expire consumer evidence when a signed dependency changes

### Other

- Merge remote-tracking branch 'origin/main' into fix/dependency-2580

## [0.36.1](https://github.com/water-rs/stow/compare/v0.36.0...v0.36.1) - 2026-12-31

### Fixed

- *(admin)* require only restorable build scripts in signed repairs

### Other

- Merge pull request #2560 from water-rs/fix/alarm-2558
- *(edge)* reuse confirmed rebuild starts within the scheduler alarm
- Merge pull request #2557 from water-rs/fix/program-2556

## [0.36.0](https://github.com/water-rs/stow/compare/v0.35.2...v0.36.0) - 2026-12-31

### Fixed

- *(types)* [**breaking**] retain script feature cfgs when reconstructing compiler keys
- *(admin)* recover concentrated runs across incomplete Actions pages
- *(types)* merge repeated observations of registry features

### Other

- *(edge)* pack dependency requirements and fulfillment in memory
- Merge pull request #2555 from water-rs/fix/scriptcfg-2548

## [0.35.2](https://github.com/water-rs/stow/compare/v0.35.1...v0.35.2) - 2026-12-30

### Fixed

- *(edge)* reopen completed tasks when local evidence expires
- verify proc macro debug files for each Cargo invocation
- *(admin)* keep signed build-script requirements after Cargo resolution

### Other

- Merge pull request #2518 from water-rs/fix/preview-2516
- Merge pull request #2522 from water-rs/fix/gaps-2521
- Merge pull request #2520 from water-rs/fix/macro-2519

## [0.35.1](https://github.com/water-rs/stow/compare/v0.35.0...v0.35.1) - 2026-12-30

### Other

- Merge pull request #2510 from water-rs/fix/rebuild-shared-2509

## [0.35.0](https://github.com/water-rs/stow/compare/v0.34.0...v0.35.0) - 2026-12-30

### Fixed

- *(edge)* preserve profile and spelling requirements in script migrations
- *(edge)* retain the later exhausted run across a script handoff
- *(build)* run MSBuild command files with the confined drive grant
- *(build)* expand temporary paths before starting sandboxed MSBuild
- *(cli)* [**breaking**] resolve the Visual Studio instance before entering the sandbox
- *(cli)* [**breaking**] grant read access to the Visual Studio Setup instance records
- *(index)* reject consumers of locally compiled proc macros
- *(admin)* verify shared script pins against their dependency subgraphs
- *(stow-admin)* recover missing rebuild graphs from signed records

### Other

- Merge pull request #2495 from water-rs/fix/script-requirements-2494
- Merge pull request #2475 from water-rs/fix/msvc-instance-2472
- *(build)* preserve compiler identification diagnostics from the CMake sandbox
- *(build)* isolate MSBuild command file access in the phase sandbox
- *(build)* compare host and sandbox CMake instance selection on Windows
- Merge pull request #2485 from water-rs/fix/rebuild-sharing-2484

## [0.34.0](https://github.com/water-rs/stow/compare/v0.33.8...v0.34.0) - 2026-12-29

### Added

- *(edge)* share configured profiles across queued nodes and snapshots
- *(build)* reconstruct and verify configured compiler inputs and debug outputs
- *(admin)* preheat a pinned project with its locked profiles

### Fixed

- *(edge)* admit authenticated project requests ahead of bulk operations
- *(build)* verify each MSVC debug database against the exact linked macro
- *(build)* anchor mock PDB paths independently of the phase directory
- *(types)* check the Apple platform of every proc macro debug object
- *(build)* capture and verify proc macro debug files on both sides of publication
- *(types)* [**breaking**] verify and restore the debug files named by linked proc macros
- *(build)* isolate task graph profiles from runner overrides
- *(cli)* [**breaking**] preserve native profile sharing and recover the owning debug objects
- *(admin)* bound and retry interrupted Rust channel downloads

### Other

- *(edge)* pack resident node fields and graph lookup slots
- Merge main and retain source evidence for configured units
- Merge pull request #2481 from water-rs/fix/host-debug-2474
- *(build)* report the unequal logical streams of repeated PDBs
- Merge the preheat archive writer for host debug capture
- *(build)* compare MSVC macro debug outputs across compile directories

## [0.33.8](https://github.com/water-rs/stow/compare/v0.33.7...v0.33.8) - 2026-12-29

### Fixed

- *(ci)* verify every transitive output claimed by consumed bundles

### Other

- *(admin)* narrow waiting script scans before projecting Cargo tasks

## [0.33.7](https://github.com/water-rs/stow/compare/v0.33.6...v0.33.7) - 2026-12-28

### Fixed

- *(scheduler)* reclaim unreferenced identity strings during graph compaction
- bind public cache reuse and index export to the exact compiler build
- verify nested gaps in paginated Actions run listings

### Other

- Merge pull request #2435 from water-rs/fix/2434-nested-listing

## [0.33.6](https://github.com/water-rs/stow/compare/v0.33.5...v0.33.6) - 2026-12-28

### Fixed

- *(admin)* finalize index evidence across targets before hashing and promotion

## [0.33.5](https://github.com/water-rs/stow/compare/v0.33.4...v0.33.5) - 2026-12-28

### Fixed

- *(stow-build)* attribute registry diagnostics to the reporting package
- *(stow-admin)* verify incomplete Actions listings in smaller creation windows

### Other

- *(stow-build)* keep the replay decision with diagnostic attribution
- *(stow-admin)* synchronize loopback delays with client body reads

## [0.33.4](https://github.com/water-rs/stow/compare/v0.33.3...v0.33.4) - 2026-12-28

### Fixed

- *(edge)* trace script consumers through retained published nodes

### Other

- update Cargo.lock dependencies

## [0.33.3](https://github.com/water-rs/stow/compare/v0.33.2...v0.33.3) - 2026-12-27

### Fixed

- *(stow-admin)* refresh scheduler coverage for signed local programs
- *(ci)* retry signing when GHCR cannot see the just-pushed toolchain digest

### Other

- Merge pull request #2397 from water-rs/fix/script-codegen-profile
- *(stow-build)* isolate each native replay fixture’s Cargo registry
- *(admin)* check the signed refresh separately from both publish reconciliations

## [0.33.2](https://github.com/water-rs/stow/compare/v0.33.1...v0.33.2) - 2026-12-27

### Fixed

- *(ci)* replay metadata in an independent sibling of equal path width
- *(ci)* identify divergent native inputs without exposing build-script values

### Other

- Merge pull request #2383 from water-rs/fix/native-replay
- *(ci)* exercise the incident archiver and reject absolute member paths
- *(ci)* locate the first byte range changed by native metadata replay
- *(admin)* verify each live slice once per script migration

## [0.33.1](https://github.com/water-rs/stow/compare/v0.33.0...v0.33.1) - 2026-12-27

### Fixed

- *(ci)* keep Cargo invocation hashes out of macOS build script debug maps

### Other

- Merge pull request #2381 from water-rs/fix/darwin-debugmap

## [0.33.0](https://github.com/water-rs/stow/compare/v0.32.4...v0.33.0) - 2026-12-27

### Added

- *(types)* [**breaking**] verify embedded Cargo output paths from published bytes
- *(stow-types)* [**breaking**] bind conflicting generated inputs to verified task records
- *(types)* [**breaking**] bind conflicting Rust metadata to repeated compiler units

### Fixed

- *(stow-types)* [**breaking**] gate consumers of signed local proc macros by task identity
- *(ci)* repeat metadata checks for target libraries that can expand procedural macros
- *(ci)* verify conflicting inputs from repeated captures of one compile key
- *(index)* prevent local proc macros from resurfacing through older bundles
- *(build)* refuse conflicting linked outputs under a shared compiler identity
- *(stow-types)* [**breaking**] capture the native archives selected by the compiler
- *(admin)* preserve host identity when reporting conflicting inputs
- *(admin)* keep local build decisions stable across invocation changes
- *(admin)* retire evidence that loses an input in the same index export
- *(ci)* retry connection resets fetching the withdrawal list
- *(admin)* retry interrupted edge reads and script previews

### Other

- *(types)* [**breaking**] replace the final package exclusion with verified expansion evidence
- *(types)* [**breaking**] use observed generated and native conflicts instead of package lists
- *(types)* [**breaking**] retire the one-time local root split request
- *(types)* [**breaking**] remove the compiler-specific package failure catalog
- Merge pull request #2350 from water-rs/release-plz-2026-12-25T18-21-37Z

## [0.32.4](https://github.com/water-rs/stow/compare/v0.32.3...v0.32.4) - 2026-12-25

### Fixed

- *(cli)* select stable Rust for every dist archive build

## [0.32.3](https://github.com/water-rs/stow/compare/v0.32.2...v0.32.3) - 2026-12-25

### Fixed

- *(ci)* keep the stable checks green on Rust 1.101
- *(ci)* resolve parent components before sandboxing build homes
- *(cache)* require every Rust library output before serving a hit
- *(admin)* match the signed invocation when recovering build scripts

### Other

- Merge pull request #2314 from water-rs/fix/phase-home-paths
- *(admin)* skip cross-target resolution for shared-script repairs

## [0.32.2](https://github.com/water-rs/stow/compare/v0.32.1...v0.32.2) - 2026-12-24

### Fixed

- *(ci)* verify displaced build scripts against live signed owners
- *(cache)* keep unbound output selection stable across repacks
- *(ci)* preserve required signed pins across unused host variants
- *(build)* separate unreferenced host and pinned target outputs
- *(admin)* check live index headers before using signed rows
- *(admin)* carry promoted records on their owning index slice
- *(ci)* provision the exact compiler for operator resolves
- *(index)* retain live bundles left alone after a tag moved
- *(index)* retain each task's signed build script across host collisions
- *(oci)* retain live colliding bundle manifests by digest

### Other

- Merge pull request #2225 from water-rs/fix/admission-reusable-state
- Merge pull request #2254 from water-rs/fix/stage-required-host-variants
- Merge pull request #2226 from water-rs/fix/local-records-after-restart
- Merge pull request #2223 from water-rs/fix/preserve-repair-siblings
- Merge pull request #2293 from water-rs/fix/promote-owner-fold
- *(admin)* apply implicit success to ordinary step conditions
- *(admin)* verify retention and publishing are mutually exclusive
- Merge pull request #2230 from water-rs/fix/index-respin-records

## [0.32.1](https://github.com/water-rs/stow/compare/v0.32.0...v0.32.1) - 2026-12-24

### Fixed

- *(types)* preserve the Cargo library name across wrapper dependency kinds
- *(stow-build)* resolve signed dependency pins before staging competing bundles

## [0.32.0](https://github.com/water-rs/stow/compare/v0.31.4...v0.32.0) - 2026-12-23

### Fixed

- *(types)* [**breaking**] journal failed dispatches alongside successful bindings
- *(types)* [**breaking**] retire queued script owners against complete signed replacements
- *(types)* preserve per-root dependency slots in waiting script migrations
- *(types)* [**breaking**] scope native input exclusions to the exact compiler and unit
- *(types)* [**breaking**] preserve compiler-specific eligibility and both script retirement events
- *(types)* [**breaking**] verify every local input and dependency edge before splitting queued roots
- *(ci)* match the cached Skyzen CLI to the locked Worker runtime

### Other

- Merge pull request #2202 from water-rs/fix/cache-2201
- Merge pull request #2199 from water-rs/fix/cache-2194

## [0.31.4](https://github.com/water-rs/stow/compare/v0.31.3...v0.31.4) - 2026-12-23

### Fixed

- *(types)* merge converging script repairs by resolved task ID

## [0.31.3](https://github.com/water-rs/stow/compare/v0.31.2...v0.31.3) - 2026-12-23

### Fixed

- *(types)* scope waiting script pins to each root

### Other

- *(admin)* retain worker resolvers across batches in a lane

## [0.31.2](https://github.com/water-rs/stow/compare/v0.31.1...v0.31.2) - 2026-12-23

### Fixed

- *(scheduler)* scan queued script contexts and repin waiting graphs in place

## [0.31.1](https://github.com/water-rs/stow/compare/v0.31.0...v0.31.1) - 2026-12-23

### Fixed

- *(edge)* allow verified splits of roots with local-only dependencies

## [0.31.0](https://github.com/water-rs/stow/compare/v0.30.0...v0.31.0) - 2026-12-22

### Fixed

- *(stow-types)* [**breaking**] fence retries of missing signed outputs to the completed run
- *(stow-types)* [**breaking**] exclude ARM64 library configurations with unshareable generated inputs
- *(stow-types)* [**breaking**] retain queued dependencies of local-only script migration roots
- *(ci)* republish missing build scripts under their signed owner

## [0.30.0](https://github.com/water-rs/stow/compare/v0.29.0...v0.30.0) - 2026-12-22

### Fixed

- *(stow-types)* [**breaking**] migrate queued roots to shared build-script identities

## [0.29.0](https://github.com/water-rs/stow/compare/v0.28.6...v0.29.0) - 2026-12-21

### Fixed

- *(types)* [**breaking**] keep non-reproducible Windows blake3 archives local
- *(types)* [**breaking**] exclude assembler libraries that embed build paths
- *(ci)* compile the host library when a staged target twin shares its key
- *(ci)* retain exclusive workspace ownership through artifact staging
- *(types)* [**breaking**] bind host tasks to shared build-script runs
- *(admin)* activate host dependencies in signed rebuild wrappers

### Other

- Merge pull request #2126 from water-rs/fix/assembler-paths
- Merge pull request #2136 from water-rs/fix/mirror-ownership
- Merge pull request #2128 from water-rs/fix/script-sharing

## [0.28.6](https://github.com/water-rs/stow/compare/v0.28.5...v0.28.6) - 2026-12-21

### Other

- Merge pull request #2119 from water-rs/fix/builder-registry-retries

## [0.28.5](https://github.com/water-rs/stow/compare/v0.28.4...v0.28.5) - 2026-12-21

### Fixed

- *(admin)* remove the completed ARM queue migration and legacy snapshot reader

## [0.28.4](https://github.com/water-rs/stow/compare/v0.28.3...v0.28.4) - 2026-12-21

### Fixed

- *(stow-build)* compare native inputs within covered Cargo invocations
- *(admin)* replay the signed graph pinned by ARM retirement receipts

### Other

- Merge pull request #2104 from water-rs/fix/native-input-coverage
- *(admin)* check both toolchain jobs sign the pushed digest

## [0.28.3](https://github.com/water-rs/stow/compare/v0.28.2...v0.28.3) - 2026-12-21

### Fixed

- *(admin)* retire superseded ARM rebuilds against verified batch receipts

### Other

- Merge pull request #2089 from water-rs/release-plz-2026-12-20T22-37-47Z

## [0.28.2](https://github.com/water-rs/stow/compare/v0.28.1...v0.28.2) - 2026-12-20

### Fixed

- *(scheduler)* let unrendered workflow claims expire without counting them twice
- *(scheduler)* reconcile signed rebuild members independently

### Other

- Merge pull request #2084 from water-rs/fix/reconcile-signed-rebuild
- *(ci)* pack full member keys in signed rebuild titles
- share runner setup for independent signed rebuild tasks

## [0.28.1](https://github.com/water-rs/stow/compare/v0.28.0...v0.28.1) - 2026-12-20

### Fixed

- *(admin)* resolve shared host scripts from their signed owners

### Other

- *(admin)* discard retired delta records as each signed build folds

## [0.28.0](https://github.com/water-rs/stow/compare/v0.27.0...v0.28.0) - 2026-12-19

### Fixed

- *(types)* [**breaking**] reject cache reuse of compile-time random hash keys
- *(edge)* propagate explicit target requirements to resident consumers
- *(types)* [**breaking**] retain withdrawn compile keys and script owners in the signed index
- *(admin)* let the scheduler settle recent workflow completions

### Other

- Merge pull request #2068 from water-rs/fix/watchdog-settlement-grace
- Merge pull request #2067 from water-rs/fix/withdrawn-host-variants

## [0.27.0](https://github.com/water-rs/stow/compare/v0.26.0...v0.27.0) - 2026-12-18

### Fixed

- *(edge)* resume backlog admission when a bounded pass leaves no dispatch work
- *(edge)* shrink resident dependency and owner indices without changing snapshots
- *(types)* [**breaking**] expose queue invocation requirements for publication drift checks
- *(admin)* count completed builds in the watchdog dispatch window

### Other

- Merge pull request #2048 from water-rs/fix/partial-queue-drift

## [0.26.0](https://github.com/water-rs/stow/compare/v0.25.0...v0.26.0) - 2026-12-17

### Fixed

- *(edge)* restore withdrawn dependencies without queuing behind new work
- *(types)* [**breaking**] retire the verified backlog migration
- *(ci)* separate mock cache hits from compile-cost deadlines

### Other

- Merge pull request #2039 from water-rs/fix/retained-repair
- *(edge)* show unexpected backlog entries on a duplicate repair

## [0.25.0](https://github.com/water-rs/stow/compare/v0.24.0...v0.25.0) - 2026-12-17

### Fixed

- *(scheduler)* compress backlog parts and verify the live conversion
- *(build)* keep macOS phase paths out of linked host programs
- *(ci)* answer explicit target probes before mock capture
- *(types)* trace inactive resolution conflicts to active pins
- *(types)* [**breaking**] resolve inactive yanked parents against pinned children
- *(admin)* select withdrawn outputs in signed rebuild snapshots

### Other

- Merge pull request #2028 from water-rs/fix/mac-host-link
- Merge pull request #2016 from water-rs/fix/inactive-chain
- Merge pull request #2008 from water-rs/fix/inactive-pins
- Merge pull request #2014 from water-rs/fix/rebuild-digests

## [0.24.0](https://github.com/water-rs/stow/compare/v0.23.2...v0.24.0) - 2026-12-16

### Fixed

- *(types)* [**breaking**] check runner hosts and resolve historical graphs for the current runner
- *(scheduler)* propagate target spellings across shared and retained dependencies
- *(ci)* lock only exact yanked dependencies required by Cargo
- *(ci)* retain registry pins for inactive yanked dependencies
- *(stow-cli)* resolve miss graphs under the runner host and original Cargo invocation

### Other

- Merge pull request #1995 from water-rs/fix/context-tools
- *(ci)* build the three context tools together in a private directory
- Merge pull request #1993 from water-rs/fix/drain-host

## [0.23.2](https://github.com/water-rs/stow/compare/v0.23.1...v0.23.2) - 2026-12-15

### Fixed

- *(edge)* bind small published key sets directly on scheduler reads
- *(scheduler)* requeue withdrawn dependencies and reject incomplete occupancy polls

## [0.23.1](https://github.com/water-rs/stow/compare/v0.23.0...v0.23.1) - 2026-12-12

### Other

- *(admin,edge)* reuse verified index layers and fold records as they arrive

## [0.23.0](https://github.com/water-rs/stow/compare/v0.22.6...v0.23.0) - 2026-12-12

### Added

- *(ci)* decouple component versions and scope release certification on demand

### Fixed

- *(types,edge,site)* [**breaking**] project terminal Failed task state and gate request submission until features load
- *(scheduler)* persist CI rate-limit fence on 429 workflow-state probes

### Other

- Merge pull request #1931 from water-rs/fix/1926-cron-pagination-failed-state-feature-gate
