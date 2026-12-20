# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.29.1](https://github.com/water-rs/stow/compare/shim/v0.29.0...shim/v0.29.1) - 2026-12-20

### Fixed

- *(shim)* resolve compiled build scripts beside the invoked launcher

## [0.22.7](https://github.com/water-rs/stow/compare/shim/v0.22.6...shim/v0.22.7) - 2026-12-12

### Added

- *(ci)* decouple component versions and scope release certification on demand

### Fixed

- *(shim,cli)* gate daemon heel sandbox and cargo spawns through ExecWriteGate
- *(cli,shim,edge)* preserve OUT_DIR on build-script fallback, fingerprint Linux system headers, and fix UTF-8 slicing
- *(cli,shim)* coordinate executable writes with daemon child spawns to prevent Linux ETXTBSY

## [0.22.2](https://github.com/water-rs/stow/compare/shim/v0.22.1...shim/v0.22.2) - 2026-12-01

### Added

- *(cli)* add two-tier heel test sandboxing for cargo test and nextest

## [0.22.0](https://github.com/water-rs/stow/compare/shim/v0.21.17...shim/v0.22.0) - 2026-11-30

### Fixed

- *(cli,shim)* preserve wrapped build-script mtime, fix Linux FUSE inode reuse race, and skip unit-graph lookup for path crates

### Other

- *(cli)* coalesce cold prefetches with compile-cost deadlines ([#676](https://github.com/water-rs/stow/pull/676)) and cache crates.io build-script runs

## [0.21.14](https://github.com/water-rs/stow/compare/shim/v0.21.13...shim/v0.21.14) - 2026-11-27

### Added

- *(cli)* interactive setup plan/confirmation and grouped status output

## [0.17.0](https://github.com/water-rs/stow/compare/stow-shim-v0.16.0...stow-shim-v0.17.0) - 2026-11-12

### Added

- *(cli)* [**breaking**] run plain cargo builds as sessions of the daemon and remove standalone mode ([#1476](https://github.com/water-rs/stow/pull/1476))
- *(cli)* [**breaking**] run stow build, check and test as sessions of the daemon ([#1464](https://github.com/water-rs/stow/pull/1464))

## [0.16.0](https://github.com/water-rs/stow/compare/stow-shim-v0.15.1...stow-shim-v0.16.0) - 2026-11-11

### Fixed

- *(cli)* never replace a served output that already holds its bytes ([#1462](https://github.com/water-rs/stow/pull/1462))

## [0.12.0](https://github.com/water-rs/stow/compare/stow-shim-v0.11.0...stow-shim-v0.12.0) - 2026-10-30

### Added

- *(oci)* sign in-process and bound GHCR writes ([#1107](https://github.com/water-rs/stow/pull/1107))

## [0.11.0](https://github.com/water-rs/stow/compare/stow-shim-v0.10.0...stow-shim-v0.11.0) - 2026-10-29

### Added

- *(bundle)* store each node as one zstd stream and repack published bundles in place ([#1080](https://github.com/water-rs/stow/pull/1080))

## [0.8.0](https://github.com/water-rs/stow/compare/stow-shim-v0.7.0...stow-shim-v0.8.0) - 2026-10-26

### Other

- [**breaking**] stop using D1 ([#905](https://github.com/water-rs/stow/pull/905))

## [0.7.0](https://github.com/water-rs/stow/compare/stow-shim-v0.6.0...stow-shim-v0.7.0) - 2026-10-22

### Fixed

- *(cli)* wrapper shims live per cargo home and stow binary, and a wrapper refuses another build's supervisor ([#714](https://github.com/water-rs/stow/pull/714))

### Other

- *(cli)* run every stow-cli test against its own homes ([#804](https://github.com/water-rs/stow/pull/804))
- remove all migration code; a schema change is an operator reset ([#746](https://github.com/water-rs/stow/pull/746))
- *(cli)* take the state DB open, rustc probes and Windows shim compare off cargo's critical path ([#518](https://github.com/water-rs/stow/pull/518))

## [0.6.0](https://github.com/water-rs/stow/compare/stow-shim-v0.5.0...stow-shim-v0.6.0) - 2026-09-24

### Added

- [**breaking**] one-line install and global setup — stow setup writes the user cargo config, stow update self-updates ([#333](https://github.com/water-rs/stow/pull/333))

## [0.4.1](https://github.com/water-rs/stow/compare/stow-shim-v0.4.0...stow-shim-v0.4.1) - 2026-09-21

### Other

- *(shim)* the Unix wrappers are the runtime, not scripts that exec it ([#257](https://github.com/water-rs/stow/pull/257))

## [0.2.0](https://github.com/water-rs/stow/compare/stow-shim-v0.1.0...stow-shim-v0.2.0) - 2026-09-21

### Added

- [**breaking**] resolve artifacts against the local signed index ([#225](https://github.com/water-rs/stow/pull/225))
- *(stats)* privacy-preserving usage statistics and a public /stats page ([#220](https://github.com/water-rs/stow/pull/220))
- [**breaking**] publish bundles from the trusted CI job and stream them from the edge ([#212](https://github.com/water-rs/stow/pull/212))

### Fixed

- *(cli)* install the rustc wrapper under the user's data directory ([#199](https://github.com/water-rs/stow/pull/199))
- bound resolve_lockfile's artifact load by seed coverage and dep closure ([#127](https://github.com/water-rs/stow/pull/127))
- Windows wrappers are executables, not batch files ([#78](https://github.com/water-rs/stow/pull/78))

## [0.1.0](https://github.com/water-rs/stow/releases/tag/stow-shim-v0.1.0) - 2026-09-18

### Fixed

- make published crates publishable to crates.io ([#19](https://github.com/water-rs/stow/pull/19))

### Other

- update dependencies ([#56](https://github.com/water-rs/stow/pull/56))
- test on Windows and check the edge worker for wasm32 ([#29](https://github.com/water-rs/stow/pull/29))
- clippy-clean stow-types, stow-shim, stow-admin, stow-mock-registry ([#34](https://github.com/water-rs/stow/pull/34))
- Wire CC and CXX through compiler-shaped shims
- Refactor Trust Boundaries And Improve Cache Pipeline
