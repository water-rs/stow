# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
