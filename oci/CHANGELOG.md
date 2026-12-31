# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.38.0](https://github.com/water-rs/stow/compare/oci/v0.37.2...oci/v0.38.0) - 2026-12-31

### Fixed

- *(oci)* retry missing blobs named by a manifest PUT

## [0.37.2](https://github.com/water-rs/stow/compare/oci/v0.37.1...oci/v0.37.2) - 2026-12-30

### Fixed

- verify proc macro debug files for each Cargo invocation

## [0.36.2](https://github.com/water-rs/stow/compare/oci/v0.36.1...oci/v0.36.2) - 2026-12-29

### Fixed

- *(oci)* bound stalled registry reads across publication and consumption

## [0.36.0](https://github.com/water-rs/stow/compare/oci/v0.35.2...oci/v0.36.0) - 2026-12-27

### Added

- *(stow-types)* [**breaking**] bind conflicting generated inputs to verified task records

## [0.35.0](https://github.com/water-rs/stow/compare/oci/v0.34.1...oci/v0.35.0) - 2026-12-24

### Fixed

- *(index)* retain each task's signed build script across host collisions
- *(oci)* retain live colliding bundle manifests by digest
- *(types)* [**breaking**] retain each published bundle under its full digest

## [0.24.0](https://github.com/water-rs/stow/compare/oci/v0.22.7...oci/v0.24.0) - 2026-12-15

### Fixed

- *(stow-oci)* [**breaking**] verify signed record bindings and release public libraries together
- *(stow-admin)* recover signed input graphs in bounded batches

## [0.22.7](https://github.com/water-rs/stow/compare/oci/v0.22.6...oci/v0.22.7) - 2026-12-12

### Added

- *(ci)* decouple component versions and scope release certification on demand

### Other

- make rustc arg parsing fail-closed and harden public serve gates

## [0.22.0](https://github.com/water-rs/stow/compare/oci/v0.21.17...oci/v0.22.0) - 2026-11-30

### Other

- Merge remote-tracking branch 'origin/main' into fix/cli-remaining-issues
- Merge pull request #1779 from water-rs/feat/prerelease-toolchain-preheat
- Merge remote-tracking branch 'origin/main' into feat/prerelease-toolchain-preheat
- Merge pull request #1776 from water-rs/chore/remove-resign-tool
- *(ci,admin,oci)* remove one-time re-sign tool and refs/heads/main signing identity

## [0.21.16](https://github.com/water-rs/stow/compare/oci/v0.21.14...oci/v0.21.16) - 2026-11-28

### Fixed

- *(cli,oci)* require OCI MANIFEST_UNKNOWN envelope on cold missing index tag (stow#1736)

## [0.21.13](https://github.com/water-rs/stow/compare/oci/v0.21.12...oci/v0.21.13) - 2026-11-24

### Fixed

- *(oci)* strip legacy non-canonical copies in resign and retry Rekor 429

## [0.21.11](https://github.com/water-rs/stow/compare/oci/v0.21.10...oci/v0.21.11) - 2026-11-22

### Fixed

- *(oci,ci)* resign legacy standalone .sig records and markers in one pass (closes #1667)

## [0.21.10](https://github.com/water-rs/stow/compare/oci/v0.21.9...oci/v0.21.10) - 2026-11-21

### Other

- *(oci)* inline records signatures and share empty bundle config (stow#1627)

## [0.21.6](https://github.com/water-rs/stow/compare/oci/v0.21.5...oci/v0.21.6) - 2026-11-17

### Fixed

- *(index)* replay a lost slice report from the generation the scheduler holds ([#1582](https://github.com/water-rs/stow/pull/1582))

### Other

- Merge pull request #1590 from water-rs/dev
- measure the write-budget sweep on the publisher's grant times ([#1589](https://github.com/water-rs/stow/pull/1589))

## [0.21.4](https://github.com/water-rs/stow/compare/oci/v0.21.3...oci/v0.21.4) - 2026-11-16

### Other

- Merge pull request #1572 from water-rs/dev
- *(oci)* publish each node only as its bundle ([#1570](https://github.com/water-rs/stow/pull/1570))

## [0.21.3](https://github.com/water-rs/stow/compare/oci/v0.21.2...oci/v0.21.3) - 2026-11-15

### Fixed

- *(admin)* retry a listed manifest the registry briefly answers 404 for ([#1554](https://github.com/water-rs/stow/pull/1554))

### Other

- Merge pull request #1559 from water-rs/dev

## [0.21.0](https://github.com/water-rs/stow/compare/oci/v0.20.0...oci/v0.21.0) - 2026-11-14

### Added

- [**breaking**] release from a certified commit and scope production identity to release tags ([#1518](https://github.com/water-rs/stow/pull/1518))

## [0.17.0](https://github.com/water-rs/stow/compare/stow-oci-v0.16.0...stow-oci-v0.17.0) - 2026-11-12

### Fixed

- *(ci)* create a follow-up run only for a repack run ([#1475](https://github.com/water-rs/stow/pull/1475))

## [0.15.0](https://github.com/water-rs/stow/compare/stow-oci-v0.14.0...stow-oci-v0.15.0) - 2026-11-10

### Fixed

- list every tag for index discovery, as GHCR lists them ([#1394](https://github.com/water-rs/stow/pull/1394))

### Other

- *(admin)* read index slices by name in reconcile and join ([#1397](https://github.com/water-rs/stow/pull/1397))
- *(oci)* publish a task's artifacts concurrently ([#1385](https://github.com/water-rs/stow/pull/1385))
- carry verified signing material into bundle publication ([#1274](https://github.com/water-rs/stow/pull/1274))
- upload independent OCI blobs concurrently ([#1243](https://github.com/water-rs/stow/pull/1243))
- restrict index discovery to relevant tag namespaces ([#1235](https://github.com/water-rs/stow/pull/1235))
- avoid duplicate signed-manifest writes ([#1210](https://github.com/water-rs/stow/pull/1210))

## [0.14.0](https://github.com/water-rs/stow/compare/stow-oci-v0.13.1...stow-oci-v0.14.0) - 2026-11-01

### Added

- cache build-script binaries and declare local proc macros ([#1146](https://github.com/water-rs/stow/pull/1146))

## [0.13.0](https://github.com/water-rs/stow/compare/stow-oci-v0.12.1...stow-oci-v0.13.0) - 2026-10-30

### Fixed

- *(oci)* wait for a Rekor entry a 409 names to become readable ([#1120](https://github.com/water-rs/stow/pull/1120))

## [0.12.0](https://github.com/water-rs/stow/compare/stow-oci-v0.11.0...stow-oci-v0.12.0) - 2026-10-30

### Added

- *(oci)* sign in-process and bound GHCR writes ([#1107](https://github.com/water-rs/stow/pull/1107))
- *(ops)* refill the index report and the queue after a scheduler reset ([#1103](https://github.com/water-rs/stow/pull/1103))

## [0.11.0](https://github.com/water-rs/stow/compare/stow-oci-v0.10.0...stow-oci-v0.11.0) - 2026-10-29

### Added

- *(bundle)* store each node as one zstd stream and repack published bundles in place ([#1080](https://github.com/water-rs/stow/pull/1080))

## [0.9.1](https://github.com/water-rs/stow/compare/stow-oci-v0.9.0...stow-oci-v0.9.1) - 2026-10-28

### Fixed

- *(oci)* resolve the sigstore trust cache without HOME and keep one records_trust ([#1027](https://github.com/water-rs/stow/pull/1027))

## [0.8.0](https://github.com/water-rs/stow/compare/stow-oci-v0.7.0...stow-oci-v0.8.0) - 2026-10-26

### Added

- [**breaking**] one CI interface for build occupancy and task submission ([#899](https://github.com/water-rs/stow/pull/899))

### Fixed

- read a missing cache package as the empty index ([#939](https://github.com/water-rs/stow/pull/939))
- [**breaking**] record each row's direct child task ids and join substitution by task id ([#925](https://github.com/water-rs/stow/pull/925))
- *(oci)* load the Sigstore trust root through sigstore-trust-root ([#873](https://github.com/water-rs/stow/pull/873))

### Other

- [**breaking**] stop using D1 ([#905](https://github.com/water-rs/stow/pull/905))

## [0.7.0](https://github.com/water-rs/stow/compare/stow-oci-v0.6.0...stow-oci-v0.7.0) - 2026-10-22

### Added

- [**breaking**] preheat the cache from GHCR, with records as the only record source ([#477](https://github.com/water-rs/stow/pull/477))

### Fixed

- split the public cache into one GHCR package per rustc version ([#763](https://github.com/water-rs/stow/pull/763))
- move the cache to the stow-cache-2 package generation and drop registry gc (stow#758) ([#759](https://github.com/water-rs/stow/pull/759))
- identities and shapes are required everywhere; index format 5; registry gc (stow#730) ([#753](https://github.com/water-rs/stow/pull/753))
- *(oci)* a signature the publish just pushed is read with a bounded retry ([#712](https://github.com/water-rs/stow/pull/712))
- *(ci)* name a records artifact after the build that published it ([#663](https://github.com/water-rs/stow/pull/663))
- *(cli)* a build prints cargo's output and the summary line, nothing else ([#646](https://github.com/water-rs/stow/pull/646))
- *(cli)* return when cargo does, and keep a build's scratch files in one directory it removes ([#654](https://github.com/water-rs/stow/pull/654))
- *(oci)* retry cosign signing on failure ([#606](https://github.com/water-rs/stow/pull/606)) ([#607](https://github.com/water-rs/stow/pull/607))
- carry resolved dependency identity through the cache graph ([#594](https://github.com/water-rs/stow/pull/594))
- retry transient failures in the GitHub client and the registry session ([#490](https://github.com/water-rs/stow/pull/490))
- *(resolver)* [**breaking**] pin the probed rustc; let index-publish recover old slices and stop compiling stow-admin ([#480](https://github.com/water-rs/stow/pull/480))
- *(oci)* sign a manifest before its tag points at it ([#483](https://github.com/water-rs/stow/pull/483))
- *(scheduler)* [**breaking**] bound every scheduler request and alarm pass to its event, gated by workerd's billed counters ([#472](https://github.com/water-rs/stow/pull/472))
- *(oci)* upload blobs at the canonical path, and the mock refuses the double slash GHCR redirects ([#362](https://github.com/water-rs/stow/pull/362))

### Other

- *(deps)* bump sigstore from 0.13.0 to 0.14.0 ([#503](https://github.com/water-rs/stow/pull/503))

## [0.6.0](https://github.com/water-rs/stow/compare/stow-oci-v0.5.0...stow-oci-v0.6.0) - 2026-09-24

### Fixed

- *(oci)* [**breaking**] a registry session that honours GHCR's rate limit and pushes in the fewest requests ([#343](https://github.com/water-rs/stow/pull/343))

## [0.3.0](https://github.com/water-rs/stow/compare/stow-oci-v0.2.0...stow-oci-v0.3.0) - 2026-09-21

### Fixed

- *(oci)* sign in cosign's legacy layout; re-sign index slices missing their .sig tag ([#230](https://github.com/water-rs/stow/pull/230))

## [0.2.0](https://github.com/water-rs/stow/compare/stow-oci-v0.0.0...stow-oci-v0.2.0) - 2026-09-21

### Added

- [**breaking**] resolve artifacts against the local signed index ([#225](https://github.com/water-rs/stow/pull/225))
