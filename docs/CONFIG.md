# `stow` configuration file

Every `stow` subcommand looks for a TOML config in the OS-standard
config directory. On macOS that's `~/Library/Application Support/stow/config.toml`;
on Linux it's `~/.config/stow/config.toml` (or `$XDG_CONFIG_HOME/stow/config.toml`
when set); on Windows it's `%APPDATA%\stow\config.toml`. Stow resolves the
directory via the [`dirs` crate](https://docs.rs/dirs) so the path follows
your OS's conventions exactly.

Environment variables (see [`ENVIRONMENT.md`](ENVIRONMENT.md)) override
file values. A key the file does not model fails the command.

## Schema

```toml
# HTTPS URL of the edge worker that mints miss admissions.
# Defaults to the production edge, https://stow.waterui.dev; set it only for
# mock or staging runs. May also be set via $STOW_EDGE_URL.
edge_url = "https://stow.waterui.dev"

# OCI registry root (scheme://host[:port]) the signed index slices are
# pulled from — the pull appends /v2/water-rs/stow-cache-v2-<rustc> for the
# rustc's package (bundles stream through the edge). Defaults to the
# production GHCR root; set it for mock runs.
# May also be set via $STOW_REGISTRY_BASE_URL.
# registry_base_url = "https://ghcr.io"

# Seconds a cached index slice may sit before `stow check`/`build`
# revalidates its manifest digest against the registry. Default 600.
# May also be set via $STOW_INDEX_REFRESH_SECS.
# index_refresh_secs = 600

# Trust mode for cosign signature verification.
# - "github-ci": fulcio-rooted, intended for production. Default.
# - "mock-key":  accepts a single PEM public key for local mock setups;
#                only a stow-cli built with `--features mock-verify` has it.
verify_mode = "github-ci"

# REQUIRED when verify_mode = "mock-key": filesystem path to the trusted PEM.
# mock_public_key_path = "/etc/stow/mock-public.pem"

# Local artifact cache directory. Defaults to `~/.stow` on every OS.
# May also be set via $STOW_CACHE_DIR.
# cache_dir = "/var/cache/stow"

# Soft cap on the on-disk artifact cache size in bytes. Default 20 GiB.
# Bytes a build directory's clone still shares are not counted. When
# exceeded, stow evicts unshared, re-downloadable, least recently used
# entries first.
# artifact_cache_max_bytes = 21474836480

# Seconds a build directory stow placed under `<cache_dir>/build-dir/` may
# go unbuilt before the daemon removes it, returning the cache bytes its
# clones held to reclaimable space. A directory whose workspace manifest no
# longer exists is removed regardless of age; one a running build holds
# (cargo's `.cargo-build-lock`) is never touched. A directory stow has no
# record of is judged by its files' modification times. Default 2592000
# (30 days). May also be set via $STOW_BUILD_DIR_IDLE_SECS.
# build_dir_idle_secs = 2592000

# Soft cap on private (non-CoW-shared) bytes across `<cache_dir>/build-dir/`.
# When exceeded, unlocked idle build directories are evicted oldest-first
# (LRU) without touching cached artifact tiers (`0` evicts every unlocked
# idle build directory). Default 68719476736 (64 GiB).
# May also be set via $STOW_BUILD_DIR_MAX_BYTES.
# build_dir_max_bytes = 68719476736

# Minimum free bytes on `<cache_dir>`'s filesystem below which unlocked idle
# build directories are evicted oldest-first (LRU). `0` disables the floor.
# Default 21474836480 (20 GiB). May also be set via $STOW_BUILD_DIR_MIN_FREE_BYTES.
# build_dir_min_free_bytes = 21474836480

# Linux FUSE virtual CoW layer over `<cache_dir>/build-dir/` on non-CoW
# filesystems such as ext4 when `<cache_dir>/build-dir/` is configured or used.
# Defaults to true on Linux (false elsewhere); set `fuse = false` or
# `STOW_FUSE=0` to disable. Skipped when `--no-build-dir` leaves `build-dir/`
# unused, on Linux CoW filesystems (btrfs, XFS), or on non-Linux platforms; if
# `/dev/fuse` or `fusermount3` is unavailable, stow falls back to regular byte
# copies.
# fuse = true

# Per-request HTTP timeout (seconds) for the edge worker. Default 300.
# request_timeout_secs = 300

# How long the wrapper remembers an index miss (no row for a c_metadata)
# before re-checking the slice. Default 300.
# negative_cache_ttl_secs = 300

# Circuit breaker: number of consecutive edge errors before stow
# bypasses the public cache for the rest of the run. Default 5.
# circuit_trip_threshold = 5

# Circuit breaker reset window (seconds). Default 60.
# circuit_reset_secs = 60

# Which cache layers stow may use; every stow process reads it. Each layer
# is on unless set to false, and a flag on the cargo-running commands turns
# it off for one run (see USAGE.md).
# - remote:          the remote cache. Off: no stow process makes a network
#                    request, nothing about the build's graph is reported,
#                    and entries downloaded earlier are not served.
# - local_crates_io: lookup and store of locally built crates.io units.
# - local_git:       lookup and store of locally built git units.
# Build isolation is unaffected by every layer being off.
[cache]
remote = true
local_crates_io = true
local_git = true

# Optional S3-compatible remote bucket backing stow's local cache tiers
# (`local/`, including `local/cc/`, and optionally `local-crates-io/`) as an L2
# behind local disk L1. Works independently of `[cache] remote = false` (public
# cache off, private bucket on). Credentials are never stored in this file;
# they come from the build's environment (`AWS_ACCESS_KEY_ID`,
# `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`) or the ambient AWS
# credential chain (IMDS / OIDC / `~/.aws`).
# [cache.bucket]
# bucket = "my-stow-cache"             # Required (or $STOW_BUCKET)
# endpoint = "https://<acct>.r2.cloudflarestorage.com"  # Optional ($STOW_BUCKET_ENDPOINT)
# region = "auto"                      # Default "auto" ($STOW_BUCKET_REGION)
# prefix = "stow/"                     # Default "stow/" ($STOW_BUCKET_PREFIX)
# read_only = false                    # Default false ($STOW_BUCKET_READ_ONLY)
# local_crates_io = true               # Sync `local-crates-io/` too; default true ($STOW_BUCKET_LOCAL_CRATES_IO)
# force_path_style = true              # Optional; defaults to true when `endpoint` is set ($STOW_BUCKET_FORCE_PATH_STYLE)
# connect_timeout_secs = 3             # Default 3
# read_timeout_secs = 10               # Default 10
# operation_timeout_secs = 30          # Default 30

# Build-time sandbox isolation enforced via heel for `stow check|build|test|run|clippy|doc|bench|nextest`.
# See USAGE.md ("Build isolation") for full semantics and platform requirements.
# [isolation]
# level = "protect"                    # "protect" (default on macOS/Linux), "strict" (default on Windows), "offline", or "off"
# audit_files = 30                     # Daily network-audit / denied-access log files retained. Default 30.
# audit_file_read_denials = false      # Linux only: also log regular-file read denials through seccomp (Landlock enforces them in-kernel either way). Default false.
#
# Per-crate allowlist grants applied at `strict` and `offline` when the crate
# appears in the build's `Cargo.lock`. Paths must be absolute.
# [[isolation.grant]]
# crate = "openssl-sys"
# read = ["/opt/homebrew/opt/openssl"]
# write = []
# exec = []
# env = ["OPENSSL_DIR"]

# Test-binary sandbox enforced via heel for `cargo test`, `cargo nextest`,
# `stow test`, and `stow nextest` (wired by `stow setup` as
# `target.<host_triple>.runner = <shims_dir>/stow-test-runner`).
# Off by default; overridden for one invocation by `$STOW_TEST_SANDBOX`.
# [test_sandbox]
# mode = "off"                         # "off" (default), "protect" (opt-in on macOS/Linux: block credential reads/env/persistence writes), or "pure" (opt-in on all platforms: host read-only; writable only inside TMPDIR, CARGO_TARGET_TMPDIR, and `write` grants)
# offline = false                      # Deny external outbound network (macOS/Linux still permit direct loopback 127.0.0.1/::1 so local mock servers work). Default false.
# write = []                           # Extra absolute paths granted read+write+exec in `pure` mode.
# read = []                            # Extra absolute paths granted read access in Windows allowlist mode.
# exec = []                            # Extra absolute paths granted read+exec access.
# env = []                             # Extra environment variables passed through into sandboxed test processes.
# audit_files = 30                     # Daily network-audit / denied-access log files retained. Default 30.
```

## Resolution order

The resolved `StowConfig` is the merge of, in order:

1. Per-key environment variables (`STOW_EDGE_URL`, etc.).
2. The TOML file at the OS config path.

When a value is missing from both, the typed defaults above apply.
`verify_mode=mock-key`'s `mock_public_key_path` has no default — stow
exits with an actionable error if it is unresolved.

## Cargo-level config

Stow does not read project-local TOML files; the wiring lives in
`$CARGO_HOME/config.toml` — cargo's user-level configuration — which
`stow setup` writes for you. Specifically,
`stow setup` writes `[build] rustc-wrapper = <stow rustc shim>`,
`[target.<host_triple>] runner = <stow test runner shim>` (unless
`--no-test-runner` is passed or a user-configured runner already exists),
and force-set `[env]` entries pointing the C toolchain at the same shims — the `cc`
crate's target-scoped keys `CC_<triple>` and `CXX_<triple>` for the host
target (so `*-windows-gnu`, `wasm32` and cross builds keep the toolchain
cc-rs resolves for them), plus `CMAKE_C_COMPILER_LAUNCHER` and
`CMAKE_CXX_COMPILER_LAUNCHER`, which have no target-scoped form and so
stay bare — the launcher wraps whichever compiler CMake picks. When the
caller had an explicit toolchain, `STOW_REAL_CC` / `STOW_REAL_CXX` record
the compilers it was configured with, and the shims exec those.

With nothing recorded, a shim resolves the platform's compiler *per
invocation* — the way the `cc` crate does — so the resolution can never
go stale. On an msvc target it calls `find_msvc_tools` for `cl.exe` and
applies that toolchain's environment to the child, keyed by the `TARGET`
env var cargo sets for build scripts (so an x64→aarch64 cross build gets
the right `cl.exe`); a machine with no MSVC toolchain fails with a clear
error. Nothing is persisted — no `PATH`/`LIB`/`INCLUDE` snapshot, no
absolute `cl.exe` in `STOW_REAL_CC`.