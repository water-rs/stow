# Stow CLI usage

The user-facing binary is `stow`. It ships three personalities in one
executable: a `cargo` driver (`stow check|build|test|run|clippy|doc|bench|nextest|predict`), a
maintenance/setup CLI (`stow setup|update|status|stats|daemon|index|gc|clean|check-artifact|fetch-artifact`),
and hidden `rustc`/`cc`/test-runner wrappers invoked by Cargo through `RUSTC_WRAPPER` and `target.<host_triple>.runner`.

## Configuration

Stow needs to know two things before any subcommand can use the public
cache: where the edge worker lives, and which signature trust mode the CLI
should run in. See [`CONFIG.md`](CONFIG.md) for the file format and
[`ENVIRONMENT.md`](ENVIRONMENT.md) for the env-var equivalents.

## `stow check` / `build` / `test`

Drop-in replacements for `cargo check|build|test`. Stow inspects your
workspace, resolves which prebuilt artifacts cover your dependencies
against the signed index slice it caches locally, prefetches those
bundles through the edge worker, and lets Cargo compile only the
remaining units. When stow cannot accelerate (e.g. zero coverage,
nightly toolchain, unreachable edge), it transparently falls back to
vanilla Cargo — the command never fails just because the cache
was unavailable.

`--no-stow-resolver` skips the lockfile takeover: by default, when a workspace
has no `Cargo.lock` or its existing `Cargo.lock` leaves dependency units
uncovered, stow attempts to synthesize a cache-optimized `Cargo.lock` locally
without downgrading any direct or transitive crate below its locked version on
the same semver breaking line, validates it with a `cargo metadata --locked`
dry run, and adopts it only when it strictly reduces uncovered units compared
to the workspace's own `Cargo.lock` (a workspace whose `Cargo.lock` is already
fully covered skips synthesis outright). Pass the flag to skip the takeover
entirely.

```sh
stow check --manifest-path /path/to/project/Cargo.toml
stow build --release --bin myapp
stow test
```

`--silent-compatible-upgrades` opt-in: when stow's index analysis
recommends a semver-compatible patch upgrade that would gain cached
artifacts (e.g., `regex 1.10.6 -> 1.12.3`), apply it silently in a
workspace mirror instead of prompting. Recommended for CI.

```sh
stow check --silent-compatible-upgrades --manifest-path Cargo.toml
```

## `stow run` / `clippy` / `doc` / `bench` / `nextest`

Drop-in replacements for the rest of the cargo build family, with the
same session, cache layers and isolation as `stow check`/`build`/`test`.

- `stow run` serves `build`'s graph; argv after `--` passes to the
  program.
- `stow clippy` serves `check`'s graph — workspace members run through
  `clippy-driver` and are never cached.
- `stow doc` serves the dependency metadata rustdoc reads; the
  documentation output itself is not cached.
- `stow bench` serves `test`'s shape under the bench profile.
- `stow nextest` serves the units `cargo test` compiles before nextest
  runs them; cargo-nextest is the user's own tool and is not installed
  by stow.

## Cache layers

The cache has three layers, and each is switched off on its own. The `[cache]`
table of the config file ([`CONFIG.md`](CONFIG.md)) sets them for every stow
process (`stow build`, the rustc wrapper plain `cargo` runs, `stow stats`); a
flag on `stow check`, `stow build`, `stow test`, `stow run`, `stow clippy`,
`stow doc`, `stow bench`, `stow nextest` and `stow predict` turns a layer
off for that run, over the file. A flag only turns a layer off.

| Layer | Config | Flag | Off means |
| --- | --- | --- | --- |
| Remote cache | `remote = false` | `--no-remote-cache` | No request to the edge or the registry, no miss journal and no inexact report, so nothing about the build's graph leaves the machine. Entries downloaded earlier are not served; those units compile locally and are stored as local entries. |
| Local crates.io cache | `local_crates_io = false` | `--no-local-crates-io-cache` | Locally built crates.io units are neither looked up nor stored. |
| Local git cache | `local_git = false` | `--no-local-git-cache` | Locally built git units are neither looked up nor stored. A crates.io unit compiled over a git dependency is then never stored either. |

```sh
stow build --no-local-git-cache        # a git dependency reads files outside its package
stow build --no-remote-cache           # nothing about this build leaves the machine
```

With every layer off nothing is read or written and the C/C++ object cache is
off too. The layers are independent of build isolation: with the cache off,
`stow build` still runs every build script and proc macro at the configured
isolation level (below). `stow stats` reports the compile time local hits saved
in every configuration. Commands that exist to talk to the remote cache
(`stow predict`, `stow index refresh`, `stow check-artifact`,
`stow fetch-artifact`) fail with a message saying the remote cache is off;
`stow setup` skips the index fetch.

### Remote bucket L2 for local tiers

Local cache tiers (`local/`, including `local/cc/`, and optionally
`local-crates-io/`) can be backed by an S3-compatible bucket (Cloudflare R2,
AWS S3, MinIO, Tigris, etc.) via `[cache.bucket]` in [`CONFIG.md`](CONFIG.md) or
`STOW_BUCKET*` variables in [`ENVIRONMENT.md`](ENVIRONMENT.md). It operates
independently of `[cache] remote = false` (public cache off, private bucket on),
never uploads `crates-io/` or `CARGO_MANIFEST_DIR`-scoped entries, hydrates L1
on miss with SHA-256 verification and `dependency_instances` SVH checks, uploads
new local builds asynchronously in the background, and drains in-flight uploads
on `stow daemon stop`.

## Build isolation

Under the default configuration (`protect` on macOS and Linux, `strict` on
Windows), every cargo-running stow command confines the entire build — `cargo`,
`rustc`, every build script, proc-macro and linker it spawns — inside a `heel`
OS-level sandbox. As long as the user keeps building through stow without
switching isolation off, `cargo` and `rustc` retain these concrete protections
at all times (independent of cache layers, even when every cache layer is off):

- **Credential theft prevention:** kernel-enforced read blocking (Landlock on
  Linux, Seatbelt on macOS, AppContainer allowlist on Windows) over SSH/GPG
  keys and agents, forge/registry tokens, cloud credentials, browser profiles,
  and macOS keychains, plus stripping credential environment variables from the
  build environment.
- **Persistence blocking:** writes to shell profiles, git config and
  `.git/hooks`, user `bin/` directories, launch agents/daemons, and
  systemd/autostart units are refused.
- **Daemon boundary isolation:** the sandbox cannot read, write, or connect to
  stow's daemon runtime directory or socket directly; wrappers reach the daemon
  only through the driver's scoped IPC relay.
- **Audited or blocked networking:** outbound traffic flows through `heel`'s
  audited proxy (logging every destination under `<local data dir>/stow/audit`),
  or is denied completely under `offline`, and every denied access is recorded.
- **Fail-closed enforcement:** no isolation level ever silently falls back to a
  weaker level or an unsandboxed build.

| Level | Files | Network | Environment |
| --- | --- | --- | --- |
| `protect` (default except on Windows) | The machine is open except credential stores, which cannot be read, and persistence locations, which cannot be written | Allowed through an audited proxy | Host variables, minus credential variables |
| `strict` (default on Windows) | An allowlist: the workspace and target directory, the toolchain and registry, stow's shims | Allowed through an audited proxy | An allowlist |
| `offline` | As `strict` | None; the only channel out is the socket the rustc wrapper uses to reach stow | An allowlist |
| `off` | No confinement | Unrestricted | Unrestricted |

```sh
stow build                       # protect (strict on Windows)
stow build --isolation strict
stow build --isolation offline
stow build --isolation off
```

The config file sets the default for every cargo-running command; the flag
overrides it:

```toml
[isolation]
level = "strict"
audit_files = 30
audit_file_read_denials = false
```

`protect` does not fetch ahead of the build: cargo runs online inside the
sandbox, with a writable cargo home. `strict` and `offline` fetch
dependencies first and run cargo offline inside.

What `protect` denies is a fixed list:

- Reads of credential stores: SSH and GPG keys and agents, forge and
  registry tokens (`gh`, `glab`, `~/.cargo/credentials*`, `.npmrc`, `.pypirc`,
  `.netrc`, `.git-credentials`, Docker, Terraform, Vault, 1Password and
  `pass` data), cloud-provider configuration (AWS, Azure, gcloud, kube, OCI,
  DigitalOcean, Heroku, Fly, Wrangler), browser profiles and cookies, and
  the macOS keychains with the Security service. The `SSH_AUTH_SOCK` and
  `GNUPGHOME` targets are denied wherever they point.
- Writes to persistence locations: shell startup files, `~/.ssh`,
  `~/.gitconfig` and `~/.config/git`, `~/.cargo/bin`, `~/.cargo/config*`,
  `~/.local/bin`, launch agent and daemon directories, systemd and autostart
  units, and `.git/hooks` in any repository except cargo's own git cache.

A refused access fails the build script, and a build script that needs a
path or variable `strict` or `offline` withholds gets it through a grant:

```toml
[[isolation.grant]]
crate = "openssl-sys"
read = ["/opt/homebrew/opt/openssl"]
write = []
exec = []
env = ["OPENSSL_DIR"]
```

A grant applies at `strict` and `offline` only when the crate is in the
build's `Cargo.lock`; paths must be absolute. `protect` is open outside the
denylists and takes no grants.

Every network destination and every denied access is recorded under
`<local data dir>/stow/audit`: `network-audit.<date>.jsonl` files from the proxy and
`denied-access.<date>.jsonl` with one JSON line per denial. `audit_files`
(default 30) is the number of daily files kept of each. Denied accesses are
recorded on macOS and Linux; Windows reports none. On Linux, Landlock enforces
all `ReadDenylist` file reads in the kernel; by default
`denied-access.<date>.jsonl` records write, network, and directory-read denials
without routing ordinary read-only file opens through seccomp. Setting
`audit_file_read_denials = true` records regular-file read denials as well
(ignored on macOS and Windows).

`protect` is enforced on macOS and Linux through heel's credential and
persistence denylists. On Linux it, like `strict` and `offline`, needs kernel
6.7 or newer, and the denylists also need `kernel.yama.ptrace_scope` of 1 or
lower; a host that fails either makes the command fail with an error naming
the isolation level and the cause, never a build with less protection. On
Windows heel refuses the denylists, so `protect` fails when the sandbox is
created; `strict`, `offline` and `off` work there, and `strict` is the
default on Windows (it reads and writes only the granted paths, so
credentials are unreachable). An explicit `protect` on Windows still fails and
is never replaced by `strict`. No level falls back to
another. A sandbox that cannot be set up fails the command.

### Test sandboxing (`cargo test`, `cargo nextest`, `stow test`, `stow nextest`)

`stow setup` wires `[target.<host_triple>] runner = "<shims_dir>/stow-test-runner"`
into `$CARGO_HOME/config.toml` (unless `--no-test-runner` is passed or a
user-configured runner already exists). Test sandboxing is **off by default**;
when opted in via `[test_sandbox] mode` or `STOW_TEST_SANDBOX`, `stow-test-runner`
confines compiled test binaries inside `heel` while passing `cargo run` and
`cargo bench` through directly:

| Mode | Default | Files | Network | Environment |
| --- | --- | --- | --- | --- |
| `off` | All platforms | Unconfined | Unrestricted | Unrestricted |
| `protect` | Opt-in (macOS / Linux) | Credential stores unreadable; persistence locations unwritable; ordinary writes open (~0 false positives) | Audited proxy + direct loopback (`127.0.0.1` / `::1`) | Host variables minus credential variables |
| `pure` | Opt-in (all platforms) | Host filesystem read-only (with credentials denied on Unix; allowlist on Windows); writable **only** inside sandbox `TMPDIR`, `CARGO_TARGET_TMPDIR`, and explicit `[test_sandbox] write` grants | Audited proxy + direct loopback (or loopback-only on macOS/Linux when `offline = true`) | Host variables minus credential variables |

Unlike build scripts and proc macros — which remain strictly confined without
direct loopback outbound — sandboxed tests may connect directly to local mock
servers on `127.0.0.1` / `::1`.

Configure test sandboxing globally in `config.toml` or override it per run with
`STOW_TEST_SANDBOX=protect|pure|off`:

```toml
[test_sandbox]
mode = "pure"          # opt in on macOS/Linux to block tests from polluting ~/.cargo/config.toml or workspace sources
offline = false        # true blocks external internet (macOS/Linux keep direct loopback open)
write = []             # extra absolute writable paths in pure mode
read = []              # extra absolute readable paths in Windows allowlist mode
exec = []              # extra absolute executable paths
env = []               # extra environment variables passed through
audit_files = 30
```

`stow test` and `stow nextest` apply the same policy inside their outer build
sandbox (exporting `STOW_IN_SANDBOX=1` so the inner `stow-test-runner` passes
through cleanly instead of nesting OS sandboxes).

### What isolation does not guarantee

Isolation is best effort, not an absolute guarantee. Where confinement and
a working build conflict, stow keeps the build working: `protect` is a
denylist over an otherwise open machine, and code a build runs can still
read and write everything the lists do not name. Under the default
configuration, however, `cargo`, `rustc`, build scripts, proc macros and
linkers still receive the full `heel` hardening described above (credential
read blocking, persistence write blocking, credential env stripping, daemon
socket isolation, and audited networking) for as long as stow and its
isolation remain enabled.

One boundary caveat is shared with Cargo itself: every crate in one Cargo
invocation shares a single target directory, so a malicious build script or
proc macro can tamper with another crate's compiled output inside that same
build — something that happens identically with plain `cargo build` without
stow. Because stow's local cache is shared across projects on the machine and
stores locally compiled outputs from that target directory, a tampered output
from one build can enter the shared local cache and be reused by a later build
of another project matching the same identity (at any isolation level, `off`
included). The public cache is not affected: it holds only artifacts built and
signed by stow's CI. `stow clean` removes every locally stored artifact. This
may be closed in a later release.

## `stow predict`

Read-only cache-coverage analysis. It posts nothing and enqueues nothing:
the dependency graph never leaves the machine, and the command is safe to
run in a loop or a script.

Prints two numbers:

- **index has rows for X / Y transitive dependencies** — an upper bound
  reflecting what the signed index slice covers. Whether each row is
  *usable* at runtime depends on the user's exact
  `dependency_c_metadata_json` resolution matching the cached entry's.
- **direct deps with cached artifacts M / N** — the direct registry
  dependencies whose resolved version has a cached artifact in the index.
  Coverage short of 100% is served per unit — every covered unit is
  injected and the rest compile — so this line reports the direct-dep
  slice of what the cache can serve.

```sh
stow predict --manifest-path /path/to/project/Cargo.toml
```

The output also includes recommended compatible upgrades — direct deps
where a newer semver-compatible patch would push the dep into the cached
set.

`predict` runs the same local index analysis and `stow-resolver` lockfile
synthesis as `stow check` (inside a temporary read-only workspace mirror, so
nothing on disk is modified; pass `--no-stow-resolver` to evaluate the
workspace's unmodified `Cargo.lock` instead). A prediction
that cannot be computed — stow not configured, the registry unreachable,
the lockfile unwalkable because the crates.io index or a git dependency
is not in the local cargo cache yet — exits non-zero with the reason.
Passing `--target <triple>` analyzes a target the host cannot compile
for.

The graph the analysis reads is cargo's own: stow re-runs the wrapped
subcommand with `--unit-graph -Z unstable-options` and projects the
units it reports. `-Z` is unlocked on that one child process with
cargo's channel override (`__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS=nightly`),
which cargo honors but rustc never reads — cfg evaluation stays exactly
what the user's stable toolchain sees. A user-set `RUSTC_BOOTSTRAP`
passes through untouched; an `[unstable]` table or `CARGO_UNSTABLE_*`
variable in the user's config is an error on a stable toolchain, since
the query would honor it while the real build ignores it.

## `stow setup`

Writes (or augments) `$CARGO_HOME/config.toml` — cargo's user-level
configuration, `~/.cargo/config.toml` by default — so every Cargo
invocation on the machine transparently routes through stow's `rustc`
and `cc` wrappers and sandboxes `cargo test` / `cargo nextest` binaries
through `stow-test-runner` (pass `--no-test-runner` to skip wiring
`target.<host_triple>.runner`; an existing user runner is always
preserved). Run it once per machine; it's idempotent and
preserves unrelated keys.

Before writing any files in normal mode, `stow setup` computes and prints a
plan listing every exact path and setting it will create or update
(`$CARGO_HOME/config.toml` keys, shim directory, Linux `mold` linker if
needed, daemon login service, and detected agent skill targets). On an interactive terminal (TTY stdin and stdout, without
`CI` set), it asks for confirmation before modifying anything and aborts
cleanly with zero writes if declined. Pass `-y` / `--yes` to apply without
prompting; non-TTY invocations, `CI`, and `--github-env` always skip
prompting. ANSI styling is enabled on TTY stdout unless `NO_COLOR` is set
(or forced with `CLICOLOR_FORCE`).

The wrapper shims live inside the cargo home itself —
`$CARGO_HOME/stow/shims/<key>/`, where `<key>` is derived from the
stow binary's path — so the paths written into `config.toml` survive
reboots, two stow installs never point the same shim at different
binaries, and an isolated `CARGO_HOME` isolates its shims too.

The `[env]` compiler entries are scoped the way the `cc` crate reads
its toolchain variables: the shims are written under
`CC_<host triple>` / `CXX_<host triple>` rather than bare `CC`/`CXX`,
so other targets (`*-windows-gnu`, `wasm32`, cross builds) keep the
compiler cc-rs resolves for them. `STOW_REAL_CC`/`STOW_REAL_CXX` are
written only when a toolchain was already configured; otherwise each
shim resolves the platform's compiler per invocation — the way the
`cc` crate does — so the wiring never goes stale. On an msvc target
that means `find_msvc_tools` for `cl.exe` with the toolchain
environment applied to the child; nothing is persisted — no
`PATH`/`LIB`/`INCLUDE` snapshot, no absolute `cl.exe`.

On Linux, `stow setup` also makes mold available: unless the
configuration already selects a reachable mold, it downloads the pinned,
checksummed mold release into stow's per-user tools directory and
writes the linker wiring into `config.toml` — a `cfg(target_os = "linux")` table
whose rustflags carry `-fuse-ld=mold`, plus an `[env]` `COMPILER_PATH`
entry pointing at the managed install so the compiler driver finds
`ld.mold`. The install path travels in the environment, not in a
rustflag, because every link option reaches the compile key and the
cache keys linked units on `-fuse-ld=mold` alone. An existing
`build.rustflags` is carried into the written table — cargo uses it
only when no matching `target.*` table carries flags, so it would
silently stop applying otherwise.

On Linux the setup also **records the link resolution** into the local
state database: the `rustc --print cfg` evaluation and the driver mold
probe a first build would pay are settled once, so a project with no
cargo configuration of its own builds warm from its first `stow build`.
The record is keyed on the toolchain (`rustc -vV`), the target, the
existing cargo config documents, the environment inputs the resolution
reads (`PATH` included), and the witnessed driver and `ld.mold` files —
changing any of them re-resolves instead of serving a stale answer, and
rows under keys that stopped being asked are pruned after 30 days. To
reset it, rerun `stow setup`, or
remove the state database with the rest of the local cache (`stow
clean`).

Setup ends by **fetching the index slice** for the host target and the
rustc of the toolchain it ran under, through the same signed-slice fetch
`stow build` uses, and leaves it verified in the local cache. The wrapper
that plain `cargo` runs reads slices from the cache only — it never
touches the network — so without this fetch a fresh install's first
plain `cargo build` would serve no public-cache unit. A failed fetch
fails setup with the registry's error; nothing falls back. A registry
that has no slice for the toolchain yet is not a failure: the slice is
then empty. The fetched slice is a snapshot: the wrapper never refreshes it, so
`stow index refresh` (or a `stow check`/`build`/`test`, which refresh it
themselves) brings in newer public units.

`stow check`/`build`/`test` work without setup: on Linux, when the cargo
configuration does not already select a reachable mold, they provision
the managed install and pass the same selection to cargo as `--config`
overrides for that one invocation — identical compile keys to the setup
path, nothing written to disk. A Linux build that cannot link with mold
still refuses to run.

`stow setup --github-env` skips the file and instead prints the same
wiring as `KEY=VALUE` lines (plus the resolved `STOW_EDGE_URL` /
`STOW_VERIFY_MODE`), for CI systems that configure the job environment —
the composite action below appends it to `$GITHUB_ENV`. The linker
selection cannot be expressed this way (env rustflags would replace the
project's configured rustflags wholesale), so a job on Linux also runs
`stow setup --no-build-dir --no-install-skill`, which writes the mold
selection into the runner's `$CARGO_HOME/config.toml` while leaving
Cargo's standard `target/` build directory untouched (so compiled
integration test binaries remain under `target/<profile>/deps/`).

On an interactive terminal, when `~/.claude` or `~/.agents` exists in your
home directory and does not yet have the current `stow` skill, `stow setup`
asks whether to install the bundled `SKILL.md` into the detected agent skill
directory (pass `--install-skill` or `--no-install-skill` to decide without
prompting). On machines where `stow setup` placed `build.build-dir` under
`~/.stow/build-dir/{workspace-path-hash}`, final `[[bin]]`/`cdylib`/`staticlib`
outputs are still copied to `target/<profile>/`, while intermediate `deps/`
artifacts (including integration test binaries) live under the per-workspace
build directory — read their paths via `cargo test --no-run --message-format=json`
or set `CARGO_BUILD_BUILD_DIR=target` when a script requires `target/debug/deps/`.

### Sandboxes

Every compile of a plain `cargo build` through the wrappers is answered
by the per-user daemon, which opens a session of that cargo and ends it
when the cargo exits: the wrapper asks, runs the compiler when told to,
reports and exits, and the lookup, the store and the bookkeeping happen in
the daemon after the wrapper has gone. The process running cargo must
therefore be able to connect to `<run dir>/daemon.sock` (the named pipe on
Windows), or to start the daemon, which needs write access to the run
directory.

On Windows `stow setup` registers a per-user Task Scheduler task named
`stow-daemon-<hash of the run directory>` that runs `stow daemon` when you
log on, with no stored password and no elevation. In an interactive Windows
logon session, the wrapper starts the daemon by asking the Task Scheduler to
run that task: cargo runs inside a job object that ends every process in it
when cargo ends, so a daemon the wrapper started itself would end with the
first cargo that is killed. Run `stow setup` once per user (and once for each
`STOW_DAEMON_DIR` you use). In an interactive session, a build that finds no
daemon running and no task registered fails with an error naming the stow
daemon and `stow setup`. The daemon the task starts reads
`STOW_DAEMON_ANSWER_SECS`, `STOW_DAEMON_DRAIN_SECS` and
`STOW_DAEMON_LOG_BYTES` from your user environment, not from the build's.
When the current user has no interactive logon session (for example under
`Start-Process -Credential`, OpenSSH without a desktop login, WinRM, or a CI
service account), an `InteractiveToken` scheduled task cannot launch, so stow
starts the daemon directly as a detached process (attempting
`CREATE_BREAKAWAY_FROM_JOB` and falling back to the caller's job object on
`ERROR_ACCESS_DENIED`).

A build whose sandbox allows neither fails. There is no fallback: a
wrapper never decides anything on its own, so a build that cannot reach the
daemon cannot build through stow's wrappers at all. Cargo's first probe of
the compiler fails, and the error names the endpoint, the run directory and
the daemon's pid and log. The run directory is `STOW_DAEMON_DIR` when it is
set, and the per-user cache directory's `stow/run` otherwise.

The daemon takes what it knows about a plain build from the processes that
connect, so who may connect decides whose cache and target directories it
works in: the endpoint is owner-only (a `0600` socket in a `0700`
directory on Unix, a pipe only the user's SID may open on Windows), and a
sandbox that lets a process reach it gives that process the daemon's
authority over the user's cache and the target directories of its builds.
The output directories a session accepts are derived from the first unit
of the build; they are not a security boundary.

The daemon outlives the stow that started it, so a newer stow replaces it.
The daemon retires when a client that opens a session is a newer stow (by
its version, and a version that is not a semantic version is refused), and
when stow was installed over the executable the daemon runs. The client
that found it waits for the successor and makes the same request again, so
the build that triggered the replacement is not failed; a client that
cannot get a successor within the drain bound, a start and an answer fails
naming the daemon. A retiring daemon keeps serving the builds it holds
(its wrappers and its probes) for up to `STOW_DAEMON_DRAIN_SECS`, answers
anything that would open a session with a request to retry, and then
replaces itself with the successor. On Unix the replacement keeps the
process id, the lock and the listening socket, so connections made during
it wait in the socket's backlog for the successor. A driver's build still
open when the bound ends fails, and the message names the restart.

A daemon from a stow that predates retirement (protocol 3 and older) cannot
be asked to retire: it refuses the newer stow's hello. The client that finds
it ends that process (builds it holds are lost with it) and starts a daemon
of its own stow; if the daemon that starts still cannot retire, the client
fails naming it.

A daemon that restarts while a cargo is building leaves that build without
the session's in-flight state and its record of locally built crates. The
new daemon refuses that cargo's wrappers until it exits, so the build fails
saying the daemon restarted; run it again.

What the daemon logs while it decides a unit, such as a refused request,
reaches the wrapper's stderr at `warn` and above. With
`STOW_TRACE_WRAPPED_COMPILERS` set, `RUST_LOG` selects what else returns.
Everything else is in the daemon's log, `<run dir>/daemon.log`.

## `stow update`

Updates this install to the latest stow-cli release. The shell and
PowerShell installers write a cargo-dist install receipt
(`stow-cli-receipt.json`) recording the install prefix and repository;
`stow update` reads it, downloads the new release's own installer, and
runs it against the recorded prefix — then re-materializes the wrapper
shims so they keep resolving to the fresh binary. A binary that was not
installed by the installer (a `cargo install` or source build has no
receipt) refuses with the reason instead of clobbering itself.

When the update installs a release and a daemon is running, `stow update`
restarts it onto the installed stow and prints `restarted the stow daemon:
<old version> -> <new version>`; builds the daemon holds are served first,
for up to `STOW_DAEMON_DRAIN_SECS`. A daemon that is not running is not
started, and an update that finds nothing newer leaves the daemon alone.
The update fails, naming both versions, when the daemon comes back as a
stow other than the installed one.

GitHub API calls for the release lookup accept a token from
`STOW_CLI_GITHUB_TOKEN`, `GITHUB_TOKEN`, or `GH_TOKEN` — only useful
against rate limits or a private mirror.

## GitHub Actions

Two composite actions ship in this repository:

- **`water-rs/stow@main` (recommended default — public + built-in Actions Cache):**
  installs the pinned `stow-cli` release for the runner's target, restores and
  post-saves `~/.stow/local` (with `$CARGO_HOME/git/{db,checkouts}`) and
  `~/.stow/local-crates-io` as separate GitHub Actions Cache entries — never
  archiving `~/.stow/crates-io` or `~/.stow/index`, and draining `stow-daemon`
  before upload — and wires the wrapper environment for the whole job so public
  `crates.io` crates stream from the network while git, C/C++, and uncovered
  crates reuse Actions Cache across runs:

  ```yaml
  - uses: water-rs/stow@main
  - run: cargo test
  ```

- **`water-rs/stow/local@main` (local cache only — `[cache] remote = false`):**
  writes `remote = false` into the runner's stow `config.toml` before running
  `stow setup`, so no request is made to `stow.waterui.dev` or GHCR and nothing
  about the dependency graph leaves the runner, while still restoring and
  post-saving `~/.stow/local` and `~/.stow/local-crates-io` through GitHub
  Actions Cache. Use only when repository policy forbids remote cache access:

  ```yaml
  - uses: water-rs/stow/local@main
  - run: cargo test
  ```

Inputs (`edge-url` and `verify-mode` apply to `water-rs/stow@main` only; every
other input applies to both actions):

| Input | Default | Purpose |
|---|---|---|
| `version` | `latest` | `stow-cli` release to install — `latest` (the newest stable release that already carries its archives), a bare version (`1.2.3`), or the full `v1.2.3` tag. |
| `edge-url` | `https://stow.waterui.dev` | Edge worker URL, exported as `STOW_EDGE_URL` (`water-rs/stow@main` only). |
| `verify-mode` | `github-ci` | Signature verification mode, exported as `STOW_VERIFY_MODE` (`water-rs/stow@main` only). `mock-key` additionally needs `STOW_MOCK_PUBLIC_KEY_PATH` in the job environment. |
| `cache` | `true` | Enable built-in GitHub Actions Cache restore and post-job save for `local/` and `local-crates-io/`. Set `false` to skip Actions Cache completely. |
| `shared-key` | `""` | Shared cache namespace across jobs on the same OS and toolchain; defaults to `github.job`. |
| `key` | `""` | Extra salt appended to the cache key prefix. |
| `workspaces` | `.` | Newline-separated workspace directories scanned for `Cargo.lock`, `[profile.*]` tables in sibling `Cargo.toml`, and `.cargo/config(.toml)` when computing cache keys. |
| `save-if` | `true` | Upload updated cache entries on primary-key miss (`false` restores read-only). |
| `local-crates-io-max-bytes` | `536870912` (`2147483648` on `stow/local`) | Logical byte ceiling enforced on `~/.stow/local-crates-io` via `stow daemon stop --local-crates-io-max-bytes` before upload (`0` skips caching `local-crates-io` and evicts it on drain) so transient `crates.io` fallbacks never crowd out `local/`. |

The action downloads `stow-cli-<target>.tar.xz` (`.zip` on Windows) and
its `.sha256` from the `v<version>` GitHub Release, verifies
the checksum — a failed download or checksum fails the job — unpacks
`stow`, `stow-cli`, and `cargo-stow` onto `PATH`, and writes
`RUSTC_WRAPPER`, `CC_<runner triple>`, `CXX_<runner triple>`,
`CMAKE_C_COMPILER_LAUNCHER`, `CMAKE_CXX_COMPILER_LAUNCHER`,
`STOW_EDGE_URL`, and `STOW_VERIFY_MODE` into `$GITHUB_ENV`
(`STOW_REAL_CC`/`STOW_REAL_CXX` too, when the runner already had a
toolchain configured) — then also
runs `stow setup --no-build-dir --no-install-skill` — the linker selection cannot ride in the job
environment (env rustflags would replace a project's configured
rustflags wholesale), so it is written into the runner's
`$CARGO_HOME/config.toml`, including the managed mold install on Linux.

The action adds no credential to the consuming repository, and a run
where the edge is unreachable or the toolchain unsupported still builds
— the CLI falls back to plain cargo. Because dependency artifacts come
from the shared cache rather than the per-repo Actions cache,
`Swatinem/rust-cache` is no longer needed for dependency artifacts.

## `stow status`

Prints a grouped summary of the wrapper configuration `stow setup` wrote
into the global cargo config (including `build-dir`), remote cache and
non-spawning daemon state, and rolling cache performance counters (hits,
misses, hit rate, errors, CPU time saved, bytes served and downloaded). Color is enabled on TTY
stdout unless `NO_COLOR` is set (or forced with `CLICOLOR_FORCE`).

```
Cargo wiring
            config: ~/.cargo/config.toml
     rustc-wrapper: ~/.cargo/stow/shims/<key>/stow-rustc-wrapper
                cc: ~/.cargo/stow/shims/<key>/stow-cc
               cxx: ~/.cargo/stow/shims/<key>/stow-cxx
       cc-launcher: ~/.cargo/stow/shims/<key>/stow-cc-launcher
         build-dir: ~/.stow/build-dir/{workspace-path-hash}

Remote & daemon
          edge-url: https://stow.waterui.dev
      remote-cache: on
            daemon: running (stow 0.21.13, protocol 5)

Cache performance
        rust-cache: 412 hits, 87 misses (82.6% hit rate), 2 errors
          cc-cache: 11 hits, 3 misses (78.6% hit rate), 0 errors
         cpu-saved: 14.2 min
      bytes-served: 128.4 MiB
  bytes-downloaded: 42.1 MiB
```

## `stow stats`

Prints this install's own cache benefit — served hits, misses, errors,
the CPU time the served artifacts would have cost to compile, and the
bytes downloaded — from `stats.json` and the per-crate counters in the
local state DB. `--json` prints the same counters as JSON.

Nothing leaves the machine: the command reads local counters only. See
[`PRIVACY.md`](../PRIVACY.md) for what the edge records about requests.

## `stow gc`

Reclaims unlocked per-workspace build directories under `$STOW_CACHE_DIR/build-dir/`
without touching any cached artifact tier (`crates-io/`, `local-crates-io/`,
`local/`), verified index slices (`index/`), or local stats (`stats.json`):

```sh
stow gc
stow gc --worktree /path/to/removed-or-idle-worktree
stow gc --max-bytes 0
```

Without `--worktree`, `stow gc` removes every unlocked build directory whose
recorded workspace manifests no longer exist or that exceeded `build_dir_idle_secs`,
then evicts remaining unlocked idle build directories oldest-first (LRU) until
private reclaimable bytes are within `--max-bytes` (`build_dir_max_bytes`) and
filesystem free space meets `--min-free-bytes` (`build_dir_min_free_bytes`).
With one or more `--worktree <PATH>` flags, `stow gc` removes only the unlocked
build directories attributed to those workspaces or git worktrees (resolving
both `build_directories` records and, when `Cargo.toml` is still on disk,
Cargo's offline `build_directory`). Any build directory whose `.cargo-build-lock`
is currently held by a running `cargo` build is skipped.

## `stow clean`

Removes the three self-contained artifact cache directories (`crates-io/`,
`local-crates-io/`, and `local/`, including C/C++ objects under `local/cc/`)
and managed workspace build directories under `$STOW_CACHE_DIR` (`~/.stow` by
default; see [`ENVIRONMENT.md`](ENVIRONMENT.md)) while keeping verified index
slices (`~/.stow/index/`), local usage stats, and wrapper shims intact — so the
next plain `cargo build` still hits the public cache without needing a manual
`stow index refresh`. Eviction across the three tiers follows
`crates-io` > `local-crates-io` > `local`. If `state-v3.sqlite3` fails to open
under the current schema, `stow clean` removes and resets it automatically.

Pass `--all` (`stow clean --all`) to delete the entire `$STOW_CACHE_DIR`,
including cached index slices and local stats.

Routine disk reclamation never needs it: the artifact tiers evict least
recently used entries at their size cap, and the daemon sweeps `build-dir/`
hourly, removing the build directory of a workspace whose manifest is gone and
any directory not built for 30 days. `stow clean` empties the caches every
worktree shares, so the next builds compile cold.

## `stow daemon status` / `stow daemon stop`

`stow daemon status` prints the running daemon's stow version and protocol,
starting the daemon first if none is running. `stow daemon stop` drains the
running daemon (if any) within `STOW_DAEMON_DRAIN_SECS`, optionally caps
`local-crates-io/` with `--local-crates-io-max-bytes <BYTES>`, checkpoints and
truncates every SQLite WAL under `$STOW_CACHE_DIR`, and exits with no daemon
holding files open.

## `stow index refresh` / `stow index status`

Every coverage decision the CLI makes is read from a signed index slice —
one `index.<target>.<rustc>` OCI artifact per (target, rustc) pair — that
`stow check`/`build`/`test` fetch, verify and cache under
`~/.stow/index/<target>/<rustc>/` on demand. `stow index refresh` does the
fetch explicitly for the rustc it probes (or for `--target` /
`--rustc-version` when given) and prints the resolved tag, row count, and
manifest digest. `stow check`/`build`/`test` serve a cached pointer
as-is within `STOW_INDEX_REFRESH_SECS` (default 600,
`index_refresh_secs` in the config file); `stow index refresh` ignores
the interval. Either way one manifest request revalidates the digest
and the slice re-downloads only on change. With no cached slice and the
registry unreachable, refresh fails hard — the same condition the
wrapper degrades to plain cargo over.

`stow index status` lists every verified slice in the local cache — one
`index:`/`target:`/`rustc-version:`/`rows:`/`fetched-at:`/
`manifest-digest:` block each — or prints `no cached index slices`.

## `stow check-artifact <target> <rustc_version> <c_metadata>`

Looks up `<c_metadata>` in the locally verified signed index slice for
`(<target>, <rustc_version>)` (fetching or revalidating the slice when needed).
Useful for debugging "is this exact key in the public cache" questions without
downloading the bundle.

## `stow fetch-artifact <target> <rustc_version> <c_metadata> <output_path> <crate_name>`

GETs the OCI bundle for an exact key and writes it to disk. Supports
introspection workflows; the regular wrapper path doesn't need this.

## Hidden subcommands

`stow rustc <real-rustc> <args>` and `stow cc <real-compiler> <args>`
are how Cargo invokes the wrapper. End users should never call these
directly. `stow __purge-cache-dir <paths>` and `stow __drain-misses <target_dir>`
are internal helpers invoked by stow for cache eviction and miss draining;
never call them manually.

## `cargo-stow`

A `cargo` plugin entry point. Installing this binary alongside `stow`
lets you run `cargo stow check` instead of `stow check`. Behavior is
identical.

## Administration

Operator commands and local administrator code signing are documented in
[ADMIN.md](ADMIN.md).
