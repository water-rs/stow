# Troubleshooting

Things stow says when something is wrong, and what they mean.

## The CLI talks to the wrong edge

Stow defaults to the production edge, `https://stow.waterui.dev`. To point
it at a mock or staging edge set `STOW_EDGE_URL` or `edge_url` in the
config file. Stow reads the file from
[`dirs::config_dir`](https://docs.rs/dirs/latest/dirs/fn.config_dir.html):

- macOS: `~/Library/Application Support/stow/config.toml`
- Linux: `~/.config/stow/config.toml` or `$XDG_CONFIG_HOME/stow/config.toml`
- Windows: `%APPDATA%\stow\config.toml`

`~/.config` on macOS is **not** what stow reads. See [`CONFIG.md`](CONFIG.md).

## `warning: stow public cache is disabled for rustc <ver> because only the most recent two stable toolchains are supported`

You are running a `-nightly`, `-beta`, or `-dev` toolchain. The public
cache is keyed on rustc version, and stow refuses to attempt cache hits
for non-stable toolchains because they invalidate the cache key. Run
your benchmark on `rustup run stable stow check ...`.

## `warning: stow public cache is disabled for this build because [profile.dev] sets ...`

Every profile knob rustc sees (`opt-level`, `debug`, `debug-assertions`,
`overflow-checks`, `panic`, `strip`) is part of the compile identity, so a
workspace that tunes `[profile.dev]` or `[profile.dev.package."*"]` is
served whenever the pool holds artifacts built under that profile — which
is what project-source seeding produces for a project. Three dev-profile
settings disqualify the public cache because no public identity expresses
them: `lto` (anything other than `false` or `"off"`), `codegen-units` (any
value), and `split-debuginfo` (anything other than Cargo's default for the
target). When any of those is set, stow disables the **public** cache for
that build while the **local** cache continues to serve its own entries.
Named-package overrides (`[profile.dev.package.some-crate]`) never
disqualify the workspace. Remove or reset those keys in `[profile.dev]` to
opt back in to the public cache.

## `stow check` is slower than `cargo check`

On a populated cache, the inject path beats compilation; the worst
realistic warm path is roughly equal to vanilla warm. If you see a
slowdown:

1. Check `stow status` — look at `rust-cache: N hits, M misses (X.X% hit
   rate), E errors`. If hits is 0 and misses is high, the wrapper is finding no
   rows in the cached index slice. Causes:
   - The index has rows for your deps but your lockfile resolves to a
     different `dependency_c_metadata_json` than the cached build. The
     user-level fixes are `stow predict`'s recommended compatible
     upgrades, which move direct deps onto covered versions (`stow check
     --silent-compatible-upgrades` applies them), and the request form
     on https://stow.waterui.dev, which asks for a crate's closure to be
     prebuilt. (Operators seed the binary-derived pool with
     `stow-admin preheat top-binaries`; see
     [`prebuild-pool-algorithm.md`](prebuild-pool-algorithm.md).)
   - The index has zero rows for your deps. Run `stow predict` to
     confirm; if the "index has rows for" line is 0 for a crate you
     need, request it through the form on https://stow.waterui.dev.
   - The slice was never fetched: `stow index status` shows whether a
     verified slice for your `(target, rustc)` is cached and
     `stow index refresh` pulls it. When the registry is unreachable
     the wrapper degrades to plain cargo — check `STOW_REGISTRY_BASE_URL`.
2. If errors > 0, the edge byte-path fetch failed (an HTTP error, a body
   that does not hash to the index's `bundle_digest`, or signature
   verification). Re-run with `RUST_LOG=stow_cli=debug` and look at the
   `bundle_digest` the warn line names.

## A plain `cargo build` fails naming the stow daemon

Every compile of a build through stow's wrapper is answered by the per-user
daemon, so a build that cannot reach it fails at cargo's first probe of the
compiler, with the endpoint, the run directory and the daemon's pid and log
in the message. A sandbox must let the process running cargo connect to
`<run dir>/daemon.sock` (the named pipe on Windows) or start the daemon; see
[Sandboxes](USAGE.md#sandboxes). On Windows in interactive logon sessions the
daemon is started through the scheduled task `stow setup` registers (in
non-interactive sessions without an interactive desktop logon, stow spawns
the daemon directly): `the stow daemon is not running and its scheduled task
stow-daemon-... is not registered` means setup has not run for this user (or
for this `STOW_DAEMON_DIR`), so run `stow setup`.
`schtasks /Query /TN stow-daemon-...` shows whether the task exists. A
client that finds no daemon within `STOW_DAEMON_START_SECS` fails naming the
daemon's log and leaves the task's run alone, since the run may be another
client's; a run that hangs without serving is ended with `schtasks /End /TN
stow-daemon-...`.
`the stow daemon restarted during this
cargo build` means the daemon was replaced while the build ran, which loses
the build's in-flight state: run the build again. A driver's build (`stow
build`, `check`, `test`) that was still open when a retiring daemon's drain
bound ended fails with `the stow daemon is restarting onto <executable>`;
`STOW_DAEMON_DRAIN_SECS` sets that bound.

## A unit misses when the index covers it

`stow status` can show the index has rows for the build's dependencies
without saying which unit failed to match them. Set `STOW_IDENTITY_TRACE`
to a directory and re-run: every `stow rustc` wrapper process writes one
`<crate>-<c_metadata>-<pid>.json` per invocation — in a subdirectory
named by the build's session id when the build runs as a session of the
daemon — carrying the
parsed inputs — target, rustc, emit, crate types, profile, features, and
the resolved dependency `c_metadata` chain — plus the computed compile
key and `c_metadata`. The diff between a missing unit's record and the
index row it should have hit is the answer.

## `path X is outside workspace root Y` on macOS

Resolved as of 2026-05-08 by canonicalizing both sides of the
`strip_prefix` check. If you still hit this, your `--manifest-path` and
the resolved workspace root point at different physical files (e.g.,
one through a bind mount). Use the canonical path on the command line:
`/private/tmp/...` instead of `/tmp/...`.

## Mock setup: `Failed to parse the key: Unsupported key type`

`stow-mock-registry populate` requires the cosign mock private key in
PKCS#8 PEM. macOS's default `openssl ec` writes SEC1; convert with:

```sh
openssl pkcs8 -topk8 -nocrypt -in private.pem -out private.pkcs8.pem
mv private.pkcs8.pem private.pem
```

## Mock setup: `Address already in use (127.0.0.1:8787)`

`skyzen dev` defaults Wrangler to port 8787. If another local service is
already listening on that port, invoke wrangler manually with `--port 8788`
and point your CLI's `STOW_EDGE_URL` at the alternate port. See
[`MOCK.md`](MOCK.md).

## `wasm-bindgen` schema mismatch when running `skyzen dev`

`skyzen-cli` and the `wasm-bindgen` crate must report the **same**
0.2.x patch version. The two are versioned in lockstep upstream; pin
your `skyzen-cli` install to the version matching whatever
`wasm-bindgen` is locked to in stow's `Cargo.lock`:

```sh
cargo update -p wasm-bindgen
grep -A1 '"wasm-bindgen"' Cargo.lock | head -2
# Then in skyzen/cli/Cargo.toml:
# wasm-bindgen-cli-support = "=<that exact patch>"
cargo install --path /path/to/skyzen/cli --force
```

## `404 Not Found {"error":"Route not found."}` from the edge

You're hitting an endpoint the edge doesn't expose. Common cases:

- The wasm bundle on disk predates a recent route addition. Re-run
  `skyzen dev` to repackage the bundle.
- You typed the path wrong. The full route table is in
  [`ARCHITECTURE.md`](ARCHITECTURE.md#wire-protocol-surface-http).

## `"failed: 1"` lingering in `/api/v1/scheduler/status`

The scheduler queue persists across wrangler restarts when
`--persist-to` is set. A previous task that failed before completion is
still recorded. To start fresh: stop wrangler, `rm -rf
/tmp/stow-bench/edge-state`, restart.

## `the state database … was created by a stow whose schema does not match this build`

The local state database's schema is versioned by a blake3 identity of
`cli/src/state-db-schema.sql` stamped into `PRAGMA user_version` — a
build that does not recognize the file on disk refuses to open it rather
than read a shape it was not written against. Run `stow clean` (it
removes a mismatched state database while keeping cached index slices) or
`stow clean --all` and retry; the
stats, cache entries and link resolutions it held are rebuilt by the
next builds.
