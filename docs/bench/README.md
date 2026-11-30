# Benchmark harness for `docs/acceleration-audit.md`

Reproduces the measurements end to end without Cloudflare. There is no
edge stand-in: the CLI resolves artifacts from the signed local index and
the bench serves bundle bytes from the mock registry, so `stow-mock-registry` is
the only service the lane needs.

```
cargo build --release -p stow-cli --features mock-verify -p stow-build --features mock-verify -p stow-mock-registry -p stow-admin
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out keys/mock.key
openssl pkey -in keys/mock.key -pubout -out keys/mock.pub
```

`docs/bench/projects.txt` (`name|version|git url|tag`) lists the 13 audited
projects. Each project's full dependency graph is resolved into topological
waves (`stow-admin --json submit --preserve-lockfile`), compiled wave by wave
with `stow-build build`, materialized into a local `stow-mock-registry`
(`populate`), and folded into a signed `index.<target>.<rustc>` slice
(`index-from-records`). `stow-mock-registry serve` then answers the CLI's OCI
index and bundle pulls over loopback HTTP with no edge running.

When measuring warm runs on a clean build directory, remove **both** `target/`
and `$STOW_CACHE_DIR/build-dir/` (since `stow setup` places managed build
intermediates under `$STOW_CACHE_DIR/build-dir/`). Measure `cargo build`,
deps-prebuilt `floor`, cold remote pull (fresh `$STOW_CACHE_DIR` + `stow index
refresh`), and warm artifact cache across multiple rounds with
`CARGO_INCREMENTAL=0`, `STOW_NO_ANALYTICS=1`, and default build isolation
(`protect` on Linux/macOS).

Gotcha when comparing by hand: `stow build` has the wrapper append a
`--remap-path-prefix` to every rustc unit's argv — the build's session
adds it, not `RUSTFLAGS`, where cargo's precedence rules would discard a user's `.cargo/config.toml` rustflags — so a plain
`cargo build` in the same `target/` recompiles everything.
Keep plain `cargo` and `stow` target directories separate.
