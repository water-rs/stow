//! `stow build` must degrade to plain `cargo build`, never break it.
//!
//! Everything stow does before cargo launches — the resolver, the graph
//! analysis, the prefetch — is an optimization layer over a build that would
//! have succeeded without it. A degraded or hostile edge is therefore allowed
//! to cost cache hits and nothing else. Propagating one HTTP 500 out of the
//! prefetch used to fail the build outright, which is not "slower than cargo",
//! it is broken.

use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

#[cfg(unix)]
use stow_cli::wrapper_protocol::{Answer, CompileCommand, Plan, Request};

mod support;

use support::{denied_registry, hermetic_stow_env};

/// An edge that answers the miss-admissions mint with an empty list and
/// then fails every other call with a 500.
///
/// This is the shape that actually broke a build: the mint call succeeds,
/// so stow proceeds as if the edge were up, and only then does the edge
/// start failing.
fn spawn_failing_edge(answer_admissions: bool) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a local edge");
    let url = format!("http://{}", listener.local_addr().expect("local addr"));
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            serve_one(stream, answer_admissions);
        }
    });
    (url, handle)
}

fn serve_one(mut stream: std::net::TcpStream, answer_admissions: bool) {
    let mut reader =
        std::io::BufReader::new(stream.try_clone().expect("clone the accepted stream"));
    let mut request_line = String::new();
    if std::io::BufRead::read_line(&mut reader, &mut request_line).is_err() {
        return;
    }
    let _body = read_request_body(&mut reader);

    let response_body = if answer_admissions && request_line.contains("/api/v1/admissions") {
        Some(EMPTY_ADMISSIONS.to_owned())
    } else {
        None
    };

    let response = response_body.map_or_else(
        || {
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned()
        },
        |body| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        },
    );
    let _ = stream.write_all(response.as_bytes());
}

fn read_request_body(reader: &mut impl std::io::BufRead) -> Vec<u8> {
    let mut content_length = 0usize;
    let mut chunked = false;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
            break;
        }
        let lowered = header.to_ascii_lowercase();
        if let Some(value) = lowered.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
        if lowered.starts_with("transfer-encoding:") && lowered.contains("chunked") {
            chunked = true;
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line).is_err() {
                break;
            }
            let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            if size == 0 {
                break;
            }
            let mut chunk = vec![0u8; size];
            if std::io::Read::read_exact(reader, &mut chunk).is_err() {
                break;
            }
            body.extend_from_slice(&chunk);
            let mut terminator = [0u8; 2];
            let _ = std::io::Read::read_exact(reader, &mut terminator);
        }
    } else if content_length > 0 {
        body.resize(content_length, 0);
        let _ = std::io::Read::read_exact(reader, &mut body);
    }
    body
}

/// The `POST /api/v1/admissions` answer that mints nothing — the call
/// succeeds and redeems no tickets, so the only edge traffic left is
/// what every other call's 500 breaks.
const EMPTY_ADMISSIONS: &str = "[]";

fn write_crate(dir: &Path, cargo_home: &Path) {
    write_probe_crate(dir, cargo_home, "cfg-if = \"1\"\n");
}

/// Four leaf dependencies — four cacheable units, no dependency-identity
/// chains, so every build-1 store and every build-2 serve keys exactly.
fn write_leaf_dep_crate(dir: &Path, cargo_home: &Path) {
    write_probe_crate(
        dir,
        cargo_home,
        "cfg-if = \"1\"\nitoa = \"1\"\nryu = \"1\"\nunicode-ident = \"1\"\n",
    );
}

fn write_probe_crate(dir: &Path, cargo_home: &Path, dependencies: &str) {
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\n{dependencies}"
        ),
    )
    .expect("write manifest");
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::write(dir.join("src").join("main.rs"), "fn main() {}\n").expect("write main.rs");
    // Resolve now, so the build under test is not also a network test.
    // The fetch must share the isolated CARGO_HOME the builds use.
    let mut fetch = support::cargo_command(&dir.join("stow-home"));
    fetch
        .arg("fetch")
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home);
    let fetched = fetch.output().expect("run cargo fetch");
    assert!(
        fetched.status.success(),
        "cargo fetch failed:\n{}",
        String::from_utf8_lossy(&fetched.stderr)
    );
}

/// stow#608: a `STOW_CACHE_DIR` that cannot be used — here one below a
/// regular file, which fails for root too — costs cache hits, never the
/// build: every cache-state failure is a logged miss, and the build
/// still produces its binary.
#[test]
fn an_unusable_cache_dir_costs_cache_hits_not_the_build() {
    let dir = support::tempdir().expect("temp dir");
    let cargo_home = support::tempdir().expect("cargo home");
    write_crate(dir.path(), cargo_home.path());
    let setup_cache = support::tempdir().expect("setup cache");
    let edge_url = unreachable_edge_url();
    stow_setup_in(dir.path(), setup_cache.path(), cargo_home.path());

    let blocker = tempfile::NamedTempFile::new().expect("blocker file");
    let cache_dir = blocker.path().join("cache");
    let target = support::tempdir().expect("target");
    let output = stow_build_command(
        dir.path(),
        &edge_url,
        &cache_dir,
        cargo_home.path(),
        target.path(),
    );
    assert!(
        output.status.success(),
        "stow build failed with an unusable cache dir:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        probe_binary(target.path()).exists(),
        "the build still produced its binary"
    );
}

/// The probe crate's binary under `target_dir`, with the platform suffix.
fn probe_binary(target_dir: &Path) -> std::path::PathBuf {
    target_dir
        .join("debug")
        .join(format!("probe{}", std::env::consts::EXE_SUFFIX))
}

/// `stow-cli setup` in the isolated `CARGO_HOME` — the one-time mold
/// selection, kept out of every timed build.
fn stow_setup_in(dir: &Path, cache_dir: &Path, cargo_home: &Path) {
    // stow#294: a Linux `stow build` refuses to run without a mold
    // selection — `stow setup` installs mold and writes it. Idempotent.
    // Setup writes the global cargo config; the isolated CARGO_HOME keeps
    // the developer's real one untouched, and every call carries its own
    // STOW_CACHE_DIR so no test writes the developer's state DB — the
    // link-resolution row `stow setup` records lands where the caller
    // points (stow#608).
    let mut setup = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    setup
        .arg("setup")
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home);
    // Setup fetches the host index slice since stow#1032; the timed
    // build's unreachable edge stays, but setup's registry must answer —
    // `denied_registry` reports the package missing.
    hermetic_stow_env(
        &mut setup,
        &denied_registry(),
        cache_dir,
        &dir.join("stow-home"),
    );
    let setup = setup.output().expect("run stow-cli setup");
    assert!(
        setup.status.success(),
        "stow setup failed:\n{}",
        String::from_utf8_lossy(&setup.stderr)
    );
}

fn stow_build_in(
    dir: &Path,
    edge_url: &str,
    cache_dir: &Path,
    cargo_home: &Path,
) -> std::process::Output {
    stow_setup_in(dir, cache_dir, cargo_home);
    stow_build_command(dir, edge_url, cache_dir, cargo_home, &dir.join("target"))
}

fn stow_build_command(
    dir: &Path,
    edge_url: &str,
    cache_dir: &Path,
    cargo_home: &Path,
    target_dir: &Path,
) -> std::process::Output {
    stow_build(dir, edge_url, cache_dir, cargo_home, target_dir)
        .output()
        .expect("run stow-cli build")
}

/// The `stow-cli build` invocation every build under test shares, before
/// it runs — a test that needs one more variable adds it here.
fn stow_build(
    dir: &Path,
    edge_url: &str,
    cache_dir: &Path,
    cargo_home: &Path,
    target_dir: &Path,
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    command
        .args(["build", "--isolation", "off"])
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home);
    hermetic_stow_env(&mut command, edge_url, cache_dir, &dir.join("stow-home"));
    command
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_BUILD_BUILD_DIR", target_dir)
        .env_remove("RUST_LOG");
    command
}

fn state_db_pool(db: &Path) -> sqlx::SqlitePool {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async {
            sqlx::SqlitePool::connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(db))
                .await
                .expect("connect state db")
        })
}

fn state_db_query_i64(pool: &sqlx::SqlitePool, sql: &str) -> i64 {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
                .fetch_one(pool)
                .await
                .expect("query state db")
        })
}

fn state_db_exec(pool: &sqlx::SqlitePool, sql: &str) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(pool)
                .await
                .expect("write state db");
        });
}

#[test]
fn a_failing_edge_costs_cache_hits_not_the_build() {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let cargo_home = support::tempdir().expect("cargo home");
    write_crate(dir.path(), cargo_home.path());

    let (edge_url, _edge) = spawn_failing_edge(true);
    let output = stow_build_in(dir.path(), &edge_url, cache.path(), cargo_home.path());

    assert!(
        output.status.success(),
        "stow build failed against an edge that answers 500:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        probe_binary(&dir.path().join("target")).exists(),
        "stow build reported success without producing the binary"
    );
}

#[test]
fn an_edge_that_fails_every_call_costs_cache_hits_not_the_build() {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let cargo_home = support::tempdir().expect("cargo home");
    write_crate(dir.path(), cargo_home.path());

    let (edge_url, _edge) = spawn_failing_edge(false);
    let output = stow_build_in(dir.path(), &edge_url, cache.path(), cargo_home.path());

    assert!(
        output.status.success(),
        "stow build failed against an edge that answers 500 to everything:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn an_unreachable_edge_costs_cache_hits_not_the_build() {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let cargo_home = support::tempdir().expect("cargo home");
    write_crate(dir.path(), cargo_home.path());

    // Nothing is listening on this port.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind to pick a port");
        listener.local_addr().expect("local addr").port()
    };
    let output = stow_build_in(
        dir.path(),
        &format!("http://127.0.0.1:{port}"),
        cache.path(),
        cargo_home.path(),
    );

    assert!(
        output.status.success(),
        "stow build failed against an unreachable edge:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The live `cargo --unit-graph` processes of the build whose cache
/// directory is `cache_dir`: the analysis's cargo child inherits the
/// build's `STOW_CACHE_DIR`, and keeps it when stow's exit reparents it —
/// the parent link is what an orphan loses. A process that has exited
/// reads back no environment and no command line.
#[cfg(target_os = "linux")]
fn live_unit_graph_children(cache_dir: &Path) -> Vec<u32> {
    let marker = format!("STOW_CACHE_DIR={}", cache_dir.display());
    let fields = |pid: u32, file: &str| -> Vec<Vec<u8>> {
        std::fs::read(format!("/proc/{pid}/{file}"))
            .unwrap_or_default()
            .split(|byte| *byte == 0)
            .map(<[u8]>::to_vec)
            .collect()
    };
    std::fs::read_dir("/proc")
        .expect("list /proc")
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            fields(*pid, "environ")
                .iter()
                .any(|field| field == marker.as_bytes())
                && fields(*pid, "cmdline")
                    .iter()
                    .any(|arg| arg == b"--unit-graph")
        })
        .collect()
}

/// stow#624: the in-build analysis stops with cargo. Its `cargo
/// --unit-graph` child used to outlive stow and keep probing rustc
/// through the wrapper after the build had returned; an empty crate is
/// the build whose cargo finishes before that child does.
#[cfg(target_os = "linux")]
#[test]
fn a_build_leaves_no_unit_graph_child_behind() {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let cargo_home = support::tempdir().expect("cargo home");
    write_empty_crate(dir.path());
    let output = stow_build_in(
        dir.path(),
        &unreachable_edge_url(),
        cache.path(),
        cargo_home.path(),
    );
    assert!(
        output.status.success(),
        "stow build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let orphans = live_unit_graph_children(cache.path());
    assert!(
        orphans.is_empty(),
        "stow returned with its unit-graph children still running: {orphans:?}"
    );
}

/// Build an empty crate whose `main.rs` is `main_rs` and list what the
/// build left where a build writes its generated files (stow#630): its
/// scratch and socket directories under the system temp directory —
/// pointed at a root this test owns, so every `stow-` entry there is this
/// build's — and the two places those files lived before the scratch
/// directory, `<STOW_CACHE_DIR>/graph-plans` and the target directory's
/// `rustc-extra-args-*`.
fn build_leftovers(main_rs: &str) -> (std::process::Output, Vec<std::path::PathBuf>) {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let cargo_home = support::tempdir().expect("cargo home");
    let target = support::tempdir().expect("target dir");
    let temp_root = support::tempdir().expect("temp root");
    write_empty_crate(dir.path());
    std::fs::write(dir.path().join("src").join("main.rs"), main_rs).expect("write main.rs");
    let setup_cache = support::tempdir().expect("setup cache");
    let edge_url = unreachable_edge_url();
    stow_setup_in(dir.path(), setup_cache.path(), cargo_home.path());
    let output = stow_build(
        dir.path(),
        &edge_url,
        cache.path(),
        cargo_home.path(),
        target.path(),
    )
    // `std::env::temp_dir` reads `TMPDIR` on Unix, `TMP` and `TEMP` on
    // Windows.
    .env("TMPDIR", temp_root.path())
    .env("TMP", temp_root.path())
    .env("TEMP", temp_root.path())
    .output()
    .expect("run stow-cli build");

    let named = |dir: &Path, prefix: &str| -> Vec<std::path::PathBuf> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(error) => panic!("list {}: {error}", dir.display()),
        };
        entries
            .map(|entry| entry.expect("read directory entry"))
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(prefix))
            .map(|entry| entry.path())
            .collect()
    };
    let mut leftovers = named(temp_root.path(), "stow-");
    leftovers.extend(named(&cache.path().join("graph-plans"), ""));
    leftovers.extend(named(target.path(), "rustc-extra-args"));
    (output, leftovers)
}

/// stow#630: a build removes the directory its generated files live in
/// when it ends.
#[test]
fn a_successful_build_leaves_no_generated_files_behind() {
    let (output, leftovers) = build_leftovers("fn main() {}\n");
    assert!(
        output.status.success(),
        "stow build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(leftovers.is_empty(), "the build left {leftovers:?}");
}

/// stow#630: a failing build's status ends the process only after the
/// build's owners have dropped — its directories are removed all the
/// same (stow#652).
#[test]
fn a_failing_build_leaves_no_generated_files_behind() {
    let (output, leftovers) = build_leftovers("fn main() { let _: u32 = \"not a number\"; }\n");
    // cargo's own exit code for a build that did not compile, carried
    // out of the process unchanged (stow#652).
    assert_eq!(
        output.status.code(),
        Some(101),
        "a crate that does not compile ended with {}:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("mismatched types"),
        "the build failed before rustc did:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(leftovers.is_empty(), "the build left {leftovers:?}");
}

/// The `stow rustc` wrapper as `RUSTC_WRAPPER` — the shape `stow setup`
/// installs into `.cargo/config.toml`, exercised here against plain `cargo`.
fn write_rustc_wrapper_shim(dir: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let shim = dir.join("stow-rustc-wrapper.cmd");
        std::fs::write(
            &shim,
            format!(
                "@echo off\r\n\"{}\" rustc %*\r\n",
                env!("CARGO_BIN_EXE_stow-cli")
            ),
        )
        .expect("write rustc wrapper shim");
        shim
    }
    #[cfg(unix)]
    {
        // The shipped shape: the runtime itself under the wrapper name, which
        // is how it recovers the `rustc` role. A shell script here would
        // measure a fork of `sh` this build no longer pays for.
        let shim = dir.join("stow-rustc-wrapper");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_stow-cli"), &shim)
            .expect("link rustc wrapper shim");
        // The wrapper starts the daemon from the runtime link beside it.
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_stow-cli"), dir.join("stow-runtime"))
            .expect("link the runtime");
        shim
    }
}

fn cargo_build_in(
    dir: &Path,
    edge_url: &str,
    cache_dir: &Path,
    wrapper: &Path,
    target_dir: &Path,
    extra_envs: &[(&str, &str)],
    cargo_home: &Path,
) -> std::process::Output {
    let mut command = support::cargo_command(&dir.join("stow-home"));
    command
        .arg("build")
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home);
    // The wrapper shim is `stow-cli rustc` under cargo: same hermetic
    // environment as a driver invocation.
    hermetic_stow_env(&mut command, edge_url, cache_dir, &dir.join("stow-home"));
    command
        .env("RUSTC_WRAPPER", wrapper)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_BUILD_BUILD_DIR", target_dir)
        .env("CARGO_INCREMENTAL", "0")
        .env_remove("RUST_LOG")
        .envs(extra_envs.iter().copied());
    // The daemon's bookkeeping for a plain cargo's session ends after the
    // wrappers do: wait for it before the caller reads the cache. A build
    // under a named session has no session of a cargo to wait for.
    support::output_after_session(&mut command, &dir.join("stow-home"))
}

/// A remote miss compiles once and stores the outputs locally; every later
/// build — even inside a tripped circuit-breaker window — is served from the
/// local entry without touching the network.
#[test]
fn a_tripped_circuit_still_serves_local_entries() {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let target_a = support::tempdir().expect("target dir a");
    let target_b = support::tempdir().expect("target dir b");
    let cargo_home = support::tempdir().expect("cargo home");
    write_crate(dir.path(), cargo_home.path());
    let wrapper = write_rustc_wrapper_shim(dir.path());
    // The wrapper starts the daemon under the build's home; it is stopped
    // with the test.
    let _daemon = support::PrivateDaemon::in_home(&dir.path().join("stow-home"));

    // Nothing is listening on this port: every remote lookup misses fast.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind to pick a port");
        listener.local_addr().expect("local addr").port()
    };
    let edge_url = format!("http://127.0.0.1:{port}");

    // First build: no cached index slice means no remote attempt at all —
    // rustc compiles cfg-if and the outputs land in the local artifact
    // cache.
    let output = cargo_build_in(
        dir.path(),
        &edge_url,
        cache.path(),
        &wrapper,
        target_a.path(),
        &[],
        cargo_home.path(),
    );
    assert!(
        output.status.success(),
        "first cargo build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let tier_pool = state_db_pool(&cache.path().join("local-crates-io/catalog-v1.sqlite3"));
    assert_eq!(
        state_db_query_i64(
            &tier_pool,
            "SELECT count(*) FROM artifact_cache_entries WHERE provenance = 'local'"
        ),
        1,
        "the passthrough build must store cfg-if as a local entry"
    );

    // Trip the breaker exactly the way a run of fetch failures would. The
    // window must not disable the local cache — a local hit never reaches the
    // network, so it keeps paying off through the outage that tripped it.
    let pool = state_db_pool(&cache.path().join("state-v3.sqlite3"));
    let tripped_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_millis();
    state_db_exec(
        &pool,
        &format!(
            "INSERT INTO circuit_state (singleton, consecutive_failures, tripped_at_ms) \
             VALUES (1, 99, {tripped_at_ms}) \
             ON CONFLICT(singleton) DO UPDATE SET \
             consecutive_failures = 99, tripped_at_ms = {tripped_at_ms}"
        ),
    );

    // Second build, fresh target dir: cfg-if is served from the local entry.
    let output = cargo_build_in(
        dir.path(),
        &edge_url,
        cache.path(),
        &wrapper,
        target_b.path(),
        &[],
        cargo_home.path(),
    );
    assert!(
        output.status.success(),
        "second cargo build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        probe_binary(target_b.path()).exists(),
        "second build produced no binary"
    );

    // The hit counter proves the serve happened. The error counter staying
    // at zero proves no remote fetch was even attempted: under the local
    // index the wrapper consults the network only after a verified index
    // slice names a bundle, and this cache has no slice at all.
    assert_eq!(
        state_db_query_i64(
            &pool,
            "SELECT hits FROM crate_stats WHERE crate_name = 'cfg_if'"
        ),
        1
    );
    assert_eq!(
        state_db_query_i64(
            &pool,
            "SELECT errors FROM crate_stats WHERE crate_name = 'cfg_if'"
        ),
        0
    );
}

/// The frames a stub daemon collected, bucketed by the crate each
/// frame's argv compiled (`--crate-name`). The empty key carries frames
/// with no argv — `Compiled` reports — and rustc probes like `-vV`,
/// which name no crate at all.
#[cfg(unix)]
#[derive(Debug, Default)]
struct StubCensus {
    plans: std::collections::BTreeMap<String, usize>,
    compiled: std::collections::BTreeMap<String, usize>,
    /// The `Describe` requests the stub received: wrappers it asked for
    /// their environment, because no session of their cargo existed yet.
    describes: usize,
    /// Connections accepted but not yet drained to their close — the
    /// count [`drain_stub`] waits out before the census is read.
    open_connections: usize,
}

/// The stub's census and the notification its connection threads raise
/// when the last open connection drains, so [`drain_stub`] waits on that
/// event instead of sampling the count (stow#810).
#[cfg(unix)]
#[derive(Debug, Default)]
struct StubDaemon {
    census: std::sync::Mutex<StubCensus>,
    drained: std::sync::Condvar,
    /// Whether the next plan is answered with a request for the wrapper's
    /// environment, as the daemon answers the first wrapper of a cargo it
    /// has no session for. Cleared by that plan: the session exists after.
    describe_next: std::sync::atomic::AtomicBool,
}

/// The crate a wrapper frame compiled: `--crate-name`'s value in the
/// decoded argv. Frames with no argv — `Compiled` — name no crate.
#[cfg(unix)]
fn frame_crate_name(request: &Request) -> String {
    let Request::Plan(plan) = request else {
        return String::new();
    };
    let args = plan
        .args()
        .expect("the facade's args decode on this platform");
    args.iter()
        .position(|arg| arg == "--crate-name")
        .and_then(|index| args.get(index + 1))
        .map_or_default(|name| name.to_string_lossy().into_owned())
}

/// One stub-daemon connection: plans are told to compile and reports
/// get a receipt. Every frame is counted.
#[cfg(unix)]
fn serve_stub_connection(mut stream: std::os::unix::net::UnixStream, stub: &StubDaemon) {
    let counts = &stub.census;
    // The compile a `Describe` answer is holding while the wrapper sends
    // its environment.
    let mut held = None;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(120)));
    // The connection's first frame names its role; the stub serves
    // wrappers only.
    let Ok(hello) = stow_cli::protocol::read_frame(&mut stream) else {
        return;
    };
    let Ok(hello) = hello.decode::<stow_cli::protocol::Hello>() else {
        return;
    };
    assert!(
        matches!(hello.role, stow_cli::protocol::Role::Wrapper { .. }),
        "the stub daemon serves wrapper connections only"
    );
    loop {
        let Ok(frame) = stow_cli::protocol::read_frame(&mut stream) else {
            return;
        };
        let Ok(request) = frame.decode::<Request>() else {
            return;
        };
        let crate_name = frame_crate_name(&request);
        let answer = match &request {
            Request::Plan(plan) => {
                // A probe — `-vV`, `--print`, cargo's `___` crate — opens
                // no session, so the daemon never asks its wrapper for an
                // environment.
                let is_unit = !crate_name.is_empty() && crate_name != "___";
                counts
                    .lock()
                    .expect("frame counts")
                    .plans
                    .entry(crate_name)
                    .and_modify(|count| *count += 1)
                    .or_insert(1);
                let command = CompileCommand::new(
                    &plan.executable().expect("the plan's executable decodes"),
                    &plan.args().expect("the plan's arguments decode"),
                );
                if is_unit
                    && stub
                        .describe_next
                        .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    held = Some(command);
                    Answer::Describe
                } else {
                    Answer::Compile(command)
                }
            }
            Request::DepInfoProbed(_) | Request::CompilerStopped => Answer::Failed {
                message: "the stub daemon never requests a dep-info probe".to_owned(),
            },
            Request::Describe(_) => {
                counts.lock().expect("frame counts").describes += 1;
                Answer::Compile(held.take().expect("a Describe answers a held plan"))
            }
            Request::Compiled(_) => {
                counts
                    .lock()
                    .expect("frame counts")
                    .compiled
                    .entry(crate_name)
                    .and_modify(|count| *count += 1)
                    .or_insert(1);
                Answer::Received
            }
            // The counted fixture compiles no C: a C wrapper's frames get
            // the answer that costs the build nothing.
            Request::CcPolicy => Answer::CcPolicy { enabled: false },
            Request::CcPlan(_) => Answer::CcPassthrough,
            Request::CcPreprocessed(_) | Request::CcLookup(_) => Answer::CcMiss,
            Request::BuildScriptPlan(_) => Answer::BuildScriptPassthrough,
            Request::CcCompiled(_) => Answer::Received,
        };
        let frame = stow_cli::protocol::encode(&stow_cli::protocol::Response::Answer(answer))
            .expect("encode answer");
        if stream
            .write_all(&frame)
            .and_then(|()| stream.flush())
            .is_err()
        {
            return;
        }
    }
}

/// A daemon that answers every plan with `Compile` and every report
/// with a receipt, while counting which frames each crate produced. Binds
/// the socket a wrapper finds under `run_dir`, which is where
/// `STOW_DAEMON_DIR` points, and returns the count map. With
/// `describe_first` the first plan it receives is answered by asking the
/// wrapper for its environment.
#[cfg(unix)]
fn spawn_stub_daemon(run_dir: &Path, describe_first: bool) -> std::sync::Arc<StubDaemon> {
    use std::os::unix::fs::PermissionsExt as _;
    // The daemon's run directory is private to its user.
    std::fs::set_permissions(run_dir, std::fs::Permissions::from_mode(0o700))
        .expect("restrict the stub daemon's run directory");
    let listener = std::os::unix::net::UnixListener::bind(run_dir.join("daemon.sock"))
        .expect("bind stub daemon");
    let stub = std::sync::Arc::new(StubDaemon {
        describe_next: std::sync::atomic::AtomicBool::new(describe_first),
        ..StubDaemon::default()
    });
    let accept_stub = std::sync::Arc::clone(&stub);
    std::thread::spawn(move || {
        let mut connections = Vec::new();
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            accept_stub
                .census
                .lock()
                .expect("frame counts")
                .open_connections += 1;
            connections.push(std::thread::spawn({
                let stub = std::sync::Arc::clone(&accept_stub);
                move || {
                    serve_stub_connection(stream, &stub);
                    let mut census = stub.census.lock().expect("frame counts");
                    census.open_connections -= 1;
                    if census.open_connections == 0 {
                        stub.drained.notify_all();
                    }
                }
            }));
        }
        for connection in connections {
            let _ = connection.join();
        }
    });
    stub
}

/// The census is final only once every connection thread has drained
/// its stream to EOF, and a fixed beat after the build's exit guesses
/// at that drain — the race stow#810 names. The probe's answer is the
/// accept loop's word that it took every connection the build opened
/// (accept is FIFO, so a handshake still queued at the build's exit is
/// counted before the probe), and `open_connections == 0` after the
/// probe's own close is the connection threads' word that every frame
/// was counted — raised on `drained` by the thread that closes the last
/// one.
#[cfg(unix)]
fn drain_stub(run_dir: &Path, session: &str, stub: &StubDaemon) {
    let mut probe = std::os::unix::net::UnixStream::connect(run_dir.join("daemon.sock"))
        .expect("connect the drain probe");
    let hello = stow_cli::protocol::Hello::new(
        stow_cli::protocol::Role::Wrapper {
            session: stow_cli::protocol::SessionRef::Id(
                session.parse().expect("the session id is 32 hex digits"),
            ),
        },
        Path::new(env!("CARGO_BIN_EXE_stow-cli")),
    );
    let request = Request::Plan(Plan::new(
        std::ffi::OsStr::new("rustc"),
        &[
            std::ffi::OsString::from("--crate-name"),
            std::ffi::OsString::from("drain_probe"),
        ],
        stow_cli::wrapper_protocol::InvocationEnv::in_dir(
            &std::env::current_dir().expect("the test's working directory"),
        ),
    ));
    probe
        .write_all(&stow_cli::protocol::encode(&hello).expect("encode probe hello"))
        .and_then(|()| {
            probe.write_all(&stow_cli::protocol::encode(&request).expect("encode probe frame"))
        })
        .and_then(|()| probe.flush())
        .expect("write probe frames");
    let response: stow_cli::protocol::Response = stow_cli::protocol::read_frame(&mut probe)
        .expect("read the probe's answer")
        .decode()
        .expect("decode the probe's answer");
    assert!(
        matches!(
            response,
            stow_cli::protocol::Response::Answer(Answer::Compile(_))
        ),
        "the probe must be answered: {response:?}"
    );
    drop(probe);
    let (census, wait) = stub
        .drained
        .wait_timeout_while(
            stub.census.lock().expect("frame counts"),
            std::time::Duration::from_secs(30),
            |census| census.open_connections != 0,
        )
        .expect("frame counts");
    let undrained = wait.timed_out().then(|| format!("{census:?}"));
    drop(census);
    assert!(
        undrained.is_none(),
        "the stub's connections never drained: {undrained:?}"
    );
}

/// A port nothing listens on, for the edge URL: every remote lookup is a
/// fast refused connect, which is the all-miss shape the issue profiles.
fn unreachable_edge_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind to pick a port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    format!("http://127.0.0.1:{port}")
}

/// Every rustc invocation is one plan frame and, once told to compile,
/// one report: the frame census is the regression signal a wall clock
/// cannot catch — a unit that sends more frames than that is the
/// per-invocation overhead multiplied across every compile the build
/// runs.
#[cfg(unix)]
#[test]
fn every_unit_is_one_plan_and_one_report() {
    assert_one_plan_and_one_report(true);
}

/// The same census for a plain `cargo build`, whose wrappers name no
/// session: the first unit's wrapper is asked for its environment exactly
/// once, and still sends one plan and one report.
#[cfg(unix)]
#[test]
fn every_unit_of_a_plain_cargo_build_is_one_plan_and_one_report() {
    assert_one_plan_and_one_report(false);
}

/// Count the frames of a build against a stub daemon. A build with a named
/// session is the driver's; one without is a plain cargo's, whose first
/// unit the stub answers by asking for the wrapper's environment.
#[cfg(unix)]
fn assert_one_plan_and_one_report(named_session: bool) {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let cargo_home = support::tempdir().expect("cargo home");
    // The stub daemon's run directory, kept short: a unix socket path is
    // bound by the platform's `sun_path` limit.
    let run_dir = support::tempdir().expect("run dir");
    write_crate(dir.path(), cargo_home.path());
    let wrapper = write_rustc_wrapper_shim(dir.path());
    // The wrapper starts the daemon under the build's home; it is stopped
    // with the test.
    let _daemon = support::PrivateDaemon::in_home(&dir.path().join("stow-home"));
    let stub = spawn_stub_daemon(run_dir.path(), !named_session);
    // A session no driver opened: the stub serves any id.
    let session = "00112233445566778899aabbccddeeff";

    let mut envs = vec![(
        "STOW_DAEMON_DIR",
        run_dir.path().to_str().expect("utf-8 path"),
    )];
    if named_session {
        envs.push(("STOW_SESSION", session));
    }
    let output = cargo_build_in(
        dir.path(),
        &unreachable_edge_url(),
        cache.path(),
        &wrapper,
        &dir.path().join("target"),
        &envs,
        cargo_home.path(),
    );
    assert!(
        output.status.success(),
        "stow build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        probe_binary(&dir.path().join("target")).exists(),
        "build produced no binary"
    );

    // Connection threads finish the instant each facade closes its
    // stream; the build's exit guarantees all frames were sent, and the
    // lock sees them once the stub has drained them.
    drain_stub(run_dir.path(), session, &stub);
    let (cfg_if_plans, probe_plans, plans, reports, describes, debug) = {
        let counts = stub.census.lock().expect("frame counts");
        let values = (
            counts.plans.get("cfg_if").copied().unwrap_or(0),
            counts.plans.get("probe").copied().unwrap_or(0),
            // The test's own drain probe plans and never compiles.
            counts
                .plans
                .iter()
                .filter(|(name, _)| name.as_str() != "drain_probe")
                .map(|(_, plans)| plans)
                .sum::<usize>(),
            counts.compiled.values().sum::<usize>(),
            counts.describes,
            format!("{counts:?}"),
        );
        drop(counts);
        values
    };
    assert_eq!(
        describes,
        usize::from(!named_session),
        "only a build that names no session is asked for its environment, once: {debug}"
    );
    assert_eq!(
        cfg_if_plans, 1,
        "a registry unit sends exactly one plan frame: {debug}"
    );
    assert!(probe_plans >= 1, "the workspace crate plans too: {debug}");
    assert_eq!(
        reports, plans,
        "every plan the stub answered with a compile is reported once: {debug}"
    );
}

/// `[cache] remote = false` disables the public edge, not the local artifact
/// cache: a stored entry still serves in that mode.
#[test]
fn a_disabled_public_cache_still_serves_local_entries() {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let target_a = support::tempdir().expect("target dir a");
    let target_b = support::tempdir().expect("target dir b");
    let cargo_home = support::tempdir().expect("cargo home");
    write_crate(dir.path(), cargo_home.path());
    let wrapper = write_rustc_wrapper_shim(dir.path());
    // The wrapper starts the daemon under the build's home; it is stopped
    // with the test.
    let _daemon = support::PrivateDaemon::in_home(&dir.path().join("stow-home"));

    // Nothing is listening on this port: every remote lookup misses fast.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind to pick a port");
        listener.local_addr().expect("local addr").port()
    };
    let edge_url = format!("http://127.0.0.1:{port}");
    support::write_global_config(
        &[&dir.path().join("stow-home")],
        "[cache]\nremote = false\n",
    );

    // First build in local-only mode: no public lookup happens, but the
    // passthrough still stores cfg-if in the local artifact cache.
    let output = cargo_build_in(
        dir.path(),
        &edge_url,
        cache.path(),
        &wrapper,
        target_a.path(),
        &[],
        cargo_home.path(),
    );
    assert!(
        output.status.success(),
        "first cargo build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let tier_pool = state_db_pool(&cache.path().join("local-crates-io/catalog-v1.sqlite3"));
    assert_eq!(
        state_db_query_i64(
            &tier_pool,
            "SELECT count(*) FROM artifact_cache_entries WHERE provenance = 'local'"
        ),
        1,
        "the passthrough build must store cfg-if as a local entry"
    );
    let pool = state_db_pool(&cache.path().join("state-v3.sqlite3"));

    // Second build, fresh target dir, local-only mode still set: cfg-if is served
    // from the local entry — it is not a public artifact.
    let output = cargo_build_in(
        dir.path(),
        &edge_url,
        cache.path(),
        &wrapper,
        target_b.path(),
        &[],
        cargo_home.path(),
    );
    assert!(
        output.status.success(),
        "second cargo build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        probe_binary(target_b.path()).exists(),
        "second build produced no binary"
    );
    assert_eq!(
        state_db_query_i64(
            &pool,
            "SELECT hits FROM crate_stats WHERE crate_name = 'cfg_if'"
        ),
        1
    );
}

/// stow#617: a unit the local cache holds must serve whether or not a
/// graph or an index slice is cached. Build 2 runs the same cache
/// against a fresh target dir — before the fix the graph cache key
/// hashed `CARGO_TARGET_DIR`, so the lite pass saw no graph, admitted
/// no local units into the serve map, and every facade compiled over a
/// populated cache.
#[test]
fn a_fresh_target_dir_serves_everything_the_local_cache_holds() {
    let dir = support::tempdir().expect("temp dir");
    let cache = support::tempdir().expect("cache dir");
    let target_a = support::tempdir().expect("target dir a");
    let target_b = support::tempdir().expect("target dir b");
    let cargo_home = support::tempdir().expect("cargo home");
    write_leaf_dep_crate(dir.path(), cargo_home.path());

    // Nothing listens on this port: the edge and the index registry
    // both refuse every connection, so build 2 can only serve from the
    // local artifact cache.
    let edge_url = unreachable_edge_url();
    stow_setup_in(dir.path(), cache.path(), cargo_home.path());

    let first = stow_build_command(
        dir.path(),
        &edge_url,
        cache.path(),
        cargo_home.path(),
        target_a.path(),
    );
    assert!(
        first.status.success(),
        "first stow build failed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );

    let output = stow_build_command(
        dir.path(),
        &edge_url,
        cache.path(),
        cargo_home.path(),
        target_b.path(),
    );
    assert!(
        output.status.success(),
        "second stow build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let summary = stdout
        .lines()
        .find(|line| line.contains("stow: served"))
        .expect("the coverage summary line");
    assert_eq!(
        summary.trim(),
        "stow: served 4 of 4 cacheable dependencies",
        "every locally stored dependency must serve on a fresh target dir\n\
         first build stderr:\n{}\nsecond build stderr:\n{}",
        String::from_utf8_lossy(&first.stderr),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// An empty crate: the build whose pre-cargo window is nothing but the
/// wrapper's own startup — spawn, config load, serve-map write, cargo
/// spawn — against cargo's window on the same nothing.
fn write_empty_crate(dir: &Path) {
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"empty\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write manifest");
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::write(dir.join("src").join("main.rs"), "fn main() {}\n").expect("write main.rs");
}

/// The plain cargo build of `dir` into `target_dir` — the baseline both
/// gates compare stow against.
fn cargo_baseline(dir: &Path, cargo_home: &Path, target_dir: &Path) -> Command {
    let mut command = support::cargo_command(&dir.join("stow-home"));
    command
        .arg("build")
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_BUILD_BUILD_DIR", target_dir)
        .env("CARGO_INCREMENTAL", "0")
        // An empty RUSTC_WRAPPER is no wrapper to cargo, and it
        // overrides the `build.rustc-wrapper` stow setup wrote into
        // the shared cargo home — so the baseline is plain cargo
        // (stow#608).
        .env("RUSTC_WRAPPER", "")
        .env_remove("RUST_LOG");
    command
}

/// Start the daemon of `home` if it is not running. A user's daemon is
/// running before their build starts — the login trigger `stow setup`
/// installs starts it — so the builds timed here must not pay for its
/// start.
fn warm_daemon(edge_url: &str, cache_dir: &Path, home: &Path) {
    let mut status = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    status.args(["daemon", "status"]);
    hermetic_stow_env(&mut status, edge_url, cache_dir, home);
    let status = status.output().expect("run stow-cli daemon status");
    assert!(
        status.status.success(),
        "the daemon did not start:\n{}",
        String::from_utf8_lossy(&status.stderr)
    );
}

/// The stow build of `dir` into `target_dir` — the first build after
/// `stow setup` in `cache_dir`, which the caller hands over fresh.
fn stow_candidate(
    dir: &Path,
    cargo_home: &Path,
    edge_url: &str,
    cache_dir: &Path,
    target_dir: &Path,
) -> Command {
    stow_setup_in(dir, cache_dir, cargo_home);
    warm_daemon(edge_url, cache_dir, &dir.join("stow-home"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    command
        .args(["build", "--isolation", "off"])
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home);
    hermetic_stow_env(&mut command, edge_url, cache_dir, &dir.join("stow-home"));
    command
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_BUILD_BUILD_DIR", target_dir)
        .env_remove("RUST_LOG");
    command
}

/// The build a candidate gate measures against plain cargo: its arguments
/// are the project directory, the cargo home, the edge URL, a fresh cache
/// directory and a fresh target directory.
type Candidate = fn(&Path, &Path, &str, &Path, &Path) -> Command;

/// A plain `cargo build` of `dir` through the rustc wrapper `stow setup`
/// installs, with the daemon already running as a user's is — the build
/// every user who ran `stow setup` and nothing else pays for.
fn plain_candidate(
    dir: &Path,
    cargo_home: &Path,
    edge_url: &str,
    cache_dir: &Path,
    target_dir: &Path,
) -> Command {
    let shims = dir.join("plain-shims");
    if !shims.exists() {
        std::fs::create_dir_all(&shims).expect("create the shim directory");
        write_rustc_wrapper_shim(&shims);
    }
    warm_daemon(edge_url, cache_dir, &dir.join("stow-home"));
    let wrapper = shims.join(format!("stow-rustc-wrapper{}", wrapper_suffix()));
    let mut command = support::cargo_command(&dir.join("stow-home"));
    command
        .arg("build")
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home);
    hermetic_stow_env(&mut command, edge_url, cache_dir, &dir.join("stow-home"));
    command
        .env("RUSTC_WRAPPER", wrapper)
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_BUILD_BUILD_DIR", target_dir)
        .env_remove("RUST_LOG");
    command
}

/// The file name suffix [`write_rustc_wrapper_shim`] gives the shim.
const fn wrapper_suffix() -> &'static str {
    if cfg!(windows) { ".cmd" } else { "" }
}

/// stow's in-build `--unit-graph` query must never take the
/// package-cache lock ahead of the real cargo — when it wins the race,
/// cargo's own resolve prints this on the user's stderr (stow#608).
fn assert_cargo_never_waited_on_stow(stderr: &str) {
    assert!(
        !stderr.contains("Blocking waiting for file lock on package cache"),
        "stow's unit-graph query held the package-cache lock ahead of \
         the real cargo, which printed `Blocking waiting for file \
         lock`:\n{stderr}"
    );
}

/// One pair of pre-cargo windows on `dir`: plain cargo, then stow in a
/// fresh `STOW_CACHE_DIR` right after `stow setup`, each into a fresh
/// target directory — `(cargo, stow)`. The pair runs back to back so
/// both sides see the same machine load.
fn window_pair(
    dir: &Path,
    cargo_home: &Path,
    edge_url: &str,
    candidate: Candidate,
) -> (std::time::Duration, std::time::Duration) {
    let cargo_target = support::tempdir().expect("cargo target");
    let cargo = window_sample(cargo_baseline(dir, cargo_home, cargo_target.path()));

    let stow_cache = support::tempdir().expect("stow cache");
    let stow_target = support::tempdir().expect("stow target");
    let stow = window_sample(candidate(
        dir,
        cargo_home,
        edge_url,
        stow_cache.path(),
        stow_target.path(),
    ));
    (cargo, stow)
}

/// One pair of whole builds on `dir`, set up like [`window_pair`] and
/// run to completion — `(cargo, stow)` wall clocks.
fn wall_pair(
    dir: &Path,
    cargo_home: &Path,
    edge_url: &str,
    candidate: Candidate,
) -> (std::time::Duration, std::time::Duration) {
    let cargo_target = support::tempdir().expect("cargo target");
    let (output, cargo) = timed_build(&mut cargo_baseline(dir, cargo_home, cargo_target.path()));
    assert!(
        output.status.success(),
        "plain cargo build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stow_cache = support::tempdir().expect("stow cache");
    let stow_target = support::tempdir().expect("stow target");
    let (output, stow) = timed_build(&mut candidate(
        dir,
        cargo_home,
        edge_url,
        stow_cache.path(),
        stow_target.path(),
    ));
    assert!(
        output.status.success(),
        "stow build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_cargo_never_waited_on_stow(&String::from_utf8_lossy(&output.stderr));
    (cargo, stow)
}

/// A real multi-package project's manifest: fifty crates from
/// crates.io spanning leaf, mid-graph and proc-macro shapes — enough
/// rustc invocations for pre-cargo overhead to show on the wall clock,
/// and enough build time that the machine's noise floor resolves a few
/// percent.
fn write_multi_crate(dir: &Path, cargo_home: &Path) {
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\n\
         adler2 = \"2\"\naho-corasick = \"1\"\nanstyle = \"1\"\narc-swap = \"1\"\n\
         base64 = \"0.22\"\nbeef = \"0.5\"\nbitflags = \"2\"\nbytes = \"1\"\n\
         cfg_aliases = \"0.2\"\ncfg-if = \"1\"\ncrc32fast = \"1\"\ncrossbeam-utils = \"0.8\"\n\
         diff = \"0.1\"\ndunce = \"1\"\neither = \"1\"\nequivalent = \"1\"\n\
         fastrand = \"2\"\nfnv = \"1\"\nfoldhash = \"0.1\"\ngetopts = \"0.2\"\n\
         hashbrown = \"0.15\"\nhex = \"0.4\"\nindoc = \"2\"\nitoa = \"1\"\n\
         lazy_static = \"1\"\nlibm = \"0.2\"\nlog = \"0.4\"\nmatches = \"0.1\"\n\
         memchr = \"2\"\nminimal-lexical = \"0.2\"\nonce_cell = \"1\"\npaste = \"1\"\n\
         percent-encoding = \"2\"\npin-project-lite = \"0.2\"\nproc-macro2 = \"1\"\nquote = \"1\"\n\
         regex-syntax = \"0.8\"\nrustc-hash = \"2\"\nrustversion = \"1\"\nryu = \"1\"\n\
         scopeguard = \"1\"\nserde = \"1\"\nsmallvec = \"1\"\nstable_deref_trait = \"1\"\n\
         strsim = \"0.11\"\ntermcolor = \"1\"\ntinyvec = \"1\"\nunicase = \"2\"\n\
         unicode-ident = \"1\"\nunicode-width = \"0.2\"\nutf8parse = \"0.2\"\nversion_check = \"0.9\"\n\
         winnow = \"0.7\"\nwyz = \"0.5\"\nyoke = \"0.8\"\nzerocopy = \"0.8\"\n",
    )
    .expect("write manifest");
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::write(dir.join("src").join("main.rs"), "fn main() {}\n").expect("write main.rs");
    // Resolve now, so the build under test is not also a network test.
    let mut fetch = support::cargo_command(&dir.join("stow-home"));
    fetch
        .arg("fetch")
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home);
    let fetched = fetch.output().expect("run cargo fetch");
    assert!(
        fetched.status.success(),
        "cargo fetch failed:\n{}",
        String::from_utf8_lossy(&fetched.stderr)
    );
}

/// Whole builds per side for the wall-clock gate: five is the smallest
/// count whose median is stable against the occasional scheduling stall
/// while keeping a release run of the suite fast.
const TIMED_RUNS: usize = 5;

/// Window samples per side. A sample stops its build at the first
/// `Compiling` line, so it costs a fraction of a second and the count
/// can be what the comparison needs rather than what whole builds
/// allow. Five whole builds a side — what this gate took before — left
/// the floor and the residual so uncertain that on GitHub's two-core
/// Linux runners one run in ten failed with no serial work to find:
/// resampling nine-round measurements from twelve such runners puts
/// five samples at an 11% false failure rate and twenty-five under
/// 0.1%, while 20 ms of serial work is still caught nine times in ten
/// and 40 ms always (stow#608).
const WINDOW_RUNS: usize = 25;

fn median(times: &[std::time::Duration]) -> std::time::Duration {
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

/// How far a typical run drifts from the median: the largest absolute
/// deviation once the freak stalls are set aside — one run in five,
/// the second-largest of five — so a stall cannot widen the gate a
/// regression would hide inside, however many runs were taken.
fn typical_deviation(
    times: &[std::time::Duration],
    median: std::time::Duration,
) -> std::time::Duration {
    let mut deviations: Vec<std::time::Duration> =
        times.iter().map(|time| time.abs_diff(median)).collect();
    deviations.sort_unstable();
    let stalls = (deviations.len() / 5).max(1);
    deviations[deviations.len().saturating_sub(stalls + 1)]
}

/// The tested `stow-cli` is built at the same profile as this test
/// crate. Under `cargo test` that is the debug build, whose fixed
/// per-invocation cost — process spawn, JSON parsing, sqlite open in
/// unoptimized code, ~45ms per rustc invocation on this host against
/// ~4ms for the release build — lands near +3s on this 60-unit build
/// through no fault of the implementation: an artifact of the harness,
/// not a shape users run. The wall-clock gate below therefore binds
/// only where the measured binary matches what ships — a release
/// build, where the allowance is zero and the gate is the raw noise
/// band. In debug the pre-cargo window gate still asserts the
/// regression the issue measured, because serial work before cargo's
/// first rustc cannot hide in an overlapped profile.
#[cfg(debug_assertions)]
const WALL_GATE_ENABLED: bool = false;
#[cfg(not(debug_assertions))]
const WALL_GATE_ENABLED: bool = true;

/// The medians comparison the wall-clock test asserts, separated from
/// the builds so the gate itself is testable: `residual` is how far
/// stow's median exceeds cargo's, `tolerance` is the combined measured
/// spread — cargo's own typical run-to-run deviation plus stow's —
/// plus `allowance`, the profile cost the debug binary legitimately
/// pays. A medians difference inside that band cannot be told from
/// machine noise on this host; a real regression stands above it.
struct WallComparison {
    cargo_median: std::time::Duration,
    stow_median: std::time::Duration,
    residual: std::time::Duration,
    tolerance: std::time::Duration,
}

impl WallComparison {
    fn passes(&self) -> bool {
        self.residual <= self.tolerance
    }
}

fn compare_wall_clock(
    cargo_times: &[std::time::Duration],
    stow_times: &[std::time::Duration],
    allowance: std::time::Duration,
) -> WallComparison {
    let cargo_median = median(cargo_times);
    let stow_median = median(stow_times);
    WallComparison {
        cargo_median,
        stow_median,
        residual: stow_median.saturating_sub(cargo_median),
        tolerance: typical_deviation(cargo_times, cargo_median)
            + typical_deviation(stow_times, stow_median)
            + allowance,
    }
}

/// One side's pre-cargo windows: on the measured project and on the
/// empty crate, the build whose window is nothing but startup.
struct Windows<'a> {
    project: &'a [std::time::Duration],
    empty: &'a [std::time::Duration],
}

/// The pre-cargo window comparison the test asserts. The one serial
/// cost a wrapper cannot remove is its own existence — stow-cli's
/// spawn, config load, serve-map write and cargo spawn — and that
/// `floor` is measured rather than asserted, so it scales with the
/// tested binary's profile: stow's window on a build with nothing to
/// compile, net of cargo's window on that same build. `residual` is
/// what stow adds on the project beyond that floor — the serial *work*
/// stow#347 bans: an index pull, a metadata pass, a graph analysis.
///
/// `tolerance` is the typical run-to-run deviation of all four sample
/// sets. The floor is a difference of two measured medians and is as
/// uncertain as they are: a band that left its two deviations out
/// would call the floor's own scatter a regression whenever the
/// project's samples happened to land tight (stow#608).
struct WindowComparison {
    floor: std::time::Duration,
    residual: std::time::Duration,
    tolerance: std::time::Duration,
}

impl WindowComparison {
    fn passes(&self) -> bool {
        self.residual <= self.tolerance
    }
}

fn compare_windows(cargo: &Windows<'_>, stow: &Windows<'_>) -> WindowComparison {
    let floor = median(stow.empty).saturating_sub(median(cargo.empty));
    WindowComparison {
        floor,
        residual: median(stow.project)
            .saturating_sub(median(cargo.project))
            .saturating_sub(floor),
        tolerance: [cargo.project, stow.project, cargo.empty, stow.empty]
            .into_iter()
            .map(|times| typical_deviation(times, median(times)))
            .sum(),
    }
}

/// Run a build to completion and report its wall clock, with its
/// stderr kept for failure messages.
fn timed_build(command: &mut Command) -> (std::process::Output, std::time::Duration) {
    let child = command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn build");
    let started = std::time::Instant::now();
    let output = child.wait_with_output().expect("wait on build");
    (output, started.elapsed())
}

/// Trace only after a failed measurement, outside its timing samples. Let
/// the process exit normally so tracing-chrome flushes complete JSON.
fn precargo_diagnostic(dir: &Path, cargo_home: &Path, edge_url: &str) -> serde_json::Value {
    let cache = support::tempdir().expect("diagnostic cache");
    let target = support::tempdir().expect("diagnostic target");
    let trace_dir = support::tempdir().expect("diagnostic trace directory");
    let trace_file = trace_dir.path().join("trace.json");
    let mut command = stow_candidate(dir, cargo_home, edge_url, cache.path(), target.path());
    command.env("STOW_TRACE_FILE", &trace_file);
    let (output, _) = timed_build(&mut command);
    let events: Vec<serde_json::Value> = serde_json::from_slice(
        &std::fs::read(&trace_file).expect("read complete diagnostic trace"),
    )
    .expect("parse diagnostic trace");
    let events: Vec<_> = events
        .into_iter()
        .filter(|event| {
            event["name"]
                .as_str()
                .is_some_and(|name| name.starts_with("stow.precargo."))
        })
        .collect();
    assert!(
        !events.is_empty(),
        "diagnostic trace has no pre-Cargo events"
    );
    serde_json::json!({
        "status": output.status.code(),
        "stderr": String::from_utf8_lossy(&output.stderr),
        "events": events,
    })
}

/// One build's pre-cargo window: the wall clock until its first
/// `Compiling` line — the end of the window the issue profiles — after
/// which the build is stopped. Nothing past that line belongs to the
/// window, and the whole process tree goes with it: cargo's rustc
/// children would otherwise keep compiling into the next sample.
fn window_sample(command: Command) -> std::time::Duration {
    use process_wrap::std::CommandWrap;

    // A stopped build removes nothing it created: its scratch and
    // socket directories go with a temp root this sample owns. Both
    // sides get one, so the comparison stays like for like.
    let temp_root = support::tempdir().expect("temp root");
    let mut command = CommandWrap::from(command);
    command
        .command_mut()
        // `std::env::temp_dir` reads `TMPDIR` on Unix, `TMP` and `TEMP`
        // on Windows.
        .env("TMPDIR", temp_root.path())
        .env("TMP", temp_root.path())
        .env("TEMP", temp_root.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    command.wrap(process_wrap::std::ProcessGroup::leader());
    #[cfg(windows)]
    command.wrap(process_wrap::std::JobObject);
    let mut child = command.spawn().expect("spawn build");
    let started = std::time::Instant::now();
    let stderr = child.stderr().take().expect("piped stderr");
    let mut window = None;
    let mut seen = String::new();
    for line in std::io::BufRead::lines(std::io::BufReader::new(stderr)) {
        let Ok(line) = line else { break };
        seen.push_str(&line);
        seen.push('\n');
        if line.contains("Compiling") {
            window = Some(started.elapsed());
            break;
        }
    }
    child.kill().expect("stop the sampled build");
    assert_cargo_never_waited_on_stow(&seen);
    window.unwrap_or_else(|| panic!("the build ended before it compiled anything:\n{seen}"))
}

/// The wall-clock floor the frame census above cannot see: on a cold
/// cache with the edge unreachable, everything stow pays before cargo
/// starts — index pulls, `cargo metadata`, the graph analysis — is time
/// the user feels. stow#347 measured 5% on a 295-package build and its
/// acceptance criterion is wall time: stow must never be slower than
/// cargo.
///
/// What is measured is an all-miss build on a machine where stow has
/// already run once: each stow iteration still gets a fresh
/// `STOW_CACHE_DIR`, so no artifact of the measured project is cached,
/// but an untimed `stow build` of the empty crate primes that cache dir
/// first — paying the one-time, per-machine cost the link resolution's
/// `rustc --print cfg` evaluation and the mold link probe are, the same
/// row `stow setup` records so a user's first build is already warm
/// (stow#608).
///
/// Two measurements, each interleaved cargo-then-stow so both sides
/// see the same machine load:
///
/// - the **pre-cargo window**: wall clock until the first `Compiling`
///   line, sampled `WINDOW_RUNS` times a side from builds stopped at
///   that line. The regression this test exists for was ~3.5s of serial
///   work before cargo's first rustc — a window isolates it in any
///   build profile, because work overlapped with cargo delays the first
///   unit by no more than sharing a core costs, which the measured
///   spread covers. The same pair is sampled on an empty crate in the
///   same loop, which measures the startup floor — the wrapper's own
///   spawn/init cost, the one serial cost a wrapper cannot remove — and
///   what stow adds beyond that floor is compared against the measured
///   spread of all four sample sets ([`compare_windows`]).
/// - the **total wall clock**, only where the tested binary is the one
///   that ships ([`WALL_GATE_ENABLED`]): `TIMED_RUNS` whole builds a
///   side, medians compared against their measured spread — a
///   systematic 5% bias stands above it.
///
/// Each measured stow build is the first build after `stow setup` in a
/// fresh `STOW_CACHE_DIR` (stow#608): the one-time machine-level costs
/// `stow setup` records — the link resolution's `rustc --print cfg`
/// evaluation and the driver's mold link probe — are warm on every
/// platform where a link resolution exists, while the project's own
/// artifacts stay all-miss. The same priming covers the startup floor.
#[test]
fn an_all_miss_build_is_never_slower_than_cargo() {
    assert_never_slower_than_cargo(stow_candidate, true);
}

/// The same gates for a plain `cargo build` through the wrapper `stow setup`
/// installs, against the daemon a user's login has already started: the
/// wrapper hands each unit to the build's session and exits with its
/// compiler, so the build's job slots are as busy as plain cargo's.
#[test]
fn a_plain_cargo_all_miss_build_is_never_slower_than_cargo() {
    assert_never_slower_than_cargo(plain_candidate, false);
}

/// Run both gates for `candidate` against plain cargo.
/// `has_precargo_spans` says whether the candidate's build records the
/// `stow.precargo.*` spans a failed window is diagnosed from.
fn assert_never_slower_than_cargo(candidate: Candidate, has_precargo_spans: bool) {
    let dir = support::tempdir().expect("temp dir");
    let cargo_home = support::tempdir().expect("cargo home");
    write_multi_crate(dir.path(), cargo_home.path());
    let setup_cache = support::tempdir().expect("setup cache");
    let edge_url = unreachable_edge_url();
    stow_setup_in(dir.path(), setup_cache.path(), cargo_home.path());

    let empty_dir = support::tempdir().expect("empty dir");
    write_empty_crate(empty_dir.path());

    let mut cargo_windows = Vec::with_capacity(WINDOW_RUNS);
    let mut stow_windows = Vec::with_capacity(WINDOW_RUNS);
    let mut cargo_empty_windows = Vec::with_capacity(WINDOW_RUNS);
    let mut stow_empty_windows = Vec::with_capacity(WINDOW_RUNS);
    for _ in 0..WINDOW_RUNS {
        let (cargo, stow) = window_pair(empty_dir.path(), cargo_home.path(), &edge_url, candidate);
        cargo_empty_windows.push(cargo);
        stow_empty_windows.push(stow);

        let (cargo, stow) = window_pair(dir.path(), cargo_home.path(), &edge_url, candidate);
        cargo_windows.push(cargo);
        stow_windows.push(stow);
    }

    let window_comparison = compare_windows(
        &Windows {
            project: &cargo_windows,
            empty: &cargo_empty_windows,
        },
        &Windows {
            project: &stow_windows,
            empty: &stow_empty_windows,
        },
    );
    // Only a driver's build has pre-cargo spans to trace.
    let diagnostic = (!window_comparison.passes() && has_precargo_spans).then(|| {
        serde_json::json!({
            "empty": precargo_diagnostic(empty_dir.path(), cargo_home.path(), &edge_url),
            "project": precargo_diagnostic(dir.path(), cargo_home.path(), &edge_url),
        })
    });
    assert!(
        window_comparison.passes(),
        "stow must never put serial work in front of cargo: \
         cargo windows {cargo_windows:?} on the project and {cargo_empty_windows:?} on the \
         empty crate, stow windows {stow_windows:?} and {stow_empty_windows:?}: beyond the \
         measured {:?} startup floor stow adds {:?}, which exceeds the measured run-to-run \
         spread {:?}; unmeasured diagnostic traces: {diagnostic:?}",
        window_comparison.floor,
        window_comparison.residual,
        window_comparison.tolerance,
    );

    if WALL_GATE_ENABLED {
        let mut cargo_walls = Vec::with_capacity(TIMED_RUNS);
        let mut stow_walls = Vec::with_capacity(TIMED_RUNS);
        for _ in 0..TIMED_RUNS {
            let (cargo, stow) = wall_pair(dir.path(), cargo_home.path(), &edge_url, candidate);
            cargo_walls.push(cargo);
            stow_walls.push(stow);
        }
        let wall_comparison =
            compare_wall_clock(&cargo_walls, &stow_walls, std::time::Duration::ZERO);
        assert!(
            wall_comparison.passes(),
            "stow must never be slower than cargo on an all-miss build: \
             cargo runs {cargo_walls:?} (median {:?}), \
             stow runs {stow_walls:?} (median {:?}), \
             residual {:?} exceeds tolerance {:?} (the measured run-to-run spread)",
            wall_comparison.cargo_median,
            wall_comparison.stow_median,
            wall_comparison.residual,
            wall_comparison.tolerance
        );
    }
}

/// The window gate must reject serial work in front of cargo: the
/// ~95 ms stow#608 measured stands far above a startup floor and the
/// samples' scatter.
#[test]
fn the_window_gate_rejects_serial_work_beyond_the_floor() {
    let ms = |millis| std::time::Duration::from_millis(millis);
    let comparison = compare_windows(
        &Windows {
            project: &[65, 66, 64, 64, 66].map(ms),
            empty: &[41, 42, 42, 44, 42].map(ms),
        },
        &Windows {
            project: &[201, 207, 205, 212, 204].map(ms),
            empty: &[80, 87, 80, 81, 83].map(ms),
        },
    );
    assert!(!comparison.passes());
}

/// …and it must accept a window that is the startup floor and nothing
/// else, including when the project's samples land tighter than the
/// floor's: the floor is measured, so its scatter is part of the band.
#[test]
fn the_window_gate_accepts_the_startup_floor_within_its_own_scatter() {
    let ms = |millis| std::time::Duration::from_millis(millis);
    let comparison = compare_windows(
        &Windows {
            project: &[65, 65, 65, 65, 65].map(ms),
            empty: &[41, 42, 42, 44, 42].map(ms),
        },
        &Windows {
            project: &[107, 107, 107, 107, 107].map(ms),
            empty: &[80, 87, 80, 81, 83].map(ms),
        },
    );
    assert_eq!(comparison.floor, ms(39));
    assert_eq!(comparison.residual, ms(3));
    assert!(comparison.passes());
}

/// The gate must reject the shape stow#347 measured: a constant ~3.5s
/// paid before cargo starts — dozens of times the noise band at any
/// realistic build size.
#[test]
fn the_wall_clock_gate_rejects_the_pre_cargo_regression() {
    let ms = |millis| std::time::Duration::from_millis(millis);
    let cargo = [3200, 3250, 3180, 3220, 3210].map(ms);
    let stow = [6700, 6750, 6680, 6720, 6710].map(ms);
    assert!(!compare_wall_clock(&cargo, &stow, std::time::Duration::ZERO).passes());
}

/// The gate must reject a systematic +5% — the smallest bias stow#347's
/// acceptance criterion cares about — the moment it rises above the
/// samples' own spread.
#[test]
fn the_wall_clock_gate_rejects_a_five_percent_regression() {
    let ms = |millis| std::time::Duration::from_millis(millis);
    let cargo = [3200, 3230, 3170, 3210, 3190].map(ms);
    let stow = [3360, 3390, 3330, 3370, 3350].map(ms);
    assert!(!compare_wall_clock(&cargo, &stow, std::time::Duration::ZERO).passes());
}

/// …and it must accept the difference that is only noise: medians a
/// fraction of a percent apart with ordinary scatter stay inside the
/// measured band.
#[test]
fn the_wall_clock_gate_accepts_noise_level_differences() {
    let ms = |millis| std::time::Duration::from_millis(millis);
    let cargo = [3200, 3240, 3160, 3220, 3180].map(ms);
    let stow = [3210, 3250, 3170, 3230, 3190].map(ms);
    assert!(compare_wall_clock(&cargo, &stow, std::time::Duration::ZERO).passes());
}
