//! Stow CLI: rustc-wrapper that intercepts every compilation unit, looks up a
//! prebuilt artifact via the edge worker, and either injects the cached output
//! into Cargo's target directory or falls through to a normal `rustc` build.
//!
//! Public binaries:
//!
//! * `stow-cli` — the canonical entrypoint installed on user machines.
//! * `cargo-stow` — same binary exposed as a `cargo` subcommand.
//! * `stow` — short alias.
//!
//! All three resolve to [`run`].

// The wrapper's nested async serve chain overflows the default auto-trait
// evaluation depth when rustc proves `Send` for `async_main`'s future.
#![recursion_limit = "256"]

mod admission;
mod artifact_cache;
mod bucket_cache;
mod budget;
/// The verified cache-consumption chain `stow-build` reuses (stow#299).
///
/// Signed index fetch, digest-checked bundle download, cosign verification
/// and artifact injection — one implementation for the user CLI and the
/// trusted builder alike.
pub mod build_consume;
mod build_dirs;
mod build_script_cache;
mod cache_policy;
mod cargo_cmd;
mod cc;
mod circuit;
mod cli_args;
mod commands;
mod config;
mod daemon;
mod dep_info;
mod derive_gate;
mod edge_client;
mod facade;
mod fetch;
mod file_lock;
mod fuse_cow;
mod index;
pub mod index_schedule;
mod inject;
mod isolation;
mod local_socket;
mod lockfile_graph_cache;
mod lockfile_resolver;
mod miss_journal;
mod mold;
#[cfg(windows)]
pub mod msvc;
#[cfg(test)]
mod network_gate;
mod prefetch;
mod probe_memo;
mod profile_guard;
mod provenance;
mod reclaimable;
mod report;
mod resolve;
mod retry;
mod rustc_args;
#[cfg(any(windows, test))]
mod vs_instance;
pub use rustc_args::PreparedRustcArgs;
mod sandbox;
mod session_env;
mod state_db;
mod stats;
mod term_style;
#[cfg(test)]
mod test_edge;
mod test_sandbox;
mod toolchain;
mod unit_node;
mod verify;
pub use verify::github_index_namespace;
mod workspace_deps;

use stow_shim as wrapper_shim;
/// `cargo --unit-graph` reads — the build stage computes its consumable
/// set from the workspace's own unit graphs (stow#589).
pub use workspace_deps::{
    CARGO_CHANNEL_OVERRIDE, ExpandedDependencyGraph, expanded_dependency_graph,
    resolve_exact_dependency_graph,
};

/// The environment, working directory and cargo home a build's analysis
/// runs in; [`resolve_exact_dependency_graph`] answers for it.
pub use session_env::SessionEnv;

/// The variable a build's driver exports so its wrappers find the build's
/// session, and the id it carries.
pub use daemon::client::STOW_SESSION_ENV;
/// Replace the running daemon with an installed stow, as `stow update`
/// does.
pub use daemon::client::{Restarted, retire_onto};
/// The daemon's wire protocol, so a peer decoding frames — a stub daemon
/// standing in for the real one in integration tests — uses the product's
/// own types instead of reimplementing the format.
pub use daemon::protocol;
/// The Windows task that starts the daemon, so a test registers and removes
/// the task of its private runtime directory through the product's own
/// definition.
#[cfg(windows)]
pub use daemon::scheduled_task;
pub use daemon::session::SessionId;
/// Windows non-interactive daemon start helpers, so Windows integration tests
/// exercise direct detached daemon startup and interactive logon detection
/// directly without mutating the host's user accounts.
#[cfg(windows)]
pub use daemon::windows::has_interactive_logon_session;
/// What a wrapper says and the daemon answers about one invocation.
pub use daemon::wrapper as wrapper_protocol;
#[cfg(windows)]
pub use daemon::{Settings as DaemonSettings, StatusReply as DaemonStatusReply, status_of_direct};
/// Named `heel` identity construction and preparation, so Windows
/// integration tests exercise `stow-cli`'s own `AppContainer` grant path
/// against an isolated profile name without mutating `heel-id-stow`.
#[cfg(windows)]
pub use sandbox::{build_identity, prepare_identity};

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use stow_types::error::Context;
use stow_types::identity::DependencyCompileKeyIdentity;
use stow_types::public_cache::{
    Reach, UnitInvocation, UnitSide, UnitSource, detect_git_checkout,
    detect_registry_crate_version as shared_detect_registry_crate_version,
    normalized_cache_profile, stable_unit_identity,
};
use stow_types::rustc::{UncachedReason, UnitClass};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer as _};

use crate::artifact_cache::{
    DependencyCMetadataResolution, DependencyInstanceIdentity,
    load_cached_bundle_by_compile_key_for_instance, prepare_local_cache,
    record_materialized_bundle_outputs, record_materialized_local_build_outputs,
    remove_loaded_bundle_entry, resolve_dependency_c_metadata_json,
};
use crate::cli_args::{Cli, Command as CliCommand, WrapperCommandArgs};
use crate::config::StowConfig;
use crate::daemon::wrapper::{RustcDiagnostics, ServedOutput};
use crate::fetch::FetchRequest;
use crate::state_db::StateDb;
use crate::stats::{ServeSource, ServeStage};

pub(crate) const STOW_TRACE_WRAPPED_COMPILERS_ENV: &str = "STOW_TRACE_WRAPPED_COMPILERS";
/// When set to a path, stow writes a Chrome-trace JSON to that file describing
/// every instrumented span (`stow.startup`, `stow.project.context`,
/// `stow.edge.graph.query`, `stow.wrapper.invoke`, ...). The trace records
/// every span and event of stow's own crates regardless of `RUST_LOG`. Open
/// the file with <chrome://tracing> or perfetto.dev for a flame waterfall.
const STOW_TRACE_FILE_ENV: &str = "STOW_TRACE_FILE";

/// Holds the tracing-chrome flush guard, if a Chrome trace was requested.
///
/// The guard must outlive `block_on` so the trace file is fully flushed.
struct TracingGuard {
    _chrome: Option<tracing_chrome::FlushGuard>,
}

/// Entry point for all three stow binaries: runs the fast paths that
/// need no runtime, then [`run_command`], and turns a failure into the
/// process's exit code.
///
/// An error is written to stderr in its `Display` form. A `main` that
/// returns the `Result` prints `Error: {:?}` instead, which escapes the
/// backslashes of a Windows path and wraps the message in the error type's
/// internals.
pub fn run() -> std::process::ExitCode {
    stow_types::host_probe::dispatch();
    match try_run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// [`run`] without the report: the selected subcommand fails before it can
/// produce an exit status.
fn try_run() -> stow_types::error::Result<()> {
    // The daemon drops what it inherited before anything of its own is
    // opened, so this runs first.
    let args = process_args();
    if let [_, role, target, cargo_args @ ..] = args.as_slice()
        && role == workspace_deps::CONFIG_PROBE
    {
        return workspace_deps::write_project_inputs(target, cargo_args);
    }
    #[cfg(target_os = "linux")]
    if let [_, role, cache_dir] = args.as_slice()
        && role == fuse_cow::SERVE_FUSE
    {
        return fuse_cow::serve(Path::new(cache_dir)).wrap_err("serve build-dir FUSE mount");
    }
    if daemon::is_serving(&args) {
        daemon::prepare_process(&args)?;
    }
    if let Some(status) = delegate_to_capture()? {
        std::process::exit(status);
    }
    // Thin-client wrapper fast path (stow#610): bypass rustls crypto provider
    // setup, tracing init (unless STOW_TRACE_WRAPPED_COMPILERS is set), tokio
    // runtime creation, and the 16 MiB stow-main thread spawn.
    let status = if let Some(wrapper) = parse_wrapper_fast_path(&args) {
        run_wrapper_fast_path(wrapper)?
    } else {
        run_command()?
    };
    // The one place a command's failure ends the process — `run_command`
    // has returned, so everything the command owned — its mirror, its
    // scratch directory, the runtime, the tracing guard — has been
    // dropped before the exit (stow#652). The state database was closed
    // before that: `async_main` closes it ahead of returning (stow#682).
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

/// Wrapper invocation parsed directly from argv without invoking `clap` or
/// spinning up an async runtime (stow#610).
enum FastWrapper {
    Rustc(WrapperCommandArgs),
    Cc(WrapperCommandArgs),
    BuildScript(WrapperCommandArgs),
    TestRunner(WrapperCommandArgs),
}

fn parse_wrapper_fast_path(args: &[OsString]) -> Option<FastWrapper> {
    let role = args.get(1).and_then(|arg| arg.to_str())?;
    if role != "rustc" && role != "cc" && role != "build-script" && role != "test-runner" {
        return None;
    }
    let rest = args.get(2..)?;
    let (executable, wrapped_args) = match rest.first() {
        Some(first) if first == "--" => {
            let executable = rest.get(1)?.clone();
            (executable, rest[2..].to_vec())
        }
        Some(first) if !first.as_encoded_bytes().starts_with(b"-") => {
            (first.clone(), rest[1..].to_vec())
        }
        _ => return None,
    };
    let command = WrapperCommandArgs {
        executable,
        wrapped_args,
    };
    Some(match role {
        "rustc" => FastWrapper::Rustc(command),
        "cc" => FastWrapper::Cc(command),
        "build-script" => FastWrapper::BuildScript(command),
        _ => FastWrapper::TestRunner(command),
    })
}

fn run_wrapper_fast_path(
    wrapper: FastWrapper,
) -> stow_types::error::Result<std::process::ExitStatus> {
    let _tracing_guard =
        wrapper_tracing_requested(std::env::var_os(STOW_TRACE_WRAPPED_COMPILERS_ENV).as_deref())
            .then(install_tracing);
    match wrapper {
        FastWrapper::Rustc(command) => run_rustc_wrapper(&command),
        FastWrapper::Cc(command) => run_cc_wrapper(&command),
        FastWrapper::BuildScript(command) => run_build_script_wrapper(&command),
        FastWrapper::TestRunner(command) => test_sandbox::run_test_runner(&command),
    }
}

/// Installs tracing when the invocation allows it, builds a tokio
/// runtime, runs [`async_main`] on the `stow-main` thread, and returns the
/// command's exit status.
fn run_command() -> stow_types::error::Result<std::process::ExitStatus> {
    // `sigstore`'s `sigstore-trust-root` feature pulls `tough`, which depends
    // on `rustls` with default features — that compiles in `aws_lc_rs`
    // alongside the `ring` provider selected by `zenwave`, `sqlx`, and
    // reqwest 0.12. `tough`'s rustls dep cannot be reconfigured, so rustls
    // cannot auto-select a provider; install `ring` explicitly before any
    // TLS client is built.
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| stow_types::error::Error::msg("install ring CryptoProvider"))?;
    let _tracing_guard = should_install_tracing().then(install_tracing);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .wrap_err("create tokio runtime for stow cli")?;
    // `block_on` drives the whole command on the thread that calls it, and
    // the main thread's stack is whatever the executable's headers reserve
    // — a megabyte on Windows. stow's command futures nest deeply (resolve,
    // mirror build, prefetch, verification, each holding the config and its
    // graphs), so that megabyte is a ceiling the call graph can grow into
    // rather than a bound anyone chose. Run it on a thread whose stack size
    // is stated instead.
    std::thread::Builder::new()
        .name("stow-main".to_owned())
        .stack_size(MAIN_STACK_BYTES)
        .spawn(move || {
            let result = runtime.block_on(async_main());
            // The command returns when its main future does. Dropping the
            // runtime instead waits for whatever is still running on it —
            // a build sat out a trust-store scan that way (stow#624) — so
            // what a command owes, its main future awaits, the way the
            // session's drain does (stow#618).
            runtime.shutdown_background();
            result
        })
        .wrap_err("spawn the stow main thread")?
        .join()
        .map_err(|_| stow_types::error::Error::msg("the stow main thread panicked"))?
}

/// Stack for the thread every command runs on.
///
/// Sixteen megabytes: large enough that the nesting depth of a command is
/// not a platform-dependent cliff, small enough to be a rounding error
/// against the process this tool exists to make faster.
const MAIN_STACK_BYTES: usize = 16 * 1024 * 1024;

/// The process arguments as the CLI parser sees them.
///
/// Cargo runs an external subcommand as `cargo-stow stow <args>`, repeating
/// the subcommand name as `argv[1]`; that word is dropped so `cargo stow
/// check` and `stow check` parse identically. A binary started under one of
/// the wrapper names (the shims are this executable, symlinked on Unix and
/// copied on Windows) parses the `rustc`/`cc` subcommand line that name
/// stands for.
pub(crate) fn process_args() -> Vec<OsString> {
    expand_wrapper_role(strip_cargo_subcommand_word(std::env::args_os().collect()))
}

fn expand_wrapper_role(args: Vec<OsString>) -> Vec<OsString> {
    let Some((program, wrapped)) = args.split_first() else {
        return args;
    };
    // An internal `__`-namespaced subcommand is the runtime addressing
    // itself, not a wrapped compiler call — the detached miss drain
    // respawns current_exe, which is the shim's own name on platforms
    // where current_exe does not resolve through the shim (stow#317). The
    // daemon a wrapper starts is the same: it runs as itself.
    if wrapped
        .first()
        .and_then(|arg| arg.to_str())
        .is_some_and(|arg| arg.starts_with("__") || arg == "daemon")
    {
        return args;
    }
    if let Some(role) = wrapper_shim::WrapperRole::from_program(Path::new(program)) {
        let mut expanded = Vec::with_capacity(args.len() + 2);
        expanded.push(program.clone());
        expanded.extend(role.runtime_args(wrapped));
        return expanded;
    }
    if let Some(real_exe) = wrapper_shim::resolve_build_script_real_exe(Path::new(program)) {
        let mut expanded = Vec::with_capacity(args.len() + 2);
        expanded.push(program.clone());
        expanded.push(OsString::from("build-script"));
        expanded.push(real_exe.into_os_string());
        expanded.extend(wrapped.iter().cloned());
        return expanded;
    }
    args
}

/// Inside a trusted build sandbox the rustc wrapper belongs to the capture
/// executable, not this runtime. The wrapper is this runtime under another
/// name, so it runs `stow-capture` from its own directory with the same
/// arguments and returns that exit status.
fn delegate_to_capture() -> stow_types::error::Result<Option<i32>> {
    let args: Vec<OsString> = std::env::args_os().collect();
    let Some((program, wrapped)) = args.split_first() else {
        return Ok(None);
    };
    let program = Path::new(program);
    let delegates = wrapper_shim::WrapperRole::from_program(program)
        .is_some_and(wrapper_shim::WrapperRole::delegates_to_capture);
    if !delegates {
        return Ok(None);
    }
    let capture = wrapper_shim::capture_executable_beside(program);
    let status = std::process::Command::new(&capture)
        .arg("rustc")
        .args(wrapped)
        .status()
        .wrap_err_with(|| format!("run capture wrapper {}", capture.display()))?;
    Ok(Some(status.code().unwrap_or(1)))
}

fn strip_cargo_subcommand_word(mut args: Vec<OsString>) -> Vec<OsString> {
    let invoked_as_cargo_subcommand = args
        .first()
        .and_then(|program| Path::new(program).file_stem())
        .is_some_and(|stem| stem == "cargo-stow")
        && args.get(1).is_some_and(|word| word == "stow");
    if invoked_as_cargo_subcommand {
        args.remove(1);
    }
    args
}

fn is_wrapper_args(args: &[OsString]) -> bool {
    matches!(
        args.get(1).map(OsString::as_os_str),
        Some(arg) if arg == "rustc" || arg == "cc" || arg == "build-script" || arg == "test-runner"
    )
}

fn is_wrapper_invocation() -> bool {
    is_wrapper_args(&process_args())
}

fn should_install_tracing() -> bool {
    let trace_wrapped =
        wrapper_tracing_requested(std::env::var_os(STOW_TRACE_WRAPPED_COMPILERS_ENV).as_deref());
    should_install_tracing_for_args(&process_args(), trace_wrapped)
}

/// Every non-wrapper command except the serving daemon installs a tracing
/// subscriber; wrapper invocations skip tracing setup completely unless
/// `STOW_TRACE_WRAPPED_COMPILERS` is set (stow#610).
fn should_install_tracing_for_args(args: &[OsString], trace_wrapped: bool) -> bool {
    // The daemon logs to its own file, installed once its runtime
    // directory is known.
    if daemon::is_serving(args) {
        return false;
    }
    if is_wrapper_args(args) {
        return trace_wrapped;
    }
    true
}

/// Whether `STOW_TRACE_WRAPPED_COMPILERS` (`value`) asks for a wrapper's
/// tracing: set, and not `0`.
pub(crate) fn wrapper_tracing_requested(value: Option<&OsStr>) -> bool {
    value.is_some_and(|value| value != "0")
}

/// What the subscriber's filter and trace file read from the environment.
/// A wrapper that is not asked to trace is held to the default filter and
/// no trace file: hundreds of them run per build, and they print only the
/// warnings the daemon sends back.
fn tracing_inputs(
    is_wrapper: bool,
    trace_requested: bool,
    rust_log: Option<String>,
    trace_file: Option<PathBuf>,
) -> (Option<String>, Option<PathBuf>) {
    if is_wrapper && !trace_requested {
        (None, None)
    } else {
        (rust_log, trace_file)
    }
}

#[tracing::instrument(name = "stow.startup", skip_all, fields(subcommand))]
async fn async_main() -> stow_types::error::Result<std::process::ExitStatus> {
    let args = process_args();
    let cli = parse_cli_or_exit(&args)?;
    let span = tracing::Span::current();
    span.record("subcommand", subcommand_name(&cli.command));
    // The process's one handle on the state database: every config the
    // command loads shares it, so this is the only place that has to
    // know what is open.
    let state_db = StateDb::default();
    let result = Box::pin(run_cli(cli, &state_db)).await;
    // Closed on every path, before the runtime goes away (stow#682).
    state_db.close().await;
    result
}

/// Run the parsed command and return the exit status the process owes
/// its caller. Nothing below here ends the process: every path returns,
/// so [`async_main`] closes the state database behind it (stow#682).
async fn run_cli(
    cli: Cli,
    state_db: &StateDb,
) -> stow_types::error::Result<std::process::ExitStatus> {
    // The cargo commands end with cargo's own exit status and the
    // wrapper roles with their compiler's; every other command either
    // fails or ends with success.
    let done = match cli.command {
        CliCommand::Check(command) => {
            return Box::pin(cargo_cmd::run("check", command, state_db)).await;
        }
        CliCommand::Build(command) => {
            return Box::pin(cargo_cmd::run("build", command, state_db)).await;
        }
        CliCommand::Test(command) => {
            return Box::pin(cargo_cmd::run("test", command, state_db)).await;
        }
        CliCommand::Run(command) => {
            return Box::pin(cargo_cmd::run("run", command, state_db)).await;
        }
        CliCommand::Clippy(command) => {
            return Box::pin(cargo_cmd::run("clippy", command, state_db)).await;
        }
        CliCommand::Bench(command) => {
            return Box::pin(cargo_cmd::run("bench", command, state_db)).await;
        }
        CliCommand::Doc(command) => {
            return Box::pin(cargo_cmd::run("doc", command, state_db)).await;
        }
        CliCommand::Nextest(command) => {
            return Box::pin(cargo_cmd::run("nextest", command, state_db)).await;
        }
        CliCommand::Daemon(args) => daemon::run(args).await,
        CliCommand::Rustc(command) => return run_rustc_wrapper(&command),
        CliCommand::Cc(command) => return run_cc_wrapper(&command),
        CliCommand::BuildScript(command) => return run_build_script_wrapper(&command),
        CliCommand::TestRunner(command) => return test_sandbox::run_test_runner(&command),
        CliCommand::Predict(command) => Box::pin(cargo_cmd::predict(command, state_db)).await,
        CliCommand::Setup(args) => commands::setup_project(args, state_db).await,
        CliCommand::Uninstall => commands::uninstall_project(state_db).await,
        CliCommand::Update => commands::update_self().await,
        CliCommand::Status => commands::status_project(state_db).await,
        CliCommand::Stats(args) => commands::stats_command(args, state_db).await,
        CliCommand::Gc(args) => commands::gc_project(args, state_db).await,
        CliCommand::Clean(args) => commands::clean_project(args, state_db).await,
        CliCommand::CheckArtifact(command) => commands::check_artifact(command, state_db).await,
        CliCommand::FetchArtifact(command) => commands::fetch_artifact(command, state_db).await,
        CliCommand::Index(args) => match args.command {
            cli_args::IndexCommand::Refresh(args) => commands::index_refresh(args, state_db).await,
            cli_args::IndexCommand::Status => commands::index_status(state_db).await,
        },
        CliCommand::PurgeCacheDir(command) => commands::purge_cache_dirs(command).await,
        CliCommand::DrainMisses(args) => miss_journal::drain(&args.target_dir, state_db).await,
        CliCommand::CatalogSchema => {
            use std::io::Write as _;
            let mut stdout = std::io::stdout().lock();
            writeln!(
                stdout,
                "{:08x}",
                state_db::tier_schema_identity().cast_unsigned()
            )
            .wrap_err("write tier catalog schema identity")
        }
    };
    done.map(|()| std::process::ExitStatus::default())
}

const fn subcommand_name(command: &CliCommand) -> &'static str {
    match command {
        CliCommand::Check(_) => "check",
        CliCommand::Build(_) => "build",
        CliCommand::Test(_) => "test",
        CliCommand::Run(_) => "run",
        CliCommand::Clippy(_) => "clippy",
        CliCommand::Bench(_) => "bench",
        CliCommand::Doc(_) => "doc",
        CliCommand::Nextest(_) => "nextest",
        CliCommand::Predict(_) => "predict",
        CliCommand::Setup(_) => "setup",
        CliCommand::Uninstall => "uninstall",
        CliCommand::Update => "update",
        CliCommand::Status => "status",
        CliCommand::Stats(_) => "stats",
        CliCommand::Gc(_) => "gc",
        CliCommand::Clean(_) => "clean",
        CliCommand::CheckArtifact(_) => "check-artifact",
        CliCommand::FetchArtifact(_) => "fetch-artifact",
        CliCommand::Index(_) => "index",
        CliCommand::Rustc(_) => "rustc",
        CliCommand::Cc(_) => "cc",
        CliCommand::BuildScript(_) => "build-script",
        CliCommand::TestRunner(_) => "test-runner",
        CliCommand::Daemon(_) => "daemon",
        CliCommand::PurgeCacheDir(_) => "purge-cache-dir",
        CliCommand::DrainMisses(_) => "drain-misses",
        CliCommand::CatalogSchema => "catalog-schema",
    }
}

fn run_passthrough_status(
    executable: &OsString,
    env: &[(OsString, OsString)],
    wrapped_args: &[std::ffi::OsString],
) -> stow_types::error::Result<std::process::ExitStatus> {
    std::process::Command::new(executable)
        .args(wrapped_args)
        .envs(env.iter().cloned())
        .status()
        .wrap_err("failed to spawn wrapped compiler")
}

/// Spawn `rustc` / `clippy-driver`, spilling long argument lists into a
/// temporary `@response_file` on Windows so per-crate `-L` search paths never
/// exceed `CreateProcessW`'s 32,767-character limit (stow#1858).
fn run_rustc_passthrough_status(
    executable: &OsString,
    wrapped_args: &[std::ffi::OsString],
) -> stow_types::error::Result<std::process::ExitStatus> {
    let prepared = rustc_args::PreparedRustcArgs::for_spawn(executable, wrapped_args)
        .wrap_err("prepare rustc response file")?;
    run_passthrough_status(executable, &[], prepared.args())
}

/// Maximum bytes captured per stream (`stdout` and `stderr` independently) for
/// a locally cached `rustc` or `clippy-driver` invocation (`stow#1879`).
/// Exceeding the limit fails closed: live output still streams to Cargo, while
/// the daemon refuses to store the entry so truncated diagnostics are never
/// replayed.
const MAX_CACHED_RUSTC_DIAGNOSTIC_BYTES: usize = daemon::protocol::MAX_RUSTC_STREAM_BYTES;

/// Run `rustc` or `clippy-driver` while forwarding every `stdout` and `stderr`
/// byte live to this process's own streams (preserving Cargo's pipelined
/// artifact notifications) and tee-capturing both streams up to
/// [`MAX_CACHED_RUSTC_DIAGNOSTIC_BYTES`] per stream (`stow#1879`).
///
/// Returns `(exit_status, diagnostics, truncated)`. When `truncated` is `true`,
/// `diagnostics` is cleared so callers never ship or store partial output.
fn run_rustc_capturing_output(
    executable: &OsString,
    wrapped_args: &[std::ffi::OsString],
) -> stow_types::error::Result<(std::process::ExitStatus, RustcDiagnostics, bool)> {
    use std::process::Stdio;

    let prepared = rustc_args::PreparedRustcArgs::for_spawn(executable, wrapped_args)
        .wrap_err("prepare rustc response file")?;
    let mut child = std::process::Command::new(executable)
        .args(prepared.args())
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .wrap_err_with(|| format!("execute rustc {}", Path::new(executable).display()))?;
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let stdout_handle = scope.spawn(move || {
            child_stdout.map_or_else(
                || Ok((Vec::new(), false)),
                |reader| {
                    pipe_and_capture_stream(
                        reader,
                        io::stdout().lock(),
                        MAX_CACHED_RUSTC_DIAGNOSTIC_BYTES,
                    )
                },
            )
        });
        let stderr_res = child_stderr.map_or_else(
            || Ok((Vec::new(), false)),
            |reader| {
                pipe_and_capture_stream(
                    reader,
                    io::stderr().lock(),
                    MAX_CACHED_RUSTC_DIAGNOSTIC_BYTES,
                )
            },
        );
        let stdout_res = stdout_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("rustc stdout capture thread panicked")));
        (stdout_res, stderr_res)
    });

    let status = child.wait().wrap_err("wait for rustc")?;
    let (diagnostics, truncated) = compiler_diagnostics(stdout_res?, stderr_res?);
    Ok((status, diagnostics, truncated))
}

fn compiler_diagnostics(
    (stdout, stdout_truncated): (Vec<u8>, bool),
    (stderr, stderr_truncated): (Vec<u8>, bool),
) -> (RustcDiagnostics, bool) {
    let truncated = stdout_truncated
        || stderr_truncated
        || !daemon::protocol::rustc_output_fits(&stdout, &stderr);
    let diagnostics = if truncated {
        RustcDiagnostics::default()
    } else {
        RustcDiagnostics { stdout, stderr }
    };
    (diagnostics, truncated)
}

/// Whether this unit has to be compiled locally because one of the
/// dependencies cargo hands it on the command line was compiled locally
/// in this build.
///
/// Every cache path would otherwise serve an artifact compiled against
/// CI's copy of that dependency while cargo passes the local copy, and
/// rustc rejects the pair outright (E0460/E0463) — the build fails rather
/// than merely running slower.
fn must_build_locally(
    parsed: &rustc_args::ParsedRustcArgs,
    target: &str,
    local_marks: Option<&provenance::LocalBuildMarks>,
) -> bool {
    let Some(dependency) =
        local_marks.and_then(|marks| marks.locally_built_dependency(target, &parsed.extern_crates))
    else {
        return false;
    };
    tracing::debug!(
        crate_name = %parsed.crate_name,
        %dependency,
        target,
        "dependency was compiled locally in this build; compiling this unit locally too"
    );
    true
}

/// Parameters for delegating a sandboxed `rustc --emit=dep-info` probe to the
/// thin-client wrapper inside Cargo's confinement boundary (`stow#1927`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepInfoProbeRequest {
    pub(crate) expansion: Option<daemon::wrapper::Expansion>,
    pub(crate) executable: PathBuf,
    pub(crate) args: Vec<OsString>,
    pub(crate) temp_dir: PathBuf,
}

/// Outcome of a wrapper-executed sandboxed `rustc --emit=dep-info` probe
/// (`stow#1927`), passed on the follow-up pass of [`decide_rustc_invocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbedDepInfo {
    /// Raw UTF-8 `.d` contents emitted by the wrapper's sandboxed `rustc`.
    Content(String, Option<[u8; 32]>),
    /// Probe could not execute or `rustc` exited non-zero.
    Failed(String),
}

/// The decision one rustc invocation gets, with nothing done yet: the
/// facade has not exited and rustc has not run.
///
/// Splitting the decision from its execution is what lets a session answer
/// a facade over its socket while the facade runs the compiler itself.
enum Outcome {
    /// The unit's outputs are in the target directory. The payload is
    /// the stdout/stderr output (replayed diagnostics plus synthesized
    /// artifact notifications) the deciding process computed — written only by
    /// the process cargo spawned, at the `exit(0)` it earns (stow#633,
    /// stow#1879).
    Served(ServedOutput),
    /// Nothing serves this unit; the real compiler has to run, and
    /// [`finish_rustc_compile`] finishes the work afterwards.
    Compile(Box<PostCompile>),
    /// Direct-mode dep-info snapshots could not settle this unit; delegate the
    /// `rustc --emit=dep-info` probe to the wrapper inside Cargo's confinement
    /// sandbox before completing the decision (`stow#1927`).
    NeedDepInfoProbe(Box<DepInfoProbeRequest>),
}

/// Whether a locally compiled artifact keeps an existing L1 entry for the same
/// cache key or atomically replaces it (when `must_build_locally` forced a
/// local rebuild because an upstream dependency rebuilt locally, `stow#1881`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalStoreMode {
    KeepExisting,
    ReplaceExisting,
}

/// The bookkeeping that only exists once a real compiler has run: the stable
/// aliases, the output metadata, and the local cache entry this build's
/// own outputs become for the next one.
#[derive(Debug)]
pub struct PostCompile {
    fresh_archives: Vec<std::sync::Arc<inject::debug_files::FreshArchive>>,
    /// `None` for an invocation stow could not parse — a probe, a custom
    /// workspace wrapper, or a rustc command line it does not understand.
    /// There is nothing to record.
    parsed: Option<rustc_args::ParsedRustcArgs>,
    /// Which compiler driver ran (`rustc` or `clippy-driver`).
    driver: toolchain::InvocationDriver,
    /// The invocation's environment as the session learned it: the
    /// `Plan` frame's values.
    env: daemon::wrapper::InvocationEnv,
    /// How long the real compiler ran, set once it has: the compile time a
    /// later local hit on the stored unit reports as saved.
    compile_time: std::time::Duration,
    /// Captured `stdout` and `stderr` bytes when [`Self::capture_diagnostics`]
    /// was set (`stow#1879`).
    diagnostics: RustcDiagnostics,
    /// Whether captured diagnostics exceeded [`MAX_CACHED_RUSTC_DIAGNOSTIC_BYTES`];
    /// when `true`, local cache storage is skipped (fail-closed).
    diagnostics_truncated: bool,
    /// Whether the thin-client wrapper should tee-capture `stdout` and `stderr`
    /// while streaming them live.
    capture_diagnostics: bool,
    /// The serve map ruled the unit out before any lookup ran: its
    /// compile still owes the miss outcome the lookup would have
    /// recorded.
    owes_miss: bool,
    /// Whether storing this compile's outputs replaces a stale L1 entry for
    /// the same cache key (`stow#1881`).
    local_store_mode: LocalStoreMode,
    /// Compiler-driven dep-info discovery result captured during `plan` (when
    /// performed) so post-compile local storage reuses the exact same input
    /// digest without re-parsing or probing a second time (`stow#1880`,
    /// `stow#1927`).
    discovered: Option<dep_info::DiscoveredInputs>,
}

impl Default for PostCompile {
    fn default() -> Self {
        Self::raw()
    }
}

impl PostCompile {
    /// A compile with no bookkeeping at all.
    fn raw() -> Self {
        Self {
            parsed: None,
            driver: toolchain::InvocationDriver::Rustc,
            env: daemon::wrapper::InvocationEnv::default(),
            compile_time: std::time::Duration::ZERO,
            diagnostics: RustcDiagnostics::default(),
            diagnostics_truncated: false,
            capture_diagnostics: false,
            owes_miss: false,
            local_store_mode: LocalStoreMode::KeepExisting,
            discovered: None,
            fresh_archives: Vec::new(),
        }
    }
}

/// Record the marker that this unit compiles locally in this build.
fn record_local_build_mark(
    parsed: &rustc_args::ParsedRustcArgs,
    target: &str,
    local_marks: Option<&provenance::LocalBuildMarks>,
) {
    let Some(marks) = local_marks else {
        return;
    };
    log_nonfatal_result(
        "failed to record a locally built crate for this build",
        marks.record_local_build(
            target,
            &parsed.crate_name,
            &parsed.extra_filename,
            parsed.out_dir.as_deref(),
        ),
    );
}

/// Decide to compile, recording the local-build marker first.
///
/// The marker is recorded before the compile, not after it. Cargo
/// pipelines: it starts a consumer as soon as this unit emits its
/// metadata, which happens while rustc is still finishing, so a marker
/// written afterwards arrives too late to stop the consumer from taking a
/// cached artifact that was compiled against a different copy.
///
/// The marker's target key — the unit's own compile target: the spelled
/// `--target`, else the host triple this build's rustc compiles for. A
/// dependent checks under its own target the same way, so a host-side
/// unit on a `--target` build marks and is found under the host triple.
fn compile(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    capture_diagnostics: bool,
    mark_target: Option<&str>,
    local_marks: Option<&provenance::LocalBuildMarks>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    discovered: Option<dep_info::DiscoveredInputs>,
) -> Outcome {
    if let Some(target) = mark_target {
        record_local_build_mark(parsed, target, local_marks);
    }
    Outcome::Compile(Box::new(PostCompile {
        parsed: Some(parsed.clone()),
        driver,
        env: invocation_env.clone(),
        compile_time: std::time::Duration::ZERO,
        diagnostics: RustcDiagnostics::default(),
        diagnostics_truncated: false,
        capture_diagnostics,
        owes_miss: false,
        local_store_mode: LocalStoreMode::KeepExisting,
        discovered,
        fresh_archives: Vec::new(),
    }))
}

fn compile_replacing_stale(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    capture_diagnostics: bool,
    mark_target: Option<&str>,
    local_marks: Option<&provenance::LocalBuildMarks>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    discovered: Option<dep_info::DiscoveredInputs>,
) -> Outcome {
    let mut outcome = compile(
        parsed,
        driver,
        capture_diagnostics,
        mark_target,
        local_marks,
        invocation_env,
        discovered,
    );
    if let Outcome::Compile(post) = &mut outcome {
        post.local_store_mode = LocalStoreMode::ReplaceExisting;
    }
    outcome
}

/// Finish the work a real compile leaves behind, and return the identity
/// it resolved to — `None` when the invocation was unparseable or the
/// artifact's identity could not be worked out (already warned). Callers
/// minting misses from compile observations treat `None` as "not
/// observed": a unit whose extern resolution failed is never minted
/// (stow#317).
///
/// # Errors
///
/// Only the build-script output check — it cannot write what it checks,
/// because cargo owns `build-script-build`: stow copying onto a path
/// cargo may already have hardlinked to the source turns `fs::copy`'s
/// truncate into a zeroed shared inode (stow#347). Everything else is
/// best effort and logged.
#[allow(clippy::too_many_lines)]
async fn finish_rustc_compile(
    post: &PostCompile,
    success: bool,
    local_base: Option<&WrapperEnvBase>,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
) -> stow_types::error::Result<Option<artifact_cache::LocalBuildArtifact>> {
    let Some(parsed) = post.parsed.as_ref() else {
        return Ok(None);
    };
    let mut artifact = None;
    if success {
        if let Some(planned) = &post.env.custom_target {
            let mut current = post.env.clone();
            current.custom_target = None;
            let actual = resolve_cache_target(
                parsed,
                &env_cache.toolchain,
                env_cache.toolchain_file_hashes(),
                &current,
            )
            .await;
            if actual.as_ref().ok() != Some(planned.as_ref()) {
                tracing::warn!(crate_name = %parsed.crate_name, "target specification changed during compilation, skipping local store");
                return Ok(None);
            }
        }
        if let Some(base) = local_base {
            match resolve_local_build_artifact(
                base,
                parsed,
                &post.driver,
                &ctx.in_flight,
                ctx.unit_nodes(),
                env_cache,
                ctx,
                &post.env,
                post.discovered.as_ref(),
            )
            .await
            {
                Ok(LocalBuildResolution::Resolved(build)) => {
                    let mut build = *build;
                    for archive in &post.fresh_archives {
                        build.retain_original_archive(archive)?;
                    }
                    build.compile_millis = duration_millis(post.compile_time);
                    build.replace_existing =
                        post.local_store_mode == LocalStoreMode::ReplaceExisting;
                    let mut has_dep_info = false;
                    match read_tracked_env_deps(
                        parsed,
                        &build.outputs,
                        post.env.cwd().ok().flatten(),
                    )
                    .await
                    {
                        Ok(Some(env_deps)) => {
                            build.env_deps = env_deps;
                            has_dep_info = true;
                        }
                        Ok(None) => {}
                        Err(error) => {
                            tracing::warn!(
                                error = %error,
                                crate_name = %parsed.crate_name,
                                "failed to read dep-info after successful rustc build; skipping local store"
                            );
                        }
                    }
                    // A resolved unit is keyed by construction — the
                    // classification inside `resolve_local_build_artifact`
                    // already excluded every uncached shape. Refuse to store
                    // when diagnostics were truncated or were not captured so
                    // no local hit ever replays incomplete diagnostics
                    // (`stow#1879`).
                    if post.diagnostics_truncated {
                        tracing::warn!(
                            crate_name = %parsed.crate_name,
                            "skipping local cache store because compiler diagnostics exceeded the capture limit"
                        );
                    } else if post.capture_diagnostics
                        && has_dep_info
                        && base.config.cache.local(&build.identity.source)
                    {
                        let stderr = if parsed.requests_json_artifact_notifications() {
                            stow_types::rustc::strip_artifact_notification_lines(
                                &post.diagnostics.stderr,
                            )
                        } else {
                            post.diagnostics.stderr.clone()
                        };
                        build.diagnostics = RustcDiagnostics {
                            stdout: post.diagnostics.stdout.clone(),
                            stderr,
                        };
                        log_nonfatal_result(
                            "failed to store locally built artifact in the stow cache",
                            store_local_build_prepared(
                                &base.config,
                                parsed,
                                &mut build,
                                base.host_target(),
                            )
                            .await,
                        );
                    }
                    if build.resolved_entry_key.is_none()
                        && !build.dependencies.externs.is_empty()
                        && let Ok(Some(entry_key)) = artifact_cache::resolve_local_entry_key(
                            &base.config,
                            parsed,
                            &build,
                            base.host_target(),
                        )
                        .await
                    {
                        build.resolved_entry_key = Some(entry_key);
                    }
                    let alias_extra_filename = build.alias_extra_filename();
                    log_nonfatal_result(
                        "failed to materialize stable local build aliases after successful rustc build",
                        inject::materialize_local_build_stable_aliases(
                            parsed,
                            &build.identity,
                            &alias_extra_filename,
                            base.host_target(),
                            &base.config.exec_write_gate,
                        )
                        .await,
                    );
                    log_nonfatal_result(
                        "failed to record materialized stow output metadata after local rustc build",
                        record_materialized_local_build_outputs(
                            &base.config,
                            parsed,
                            &build,
                            base.host_target(),
                        )
                        .await,
                    );
                    if !parsed.is_proc_macro()
                        && !env_cache
                            .macro_free
                            .requires_expansion(&build.dependencies.externs)
                    {
                        env_cache
                            .macro_free
                            .record(&build.identity.c_metadata, build.instance());
                    }
                    artifact = Some(build);
                }
                // A dependency whose bookkeeping genuinely never landed —
                // a path or git dependency, or a store this build skipped.
                // This used to be a silent drop, which is how stow#618
                // stayed hidden; the debug line names the crate and the
                // extern that has no row.
                Ok(LocalBuildResolution::UnrecordedExtern { extern_path }) => {
                    tracing::debug!(
                        crate_name = %parsed.crate_name,
                        extern_path,
                        "not storing locally built unit: an extern's bookkeeping was never recorded"
                    );
                }
                Ok(LocalBuildResolution::NotAnArtifactUnit) => {}
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        crate_name = %parsed.crate_name,
                        "failed to resolve local artifact identity after successful rustc build"
                    );
                }
            }
        }
        if parsed.is_build_script() && parsed.out_dir.is_some() {
            // The binary and its alias are named for the host the
            // build's rustc reports.
            check_build_script_output(parsed, env_cache.toolchain.host_target())?;
        }
    }
    Ok(artifact)
}

/// Store a freshly compiled unit's outputs in the local cache, recording every
/// tracked `# env-dep:` rustc wrote to its `.d` dep-info so the entry is
/// partitioned and validated against future invocations' environments
/// (`stow#1857`, `stow#1922`).
#[cfg(test)]
async fn store_local_build(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    build: &mut artifact_cache::LocalBuildArtifact,
    host: &str,
) -> stow_types::error::Result<()> {
    let Some(env_deps) = read_tracked_env_deps(parsed, &build.outputs, None).await? else {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            "skipping local cache store because invocation did not emit dep-info"
        );
        return Ok(());
    };
    build.env_deps = env_deps;
    store_local_build_prepared(config, parsed, build, host).await
}

async fn store_local_build_prepared(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    build: &mut artifact_cache::LocalBuildArtifact,
    host: &str,
) -> stow_types::error::Result<()> {
    let stored = artifact_cache::store_local_build_outputs(config, parsed, build, host).await?;
    if let Some(stored) = stored {
        build.resolved_entry_key = Some(stored.entry_key.clone());
        if stored.bucket_portable {
            let tier = state_db::CacheTier::for_local_reach(build.reach);
            bucket_cache::enqueue_rust_upload(
                config,
                tier,
                &build.rustc_version,
                &build.target,
                stored.entry_key.as_str(),
            );
        }
    }
    Ok(())
}

/// Every tracked `# env-dep:` recorded by rustc in this compile's `.d`
/// dep-info file.
///
/// Cargo's ephemeral per-target-dir `OUT_DIR` is stripped (and `OUT_DIR`-rooted
/// env-dep values normalized to `$OUT_DIR/...`) only when this invocation
/// actually carries a build-script `OUT_DIR` and scanning `outputs` confirms
/// that no compiled output embeds raw `OUT_DIR` bytes (`stow#1922`). Crates
/// that embed `env!("OUT_DIR")` directly (which `--remap-path-prefix` does not
/// rewrite) keep their raw `OUT_DIR` env-dep, pinning the entry locally and
/// preventing remote bucket upload.
///
/// Returns `Ok(None)` when the invocation did not emit `dep-info`: without
/// `.d`, stow cannot prove which environment variables the compile read, so
/// callers must refuse storing the outputs into the local cache (`stow#1878`).
async fn read_tracked_env_deps(
    parsed: &rustc_args::ParsedRustcArgs,
    outputs: &[artifact_cache::LocalBuildOutput],
    cwd: Option<PathBuf>,
) -> stow_types::error::Result<Option<Vec<stow_types::rustc::EnvDep>>> {
    if !parsed.emit.contains("dep-info") {
        return Ok(None);
    }
    let path = parsed.output_dep_info_path().ok_or_else(|| {
        stow_types::stow_error!("`{}` has no dep-info path to read", parsed.crate_name)
    })?;
    let dep_info = async_fs::read_to_string(&path)
        .await
        .wrap_err_with(|| format!("read dep-info {}", path.display()))?;
    let mut raw_env_deps = stow_types::rustc::parse_dep_info_env_deps(&dep_info);
    let out_dir = parsed.build_script_out_dir.as_deref();
    let Some(out_dir) = out_dir else {
        return Ok(Some(raw_env_deps));
    };
    if outputs.is_empty() {
        return Ok(Some(raw_env_deps));
    }

    let out_dir_owned = out_dir.to_path_buf();
    let recorded_out_dir_values: Vec<String> = raw_env_deps
        .iter()
        .filter(|dep| stow_types::rustc::is_ephemeral_out_dir_env(&dep.name))
        .filter_map(|dep| dep.value.as_ref().filter(|v| !v.is_empty()).cloned())
        .collect();
    let output_paths: Vec<PathBuf> = outputs.iter().map(|output| output.source.clone()).collect();
    let normalized =
        stow_types::rustc::parse_tracked_env_deps_with_out_dir(&dep_info, Some(out_dir));
    let pinned = tokio::task::spawn_blocking(move || {
        if !build_consume::relocatable_env_paths(&dep_info, &out_dir_owned, cwd.as_deref()) {
            return true;
        }
        let mut candidates = Vec::with_capacity(2 + recorded_out_dir_values.len() * 2);
        candidates.push(out_dir_owned.to_string_lossy().into_owned());
        if let Ok(canonical) = std::fs::canonicalize(&out_dir_owned) {
            candidates.push(canonical.to_string_lossy().into_owned());
        }
        for value in recorded_out_dir_values {
            if let Ok(canonical) = std::fs::canonicalize(Path::new(&value)) {
                candidates.push(canonical.to_string_lossy().into_owned());
            }
            candidates.push(value);
        }
        let needles = build_script_cache::out_dir_needles_for_strings(&candidates);
        if needles.is_empty() {
            return true;
        }
        for output_path in &output_paths {
            let Ok(meta) = std::fs::metadata(output_path) else {
                return true;
            };
            if !meta.is_file() {
                return true;
            }
            match build_script_cache::file_contains_any_bytes(output_path, &needles) {
                Ok(true) | Err(_) => return true,
                Ok(false) => {}
            }
        }
        false
    })
    .await
    .wrap_err("join rustc OUT_DIR portability scan")?;

    if pinned {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            "pinning local cache entry to OUT_DIR because its use is not relocatable"
        );
        // A proc macro can read the environment without registering an
        // env-dep with rustc. Never let a missing record erase the pin.
        if !raw_env_deps
            .iter()
            .any(|dep| stow_types::rustc::is_ephemeral_out_dir_env(&dep.name))
        {
            let Some(value) = out_dir.to_str() else {
                return Ok(None);
            };
            raw_env_deps.push(stow_types::rustc::EnvDep {
                name: "OUT_DIR".into(),
                value: Some(value.to_owned()),
            });
        }
        return Ok(Some(raw_env_deps));
    }

    Ok(Some(normalized))
}

/// A compiled build script must leave its binary behind for cargo's run
/// phase. In cargo's shared layout cargo links it as `build-script-build`
/// itself before it execs the script — stow must not write that link too:
/// two writers racing a path that may already be hardlinked to the source
/// turns `fs::copy`'s truncate into a zeroed shared inode (stow#347). In
/// the build-unit layout cargo runs rustc's output where it lies.
fn check_build_script_output(
    parsed: &rustc_args::ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<()> {
    if !parsed.is_build_script() {
        return Ok(());
    }
    let Some(source_path) = parsed
        .output_binary_path(host)
        .map_err(stow_types::error::Error::msg)?
    else {
        return Ok(());
    };
    if !source_path.exists() {
        return Err(stow_types::stow_error!(
            "build script output {} does not exist after successful rustc passthrough",
            source_path.display()
        ));
    }
    Ok(())
}

/// How the wrapper disposes of an argv `ParsedRustcArgs` rejected.
///
/// The wrapper accelerates builds; it must never break one, so an argument
/// list stow cannot model still reaches the real compiler — both variants
/// run a transparent passthrough and differ only in how loudly they are
/// logged.
#[derive(Debug)]
enum UnparseableInvocation {
    /// cargo's `--crate-name`-less probe of the compiler; quiet bypass.
    Probe(String),
    /// A unit whose arguments failed to parse. One warn names the error —
    /// and the crate, when `--crate-name` is still readable — before the
    /// untouched argv goes to rustc.
    Passthrough(String),
}

fn classify_invocation(
    args: &[OsString],
    cwd: Option<&Path>,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Result<rustc_args::ParsedRustcArgs, UnparseableInvocation> {
    match rustc_args::ParsedRustcArgs::parse_in(args, cwd) {
        Ok(mut parsed) => {
            // The daemon and the wrapper need not share a working directory.
            // Use the same base as OutputRoots when opening the compiler's files.
            if let (Some(out), Some(cwd)) = (&mut parsed.out_dir, cwd)
                && out.is_relative()
            {
                *out = cwd.join(&*out);
            }
            parsed.cargo_bin_name = invocation_env.cargo_bin_name;
            parsed.deployment = stow_types::node_profile::DeploymentTargets::read(|name| {
                invocation_env.lookup_var(name)
            })
            .map_err(|error| UnparseableInvocation::Passthrough(error.to_string()))?;
            Ok(parsed)
        }
        Err(error) if error.contains("missing --crate-name") => {
            Err(UnparseableInvocation::Probe(error))
        }
        Err(error) => Err(UnparseableInvocation::Passthrough(error)),
    }
}

/// The parsed invocation, or `None` after logging what the rejected
/// argv was: a cargo probe at debug — expected, not a defect — and a
/// unit whose arguments failed to parse at warn, with the crate name
/// when `--crate-name` is still readable. `None` means run rustc and
/// take its answer; each caller supplies its own way to do that.
fn classify_or_log(
    classified: Result<rustc_args::ParsedRustcArgs, UnparseableInvocation>,
    args: &[OsString],
) -> Option<rustc_args::ParsedRustcArgs> {
    match classified {
        Ok(parsed) => Some(parsed),
        Err(UnparseableInvocation::Probe(error)) => {
            tracing::debug!(error = %error, "rustc probe invocation detected, bypassing cache");
            None
        }
        Err(UnparseableInvocation::Passthrough(error)) => {
            tracing::warn!(
                error = %error,
                crate_name = wrapped_crate_name(args)
                    .as_deref()
                    .unwrap_or("<unknown>"),
                "rustc arguments failed to parse; passing the invocation through to rustc"
            );
            None
        }
    }
}

/// Best-effort `--crate-name` scrape for the warn emitted on an invocation
/// the parser rejected — the name is usually present even when some other
/// argument failed.
fn wrapped_crate_name(args: &[OsString]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(value) = arg.to_str() else {
            continue;
        };
        if let Some(name) = value.strip_prefix("--crate-name=") {
            return Some(name.to_owned());
        }
        if value == "--crate-name" {
            return iter
                .next()
                .and_then(|name| name.to_str())
                .map(str::to_owned);
        }
    }
    None
}

/// The build-scoped facts a session cannot read from its own
/// environment: every `STOW_*` variable `run_cargo` sets travels on
/// cargo's environment to the facades, while the deciding process — the
/// daemon — has only its own. A session is built from them: the driver's
/// by construction, a plain cargo's from the environment its first
/// wrapper sent.
#[derive(Debug)]
pub(crate) struct BuildContext {
    /// In-memory local-build provenance markers for this build session
    /// (stow#651). `None` records and refuses nothing: there is no build to
    /// reason about.
    pub(crate) local_marks: Option<std::sync::Arc<provenance::LocalBuildMarks>>,
    /// The crates the build's analysis marked as worth a public lookup.
    /// `None` is "no policy": every unit is allowed.
    pub(crate) allowed: Option<cache_policy::AllowSet>,
    /// The consumer target the build is for — a fallback for invocations
    /// that do not spell `--target`.
    pub(crate) public_cache_target: Option<String>,
    /// The public cache is off — the remote cache layer being off, or a gate
    /// the driver decided (an unsupported toolchain, a profile the cache
    /// cannot key): local lookups still run.
    pub(crate) public_cache_disabled: bool,
    /// The resolved cache layers (config, then flags). With every layer off
    /// each unit compiles and nothing is recorded; a single layer off gates
    /// its own lookups and stores where they happen.
    pub(crate) cache: crate::config::CacheLayers,
    /// The facts the full graph analysis contributes once it lands. A
    /// driver's session starts the cell empty — its analysis runs while
    /// cargo builds and commits it — and a plain cargo's is filled with
    /// nothing (stow#347). Until it is set, the plan path answers as
    /// though the build carried no expanded graph and no prefetch
    /// ledger: semantic fallback off, no candidates.
    pub(crate) analysis: std::sync::Arc<std::sync::OnceLock<AnalysisFacts>>,
    /// The build's serve map: a registry unit it does not cover compiles
    /// without a lookup. Absent for a build with none (a plain cargo's),
    /// which plans every unit through the lookup chain.
    pub(crate) serve_map: crate::facade::ServeMapView,
    /// The "the serve map is final" signal a plan for an uncovered unit
    /// waits on while the map is pending — and the "the build's slice
    /// fetch has settled" signal the
    /// slice memo's missing-slice read (stow#735) and pending-slice
    /// miss retry (stow#797) wait on: `run_cargo` shares the
    /// enrichment's with the session and completes it itself when no
    /// fetch is in flight; a plain cargo's settles by construction — a
    /// session with no pending map answers at once (stow#347).
    pub(crate) serve_map_ready: std::sync::Arc<crate::facade::ServeMapSignal>,
    /// The "the cache policy's allow set is committed" signal the plan
    /// path waits on when an invocation's marker is absent
    /// (stow#788): armed pending only while a session's
    /// deferred enrichment still owes the policy directory its coarse
    /// commit, released by the commit itself or by the guard that
    /// drops with a failed or aborted enrichment. A plain cargo's settles
    /// by construction — no commit is coming.
    pub(crate) policy_ready: std::sync::Arc<crate::facade::ServeMapSignal>,
    /// The "the full analysis cell (`unit_nodes` and `prefetch_candidates`) is
    /// settled" signal: armed pending while a deferred build's enrichment is
    /// still running `--unit-graph`, and settled once `analysis` is written or
    /// enrichment terminates. Only a unit whose exact `c_metadata` misses a
    /// slice that carries candidate rows for its `(crate, version)` waits on
    /// this before attempting semantic/superset matching.
    pub(crate) analysis_ready: std::sync::Arc<crate::facade::ServeMapSignal>,
    /// The build's in-flight local compiles, shared with the session:
    /// a post-compile waits on the ones its `--extern` set names before
    /// reading their `materialized_outputs` rows (stow#618).
    pub(crate) in_flight: crate::daemon::session::handler::InFlightUnits,
    /// How this build tells a crates.io package from another registry's
    /// (stow#1006): every session seeds it from the build's own cargo
    /// configuration.
    pub(crate) registry_sources: RegistrySources,
    /// Session-resolved `$CARGO_HOME` anchoring git checkout detection
    /// (`stow#1880`).
    pub(crate) cargo_home: Option<PathBuf>,
}

/// The source map a build classifies registry slots against (stow#1006):
/// only crates.io packages may carry a crates.io identity — every other
/// registry's package is [`UncachedReason::NonCratesIoRegistry`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) enum RegistrySources {
    /// The `(package, version)` → registry-source map `Cargo.lock`
    /// records — a session's authoritative answer, but read
    /// before cargo runs: a build that rewrites the lockfile can leave
    /// it stale, so the extraction slot's index directory against
    /// `crates_io_hosts` is always checked too. A replaced crates.io
    /// still records the crates.io source, so a mirror's extraction
    /// directory classifies correctly.
    Lockfile {
        /// `(package, version)` → the registry `SourceId`s the lockfile
        /// records for it. A JSON object cannot key on a pair, so it
        /// travels as a list of entries.
        #[serde(with = "pairs")]
        sources: std::collections::BTreeMap<
            (String, String),
            std::collections::BTreeSet<cargo_lock::package::SourceId>,
        >,
        /// The index-dir hosts a crates.io or replace-with slot extracts
        /// under — the cargo-config source chain, resolved once.
        crates_io_hosts: std::collections::BTreeSet<String>,
    },
    /// The registry index-dir hosts a build with no lockfile accepts as
    /// crates.io: `index.crates.io` plus every host the
    /// `source.crates-io.replace-with` chain resolves to, matched by the
    /// URL host against the `<host>-<hash>` directory name.
    CargoConfig(std::collections::BTreeSet<String>),
}

impl RegistrySources {
    /// The map a session's `Cargo.lock` at `workspace_root`
    /// carries. A missing lockfile degrades to the cargo-config rule —
    /// cargo writes it during this very build, so absence is a defined
    /// state, same answer `lockfile_registry_packages` gives. A
    /// lockfile that exists but does not parse is an error: degraded
    /// source classification is exactly the D1 defect this map exists
    /// to close.
    ///
    /// # Errors
    ///
    /// The lockfile is unreadable or unparseable.
    pub(crate) async fn from_lockfile(
        workspace_root: &Path,
        env: &session_env::SessionEnv,
    ) -> stow_types::error::Result<Self> {
        let lockfile_path = workspace_root.join("Cargo.lock");
        let env = env.clone();
        let span = tracing::Span::current();
        smol::unblock(move || {
            span.in_scope(|| {
                let contents = match std::fs::read(&lockfile_path) {
                    Ok(contents) => contents,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Self::from_cargo_config(&env);
                    }
                    Err(error) => {
                        return Err(stow_types::stow_error!(
                            "read lockfile {}: {error}",
                            lockfile_path.display()
                        ));
                    }
                };
                let contents = String::from_utf8(contents).map_err(|error| {
                    stow_types::stow_error!(
                        "lockfile {} is not UTF-8: {error}",
                        lockfile_path.display()
                    )
                })?;
                Self::parse_lockfile(&contents, &cargo_config_hosts(&env)?).map_err(|error| {
                    stow_types::stow_error!("parse lockfile {}: {error}", lockfile_path.display())
                })
            })
        })
        .await
    }

    /// The `(package, version)` → source map one `Cargo.lock` records,
    /// classified against `crates_io_hosts` when several registries ship
    /// the same pair.
    fn parse_lockfile(
        contents: &str,
        crates_io_hosts: &std::collections::BTreeSet<String>,
    ) -> Result<Self, cargo_lock::Error> {
        let lockfile = contents.parse::<cargo_lock::Lockfile>()?;
        let mut sources: std::collections::BTreeMap<
            (String, String),
            std::collections::BTreeSet<cargo_lock::package::SourceId>,
        > = std::collections::BTreeMap::new();
        for package in &lockfile.packages {
            let Some(source) = package.source.as_ref() else {
                continue;
            };
            if !source.is_registry() {
                continue;
            }
            sources
                .entry((package.name.to_string(), package.version.to_string()))
                .or_default()
                .insert(source.clone());
        }
        Ok(Self::Lockfile {
            sources,
            crates_io_hosts: crates_io_hosts.clone(),
        })
    }

    /// The index-dir hosts a plain cargo's session accepts as crates.io:
    /// the cargo-config source chain's answer.
    ///
    /// # Errors
    ///
    /// See [`cargo_config_hosts`].
    pub(crate) fn from_cargo_config(
        env: &session_env::SessionEnv,
    ) -> stow_types::error::Result<Self> {
        Ok(Self::CargoConfig(cargo_config_hosts(env)?))
    }

    /// Whether the registry slot's `(package, version)` at `index_dir`
    /// (`<host>-<hash>` or `index.crates.io-<hash>`) is a crates.io
    /// package.
    pub(crate) fn is_crates_io(&self, package: &str, version: &str, index_dir: &str) -> bool {
        match self {
            Self::Lockfile {
                sources,
                crates_io_hosts,
            } => {
                let Some(set) = sources.get(&(package.to_owned(), version.to_owned())) else {
                    return false;
                };
                // The lockfile was read before cargo ran and can be a
                // build stale — the extraction slot's index dir must
                // also name a crates.io host. One recorded source is no
                // shortcut: a lockfile written before this build's
                // resolution still says crates.io for the alternative-
                // registry package cargo just extracted elsewhere.
                set.iter()
                    .any(cargo_lock::package::SourceId::is_default_registry)
                    && index_dir_in_hosts(index_dir, crates_io_hosts)
            }
            Self::CargoConfig(hosts) => index_dir_in_hosts(index_dir, hosts),
        }
    }
}

/// A map serialized as a list of `(key, value)` entries, for keys JSON
/// cannot spell as object names.
mod pairs {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S, K, V>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: serde::Serialize,
        V: serde::Serialize,
    {
        serializer.collect_seq(map)
    }

    pub fn deserialize<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        D: Deserializer<'de>,
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(deserializer)?
            .into_iter()
            .collect())
    }
}

/// The `<index>` directory's `<host>` half against a host allowlist.
fn index_dir_in_hosts(index_dir: &str, hosts: &std::collections::BTreeSet<String>) -> bool {
    index_dir
        .rsplit_once('-')
        .is_some_and(|(host, _)| hosts.contains(host))
}

/// The index-dir hosts a crates.io slot or its replacement chain can
/// extract under: `index.crates.io`, plus every host the
/// `source.crates-io.replace-with` chain resolves through.
///
/// # Errors
///
/// The cargo config does not load, or its chain names an undefined
/// source, loops, or carries a registry URL without a host — configs
/// cargo itself rejects, so no classification is guessed from them.
fn cargo_config_hosts(
    env: &session_env::SessionEnv,
) -> stow_types::error::Result<std::collections::BTreeSet<String>> {
    let mut hosts = std::collections::BTreeSet::from(["index.crates.io".to_owned()]);
    let config = mold::cargo_config(env.cwd(), env.cargo_home())
        .map_err(|error| stow_types::stow_error!("load the cargo config: {error}"))?;
    let mut source = Some("crates-io".to_owned());
    let mut seen = std::collections::BTreeSet::new();
    while let Some(name) = source.as_deref() {
        if !seen.insert(name.to_owned()) {
            return Err(stow_types::stow_error!(
                "cargo config `source.{name}` closes a replace-with cycle"
            ));
        }
        let Some(table) = config.source.get(name) else {
            if name == "crates-io" {
                break;
            }
            return Err(stow_types::stow_error!(
                "cargo config replace-with names `{name}`, which no `source.{name}` defines"
            ));
        };
        if let Some(registry) = table.registry.as_deref() {
            let host = url::Url::parse(registry)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                .ok_or_else(|| {
                    stow_types::stow_error!(
                        "cargo config `source.{name}.registry` `{registry}` has no host"
                    )
                })?;
            hosts.insert(host);
        }
        source.clone_from(&table.replace_with);
    }
    Ok(hosts)
}

/// The one-shot latch every build-scoped "it happened" signal shares —
/// a `watch` cell `complete` flips once, awaited by subscribers whether
/// they armed before or after the flip (stow#608). `send_replace`, not
/// `send`: the state must be stored even while no waiter is subscribed
/// yet, or a signal that completes before its first waiter is parked
/// forever.
#[derive(Debug, Clone)]
pub(crate) struct Latch {
    done: tokio::sync::watch::Sender<bool>,
    /// Test observation (stow#810): how many waits have found the latch
    /// pending and parked on it. A test reaches the point where a
    /// decision is provably held by the latch through this, rather than
    /// sleeping and asserting the decision has not finished — which
    /// passes just as well when it never started.
    #[cfg(test)]
    parked: tokio::sync::watch::Sender<usize>,
}

impl Latch {
    /// A latch that has not fired.
    #[must_use]
    pub(crate) fn pending() -> Self {
        Self {
            done: tokio::sync::watch::channel(false).0,
            #[cfg(test)]
            parked: tokio::sync::watch::channel(0).0,
        }
    }

    /// Resolve once `waits` waits have parked on this latch — each
    /// subscribed while it was pending, so a [`Self::complete`] from here
    /// on is what releases them.
    #[cfg(test)]
    pub(crate) async fn parked(&self, waits: usize) {
        let mut parked = self.parked.subscribe();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            parked.wait_for(|count| *count >= waits),
        )
        .await
        .expect("no wait parked on the latch")
        .expect("the latch outlives its observation");
    }

    /// Fire it: release every waiter, present and late alike.
    /// Idempotent — the second fire states the same truth.
    pub(crate) fn complete(&self) {
        self.done.send_replace(true);
    }

    /// Whether it has fired yet.
    #[must_use]
    pub(crate) fn has_completed(&self) -> bool {
        *self.done.borrow()
    }

    /// Resolve on [`Self::complete`]. A latch that is never completed
    /// resolves nothing: its waiters stay parked until the task or
    /// process holding them ends.
    pub(crate) async fn wait(&self) {
        let mut receiver = self.done.subscribe();
        if !*receiver.borrow() {
            #[cfg(test)]
            self.parked.send_modify(|count| *count += 1);
            let _ = receiver.changed().await;
        }
    }
}

impl Default for Latch {
    /// A latch nobody armed has not fired.
    fn default() -> Self {
        Self::pending()
    }
}

/// The build's "cargo's resolution is over" signal.
///
/// The session completes it on the first facade frame that
/// describes a real compile unit — by then cargo holds only the shared
/// package-cache lock, so the in-build enrichment's own `--unit-graph`
/// cargo may take the exclusive one without queuing the user's build
/// behind it. A build whose cargo compiles nothing never fires it; the
/// waiter then ends with the process, as it already does when cargo
/// exits first — no second trigger on cargo's exit (stow#608).
pub(crate) type ResolutionDone = Latch;

/// The `--crate-name` cargo's target-info probe gives its throwaway
/// crate — a probe spelling, never a unit of the build (stow#608).
const PROBE_CRATE_NAME: &str = "___";

/// Whether a parsed invocation compiles a real unit — cargo's
/// `--crate-name ___` probe crate is not one (stow#608).
fn is_compile_unit(parsed: &rustc_args::ParsedRustcArgs) -> bool {
    parsed.crate_name != PROBE_CRATE_NAME
}

/// Whether a facade's frame describes a real compile unit — the moment
/// cargo's resolution is over. Cargo's own probes pass through the
/// wrapper before resolution (`rustc -vV`, the `--crate-name ___
/// --print=file-names` target-info query): the classifier's probe set
/// and the `___` probe crate are not units. An invocation the parser
/// rejects is a compile headed to rustc all the same — cargo does not
/// spawn unparseable probes (stow#608).
fn describes_compile_unit(
    classified: &Result<rustc_args::ParsedRustcArgs, UnparseableInvocation>,
) -> bool {
    match classified {
        Ok(parsed) => is_compile_unit(parsed),
        Err(UnparseableInvocation::Passthrough(_)) => true,
        Err(UnparseableInvocation::Probe(_)) => false,
    }
}

/// What the graph analysis adds to the plan path when it commits: the
/// build's unit node table the semantic identity derivation consults,
/// the prefetch ledger, and whether semantic fallback applies.
#[derive(Debug)]
pub(crate) struct AnalysisFacts {
    /// Whether the expanded graph found a semver-upgrade the plan path
    /// may serve for.
    pub(crate) semantic_fallback_enabled: bool,
    /// The build's unit graph as a per-side node table — each lib node's
    /// `(crate, version, side, cargo-resolved feature set)` plus whether
    /// the graph's cargo invocation spelled `--target`. `None` means the
    /// build carried no graph at all — the distinction a semantic gate
    /// needs between "unset" and "empty".
    pub(crate) unit_nodes: Option<unit_node::UnitNodeTable>,
    /// The prefetch ledger indexed: canonical crate name to the
    /// `c_metadata` values the driver already fetched.
    pub(crate) prefetch_candidates: BTreeMap<String, PrefetchCandidates>,
}

impl BuildContext {
    /// The build's per-side unit node table, once analysis committed
    /// it.
    pub(crate) fn unit_nodes(&self) -> Option<&unit_node::UnitNodeTable> {
        self.analysis
            .get()
            .and_then(|facts| facts.unit_nodes.as_ref())
    }

    /// Whether semantic fallback may serve an upgrade for this build.
    pub(crate) fn semantic_fallback_enabled(&self) -> bool {
        self.analysis
            .get()
            .is_some_and(|facts| facts.semantic_fallback_enabled)
    }

    /// The prefetch ledger keyed by canonical crate name.
    pub(crate) fn prefetch_candidates(&self) -> Option<&BTreeMap<String, PrefetchCandidates>> {
        self.analysis.get().map(|facts| &facts.prefetch_candidates)
    }
}

/// A dependency needed for a download is not necessarily an approved
/// replacement for another unit of the same package.
#[derive(Debug, Default)]
pub(crate) struct PrefetchCandidates {
    artifacts: BTreeSet<String>,
    target_supersets: BTreeSet<String>,
}

impl PrefetchCandidates {
    fn allowed_supersets(&self, side: Option<UnitSide>) -> BTreeSet<String> {
        if side == Some(UnitSide::Target) {
            self.target_supersets.clone()
        } else {
            BTreeSet::new()
        }
    }
}

pub(crate) fn prefetch_candidates(
    rows: &[prefetch::PrefetchArtifact],
) -> BTreeMap<String, PrefetchCandidates> {
    let mut candidates = BTreeMap::<String, PrefetchCandidates>::new();
    for row in rows {
        let package = candidates
            .entry(canonical_crate_name(&row.crate_name))
            .or_default();
        package.artifacts.insert(row.c_metadata.clone());
        if row.superset {
            package.target_supersets.insert(row.c_metadata.clone());
        }
    }
    candidates
}

/// A duration in whole milliseconds, the unit the cache records compile time
/// in.
pub(crate) fn duration_millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).expect("a compile's milliseconds fit in u64")
}

/// The rustc facade.
///
/// Parses the command line, asks the build's session on the daemon what to
/// do with the invocation, and either answers success or runs the real
/// rustc. A plain `cargo build` through the `RUSTC_WRAPPER` that `stow
/// setup` writes has no driver, so the daemon serves it a session of its
/// cargo. Returns the status this process owes cargo: a served unit's
/// success, or the real rustc's own.
///
/// Pure-std synchronous fast path: no tokio runtime, no rustls init, no
/// extra stack thread (stow#610).
#[tracing::instrument(name = "stow.wrapper.invoke", skip_all, fields(crate_name, cache_hit))]
fn run_rustc_wrapper(
    command: &WrapperCommandArgs,
) -> stow_types::error::Result<std::process::ExitStatus> {
    // A daemon that cannot be reached fails the build. A wrapper that
    // quietly compiled everything itself would leave a build that is merely
    // slow, which is the failure mode that hides.
    let link = daemon::client::SessionLink::from_env()
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    delegate_to_daemon(&link, command)
}

/// Ask the build's session, then do what it says.
fn delegate_to_daemon(
    link: &daemon::client::SessionLink,
    command: &WrapperCommandArgs,
) -> stow_types::error::Result<std::process::ExitStatus> {
    let mut connection = daemon::client::WrapperConnection::open(link)
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    let status = run_decided(&mut connection, command)?;
    connection
        .close()
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    Ok(status)
}

/// What the wrapper does with one invocation over its conversation with the
/// daemon: ask, then either succeed for a served unit or run the compiler
/// the answer names and report its result. Returns as soon as the daemon
/// has received the report: the daemon's bookkeeping for it runs on after
/// the wrapper has gone.
fn run_decided(
    connection: &mut impl daemon::client::Conversation,
    command: &WrapperCommandArgs,
) -> stow_types::error::Result<std::process::ExitStatus> {
    let decision = match connection
        .plan(&command.executable, &command.wrapped_args)
        .map_err(|error| stow_types::stow_error!("{error}"))?
    {
        daemon::client::PlanDecision::Served(output) => daemon::client::Decision::Served(output),
        daemon::client::PlanDecision::Compile {
            executable,
            args,
            capture_diagnostics,
        } => daemon::client::Decision::Compile {
            executable,
            args,
            capture_diagnostics,
        },
        daemon::client::PlanDecision::DepInfoProbe {
            executable,
            args,
            temp_dir,
            expansion,
        } => {
            if let Some(expansion) = expansion {
                return dep_info::run_expanding_compiler(
                    connection,
                    &executable,
                    &args,
                    &temp_dir,
                    &expansion,
                );
            }
            let result = dep_info::run_dep_info_probe_in_wrapper(&executable, &args, &temp_dir);
            let probe = match result {
                Ok((dep_info, expansion_sha256)) => daemon::wrapper::DepInfoProbed {
                    expansion_sha256,
                    dep_info: Some(dep_info),
                    error: None,
                },
                Err(error) => daemon::wrapper::DepInfoProbed {
                    expansion_sha256: None,
                    dep_info: None,
                    error: Some(error),
                },
            };
            connection
                .dep_info_probed(probe)
                .map_err(|error| stow_types::stow_error!("{error}"))?
        }
    };
    execute_decision(connection, decision)
}

fn execute_decision(
    connection: &mut impl daemon::client::Conversation,
    decision: daemon::client::Decision,
) -> stow_types::error::Result<std::process::ExitStatus> {
    tracing::debug!(
        served = matches!(decision, daemon::client::Decision::Served(_)),
        "the build's session answered this invocation"
    );
    let (executable, args, capture_diagnostics) = match decision {
        daemon::client::Decision::Served(output) => {
            write_served_output(&output)?;
            return Ok(std::process::ExitStatus::default());
        }
        daemon::client::Decision::Compile {
            executable,
            args,
            capture_diagnostics,
        } => (executable, args, capture_diagnostics),
    };
    let started = std::time::Instant::now();
    let (status, diagnostics, diagnostics_truncated) = if capture_diagnostics {
        run_rustc_capturing_output(&executable, &args)?
    } else {
        (
            run_rustc_passthrough_status(&executable, &args)?,
            RustcDiagnostics::default(),
            false,
        )
    };
    let compile_time = started.elapsed();
    connection
        .report(
            status.success(),
            compile_time,
            diagnostics,
            diagnostics_truncated,
            None,
        )
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    Ok(status)
}

async fn decide_public_unit(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    env: WrapperEnvironment<'_>,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    lookup: &mut RustcLookup,
) -> Outcome {
    // The policy wait only exists for a public lookup — a
    // local-only unit was diverted before it (stow#788).
    let exact_public_cache_allowed = exact_public_cache_allowed(parsed, ctx).await;
    if must_build_locally(parsed, &env.target, ctx.local_marks.as_deref()) {
        // A local dependency precludes serving this unit but its compile can
        // still populate the local tier. Collect the same evidence as a miss.
        let discovered = if env.requires_expansion && env.env_base.config.cache.local_crates_io {
            match env
                .local_fingerprint(parsed, invocation_env, &mut lookup.probed_dep_info)
                .await
            {
                Ok(inputs) => inputs.and_then(|(_, inputs)| inputs.cloned()),
                Err(probe) => return Outcome::NeedDepInfoProbe(probe),
            }
        } else {
            None
        };
        record_unit_outcome(
            &env.env_base.config,
            parsed,
            &env.target,
            &env.rustc_version,
            UnitOutcome::LocalDependencyBuild,
            true,
        )
        .await;
        return compile_replacing_stale(
            parsed,
            driver,
            parsed.is_restorable_artifact(),
            Some(env.target.as_str()),
            ctx.local_marks.as_deref(),
            invocation_env,
            discovered,
        );
    }
    serve_or_compile(
        parsed,
        driver,
        &env,
        ctx,
        exact_public_cache_allowed,
        invocation_env,
        lookup,
    )
    .await
}

/// The target key shared by every path recording a local build.
fn compile_target<'a>(
    parsed: &'a rustc_args::ParsedRustcArgs,
    env_cache: &'a WrapperEnvCache,
    env: &'a daemon::wrapper::InvocationEnv,
) -> &'a str {
    env.custom_target.as_ref().map_or_else(
        || {
            parsed
                .target
                .as_deref()
                .unwrap_or_else(|| env_cache.toolchain.host_target())
        },
        |spec| spec.cache_target.as_str(),
    )
}

fn compile_with_default_target(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    record_local_build: bool,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Outcome {
    compile(
        parsed,
        driver,
        record_local_build,
        Some(compile_target(parsed, env_cache, invocation_env)),
        ctx.local_marks.as_deref(),
        invocation_env,
        None,
    )
}

async fn compile_direct_fast_miss(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    miss_ctx: (&WrapperEnvBase, &str, bool),
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Outcome {
    let (env_base, target, remote_missable) = miss_ctx;
    if must_build_locally(parsed, target, ctx.local_marks.as_deref()) {
        // A remote-missable unit records the build against stats; a
        // local-only-by-source one is never reported (stow#1006).
        record_unit_outcome(
            &env_base.config,
            parsed,
            target,
            env_base.rustc_version(),
            UnitOutcome::LocalDependencyBuild,
            remote_missable,
        )
        .await;
        return compile_replacing_stale(
            parsed,
            driver,
            parsed.is_restorable_artifact(),
            Some(target),
            ctx.local_marks.as_deref(),
            invocation_env,
            None,
        );
    }
    compile(
        parsed,
        driver,
        parsed.is_restorable_artifact(),
        Some(target),
        ctx.local_marks.as_deref(),
        invocation_env,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
async fn decide_prepared_unit(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    class: &UnitClass,
    prepared: UnitPreparation<'_>,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    lookup: &mut RustcLookup,
) -> Outcome {
    match prepared {
        UnitPreparation::DirectFastMiss { env_base, target } => {
            compile_direct_fast_miss(
                parsed,
                driver,
                (&env_base, &target, class.remote_missable()),
                ctx,
                invocation_env,
            )
            .await
        }
        UnitPreparation::LocalOnly(prep) => {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                "serving local lookups only for this invocation"
            );
            decide_local_only(
                parsed,
                driver,
                class,
                prep,
                env_cache,
                ctx,
                invocation_env,
                std::mem::take(&mut lookup.tally),
            )
            .await
        }
        UnitPreparation::Public(env) => {
            decide_public_unit(parsed, driver, env, ctx, invocation_env, lookup).await
        }
        UnitPreparation::NeedProbe(probe) => Outcome::NeedDepInfoProbe(probe),
    }
}

/// Decide one rustc or `clippy-driver` invocation: serve it from the cache, or
/// say it has to be compiled. Runs in the build's session; nothing here exits
/// the process or runs the compiler.
async fn decide_rustc_invocation(
    mut parsed: rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    lookup: &mut RustcLookup,
) -> Outcome {
    if ctx.cache.is_off()
        || matches!(
            driver,
            toolchain::InvocationDriver::CustomWorkspaceWrapper(_)
        )
    {
        // Every cache layer is off (or a custom workspace wrapper is running):
        // nothing is looked up, recorded or stored, so the unit compiles and
        // owes no bookkeeping.
        return Outcome::Compile(Box::default());
    }
    let (class, discovered) = match classify_unit_invocation(
        &mut parsed,
        &driver,
        env_cache,
        ctx,
        invocation_env,
        &mut lookup.probed_dep_info,
    )
    .await
    {
        Ok(PreCompileClassification::Classified(class, discovered)) => {
            (class, discovered.map(|boxed| *boxed))
        }
        Ok(PreCompileClassification::DirectFastMiss { env_base, target }) => {
            return compile_direct_fast_miss(
                &parsed,
                driver,
                (&env_base, &target, false),
                ctx,
                invocation_env,
            )
            .await;
        }
        Ok(PreCompileClassification::NeedProbe(probe)) => {
            return Outcome::NeedDepInfoProbe(probe);
        }
        Err(error) => {
            tracing::warn!(error = %error, crate_name = %parsed.crate_name, "failed to detect the unit's source, bypassing the cache");
            return compile_with_default_target(
                &parsed,
                driver,
                false,
                env_cache,
                ctx,
                invocation_env,
            );
        }
    };

    if let UnitClass::Uncached(reason) = &class {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            reason = ?reason,
            "unit is not a cache unit; compiling"
        );
        return compile_with_default_target(&parsed, driver, false, env_cache, ctx, invocation_env);
    }

    let Some(prepared) = prepare_unit_environment(
        &parsed,
        &driver,
        &class,
        discovered,
        env_cache,
        ctx,
        invocation_env,
        &mut lookup.probed_dep_info,
    )
    .await
    else {
        return compile_with_default_target(&parsed, driver, false, env_cache, ctx, invocation_env);
    };
    decide_prepared_unit(
        &parsed,
        driver,
        &class,
        prepared,
        env_cache,
        ctx,
        invocation_env,
        lookup,
    )
    .await
}

/// Classify `parsed` folding invocation-environment gates (such as explicit
/// non-empty rustc-altering platform env vars) into `local_only` (`stow#1878`).
pub(crate) fn classify_with_invocation_env(
    parsed: &rustc_args::ParsedRustcArgs,
    source: Result<UnitSource, stow_types::rustc::UncachedReason>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    target: &str,
    settings: Option<&stow_types::node_profile::UnitSettings>,
) -> UnitClass {
    // Apply the same eligibility rules to a bare name and a JSON path.
    let target = invocation_env
        .custom_target
        .as_ref()
        .and_then(|spec| spec.spec_path.as_deref())
        .and_then(Path::to_str)
        .unwrap_or(target);
    match parsed.unit_class_for_settings(source, invocation_env.primary_package, target, settings) {
        UnitClass::Keyed {
            source,
            extra_codegen,
            local_only,
        } => UnitClass::Keyed {
            source,
            extra_codegen,
            local_only: local_only
                || invocation_env.has_non_canonical_platform_env(&parsed.deployment),
        },
        uncached @ UnitClass::Uncached(_) => uncached,
    }
}

/// Lookup, post-compile storage and miss accounting share the same decision.
pub(crate) fn classify_for_build(
    ctx: &BuildContext,
    parsed: &rustc_args::ParsedRustcArgs,
    source: Result<UnitSource, UncachedReason>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    target: &str,
) -> UnitClass {
    let settings = match (&source, ctx.unit_nodes()) {
        (Ok(source @ UnitSource::CratesIo { package, version }), Some(table)) => {
            let preference = unit_preference(ctx, parsed, source, target);
            let script = parsed.is_build_script();
            let mut settings = table
                .package(package)
                .iter()
                .filter(|node| {
                    node.version.to_string() == *version
                        && node
                            .features
                            .iter()
                            .all(|key| parsed.features.contains(key))
                        && (script
                            || preference
                                .side
                                .is_none_or(|side| node.host_side == (side == UnitSide::Host)))
                })
                .filter_map(|node| {
                    let profile = node.node_profile.as_ref()?.effective()?;
                    (profile.invocation() == preference.invocation)
                        .then(|| profile.unit(script))
                        .flatten()
                });
            let first = settings.next();
            first.filter(|first| settings.all(|other| other == *first))
        }
        _ => None,
    };
    let class = classify_with_invocation_env(parsed, source, invocation_env, target, settings);
    if let UnitClass::Keyed { source, .. } = &class
        && requires_local_compile(ctx, parsed, source, target)
    {
        return UnitClass::Uncached(UncachedReason::UnshareableGeneratedInputs);
    }
    class
}

enum PreCompileClassification {
    Classified(UnitClass, Option<Box<dep_info::DiscoveredInputs>>),
    DirectFastMiss {
        env_base: std::sync::Arc<WrapperEnvBase>,
        target: String,
    },
    NeedProbe(Box<DepInfoProbeRequest>),
}

/// Classify one invocation (stow#1006): the invocation's own
/// `CARGO_MANIFEST_DIR` and `CARGO_PRIMARY_PACKAGE` facts, the
/// `native`-CPU resolution, and
/// the source detection the identity needs, folded into the unit's
/// `UnitClass`. An `Err` means the source could not be *read* — a harder
/// failure than an uncached classification, which is `Ok(Uncached(..))`.
async fn classify_unit_invocation(
    parsed: &mut rustc_args::ParsedRustcArgs,
    driver: &toolchain::InvocationDriver,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    probed_dep_info: &mut Option<ProbedDepInfo>,
) -> stow_types::error::Result<PreCompileClassification> {
    // The invocation's own `CARGO_MANIFEST_DIR`, not this process's:
    // under a session this process is the daemon, whose environment is
    // not the build's. A frame that cannot decode it is a wiring bug, not a
    // missing value.
    let manifest_dir = invocation_env
        .manifest_dir()
        .map_err(stow_types::error::Error::msg)?;
    let cwd = invocation_env
        .cwd()
        .map_err(stow_types::error::Error::msg)?;
    parsed.build_script_out_dir = invocation_env
        .out_dir()
        .map_err(stow_types::error::Error::msg)?;
    // `target-cpu=native` resolves to the host's concrete CPU before
    // classification; a `native` that survives is unfoldable.
    resolve_native_target_cpu(parsed, env_cache).await;
    let (source, discovered) = match detect_unit_source(
        parsed,
        manifest_dir.as_deref(),
        cwd.as_deref(),
        env_cache,
        ctx,
        invocation_env,
        probed_dep_info,
    )
    .await?
    {
        PreCompileSource::DirectFastMiss { env_base, target } => {
            tracing::Span::current().record("crate_name", parsed.crate_name.as_str());
            tracing::debug!(
                crate_name = %parsed.crate_name,
                target = %target,
                "direct-mode dep-info snapshot fast-miss for path unit; compiling directly"
            );
            return Ok(PreCompileClassification::DirectFastMiss { env_base, target });
        }
        PreCompileSource::NeedProbe(probe) => {
            return Ok(PreCompileClassification::NeedProbe(probe));
        }
        PreCompileSource::Resolved(source, discovered) => (source, discovered),
    };
    // The triple the unit is keyed under: its own `--target`, else the
    // build's rustc host.
    let target = parsed
        .target
        .clone()
        .unwrap_or_else(|| env_cache.toolchain.host_target().to_owned());
    let mut class = classify_for_build(ctx, parsed, source, invocation_env, &target);
    if matches!(driver, toolchain::InvocationDriver::ClippyDriver(_))
        && let UnitClass::Keyed { local_only, .. } = &mut class
    {
        *local_only = true;
    }
    tracing::Span::current().record("crate_name", parsed.crate_name.as_str());
    tracing::debug!(
        crate_name = %parsed.crate_name,
        crate_types = ?parsed.crate_types,
        target = ?parsed.target,
        c_metadata = ?parsed.c_metadata,
        out_dir = ?parsed.out_dir,
        proc_macro = parsed.is_proc_macro(),
        output_rlib = ?parsed.output_rlib_path(),
        output_rmeta = ?parsed.output_rmeta_path(),
        class = ?class,
        "observed rustc wrapper invocation"
    );
    Ok(PreCompileClassification::Classified(class, discovered))
}

/// Whether the cache policy permits an exact public lookup for this
/// unit — a missing allow marker while the enrichment still owes the
/// policy directory its commit is "undecided", not "denied": wait out
/// the commit — bounded — and take the marker once more before ruling
/// (stow#788). A completed or absent latch is the old path: deny on
/// absence at once.
async fn exact_public_cache_allowed(
    parsed: &rustc_args::ParsedRustcArgs,
    ctx: &BuildContext,
) -> bool {
    let mut policy_answer = cache_policy::public_cache_allowed(
        ctx.allowed.as_ref(),
        parsed,
        ctx.public_cache_target.as_deref(),
    );
    if policy_answer == Some(false) && !ctx.policy_ready.has_completed() {
        let _ = tokio::time::timeout(
            crate::facade::SERVE_MAP_WAIT_TIMEOUT,
            ctx.policy_ready.wait(),
        )
        .await;
        policy_answer = cache_policy::public_cache_allowed(
            ctx.allowed.as_ref(),
            parsed,
            ctx.public_cache_target.as_deref(),
        );
    }
    match policy_answer {
        Some(false) => {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                "public exact rust cache disabled by stow cache policy for this invocation"
            );
            false
        }
        Some(true) | None => true,
    }
}

/// The serve-and-compile tail of the decision: the lookup chain, the one
/// outcome it comes to, and on anything but a serve the compile the build
/// records.
async fn serve_or_compile(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    env: &WrapperEnvironment<'_>,
    ctx: &BuildContext,
    exact_public_cache_allowed: bool,
    invocation_env: &daemon::wrapper::InvocationEnv,
    lookup: &mut RustcLookup,
) -> Outcome {
    // The stages only note what they saw; the one outcome the invocation
    // contributes is recorded here, where the chain ends (stow#696).
    let (served, refused) = match Box::pin(lookup_chain(
        parsed,
        env,
        ctx,
        exact_public_cache_allowed,
        invocation_env,
        lookup,
    ))
    .await
    {
        RemoteServe::Served(output) => (Some(output), false),
        RemoteServe::Refused => (None, true),
        RemoteServe::Bypass | RemoteServe::Miss => (None, false),
        RemoteServe::NeedProbe(probe) => return Outcome::NeedDepInfoProbe(probe),
    };
    record_unit_outcome(
        &env.env_base.config,
        parsed,
        &env.target,
        &env.rustc_version,
        UnitOutcome::of(served.is_some(), std::mem::take(&mut lookup.tally), refused),
        true,
    )
    .await;
    served.map_or_else(
        || {
            let discovered = env
                .local_fingerprint
                .get()
                .and_then(|res| res.as_ref())
                .and_then(|(_, discovered)| discovered.clone());
            compile(
                parsed,
                driver,
                parsed.is_restorable_artifact(),
                Some(env.target.as_str()),
                ctx.local_marks.as_deref(),
                invocation_env,
                discovered,
            )
        },
        Outcome::Served,
    )
}

async fn try_serve_local_public_crates_io_tier(
    parsed: &rustc_args::ParsedRustcArgs,
    env: &WrapperEnvironment<'_>,
    ctx: &BuildContext,
    request: &FetchRequest<'_>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    closure: ClosureMemo<'_>,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    if !remote_bundle_diagnostics_compatible(parsed, &env.source, &env.cache_key) {
        return None;
    }
    if let Some(output) = try_serve_local_cached_bundle_in_tiers(
        &env.env_base.config,
        parsed,
        &env.source,
        request,
        None,
        None,
        invocation_env,
        &[state_db::CacheTier::CratesIo],
        closure,
        tally,
    )
    .await
    {
        return Some(output);
    }
    if env.env_base.config.cache.remote
        && let Some(output) = try_serve_local_prefetched_graph_bundle(
            &env.env_base.config,
            parsed,
            &env.source,
            &env.target,
            &env.rustc_version,
            invocation_env,
            ctx,
            closure,
            tally,
        )
        .await
    {
        return Some(output);
    }
    if env.env_base.config.cache.remote
        && let Some(semantic_request) = env.semantic_request(parsed, ctx).await
        && let Some(output) = try_serve_local_semantic_cached_bundle_in_tiers(
            &env.env_base.config,
            parsed,
            &env.source,
            semantic_request,
            None,
            None,
            invocation_env,
            &[state_db::CacheTier::CratesIo],
            closure,
            tally,
        )
        .await
    {
        return Some(output);
    }
    None
}

enum LocalCratesIoLookup {
    Served(ServedOutput),
    Miss,
    NeedProbe(Box<DepInfoProbeRequest>),
}

async fn try_local_crates_io_as_remote_serve(
    parsed: &rustc_args::ParsedRustcArgs,
    env: &WrapperEnvironment<'_>,
    ctx: &BuildContext,
    request: &FetchRequest<'_>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    probed_dep_info: &mut Option<ProbedDepInfo>,
    tally: &mut LookupTally,
) -> Option<RemoteServe> {
    match try_serve_local_crates_io(
        parsed,
        env,
        ctx,
        request,
        invocation_env,
        probed_dep_info,
        tally,
    )
    .await
    {
        LocalCratesIoLookup::Served(output) => Some(RemoteServe::Served(output)),
        LocalCratesIoLookup::NeedProbe(probe) => Some(RemoteServe::NeedProbe(probe)),
        LocalCratesIoLookup::Miss => None,
    }
}

#[allow(clippy::too_many_lines)]
async fn lookup_chain(
    parsed: &rustc_args::ParsedRustcArgs,
    env: &WrapperEnvironment<'_>,
    ctx: &BuildContext,
    exact_public_cache_allowed: bool,
    invocation_env: &daemon::wrapper::InvocationEnv,
    lookup: &mut RustcLookup,
) -> RemoteServe {
    let RustcLookup {
        probed_dep_info,
        tally,
        completed_remote,
    } = lookup;
    let closure = ClosureMemo::session(env.env_cache, &ctx.serve_map_ready, Some(env.unit));
    let request = FetchRequest {
        target: &env.target,
        rustc_version: &env.rustc_version,
        c_metadata: env.request_c_metadata.as_str(),
    };
    if !remote_bundle_diagnostics_compatible(parsed, &env.source, &env.cache_key) {
        if env.env_base.config.cache.local_crates_io
            && let Some(outcome) = try_local_crates_io_as_remote_serve(
                parsed,
                env,
                ctx,
                &request,
                invocation_env,
                probed_dep_info,
                tally,
            )
            .await
        {
            return outcome;
        }
        return completed_remote.take().unwrap_or(RemoteServe::Miss);
    }
    if env.env_base.config.cache.remote
        && env
            .env_cache
            .public_slice_mismatches_toolchain(
                &env.env_base.config,
                &env.target,
                &env.rustc_version,
            )
            .await
    {
        if env.env_base.config.cache.local_crates_io
            && let Some(outcome) = try_local_crates_io_as_remote_serve(
                parsed,
                env,
                ctx,
                &request,
                invocation_env,
                probed_dep_info,
                tally,
            )
            .await
        {
            return outcome;
        }
        return completed_remote.take().unwrap_or(RemoteServe::Bypass);
    }
    if let Some(output) = try_serve_local_public_crates_io_tier(
        parsed,
        env,
        ctx,
        &request,
        invocation_env,
        closure,
        tally,
    )
    .await
    {
        return RemoteServe::Served(output);
    }

    // When the remote cache now publishes this unit, download into
    // `crates-io/` first so transitional `local-crates-io/` entries are
    // superseded; otherwise serve `local-crates-io/` immediately (L1, then
    // optional remote bucket L2).
    // A probe can interrupt either local lookup. Only the one following a
    // completed remote attempt has spent its wait. Recheck local public
    // entries above in case a verified download arrived during the probe.
    let remote_publishes_unit = completed_remote.is_some()
        || remote_slice_covers_unit(env, parsed, ctx, &request, exact_public_cache_allowed).await;
    if !remote_publishes_unit
        && env.env_base.config.cache.local_crates_io
        && let Some(outcome) = try_local_crates_io_as_remote_serve(
            parsed,
            env,
            ctx,
            &request,
            invocation_env,
            probed_dep_info,
            tally,
        )
        .await
    {
        return outcome;
    }

    let remote_outcome = match completed_remote.take() {
        Some(outcome) => outcome,
        None => {
            try_remote_serves(
                env,
                parsed,
                &request,
                ctx,
                exact_public_cache_allowed,
                invocation_env,
                tally,
            )
            .await
        }
    };
    if matches!(remote_outcome, RemoteServe::Served(_))
        || !remote_publishes_unit
        || !env.env_base.config.cache.local_crates_io
    {
        return remote_outcome;
    }

    // Remote index listed the unit, but remote serve missed/refused (e.g.
    // host glibc below the remote artifact's floor, or transient network
    // error): fall back to `local-crates-io/` (L1, then optional remote
    // bucket L2).
    if let Some(outcome) = try_local_crates_io_as_remote_serve(
        parsed,
        env,
        ctx,
        &request,
        invocation_env,
        probed_dep_info,
        tally,
    )
    .await
    {
        if matches!(outcome, RemoteServe::NeedProbe(_)) {
            *completed_remote = Some(remote_outcome);
        }
        return outcome;
    }
    remote_outcome
}

async fn try_serve_local_crates_io(
    parsed: &rustc_args::ParsedRustcArgs,
    env: &WrapperEnvironment<'_>,
    ctx: &BuildContext,
    request: &FetchRequest<'_>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    probed_dep_info: &mut Option<ProbedDepInfo>,
    tally: &mut LookupTally,
) -> LocalCratesIoLookup {
    let Some((local_fingerprint, discovered)) = (match env
        .local_fingerprint(parsed, invocation_env, probed_dep_info)
        .await
    {
        Ok(found) => found,
        Err(probe) => return LocalCratesIoLookup::NeedProbe(probe),
    }) else {
        return LocalCratesIoLookup::Miss;
    };
    let tracked_files = discovered.map(|d| d.tracked_files.as_slice());
    let closure = ClosureMemo::session(env.env_cache, &ctx.serve_map_ready, Some(env.unit));
    if let Some(output) = try_serve_fingerprinted_local_in_tiers(
        &env.env_base.config,
        parsed,
        &env.source,
        request,
        local_fingerprint,
        tracked_files,
        invocation_env,
        &[state_db::CacheTier::LocalCratesIo],
        closure,
        tally,
    )
    .await
    {
        return LocalCratesIoLookup::Served(output);
    }
    if let Some(semantic_request) = env.semantic_request(parsed, ctx).await
        && let Some(output) = try_serve_local_semantic_cached_bundle_in_tiers(
            &env.env_base.config,
            parsed,
            &env.source,
            semantic_request,
            Some(local_fingerprint),
            tracked_files,
            invocation_env,
            &[state_db::CacheTier::LocalCratesIo],
            closure,
            tally,
        )
        .await
    {
        return LocalCratesIoLookup::Served(output);
    }
    Box::pin(try_serve_bucket_rust_artifact(
        &env.env_base.config,
        parsed,
        &env.source,
        request,
        local_fingerprint,
        env.env_base.toolchain.vv(),
        env.host_glibc,
        tracked_files,
        invocation_env,
        state_db::CacheTier::LocalCratesIo,
        closure,
        tally,
    ))
    .await
    .map_or(LocalCratesIoLookup::Miss, LocalCratesIoLookup::Served)
}

/// Everything the cache path needs once every bypass-capable preparation
/// step has succeeded: the loaded config, the circuit state, the resolved
/// invocation identity, and the lease that keeps this rustc version's local
/// cache dir alive for the rest of the invocation.
struct WrapperEnvironment<'a> {
    unit: index::UnitPreference,
    /// The build-scoped base this invocation's identity was resolved over
    /// — carried so the lease and pooled state-db handle stay alive.
    env_base: std::sync::Arc<WrapperEnvBase>,
    /// The build-scoped memo the slice lookup and the circuit recorders
    /// share — a state this build loads once, refreshed by its own writes.
    env_cache: &'a WrapperEnvCache,
    /// The breaker guards the *network*: remote fetches stop while tripped,
    /// but a local entry still serves — a self-produced hit never touches
    /// the edge, so it keeps paying off through the very outage that tripped
    /// the breaker. Read once per build and kept in step by this build's
    /// own recordings (stow#347).
    circuit_tripped: bool,
    /// The unit's source, which decides the local cache layer its lookups
    /// and stores belong to.
    source: UnitSource,
    target: String,
    rustc_version: String,
    /// `target/rustc_version/c_metadata`, the negative-cache key.
    cache_key: String,
    /// The `c_metadata` to query with: the stable identity's when the
    /// invocation's own was rewritten, else the raw cargo one.
    request_c_metadata: String,
    /// Semantic fallback request, initialized lazily on the first semantic
    /// lookup so exact local/prefetched cache hits avoid hashing `OUT_DIR`
    /// and scanning package sources for non-additive features.
    semantic_request: tokio::sync::OnceCell<Option<Box<fetch::SemanticFetchRequest>>>,
    requires_expansion: bool,
    /// Decoupled local/bucket fingerprint (plus optional `OUT_DIR` dep-info
    /// discovery for build-script-bearing crates.io units), initialized lazily
    /// only when a `local-crates-io/` or remote-bucket lookup is reached so
    /// warm public GHCR (`crates-io/`) hits pay zero sysroot or dep-info
    /// overhead (`stow#1879`, `stow#1880`).
    local_fingerprint: tokio::sync::OnceCell<Option<(String, Option<dep_info::DiscoveredInputs>)>>,
    /// The host's glibc release, read once and passed to every lookup —
    /// no global. `None` on musl and non-Linux hosts, where the index
    /// row's `min_glibc` is not applicable.
    host_glibc: Option<stow_types::glibc::GlibcVersion>,
}

// Run before any local, prefetched or registry lookup. When Cargo shares
// a native compile, ambiguity about the side cannot overrule a local result.
fn requires_local_compile(
    ctx: &BuildContext,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    target: &str,
) -> bool {
    let (Some(table), UnitSource::CratesIo { package, version }) = (ctx.unit_nodes(), source)
    else {
        return false;
    };
    if parsed.is_build_script() {
        return false;
    }
    table.package(package).iter().any(|key| {
        key.requires_local
            && key.version.to_string() == *version
            && unit_preference(ctx, parsed, source, target)
                .side
                .is_none_or(|side| (side == UnitSide::Host) == key.host_side)
    })
}

fn unit_preference(
    ctx: &BuildContext,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    target: &str,
) -> index::UnitPreference {
    let table = ctx.unit_nodes();
    let explicit = parsed.target.is_some()
        || ctx
            .public_cache_target
            .as_deref()
            .is_some_and(|t| t != target)
        || table.is_some_and(|nodes| nodes.consumer_spelled_target);
    let side = if parsed.target.is_some() {
        Some(UnitSide::Target)
    } else if explicit || parsed.is_proc_macro() {
        Some(UnitSide::Host)
    } else if let (Some(nodes), UnitSource::CratesIo { package, version }) = (table, source)
        && let Ok(unit) = unit_node::UnitEvidence::from_invocation(package, version, parsed)
        && let Ok(unit_node::ResolvedUnitNode::Named(node)) = unit_node::resolve_unit_node(
            nodes
                .package(package)
                .iter()
                .map(unit_node::UnitNode::coordinates),
            false,
            &unit,
        )
    {
        Some(if node.host_side {
            UnitSide::Host
        } else {
            UnitSide::Target
        })
    } else {
        None
    };
    index::UnitPreference {
        side,
        invocation: if explicit {
            UnitInvocation::Target
        } else {
            UnitInvocation::Native
        },
    }
}

impl WrapperEnvironment<'_> {
    async fn local_fingerprint(
        &self,
        parsed: &rustc_args::ParsedRustcArgs,
        invocation_env: &daemon::wrapper::InvocationEnv,
        probed_dep_info: &mut Option<ProbedDepInfo>,
    ) -> Result<Option<(&str, Option<&dep_info::DiscoveredInputs>)>, Box<DepInfoProbeRequest>> {
        let cell = self
            .local_fingerprint
            .get_or_try_init(move || async move {
                let discovered = match ensure_local_discovered_inputs(
                    &self.env_base.config,
                    state_db::CacheTier::LocalCratesIo,
                    &self.rustc_version,
                    &self.target,
                    Some(&self.request_c_metadata),
                    parsed,
                    &self.source,
                    self.requires_expansion,
                    None,
                    &self.env_base.toolchain,
                    self.env_cache.toolchain_file_hashes(),
                    invocation_env,
                    probed_dep_info,
                ).await {
                    Ok(Some(LocalInputDiscovery::Discovered(inputs))) => Some(inputs),
                    Ok(Some(LocalInputDiscovery::FastMiss)) => return Ok(None),
                    Ok(Some(LocalInputDiscovery::NeedProbe(probe))) => return Err(probe),
                    Ok(None) => None,
                    Err(error) => {
                        tracing::debug!(%error, crate_name = %parsed.crate_name, "failed to verify local registry inputs");
                        return Ok(None);
                    }
                };
                match compute_local_fingerprint(
                    &toolchain::InvocationDriver::Rustc,
                    &self.env_base.toolchain,
                    self.env_cache.toolchain_file_hashes(),
                    parsed,
                    invocation_env,
                    discovered.as_ref(),
                )
                .await
                {
                    Ok(fp) => Ok(Some((fp, discovered))),
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            crate_name = %parsed.crate_name,
                            "failed to compute local rustc fingerprint; skipping local-crates-io lookup"
                        );
                        Ok(None)
                    }
                }
            })
            .await?;
        Ok(cell
            .as_ref()
            .map(|(fp, discovered)| (fp.as_str(), discovered.as_ref())))
    }

    async fn semantic_request(
        &self,
        parsed: &rustc_args::ParsedRustcArgs,
        ctx: &BuildContext,
    ) -> Option<&fetch::SemanticFetchRequest> {
        ctx.analysis.get()?;
        self.semantic_request
            .get_or_init(|| async {
                if !ctx.semantic_fallback_enabled() {
                    return None;
                }
                match build_semantic_fetch_request(
                    &self.env_base.config,
                    parsed,
                    &self.target,
                    &self.rustc_version,
                    ctx.unit_nodes(),
                )
                .await
                {
                    Ok(request) => request.map(|mut request| {
                        if let Some(candidates) = ctx.prefetch_candidates()
                            .and_then(|map| map.get(&canonical_crate_name(&request.crate_name))) {
                            // The graph may have arrived after the initial exact probe.
                            let side = self.unit.side.or_else(|| unit_preference(ctx, parsed, &self.source, &self.target).side);
                            request.allowed_supersets = candidates.allowed_supersets(side);
                        }
                        Box::new(request)
                    }),
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "failed to build semantic fetch request, continuing without semantic fallback"
                        );
                        None
                    }
                }
            })
            .await
            .as_deref()
    }
}

use crate::index::SliceIndex;

/// Whether a verified public GHCR index slice's `header.rustc_full_version`
/// allows serving on a toolchain reporting `local_full_version` (`stow#1878`).
///
/// A release number alone cannot distinguish a respin or a patched compiler.
pub(crate) fn index_slice_matches_toolchain(
    header: &stow_types::index::ArtifactIndexHeader,
    local_full_version: &str,
) -> bool {
    match header.rustc_full_version.as_deref() {
        Some(expected) if expected == local_full_version => true,
        expected => {
            tracing::info!(
                target = %header.target,
                rustc_version = %header.rustc_version,
                slice_rustc_full_version = ?expected,
                local_rustc_full_version = %local_full_version,
                "refusing public GHCR index slice whose rustc_full_version disagrees with local toolchain; degrading to local cache/build"
            );
            false
        }
    }
}

/// The pieces of a wrapper environment that cannot change inside one
/// build — the loaded config (whose pooled state-db handle makes every
/// later query cheap), the compiling rustc's own probes, and the lease
/// keeping its local cache dir alive. The build's session holds one
/// for the whole build instead of rediscovering it per rustc invocation.
#[derive(Debug)]
pub(crate) struct WrapperEnvBase {
    /// The toolchain this base was prepared for — the one source of the
    /// compiling rustc's facts.
    pub(crate) toolchain: std::sync::Arc<toolchain::BuildToolchain>,
    pub(crate) config: StowConfig,
    _version_lease: artifact_cache::RustcVersionLease,
}

impl WrapperEnvBase {
    /// The compiling rustc's real `host:` triple — where a unit with no
    /// `--target` compiles, which is not the consumer target under a
    /// `--target` build (stow#317).
    pub(crate) fn host_target(&self) -> &str {
        self.toolchain.host_target()
    }

    pub(crate) fn rustc_version(&self) -> &str {
        self.toolchain.release()
    }
}

/// Build-scoped memo for the wrapper environment, over the build's one
/// toolchain (stow#608). The session owns one for the whole build.
#[derive(Debug)]
pub(crate) struct WrapperEnvCache {
    macro_free: MacroFreeOutputs,
    /// The build's rustc: the only source of toolchain facts.
    pub(crate) toolchain: std::sync::Arc<toolchain::BuildToolchain>,
    /// The config the base carries: the build's resolved config, the
    /// run's cache-layer flags included (stow#1007). `None`: no config,
    /// and every invocation bypasses.
    config: Option<StowConfig>,
    /// The base prepared on first use under `config`, `None` bypassing
    /// the cache for the whole build.
    base: tokio::sync::OnceCell<Option<std::sync::Arc<WrapperEnvBase>>>,
    /// The verified index slices this build's lookups read — the driver's
    /// fetch can still be in flight when cargo starts, so a miss waits
    /// on `serve_map_ready` before its answer is memoized (stow#735),
    /// and a stale-but-readable slice memoizes with a `fetch_pending`
    /// flag that lets a later miss wait, refresh, and retry once
    /// (stow#797); each slice is decoded and keyed once per
    /// `(target, rustc, manifest_digest)` and shared across sessions via
    /// [`Self::held_slices`].
    slices: MemoizedSliceMap,
    /// Daemon-shared verified slices and lookup tables for this cache
    /// directory, so plain `cargo` sessions and subsequent builds reuse
    /// decoded slices in memory without re-decoding from disk.
    held_slices: index::HeldSlices,
    /// Per-build verified compiler and evidence projection for `(target, rustc)`,
    /// paired with the `manifest_digest` it was evaluated against so repeated
    /// warm local hits pay zero disk I/O and zero decompression while still
    /// picking up any fresh generation landed into `held_slices` mid-build.
    slice_policy:
        std::sync::Mutex<std::collections::HashMap<index::SliceKey, std::sync::Arc<SlicePolicy>>>,
    /// The circuit's tripped state, read once for the build and kept in
    /// step by the build's own recordings — plus the open broadcast an
    /// in-flight download abandons on (stow#977).
    circuit: circuit::BuildCircuit,
    /// The verified clean commit (or dirty/unreadable status) of each cargo
    /// git checkout a git-sourced unit named — one `gix` check per checkout
    /// per build (stow#1006, stow#1880).
    git_commits: std::sync::Mutex<std::collections::HashMap<PathBuf, GitCheckoutState>>,
    /// Memoized parsed `dependency_compile_keys_json` per `compile_key`,
    /// avoiding repeated JSON deserialization across closure checks and units
    /// in the same session (stow#650).
    parsed_dep_compile_keys: std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Arc<[DependencyCompileKeyIdentity]>>,
    >,
    #[cfg(unix)]
    closure_copies: inject::closure::ClosureCopies,
    /// The host's glibc release, probed once per session (on static musl
    /// Linux this avoids spawning `getconf` on every rustc invocation).
    host_glibc: tokio::sync::OnceCell<Option<stow_types::glibc::GlibcVersion>>,
    /// Daemon-shared `StatKey`-memoized BLAKE3 file hash cache for `rustc`,
    /// sysroot shared libraries, and `clippy-driver` (`stow#1879`).
    toolchain_file_hashes: toolchain::ToolchainFileHashCache,
}

/// Only an observed output instance can rule out macro expansion. Cargo
/// can pass a re-export in an ordinary rlib and can reuse files from a
/// previous session. Unknown instances therefore still require a probe.
#[derive(Debug, Default)]
struct MacroFreeOutputs(std::sync::Mutex<BTreeMap<String, BTreeSet<String>>>);

impl MacroFreeOutputs {
    fn requires_expansion(&self, deps: &[artifact_cache::MaterializedDependency]) -> bool {
        if deps.is_empty() {
            return false;
        }
        let known = self.0.lock().expect("macro-free outputs");
        deps.iter().any(|dep| {
            !known
                .get(&dep.c_metadata)
                .is_some_and(|instances| instances.contains(&dep.instance))
        })
    }

    fn record(&self, c_metadata: &str, instance: String) {
        self.0
            .lock()
            .expect("macro-free outputs")
            .entry(c_metadata.to_owned())
            .or_default()
            .insert(instance);
    }
}

/// Reuse the already verified slice. Only the publisher can supply keys.
/// This is the exact-key check for sessions without an expanded graph.
#[derive(Debug)]
struct SlicePolicy {
    digest: Option<String>,
    mismatch: bool,
    local: std::collections::BTreeSet<String>,
}

impl SlicePolicy {
    fn from_slice(slice: &index::IndexSlice, compiler: &str) -> Self {
        let digest = slice.manifest_digest.clone();
        let Some(index) = slice.compatible_index(compiler) else {
            return Self {
                // A registry miss has no signed manifest to disagree with.
                mismatch: digest.is_some(),
                digest,
                local: std::collections::BTreeSet::new(),
            };
        };
        let local = index
            .outputs
            .local_builds
            .values()
            .filter(|proof| proof.is_current() && proof.rustc_full_version == compiler)
            .flat_map(|proof| proof.compile_keys().iter().cloned())
            .chain(
                index
                    .local_programs
                    .iter()
                    .map(|program| program.compile_key.clone()),
            )
            .collect();
        Self {
            digest,
            mismatch: false,
            local,
        }
    }
}

/// The slice memoization key and cell shape: `(target, rustc)` to a
/// shared cell each wrapper task awaits.
type MemoizedSliceMap = std::sync::Mutex<
    std::collections::HashMap<
        index::SliceKey,
        std::sync::Arc<tokio::sync::OnceCell<std::sync::Arc<SliceMemo>>>,
    >,
>;

/// One build's memoized answer for an index slice: the freshest decoded
/// slice the cache has handed it plus whether the build's own fetch
/// could still replace it. A pending miss waits for `serve_map_ready`.
/// Hits do not wait for the network. Both paths pick up replacements
/// already verified by the daemon before reusing a row.
#[derive(Debug)]
struct SliceMemo {
    inner: std::sync::Mutex<SliceMemoState>,
    /// Coalesces concurrent [`Self::refresh`] callers after `serve_map_ready`
    /// settles so simultaneous misses never launch parallel decodes of the
    /// same index slice.
    refresh_lock: tokio::sync::Mutex<()>,
}

impl Drop for SliceMemo {
    fn drop(&mut self) {
        if let Ok(state) = self.inner.get_mut()
            && let Some(slice) = state.slice.take()
        {
            index::drop_arc_off_worker(slice);
        }
    }
}

#[derive(Debug)]
struct SliceMemoState {
    /// The freshest decoded slice this build has read; `refresh`
    /// replaces it with what the settled fetch landed.
    slice: Option<std::sync::Arc<SliceIndex>>,
    /// `slice_fetch_pending` at fill: `true` while the build's fetch may
    /// still land rows this slice lacks. `false` once the memo was
    /// filled from the settled answer or a miss's `refresh` took it — a
    /// fetch that has already landed cannot be waited out twice.
    fetch_pending: bool,
}

impl SliceMemo {
    fn new(slice: Option<std::sync::Arc<SliceIndex>>, fetch_pending: bool) -> Self {
        Self {
            inner: std::sync::Mutex::new(SliceMemoState {
                slice,
                fetch_pending,
            }),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// The memo's answer as one pair under one lock — the slice and its
    /// pending flag can never describe different generations, which is
    /// what a racing `refresh` would otherwise allow (stow#797).
    fn read(&self) -> (Option<std::sync::Arc<SliceIndex>>, bool) {
        let state = self.inner.lock().expect("slice memo mutex");
        (state.slice.clone(), state.fetch_pending)
    }

    /// A miss waits for the build's fetch. Hits also need the replacement
    /// once it has landed, including a refresh by a different session.
    async fn refresh(
        &self,
        config: &StowConfig,
        key: &index::SliceKey,
        held: &index::HeldSlices,
        settled: bool,
    ) -> stow_types::error::Result<Option<std::sync::Arc<SliceIndex>>> {
        let current = || {
            let state = self.inner.lock().expect("slice memo mutex");
            let digest = state
                .slice
                .as_ref()
                .and_then(|s| s.slice.manifest_digest.as_deref());
            if (state.fetch_pending && settled) || held.replaced(key, digest) {
                None
            } else {
                Some(state.slice.clone())
            }
        };
        if let Some(slice) = current() {
            return Ok(slice);
        }
        let _refresh_guard = self.refresh_lock.lock().await;
        if let Some(slice) = current() {
            return Ok(slice);
        }
        let slice = held.cached_slice_index(config, &key.1, &key.2).await?;
        let (old, current) = {
            let mut state = self.inner.lock().expect("slice memo mutex");
            let old = std::mem::replace(&mut state.slice, slice);
            // Another session can refresh before our own fetch settles.
            state.fetch_pending &= !settled;
            (old, state.slice.clone())
        };
        if let Some(old) = old {
            index::drop_arc_off_worker(old);
        }
        Ok(current)
    }
}

impl WrapperEnvCache {
    /// A session's memo: the build's resolved `config`, with the handles
    /// of the process running the session, and its `toolchain`. The base
    /// is prepared on first use under that config. Nothing is loaded from
    /// the environment.
    pub(crate) fn for_session(
        config: Option<StowConfig>,
        toolchain: std::sync::Arc<toolchain::BuildToolchain>,
        held_slices: index::HeldSlices,
        toolchain_file_hashes: toolchain::ToolchainFileHashCache,
    ) -> Self {
        Self {
            toolchain,
            config,
            base: tokio::sync::OnceCell::new(),
            slices: MemoizedSliceMap::default(),
            held_slices,
            macro_free: MacroFreeOutputs::default(),
            slice_policy: std::sync::Mutex::new(std::collections::HashMap::new()),
            circuit: circuit::BuildCircuit::new(),
            git_commits: std::sync::Mutex::new(std::collections::HashMap::new()),
            parsed_dep_compile_keys: std::sync::Mutex::new(std::collections::HashMap::new()),
            #[cfg(unix)]
            closure_copies: inject::closure::ClosureCopies::default(),
            host_glibc: tokio::sync::OnceCell::new(),
            toolchain_file_hashes,
        }
    }

    /// Daemon-shared memoized file hash cache for toolchain binaries and
    /// sysroot shared libraries (`stow#1879`).
    pub(crate) const fn toolchain_file_hashes(&self) -> &toolchain::ToolchainFileHashCache {
        &self.toolchain_file_hashes
    }

    pub(crate) fn exec_write_gate(&self) -> wrapper_shim::ExecWriteGate {
        self.config
            .as_ref()
            .map_or_else(wrapper_shim::ExecWriteGate::default, |config| {
                config.exec_write_gate.clone()
            })
    }

    async fn host_glibc(&self) -> Option<stow_types::glibc::GlibcVersion> {
        *self
            .host_glibc
            .get_or_init(|| async {
                let gate = self.exec_write_gate();
                smol::unblock(move || resolve::host_glibc_with_gate(&gate)).await
            })
            .await
    }

    /// Parse each distinct serialized dependency list at most once
    /// across the session (stow#650).
    fn parse_dependency_compile_keys(
        &self,
        _compile_key: &str,
        json: &str,
    ) -> stow_types::error::Result<std::sync::Arc<[DependencyCompileKeyIdentity]>> {
        if json == "[]" {
            return Ok(std::sync::Arc::from([]));
        }
        let cached = self
            .parsed_dep_compile_keys
            .lock()
            .expect("parsed dep compile keys mutex")
            .get(json)
            .cloned();
        if let Some(cached) = cached {
            return Ok(cached);
        }
        let parsed: Vec<DependencyCompileKeyIdentity> = serde_json::from_str(json)?;
        let arc: std::sync::Arc<[DependencyCompileKeyIdentity]> = parsed.into();
        self.parsed_dep_compile_keys
            .lock()
            .expect("parsed dep compile keys mutex")
            .insert(json.to_owned(), std::sync::Arc::clone(&arc));
        Ok(arc)
    }

    /// Verify that a cargo `git/checkouts/` checkout has a clean worktree, no
    /// untracked files (excluding Cargo's `.cargo-ok`), and clean initialized
    /// submodules, returning its resolved `HEAD` commit — checked once per
    /// checkout per build (`stow#1006`, `stow#1880`).
    async fn git_checkout_state(&self, checkout_root: &Path) -> GitCheckoutState {
        if let Some(state) = self
            .git_commits
            .lock()
            .expect("git commits mutex")
            .get(checkout_root)
        {
            return state.clone();
        }
        let root = checkout_root.to_path_buf();
        let state =
            match tokio::task::spawn_blocking(move || verify_clean_git_checkout_blocking(&root))
                .await
            {
                Ok(state) => state,
                Err(error) => {
                    tracing::debug!(error = %error, "git checkout verification task failed");
                    GitCheckoutState::Unreadable(error.to_string())
                }
            };
        self.git_commits
            .lock()
            .expect("git commits mutex")
            .insert(checkout_root.to_path_buf(), state.clone());
        state
    }

    /// The config this cache's base carries: the build's.
    const fn config(&self) -> Option<&StowConfig> {
        self.config.as_ref()
    }

    /// The wrapper environment base, prepared once on first use under this
    /// cache's config. A `None` means every invocation bypasses — the
    /// wrapper exists to accelerate builds, never to break them.
    pub(crate) async fn base(&self) -> Option<std::sync::Arc<WrapperEnvBase>> {
        self.base
            .get_or_init(|| async {
                let config = self.config()?.clone();
                load_wrapper_env_base(config, &self.toolchain)
                    .await
                    .map(std::sync::Arc::new)
            })
            .await
            .clone()
    }

    /// The decoded index slice for `(target, rustc)` — read, decompressed
    /// and keyed by `c_metadata` once per build rather than per
    /// invocation. A missing slice may still be in flight — the driver's
    /// fetch runs beside cargo's build, not before it — so absence is
    /// memoized only after `serve_map_ready` says the build's fetch has
    /// settled (stow#735); a stale-but-readable slice memoizes at once
    /// but flagged `fetch_pending`, so a lookup that misses on it waits
    /// the fetch out and retries once against what it landed (stow#797).
    /// An error is not memoized — it keeps today's retry-and-warn
    /// semantics for a transient read failure.
    async fn slice(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
        serve_map_ready: &crate::facade::ServeMapSignal,
    ) -> stow_types::error::Result<std::sync::Arc<SliceMemo>> {
        let key = index::slice_key(config, target, rustc_version);
        let cell = self
            .slices
            .lock()
            .expect("slice cache mutex")
            .entry(key.clone())
            .or_default()
            .clone();
        let load = || async {
            // Pending is decided once, here, and read *before* the
            // slice: a fetch landing between the two answers then flags
            // a fresh memo pending — one redundant retry a miss pays —
            // where the other order can flag a stale memo settled,
            // which is the stow#797 miss this flag exists to catch.
            // A session whose `serve_map_ready` has already completed
            // (including plain `cargo` sessions, which run no background
            // fetch) never marks a stale cached slice pending.
            let fetch_pending = !serve_map_ready.has_completed()
                && index::slice_fetch_pending(config, target, rustc_version).await?;
            if let Some(index) = self
                .held_slices
                .cached_slice_index(config, target, rustc_version)
                .await?
            {
                return Ok(std::sync::Arc::new(SliceMemo::new(
                    Some(index),
                    fetch_pending,
                )));
            }
            // The fetch can still be in flight when cargo starts: wait
            // out the build's `serve_map_ready`, then let the cache's
            // second answer be the memoized one — only then is absence
            // final for this build (stow#735). Its flag is settled: the
            // fetch this signal gated has already been waited out.
            let waited = std::time::Instant::now();
            serve_map_ready.wait().await;
            tracing::debug!(
                target = %target,
                rustc_version = %rustc_version,
                waited_ms = waited.elapsed().as_millis(),
                "index slice lookup waited for the build's fetch to settle"
            );
            let index = self
                .held_slices
                .cached_slice_index(config, target, rustc_version)
                .await?;
            Ok::<_, stow_types::error::Error>(std::sync::Arc::new(SliceMemo::new(index, false)))
        };
        let memo = cell.get_or_try_init(load).await?;
        memo.refresh(
            config,
            &key,
            &self.held_slices,
            serve_map_ready.has_completed(),
        )
        .await?;
        Ok(std::sync::Arc::clone(memo))
    }

    /// Whether a cached public index slice for `(target, rustc_version)` is
    /// already present on disk or memoized and carries a `rustc_full_version`
    /// disagreeing with this build's toolchain (`stow#1878`). Never blocks on
    /// `serve_map_ready`.
    async fn public_slice_mismatches_toolchain(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
    ) -> bool {
        self.verified_policy(config, target, rustc_version)
            .await
            .is_some_and(|p| p.mismatch)
    }

    async fn verified_policy(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
    ) -> Option<std::sync::Arc<SlicePolicy>> {
        let key = index::slice_key(config, target, rustc_version);
        let cached = self
            .slice_policy
            .lock()
            .expect("slice policy mutex")
            .get(&key)
            .cloned();
        let memo = self
            .slices
            .lock()
            .expect("slice cache mutex")
            .get(&key)
            .and_then(|cell| cell.get().cloned());
        let selected = if memo.is_some() || cached.is_some() {
            self.held_slices
                .held_slice(config, target, rustc_version)
                .or_else(|| memo.and_then(|m| m.read().0.map(|s| s.slice.clone())))
        } else {
            self.held_slices
                .cached_slice(config, target, rustc_version)
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, %target, "cannot read signed slice policy");
                    None
                })
        };
        let Some(slice) = selected else { return cached };
        if cached
            .as_ref()
            .is_some_and(|p| p.digest == slice.manifest_digest)
        {
            return cached;
        }
        let policy = std::sync::Arc::new(SlicePolicy::from_slice(
            &slice,
            self.toolchain.full_version(),
        ));
        if policy.digest.is_some() {
            self.slice_policy
                .lock()
                .expect("slice policy mutex")
                .insert(key, policy.clone());
        }
        Some(policy)
    }

    async fn local_by_key(
        &self,
        base: &WrapperEnvBase,
        target: &str,
        parsed: &rustc_args::ParsedRustcArgs,
        identity: &stow_types::public_cache::StableUnitIdentity,
    ) -> bool {
        !parsed.is_build_script()
            && matches!(identity.source, UnitSource::CratesIo { .. })
            && self
                .verified_policy(&base.config, target, base.rustc_version())
                .await
                .is_some_and(|policy| policy.local.contains(&identity.compile_key))
    }

    /// The circuit's tripped state for this build, read once — the
    /// per-invocation state-db query was the session's busiest query,
    /// and the breaker guards transport that has already been decided
    /// once the driver laid the build's coverage down (stow#347).
    async fn circuit_tripped(&self, config: &StowConfig) -> stow_types::error::Result<bool> {
        self.circuit.tripped(config).await
    }

    /// Count a remote-cache failure against the circuit breaker, then
    /// refresh the memo so the rest of the build sees its own recording.
    async fn record_circuit_failure(&self, config: &StowConfig) {
        self.circuit.record_failure(config).await;
    }

    /// Count a remote-cache success toward resetting the circuit breaker;
    /// a success resets it outright, so the memo just clears.
    async fn record_circuit_success(&self, config: &StowConfig) {
        self.circuit.record_success(config).await;
    }
}

/// The wrapper environment base over `toolchain`: prepare the cache
/// directories and take the version lease — once for the whole build, on
/// the driver's own timeline before cargo spawns rather than inside the
/// first facade's `compiled` (stow#608), or on a plain cargo's session's
/// first use. `config` is the build's (whose state-DB pool is reused, so
/// no second `StowConfig`/pool). Every
/// step can legitimately be unavailable — a cache-side failure costs the
/// base, never the build — so `None` means "run the real rustc".
pub(crate) async fn load_wrapper_env_base(
    config: StowConfig,
    toolchain: &std::sync::Arc<toolchain::BuildToolchain>,
) -> Option<WrapperEnvBase> {
    if let Err(error) = config.ensure_dirs().await {
        tracing::warn!(error = %error, "failed to prepare stow cache directories, bypassing rust cache");
        return None;
    }
    let version_lease = match prepare_local_cache(&config, toolchain.release()).await {
        Ok(lease) => lease,
        Err(error) => {
            tracing::warn!(error = %error, "failed to prepare local stow artifact cache, bypassing rust cache");
            return None;
        }
    };
    Some(WrapperEnvBase {
        toolchain: std::sync::Arc::clone(toolchain),
        config,
        _version_lease: version_lease,
    })
}

/// What the remote-fetch phase decided for an invocation.
#[derive(Debug)]
enum RemoteServe {
    /// An artifact was written into the target dir; the wrapper exits 0
    /// after writing the served output the serve computed (stow#633,
    /// stow#1879).
    Served(ServedOutput),
    /// No remote artifact applies; fall through to the miss path.
    Miss,
    /// The cache path failed or the artifact could not be used; run the
    /// real rustc immediately.
    Bypass,
    /// The index names an artifact whose `min_glibc` exceeds the host's:
    /// it exists, so it is not a miss and no build is enqueued — but it
    /// cannot be `dlopen`'d here, so the unit compiles locally, counted
    /// as a refusal rather than a miss.
    Refused,
    /// Local `local-crates-io/` fallback for an `OUT_DIR`-bearing unit needs a
    /// wrapper-side sandboxed `rustc --emit=dep-info` probe before deciding
    /// (`stow#1927`).
    NeedProbe(Box<DepInfoProbeRequest>),
}

/// Load the config and resolve everything the cache path needs for this
/// invocation. Every step can legitimately be unavailable — the wrapper
/// exists to accelerate builds, never to break them — so `None` means "run
/// the real rustc".
/// What the preparation concluded about a keyed invocation: the full
/// remote-capable environment when the unit's identity may travel, or
/// the local identity work when it may not. The match on this type is
/// the one place the public/local-only split is decided — a
/// `LocalOnly` variant carries exactly what `decide_local_only` needs,
/// so no caller recomputes the identity or re-reads the reach
/// (stow#1006).
enum UnitPreparation<'a> {
    /// Remote-capable: the identity folded to `Public`.
    Public(WrapperEnvironment<'a>),
    /// Local-only by construction — the public cache being off, a git source,
    /// extra codegen, or a `LocalOnly` dependency.
    LocalOnly(LocalOnlyPreparation),
    /// Direct-mode dep-info snapshot check proved no local cache entry can
    /// match (and no remote bucket is enabled), so we skip delegating `rustc
    /// --emit=dep-info`, compile with diagnostic capture enabled, and read the
    /// real `.d` file post-compile.
    DirectFastMiss {
        env_base: std::sync::Arc<WrapperEnvBase>,
        target: String,
    },
    /// Direct-mode dep-info snapshots could not settle this unit; delegate the
    /// `rustc --emit=dep-info` probe to the wrapper inside Cargo's confinement
    /// sandbox before finishing preparation (`stow#1927`).
    NeedProbe(Box<DepInfoProbeRequest>),
}

/// Verification result for one Cargo `git/checkouts/<ident>/<short_id>`
/// repository (`stow#1880`).
#[derive(Debug, Clone)]
enum GitCheckoutState {
    /// Clean worktree, no unexpected untracked files (excluding root
    /// `.cargo-ok`), and clean initialized submodules at this full commit id.
    Clean(String),
    /// Modified tracked files, staged changes, untracked files, or dirty /
    /// uninitialized submodules: must fall back to compiler-driven
    /// `UnitSource::Path` dep-info hashing instead of immutable `UnitSource::Git`.
    Dirty(String),
    /// Repository could not be opened or `HEAD` could not be resolved.
    Unreadable(String),
}

fn verify_clean_git_checkout_blocking(root: &Path) -> GitCheckoutState {
    let repo = match gix::open(root) {
        Ok(repo) => repo,
        Err(error) => {
            tracing::debug!(error = %error, root = %root.display(), "git checkout open failed");
            return GitCheckoutState::Unreadable(error.to_string());
        }
    };
    let commit = match repo.head_id() {
        Ok(commit) => commit.to_string(),
        Err(error) => {
            tracing::debug!(error = %error, root = %root.display(), "git checkout HEAD resolution failed");
            return GitCheckoutState::Unreadable(error.to_string());
        }
    };
    match verify_repo_clean_recursive(&repo, true, 0) {
        Ok(()) => GitCheckoutState::Clean(commit),
        Err(reason) => {
            tracing::debug!(reason = %reason, root = %root.display(), "git checkout is dirty or unverified");
            GitCheckoutState::Dirty(reason)
        }
    }
}

fn verify_repo_clean_recursive(
    repo: &gix::Repository,
    allow_cargo_ok: bool,
    depth: usize,
) -> Result<(), String> {
    if depth > 16 {
        return Err("git submodule recursion limit exceeded".to_owned());
    }
    let platform = repo
        .status(gix::progress::Discard)
        .map_err(|error| format!("initialize git status: {error}"))?
        .untracked_files(gix::status::UntrackedFiles::Files)
        .index_worktree_submodules(gix::status::Submodule::Given {
            ignore: gix::submodule::config::Ignore::None,
            check_dirty: true,
        });
    let iter = platform
        .into_iter(Vec::new())
        .map_err(|error| format!("run git status: {error}"))?;
    for item_res in iter {
        let item = item_res.map_err(|error| format!("read git status item: {error}"))?;
        match item {
            gix::status::Item::TreeIndex(change) => {
                return Err(format!(
                    "staged change in git checkout: {:?}",
                    change.location()
                ));
            }
            gix::status::Item::IndexWorktree(iw) => {
                if allow_cargo_ok && AsRef::<[u8]>::as_ref(iw.rela_path()) == b".cargo-ok" {
                    continue;
                }
                return Err(format!(
                    "dirty or untracked entry in git checkout: {:?}",
                    iw.rela_path()
                ));
            }
        }
    }

    // Also verify every gitlink entry in the index corresponds to an
    // initialized, commit-matching, recursively clean submodule.
    let index = repo
        .index_or_empty()
        .map_err(|error| format!("read git index: {error}"))?;
    let mut expected_gitlinks: BTreeMap<Vec<u8>, gix::ObjectId> = BTreeMap::new();
    for entry in index.entries() {
        if entry.mode == gix::index::entry::Mode::COMMIT {
            expected_gitlinks.insert(entry.path(&index).to_vec(), entry.id);
        }
    }
    let submodules = repo
        .submodules()
        .map_err(|error| format!("read git submodules: {error}"))?;
    if let Some(submodules) = submodules {
        for sub in submodules {
            let sub_path = sub
                .path()
                .map_err(|error| format!("read submodule path: {error}"))?
                .into_owned();
            let Some(expected_id) = expected_gitlinks.remove(sub_path.as_slice()) else {
                continue;
            };
            let index_id = sub
                .index_id()
                .map_err(|error| format!("read submodule index id: {error}"))?;
            if index_id != Some(expected_id) {
                return Err(format!("submodule {sub_path:?} index id mismatch"));
            }
            let head_id = sub
                .head_id()
                .map_err(|error| format!("read submodule HEAD id: {error}"))?;
            if head_id != Some(expected_id) {
                return Err(format!(
                    "submodule {sub_path:?} is uninitialized or at wrong commit"
                ));
            }
            let sub_repo = sub
                .open()
                .map_err(|error| format!("open submodule {sub_path:?}: {error}"))?
                .ok_or_else(|| format!("submodule {sub_path:?} repository is missing"))?;
            verify_repo_clean_recursive(&sub_repo, false, depth + 1)?;
        }
    }
    if !expected_gitlinks.is_empty() {
        return Err("git index contains unverified or uninitialized gitlink submodule".to_owned());
    }
    Ok(())
}

/// The local path's resolved inputs: the local base, the unit's cache target
/// slug, whether it came from a custom `.json` target spec, the decoupled
/// local/bucket fingerprint, any single-pass dep-info discovery, and the
/// stable identity (and reach) `build_stable_exact_identity` already computed.
struct LocalOnlyPreparation {
    env_base: std::sync::Arc<WrapperEnvBase>,
    target: String,
    custom_target: bool,
    identity: Option<(stow_types::public_cache::StableUnitIdentity, Reach)>,
    local_fingerprint: String,
    discovered: Option<dep_info::DiscoveredInputs>,
}

/// Resolved cache target slug plus the full 32-byte BLAKE3 digest when
/// `--target` named a custom `.json` specification (`stow#1880`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedCacheTarget {
    pub(crate) cache_target: String,
    pub(crate) custom_spec_digest: Option<[u8; 32]>,
    spec_path: Option<PathBuf>,
}

fn resolve_custom_target_json_path(
    raw_target: &str,
    cwd: Option<&Path>,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Result<PathBuf, String> {
    let explicit = stow_types::rustc::is_custom_target_json(raw_target);
    let raw_path = Path::new(raw_target);
    if raw_path.is_absolute() {
        return if raw_path.is_file() {
            Ok(raw_path.to_path_buf())
        } else {
            Err(format!(
                "custom target specification `{}` does not exist",
                raw_path.display()
            ))
        };
    }
    let has_separator = raw_target.contains('/') || raw_target.contains('\\');
    if let Some(cwd) = cwd {
        let candidate = cwd.join(raw_path);
        if explicit && candidate.is_file() {
            return Ok(candidate);
        }
        if has_separator {
            return Err(format!(
                "custom target specification `{}` not found at {}",
                raw_target,
                candidate.display()
            ));
        }
    } else if has_separator {
        return Err(format!(
            "relative custom target specification `{raw_target}` requires invocation cwd"
        ));
    }
    if let Some(Some(target_path_env)) = invocation_env.lookup_var("RUST_TARGET_PATH") {
        for dir in std::env::split_paths(&target_path_env) {
            let dir = if dir.is_relative() {
                let Some(cwd) = cwd else {
                    continue;
                };
                cwd.join(dir)
            } else {
                dir
            };
            let candidate = if explicit {
                dir.join(raw_path)
            } else {
                dir.join(format!("{raw_target}.json"))
            };
            match candidate.try_exists() {
                Ok(true) => return Ok(candidate),
                Ok(false) => {}
                Err(error) => {
                    return Err(format!(
                        "inspect target spec {}: {error}",
                        candidate.display()
                    ));
                }
            }
        }
    }
    Err(format!(
        "could not locate custom target specification `{raw_target}`"
    ))
}

pub(crate) async fn resolve_cache_target(
    parsed: &rustc_args::ParsedRustcArgs,
    toolchain: &toolchain::BuildToolchain,
    file_hashes: &toolchain::ToolchainFileHashCache,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Result<ResolvedCacheTarget, String> {
    if let Some(snapshot) = &invocation_env.custom_target {
        return Ok(snapshot.as_ref().clone());
    }
    let builtin = |name: &str| ResolvedCacheTarget {
        cache_target: name.to_owned(),
        custom_spec_digest: None,
        spec_path: None,
    };
    let Some(raw_target) = parsed.target.as_deref() else {
        return Ok(builtin(toolchain.host_target()));
    };
    if stow_types::rustc::is_unsafe_target_triple(raw_target) {
        return Err(format!("invalid target name `{raw_target}`"));
    }
    if !stow_types::rustc::is_custom_target_json(raw_target)
        && (invocation_env.lookup_var("RUST_TARGET_PATH").is_none()
            || toolchain.is_builtin_target(raw_target).await?)
    {
        return Ok(builtin(raw_target));
    }
    let raw_owned = raw_target.to_owned();
    let cwd = invocation_env.cwd()?;
    let env_clone = invocation_env.clone();
    let file_hashes = file_hashes.clone();
    tokio::task::spawn_blocking(move || {
        let path = resolve_custom_target_json_path(&raw_owned, cwd.as_deref(), &env_clone)?;
        let digest = file_hashes
            .hash_file(&path)
            .map_err(|error| format!("hash custom target spec {}: {error}", path.display()))?;
        path.to_str().ok_or("non-UTF-8 target path")?;
        let hex_digest = hex::encode(digest);
        Ok(ResolvedCacheTarget {
            cache_target: format!("custom-{}", &hex_digest[..16]),
            custom_spec_digest: Some(digest),
            spec_path: Some(path),
        })
    })
    .await
    .map_err(|error| format!("custom target spec task failed: {error}"))?
}

/// Host-ephemeral `CARGO_*` path/job environment variables excluded when
/// hashing proc-macro `CARGO_*` inputs so identical builds across worktrees
/// and target directories still hit local cache (`stow#1880`).
const EPHEMERAL_CARGO_ENV_VARS: [&str; 11] = [
    "CARGO",
    "CARGO_HOME",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_TARGET_TMPDIR",
    "CARGO_MANIFEST_DIR",
    "CARGO_MANIFEST_PATH",
    "CARGO_MAKEFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_INCREMENTAL",
    "CARGO_PRIMARY_PACKAGE",
];

fn is_dynamic_library_path(path: &Path) -> bool {
    path.extension().and_then(OsStr::to_str).is_some_and(|ext| {
        ext.eq_ignore_ascii_case("dylib")
            || ext.eq_ignore_ascii_case("so")
            || ext.eq_ignore_ascii_case("dll")
    })
}

fn invocation_uses_or_is_proc_macro(parsed: &rustc_args::ParsedRustcArgs) -> bool {
    parsed.is_proc_macro()
        || parsed
            .extern_crates
            .iter()
            .any(|ext| is_dynamic_library_path(&ext.path))
}

fn hash_proc_macro_cargo_env(
    hasher: &mut blake3::Hasher,
    parsed: &rustc_args::ParsedRustcArgs,
    invocation_env: &daemon::wrapper::InvocationEnv,
) {
    if !invocation_uses_or_is_proc_macro(parsed) {
        hasher.update(b"no-proc-macro-cargo-env\0");
        return;
    }
    hasher.update(b"proc-macro-cargo-env\0");
    let mut vars: Vec<(String, Option<&str>)> = invocation_env
        .vars_slice()
        .unwrap_or(&[])
        .iter()
        .filter(|(name, _)| {
            stow_types::env_name::starts_with(name, "CARGO_")
                && !EPHEMERAL_CARGO_ENV_VARS
                    .iter()
                    .any(|ephemeral| stow_types::env_name::eq(name, ephemeral))
        })
        .map(|(name, value)| (stow_types::env_name::canonical(name), value.as_deref()))
        .collect();
    vars.sort();
    let count = u64::try_from(vars.len()).expect("cargo var count fits in u64");
    hasher.update(&count.to_le_bytes());
    for (name, value) in vars {
        hash_len_str(hasher, &name);
        match value {
            Some(value) => {
                hasher.update(&[1]);
                hash_len_str(hasher, value);
            }
            None => {
                hasher.update(&[2]);
            }
        }
    }
}

fn bundled_static_lib_candidates(disk_name: &str, verbatim: bool, target: &str) -> Vec<String> {
    if verbatim {
        return vec![disk_name.to_owned()];
    }
    if target.contains("-windows-") {
        if target.ends_with("-msvc") {
            vec![format!("{disk_name}.lib"), format!("lib{disk_name}.a")]
        } else {
            vec![format!("lib{disk_name}.a"), format!("{disk_name}.lib")]
        }
    } else {
        vec![format!("lib{disk_name}.a")]
    }
}

async fn hash_bundled_static_libs(
    hasher: &mut blake3::Hasher,
    parsed: &rustc_args::ParsedRustcArgs,
    effective_target: &str,
    file_hashes: &toolchain::ToolchainFileHashCache,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Result<(), String> {
    let link_inputs = parsed.link_input_files()?;
    if parsed.bundled_static_libs.is_empty()
        && parsed.native_link_search_dirs.is_empty()
        && link_inputs.is_empty()
    {
        hasher.update(b"no-bundled-static-libs\0");
        return Ok(());
    }
    let specs = parsed.bundled_static_libs.clone();
    let search_dirs = parsed.native_link_search_dirs.clone();
    let cwd = invocation_env.cwd()?;
    let target = effective_target.to_owned();
    let file_hashes = file_hashes.clone();
    let archive_digests = tokio::task::spawn_blocking(move || {
        let archives = stow_types::native_capture::archive_paths(&search_dirs,cwd.as_deref()).map_err(|e| e.to_string())?;
        let resolved_dirs: Vec<PathBuf> = search_dirs
            .into_iter()
            .map(|dir| {
                if dir.is_relative() {
                    if let Some(base) = cwd.as_deref() {
                        base.join(&dir)
                    } else {
                        dir
                    }
                } else {
                    dir
                }
            })
            .collect();
        let mut results = Vec::with_capacity(specs.len()+archives.len());
        for input in link_inputs {
            let path = if input.is_absolute() {input} else {
                cwd.as_ref().ok_or("missing working directory for linker input")?.join(input)
            };
            let digest=file_hashes.hash_link_input(&path).map_err(|e|format!("hash linker input {}: {e}",path.display()))?;
            results.push((format!("link-input:{}",path.display()),digest));
        }
        for (name,path) in archives {
            let digest = file_hashes.hash_file(&path).map_err(|e| format!("hash {}: {e}",path.display()))?;
            results.push((format!("archive:{name}"),digest));
        }
        for spec in specs {
            let parsed_spec = stow_types::rustc::parse_bundled_static_lib_spec(&spec)
                .ok_or_else(|| format!("unparseable bundled staticlib specification `-l {spec}`"))?;
            let candidates =
                bundled_static_lib_candidates(parsed_spec.disk_name, parsed_spec.verbatim, &target);
            let mut found = None;
            'search: for dir in &resolved_dirs {
                for candidate in &candidates {
                    let path = dir.join(candidate);
                    if path.is_file() {
                        found = Some(path);
                        break 'search;
                    }
                }
            }
            let archive_path = found.ok_or_else(|| {
                format!(
                    "could not locate bundled static library `-l {spec}` (candidates {candidates:?}) in {resolved_dirs:?}"
                )
            })?;
            stow_types::native_capture::reject_thin_archive(&archive_path).map_err(|e| e.to_string())?;
            let digest = file_hashes.hash_file(&archive_path).map_err(|error| {
                format!(
                    "hash bundled static library {}: {error}",
                    archive_path.display()
                )
            })?;
            results.push((spec, digest));
        }
        Ok::<_, String>(results)
    })
    .await
    .map_err(|error| format!("bundled staticlib hashing task failed: {error}"))??;

    // Older entries omitted verbatim archives, including when the
    // previously linked file has since disappeared.
    hasher.update(b"bundled-static-libs-v2\0");
    let count = u64::try_from(archive_digests.len()).expect("staticlib count fits in u64");
    hasher.update(&count.to_le_bytes());
    for (spec, digest) in archive_digests {
        hash_len_str(hasher, &spec);
        hash_len_bytes(hasher, &digest);
    }
    Ok(())
}

fn hash_apple_dylib_identity(
    hasher: &mut blake3::Hasher,
    parsed: &rustc_args::ParsedRustcArgs,
    effective_target: &str,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Result<(), String> {
    if effective_target.contains("-apple-") && (parsed.produces_dylib() || parsed.produces_cdylib())
    {
        hasher.update(b"apple-dylib-id\0");
        hash_len_str(hasher, &parsed.extra_filename);
        if parsed.has_rpath_or_install_name() {
            hasher.update(&[0]);
        } else {
            // Without `-C rpath` or explicit `-install_name`, rustc bakes the
            // full `--out-dir` output path into Mach-O `LC_ID_DYLIB`.
            let out_dir = parsed
                .out_dir
                .as_deref()
                .ok_or_else(|| "apple dylib requires --out-dir".to_owned())?;
            let resolved = if out_dir.is_relative() {
                let cwd = invocation_env
                    .cwd()?
                    .ok_or_else(|| "relative --out-dir requires cwd for apple dylib".to_owned())?;
                cwd.join(out_dir)
            } else {
                out_dir.to_path_buf()
            };
            let out_str = resolved.to_str().ok_or_else(|| {
                format!("apple dylib --out-dir {} is not UTF-8", resolved.display())
            })?;
            hasher.update(&[1]);
            hash_len_str(hasher, out_str);
        }
    } else {
        hasher.update(b"no-apple-dylib-id\0");
    }
    Ok(())
}

fn hash_discovered_dep_info_into_fingerprint(
    hasher: &mut blake3::Hasher,
    discovered: Option<&dep_info::DiscoveredInputs>,
) {
    match discovered {
        Some(discovered) => {
            hasher.update(b"discovered-dep-info-v2\0");
            hash_len_str(hasher, &discovered.source_digest);
            if let dep_info::InputEvidence::Expanded(digest) = &discovered.evidence {
                hasher.update(b"expanded-rustc-output-sha256-v1\0");
                hasher.update(digest);
            }
            hash_opt_str(hasher, discovered.out_dir_digest.as_deref());
            let env_count = u64::try_from(discovered.env_deps.len()).expect("env count fits");
            hasher.update(&env_count.to_le_bytes());
            for dep in &discovered.env_deps {
                hash_len_str(hasher, &dep.name);
                hash_opt_str(hasher, dep.value.as_deref());
            }
        }
        None => {
            hasher.update(b"no-discovered-dep-info\0");
        }
    }
}

fn hash_len_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).expect("slice length fits in u64");
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

fn hash_len_str(hasher: &mut blake3::Hasher, value: &str) {
    hash_len_bytes(hasher, value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update(&[1]);
            hash_len_str(hasher, value);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_bool(hasher: &mut blake3::Hasher, value: Option<bool>) {
    match value {
        None => {
            hasher.update(&[0]);
        }
        Some(false) => {
            hasher.update(&[1]);
        }
        Some(true) => {
            hasher.update(&[2]);
        }
    }
}

fn hash_str_iter<'a>(hasher: &mut blake3::Hasher, items: impl ExactSizeIterator<Item = &'a str>) {
    let count = u64::try_from(items.len()).expect("item count fits in u64");
    hasher.update(&count.to_le_bytes());
    for item in items {
        hash_len_str(hasher, item);
    }
}

/// Discover Clippy configuration files following Clippy's exact resolution:
/// 1. When `CLIPPY_CONF_DIR` is set and non-empty (UTF-8), inspect only
///    `clippy.toml` and `.clippy.toml` in that directory (relative paths
///    resolved against `cwd`).
/// 2. Otherwise walk ancestors starting from `CARGO_MANIFEST_DIR` (resolved
///    against `cwd`, falling back to `cwd`), stopping at the first directory
///    containing `clippy.toml` or `.clippy.toml`.
///
/// Fails closed (returns `Err`) if `CLIPPY_CONF_DIR` is non-UTF-8, a relative
/// path has no `cwd`, or any candidate file is unreadable. Never hashes
/// absolute directory paths so identical repositories in separate worktrees
/// share the same fingerprint.
fn discover_clippy_config_blocking(
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let cwd = invocation_env.cwd()?;
    let read_dir_configs = |dir: &Path| -> Result<Vec<(&'static str, Vec<u8>)>, String> {
        let mut found = Vec::new();
        for name in ["clippy.toml", ".clippy.toml"] {
            let path = dir.join(name);
            match std::fs::read(&path) {
                Ok(bytes) => found.push((name, bytes)),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) => {}
                Err(error) => {
                    return Err(format!("read clippy config {}: {error}", path.display()));
                }
            }
        }
        Ok(found)
    };

    match invocation_env.lookup_var("CLIPPY_CONF_DIR") {
        Some(None) => return Err("CLIPPY_CONF_DIR is not valid UTF-8".to_owned()),
        Some(Some(conf_dir)) if !conf_dir.is_empty() => {
            let raw = PathBuf::from(conf_dir);
            let dir = if raw.is_relative() {
                let cwd = cwd
                    .as_deref()
                    .ok_or_else(|| "relative CLIPPY_CONF_DIR requires invocation cwd".to_owned())?;
                cwd.join(raw)
            } else {
                raw
            };
            return read_dir_configs(&dir);
        }
        _ => {}
    }

    let start_dir = match invocation_env.manifest_dir()? {
        Some(manifest_dir) if manifest_dir.is_relative() => {
            let cwd = cwd
                .as_deref()
                .ok_or_else(|| "relative CARGO_MANIFEST_DIR requires invocation cwd".to_owned())?;
            cwd.join(manifest_dir)
        }
        Some(manifest_dir) => manifest_dir,
        None => cwd.ok_or_else(|| {
            "clippy config discovery requires CARGO_MANIFEST_DIR or cwd".to_owned()
        })?,
    };
    for ancestor in start_dir.ancestors() {
        let found = read_dir_configs(ancestor)?;
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Ok(Vec::new())
}

async fn hash_clippy_inputs(
    hasher: &mut blake3::Hasher,
    clippy_path: &Path,
    file_hashes: &toolchain::ToolchainFileHashCache,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Result<(), String> {
    let clippy_path = clippy_path.to_path_buf();
    let file_hashes = file_hashes.clone();
    let env_for_blocking = invocation_env.clone();
    let (driver_digest, clippy_configs) = tokio::task::spawn_blocking(move || {
        let driver_digest = file_hashes
            .hash_file(&clippy_path)
            .map_err(|error| format!("hash clippy-driver {}: {error}", clippy_path.display()))?;
        let clippy_configs = discover_clippy_config_blocking(&env_for_blocking)?;
        Ok::<_, String>((driver_digest, clippy_configs))
    })
    .await
    .map_err(|error| format!("clippy fingerprint task failed: {error}"))??;
    hash_len_bytes(hasher, &driver_digest);
    if clippy_configs.is_empty() {
        hasher.update(b"no-clippy-config\0");
    } else {
        hasher.update(b"clippy-config\0");
        let count = u64::try_from(clippy_configs.len()).expect("config count fits in u64");
        hasher.update(&count.to_le_bytes());
        for (name, bytes) in &clippy_configs {
            hash_len_str(hasher, name);
            hash_len_bytes(hasher, bytes);
        }
    }
    let mut clippy_vars: Vec<(String, Option<&str>)> = invocation_env
        .vars_slice()
        .unwrap_or(&[])
        .iter()
        .filter(|(name, _)| stow_types::env_name::starts_with(name, "CLIPPY_"))
        .map(|(name, value)| (stow_types::env_name::canonical(name), value.as_deref()))
        .collect();
    clippy_vars.sort();
    let var_count = u64::try_from(clippy_vars.len()).expect("clippy var count fits in u64");
    hasher.update(&var_count.to_le_bytes());
    for (name, value) in clippy_vars {
        hash_len_str(hasher, &name);
        match value {
            Some(value) => {
                hasher.update(&[1]);
                hash_len_str(hasher, value);
            }
            None => {
                hasher.update(&[2]);
            }
        }
    }
    Ok(())
}

fn hash_normalized_rustc_argv(hasher: &mut blake3::Hasher, parsed: &rustc_args::ParsedRustcArgs) {
    hash_opt_str(hasher, parsed.edition.as_deref());
    hash_str_iter(hasher, parsed.check_cfgs.iter().map(String::as_str));
    hash_str_iter(hasher, parsed.cap_lints.iter().map(String::as_str));
    let lint_count = u64::try_from(parsed.lint_flags.len()).expect("lint count fits in u64");
    hasher.update(&lint_count.to_le_bytes());
    for (flag, lint) in &parsed.lint_flags {
        hash_len_str(hasher, flag);
        hash_len_str(hasher, lint);
    }
    hash_str_iter(hasher, parsed.json.iter().map(String::as_str));
    hash_opt_str(hasher, parsed.error_format.as_deref());
    hash_opt_str(hasher, parsed.color.as_deref());
    hash_opt_str(hasher, parsed.diagnostic_width.as_deref());
    hasher.update(&[u8::from(parsed.verbose)]);
    hash_opt_str(hasher, parsed.debuginfo.as_deref());
    hash_opt_str(hasher, parsed.strip.as_deref());
    hash_opt_str(hasher, parsed.opt_level.as_deref());
    hash_opt_str(hasher, parsed.panic_strategy.as_deref());
    hash_opt_bool(hasher, parsed.debug_assertions);
    hash_opt_bool(hasher, parsed.overflow_checks);
    let extra_metadata = parsed.c_metadata_values.get(1..).unwrap_or(&[]);
    hash_str_iter(hasher, extra_metadata.iter().map(String::as_str));
    hash_str_iter(hasher, parsed.link_libs.iter().map(String::as_str));
    hash_str_iter(
        hasher,
        parsed.bundled_static_libs.iter().map(String::as_str),
    );
    hash_str_iter(hasher, parsed.extra_codegen.iter().map(String::as_str));
    hash_str_iter(hasher, parsed.link_options.iter().map(String::as_str));
    hash_str_iter(hasher, parsed.cfgs.iter().map(String::as_str));
    hash_str_iter(hasher, parsed.cfg_args.iter().map(String::as_str));
    hash_str_iter(hasher, parsed.features.iter().map(String::as_str));
    hash_str_iter(hasher, parsed.crate_types.iter().map(String::as_str));
    hash_str_iter(hasher, parsed.emit.iter().map(String::as_str));
    hash_opt_bool(hasher, parsed.embed_metadata);
    hasher.update(&[u8::from(parsed.embed_bitcode)]);
}

/// Compute the decoupled BLAKE3 `local_fingerprint` used to key and verify
/// local (`local/`, `local-crates-io/`) and remote-bucket Rust/Clippy entries
/// without altering public GHCR `compile_key` (`stow#1879`, `stow#1880`).
pub(crate) async fn compute_local_fingerprint(
    driver: &toolchain::InvocationDriver,
    toolchain: &toolchain::BuildToolchain,
    file_hashes: &toolchain::ToolchainFileHashCache,
    parsed: &rustc_args::ParsedRustcArgs,
    invocation_env: &daemon::wrapper::InvocationEnv,
    discovered: Option<&dep_info::DiscoveredInputs>,
) -> Result<String, String> {
    if !invocation_env.has_env_snapshot() {
        return Err("invocation omitted environment snapshot".to_owned());
    }
    let mut hasher = blake3::Hasher::new();
    match driver {
        toolchain::InvocationDriver::Rustc => {
            hasher.update(b"stow-local-rustc-v2\0");
        }
        toolchain::InvocationDriver::ClippyDriver(_) => {
            hasher.update(b"stow-local-clippy-v2\0");
        }
        toolchain::InvocationDriver::CustomWorkspaceWrapper(_) => {
            return Err("custom workspace wrapper is never cached".to_owned());
        }
    }

    // 1. Full toolchain identity: verbatim `rustc -vV` + portable sysroot digest.
    hash_len_str(&mut hasher, toolchain.vv());
    let sysroot_digest = toolchain.sysroot_digest(file_hashes).await?;
    hash_len_str(&mut hasher, sysroot_digest);

    // 2. Clippy-specific inputs: `clippy-driver` binary digest, discovered
    // `clippy.toml` / `.clippy.toml`, and all `CLIPPY_*` env vars.
    if let toolchain::InvocationDriver::ClippyDriver(clippy_path) = driver {
        hash_clippy_inputs(&mut hasher, clippy_path, file_hashes, invocation_env).await?;
    }

    // 3. Full normalized non-path argv (excluding ephemeral target/workspace
    // path flags and Cargo's primary `-C metadata=` hash).
    hash_normalized_rustc_argv(&mut hasher, parsed);

    // 4. Rustc-consumed platform env vars and portable Cargo package-metadata
    // env vars (`CARGO_PKG_*`, `CARGO_CRATE_NAME`) so workspace-inherited
    // metadata changes (e.g. `version.workspace = true`) isolate entries
    // before compile and lookup (`stow#1881`).
    for name in daemon::wrapper::RUSTC_PLATFORM_ENV_VARS
        .into_iter()
        // Preserve existing local fingerprints when the extra deployment
        // variables are absent. An explicit value, including empty, is input.
        .chain(
            stow_types::node_profile::DeploymentTargets::NAMES
                .into_iter()
                .filter(|name| {
                    !daemon::wrapper::RUSTC_PLATFORM_ENV_VARS.contains(name)
                        && invocation_env.lookup_var(name).is_some()
                }),
        )
        .chain(stow_types::rustc::FINGERPRINTED_PORTABLE_ENV_VARS)
    {
        hash_len_str(&mut hasher, name);
        match invocation_env.lookup_var(name) {
            None => {
                hasher.update(&[0]);
            }
            Some(Some(value)) => {
                hasher.update(&[1]);
                hash_len_str(&mut hasher, &value);
            }
            Some(None) => {
                hasher.update(&[2]);
            }
        }
    }

    // 5. Custom `--target *.json` specification bytes (`stow#1880`).
    let resolved_target =
        resolve_cache_target(parsed, toolchain, file_hashes, invocation_env).await?;
    match resolved_target.custom_spec_digest {
        Some(digest) => {
            hasher.update(b"custom-target-json\0");
            hash_len_bytes(&mut hasher, &digest);
        }
        None => {
            hasher.update(b"no-custom-target-json\0");
        }
    }

    if parsed.build_script_out_dir.is_some() {
        hasher.update(b"out-dir-usage-v3\0");
    }
    // 6. Bundled static library archive bytes (`-l static:+bundle`, `stow#1880`).
    let effective_target = parsed
        .target
        .as_deref()
        .unwrap_or_else(|| toolchain.host_target());
    hash_bundled_static_libs(
        &mut hasher,
        parsed,
        effective_target,
        file_hashes,
        invocation_env,
    )
    .await?;

    // 7. Non-ephemeral `CARGO_*` env vars when invoking or building a proc-macro
    // (`stow#1880`).
    hash_proc_macro_cargo_env(&mut hasher, parsed, invocation_env);

    // 8. Apple Mach-O `dylib` `LC_ID_DYLIB` install name (`extra_filename`, and
    // `--out-dir` when neither `-C rpath` nor `-install_name` is set) (`stow#1880`).
    hash_apple_dylib_identity(&mut hasher, parsed, effective_target, invocation_env)?;

    // 9. Compiler-discovered `OUT_DIR` / external inputs and `# env-dep:` entries
    // (`stow#1880`).
    hash_discovered_dep_info_into_fingerprint(&mut hasher, discovered);

    Ok(hasher.finalize().to_hex().to_string())
}

async fn is_unnamed_profile_local_only(
    ctx: &BuildContext,
    parsed: &rustc_args::ParsedRustcArgs,
    invocation_env: &daemon::wrapper::InvocationEnv,
    target: &str,
    rustc_version: &str,
) -> bool {
    if parsed.is_build_script() {
        return false;
    }
    let Some(table) = ctx.unit_nodes() else {
        return false;
    };
    let Some((crate_name, version)) = shared_detect_registry_crate_version(parsed).ok().flatten()
    else {
        return false;
    };
    if !table
        .nodes
        .iter()
        .any(|node| node.node_profile.is_none() && node.crate_name.as_str() == crate_name)
    {
        return false;
    }
    let build_script_features = load_build_script_features(parsed, Some(invocation_env)).await;
    resolved_unit_features_status(
        table,
        &crate_name,
        &version,
        parsed,
        &build_script_features,
        target,
        rustc_version,
    )
    .is_some_and(|resolved| !resolved.named)
}

async fn compute_local_fingerprint_or_warn(
    driver: &toolchain::InvocationDriver,
    toolchain: &toolchain::BuildToolchain,
    file_hashes: &toolchain::ToolchainFileHashCache,
    parsed: &rustc_args::ParsedRustcArgs,
    invocation_env: &daemon::wrapper::InvocationEnv,
    discovered: Option<&dep_info::DiscoveredInputs>,
    bypass_msg: &str,
) -> Option<String> {
    match compute_local_fingerprint(
        driver,
        toolchain,
        file_hashes,
        parsed,
        invocation_env,
        discovered,
    )
    .await
    {
        Ok(fp) => Some(fp),
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                "{bypass_msg}"
            );
            None
        }
    }
}

enum LocalInputDiscovery {
    Discovered(dep_info::DiscoveredInputs),
    FastMiss,
    NeedProbe(Box<DepInfoProbeRequest>),
}

/// Build the parameters the thin-client wrapper needs to execute a sandboxed
/// `rustc --emit=dep-info` probe inside Cargo's confinement boundary
/// (`stow#1927`). Fails closed when `--out-dir` or the input `.rs` path is
/// missing.
fn build_dep_info_probe_request(
    toolchain: &toolchain::BuildToolchain,
    parsed: &rustc_args::ParsedRustcArgs,
    cwd: Option<&Path>,
    expansion: Option<daemon::wrapper::ExpansionOutput>,
) -> Result<DepInfoProbeRequest, String> {
    let raw_out_dir = parsed.out_dir.as_ref().ok_or_else(|| {
        format!(
            "unit `{}` has no --out-dir for dep-info probe",
            parsed.crate_name
        )
    })?;
    let temp_dir = if raw_out_dir.is_relative() {
        cwd.map_or_else(|| raw_out_dir.clone(), |base| base.join(raw_out_dir))
    } else {
        raw_out_dir.clone()
    };
    let args = if expansion.is_some() {
        Vec::new()
    } else {
        dep_info::build_dep_info_probe_base_args(parsed)?
    };
    let expansion = expansion
        .map(|output| {
            let path = parsed
                .output_dep_info_path()
                .ok_or("missing compiler dep-info path")?;
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .filter(|_| path.parent() == Some(raw_out_dir.as_path()))
                .ok_or("invalid compiler dep-info path")?;
            Ok::<_, String>(daemon::wrapper::Expansion {
                output,
                dep_info: name.to_owned(),
            })
        })
        .transpose()?;
    Ok(DepInfoProbeRequest {
        expansion,
        executable: toolchain.rustc().to_path_buf(),
        args,
        temp_dir,
    })
}

#[allow(clippy::too_many_arguments)]
async fn discover_local_unit_inputs_direct_or_probe(
    config: &StowConfig,
    tier: state_db::CacheTier,
    rustc_version: &str,
    target: &str,
    c_metadata_filter: Option<&str>,
    toolchain: &toolchain::BuildToolchain,
    parsed: &rustc_args::ParsedRustcArgs,
    invocation_env: &daemon::wrapper::InvocationEnv,
    file_hashes: &toolchain::ToolchainFileHashCache,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
    probed_dep_info: Option<ProbedDepInfo>,
) -> Result<LocalInputDiscovery, String> {
    if let Some(probed) = probed_dep_info {
        return match probed {
            ProbedDepInfo::Content(dep_info_content, expansion_sha256) => {
                dep_info::finalize_probed_unit_inputs(
                    dep_info_content,
                    parsed,
                    Some(toolchain.vv()),
                    file_hashes,
                    manifest_dir,
                    cwd,
                )
                .await
                .map(|mut discovered| {
                    if let Some(digest) = expansion_sha256 {
                        discovered.evidence = dep_info::InputEvidence::Expanded(digest);
                    }
                    LocalInputDiscovery::Discovered(discovered)
                })
            }
            ProbedDepInfo::Failed(error) => Err(error),
        };
    }
    if let Ok(entry_dirs) = artifact_cache::list_entry_dirs_in_tier_for_unit(
        config,
        tier,
        rustc_version,
        target,
        &parsed.crate_name,
        c_metadata_filter,
    )
    .await
    {
        match dep_info::try_match_dep_info_snapshots(
            entry_dirs,
            toolchain.vv(),
            parsed,
            invocation_env,
            file_hashes,
            manifest_dir,
            cwd,
        )
        .await
        {
            dep_info::DirectSnapshotLookup::Matched(discovered) => {
                return Ok(LocalInputDiscovery::Discovered(discovered));
            }
            dep_info::DirectSnapshotLookup::AllMismatched if config.bucket.is_none() => {
                return Ok(LocalInputDiscovery::FastMiss);
            }
            dep_info::DirectSnapshotLookup::AllMismatched
            | dep_info::DirectSnapshotLookup::NeedProbe => {}
        }
    }
    build_dep_info_probe_request(toolchain, parsed, cwd, None)
        .map(Box::new)
        .map(LocalInputDiscovery::NeedProbe)
}

/// Discover compiler inputs via direct-mode snapshot validation (delegating a
/// sandboxed `rustc --emit=dep-info` probe to the wrapper only when a candidate
/// lacks a snapshot or a remote bucket L2 is enabled) for local-only or
/// build-script-bearing units (`stow#1880`, `stow#1927`).
#[allow(clippy::too_many_arguments)]
async fn ensure_local_discovered_inputs(
    config: &StowConfig,
    tier: state_db::CacheTier,
    rustc_version: &str,
    target: &str,
    c_metadata_filter: Option<&str>,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    requires_expansion: bool,
    existing: Option<dep_info::DiscoveredInputs>,
    toolchain: &toolchain::BuildToolchain,
    file_hashes: &toolchain::ToolchainFileHashCache,
    invocation_env: &daemon::wrapper::InvocationEnv,
    probed_dep_info: &mut Option<ProbedDepInfo>,
) -> Result<Option<LocalInputDiscovery>, String> {
    if let Some(existing) = existing {
        if requires_expansion && !matches!(existing.evidence, dep_info::InputEvidence::Expanded(_))
        {
            return Err("dependency instances now require macro expansion evidence".into());
        }
        return Ok(Some(LocalInputDiscovery::Discovered(existing)));
    }
    if requires_expansion {
        match probed_dep_info.as_ref() {
            None => {
                let output = dep_info::expansion_output(parsed, toolchain.host_target())
                    .ok_or("no compiler output can attest the expansion")?;
                let request = build_dep_info_probe_request(
                    toolchain,
                    parsed,
                    invocation_env.cwd()?.as_deref(),
                    Some(output),
                )?;
                return Ok(Some(LocalInputDiscovery::NeedProbe(Box::new(request))));
            }
            Some(ProbedDepInfo::Content(_, None)) => {
                return Err("missing macro expansion evidence".into());
            }
            Some(_) => {}
        }
    }
    if !requires_expansion && !tracks_local_dep_info(parsed, source) {
        return Ok(None);
    }
    let manifest_dir = invocation_env.manifest_dir()?;
    let cwd = invocation_env.cwd()?;
    discover_local_unit_inputs_direct_or_probe(
        config,
        tier,
        rustc_version,
        target,
        c_metadata_filter,
        toolchain,
        parsed,
        invocation_env,
        file_hashes,
        manifest_dir.as_deref(),
        cwd.as_deref(),
        probed_dep_info.take(),
    )
    .await
    .map(Some)
}

const fn tracks_local_dep_info(parsed: &rustc_args::ParsedRustcArgs, source: &UnitSource) -> bool {
    parsed.input_path.is_some()
        && (parsed.build_script_out_dir.is_some() || matches!(source, UnitSource::Git { .. }))
}

/// Post-compile variant of [`ensure_local_discovered_inputs`] that reads the
/// `.d` file the real `rustc` compile already wrote instead of spawning a
/// second `rustc` process after the wrapper has exited (`stow#1880`).
async fn ensure_post_compile_discovered_inputs(
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    existing: Option<dep_info::DiscoveredInputs>,
    requires_expansion: bool,
    rustc_vv: &str,
    file_hashes: &toolchain::ToolchainFileHashCache,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> Result<Option<dep_info::DiscoveredInputs>, String> {
    if existing.is_some() {
        return Ok(existing);
    }
    if !requires_expansion && !tracks_local_dep_info(parsed, source) {
        return Ok(None);
    }
    let Some(dep_info_path) = parsed.output_dep_info_path() else {
        return Err("post-compile dep-info discovery requires --emit=dep-info".to_owned());
    };
    let manifest_dir = invocation_env.manifest_dir()?;
    let cwd = invocation_env.cwd()?;
    let discovered = dep_info::discover_unit_inputs_from_dep_info_file(
        &dep_info_path,
        parsed,
        Some(rustc_vv),
        file_hashes,
        manifest_dir.as_deref(),
        cwd.as_deref(),
    )
    .await?;
    Ok(Some(discovered))
}

/// The preparation half of the decision: which cache shape the unit's
/// identity takes, with the identity resolved exactly once whichever
/// branch it lands on. `None` bypasses the cache entirely.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn prepare_unit_environment<'a>(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: &toolchain::InvocationDriver,
    class: &UnitClass,
    discovered: Option<dep_info::DiscoveredInputs>,
    env_cache: &'a WrapperEnvCache,
    ctx: &'a BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    probed_dep_info: &mut Option<ProbedDepInfo>,
) -> Option<UnitPreparation<'a>> {
    let UnitClass::Keyed { source, .. } = class else {
        unreachable!("prepare_unit_environment only runs for a keyed unit");
    };
    if ctx.public_cache_disabled
        || class.source_local_only()
        || matches!(driver, toolchain::InvocationDriver::ClippyDriver(_))
    {
        // An off public cache disables the *public* cache; a self-produced
        // local entry is not public. A git source, extra codegen, or
        // `clippy-driver` is local-only by construction — it can never be
        // looked up remotely or reported (stow#1006, stow#1879).
        return prepare_local_only(
            ctx,
            parsed,
            driver,
            source,
            class.source_local_only(),
            discovered,
            env_cache,
            invocation_env,
            probed_dep_info,
        )
        .await;
    }
    let env_base = env_cache.base().await?;
    let target = parsed
        .target
        .clone()
        .unwrap_or_else(|| env_base.host_target().to_owned());
    let ExactInputs {
        identity: stable_exact_identity,
        requires_expansion,
    } = match build_stable_exact_identity(
        &env_base.config,
        &env_cache.macro_free,
        parsed,
        source,
        class.source_local_only(),
        &target,
        env_base.rustc_version(),
    )
    .await
    {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(error = %error, "failed to resolve local artifact identity, bypassing rust cache");
            return None;
        }
    };
    if ctx.unit_nodes().is_none()
        && let Some((unit, _)) = &stable_exact_identity
        && env_cache
            .local_by_key(&env_base, &target, parsed, unit)
            .await
    {
        return None;
    }
    let reach = stable_exact_identity
        .as_ref()
        .map_or(Reach::Public, |(_, reach)| *reach);
    if reach == Reach::LocalOnly
        || is_unnamed_profile_local_only(
            ctx,
            parsed,
            invocation_env,
            &target,
            env_base.rustc_version(),
        )
        .await
    {
        // A crates.io unit over a local-only dependency or under an unnamed
        // profile (such as `[profile.dev.package."*"] opt-level = 3`) is
        // served and stored locally only (`local-crates-io/` or `local/`):
        // no remote lookup and no public miss (stow#1006).
        let tier = state_db::CacheTier::for_local_reach(reach);
        let c_metadata_filter = stable_exact_identity
            .as_ref()
            .map(|(identity, _)| identity.c_metadata.as_str());
        let discovered = match ensure_local_discovered_inputs(
            &env_base.config,
            tier,
            env_base.rustc_version(),
            &target,
            c_metadata_filter,
            parsed,
            source,
            requires_expansion,
            discovered,
            &env_base.toolchain,
            env_cache.toolchain_file_hashes(),
            invocation_env,
            probed_dep_info,
        )
        .await
        {
            Ok(Some(LocalInputDiscovery::FastMiss)) => {
                return Some(UnitPreparation::DirectFastMiss { env_base, target });
            }
            Ok(Some(LocalInputDiscovery::NeedProbe(probe))) => {
                return Some(UnitPreparation::NeedProbe(probe));
            }
            Ok(Some(LocalInputDiscovery::Discovered(d))) => Some(d),
            Ok(None) => None,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    crate_name = %parsed.crate_name,
                    "failed to discover dep-info inputs, bypassing local cache"
                );
                return None;
            }
        };
        let local_fingerprint = compute_local_fingerprint_or_warn(
            driver,
            &env_base.toolchain,
            env_cache.toolchain_file_hashes(),
            parsed,
            invocation_env,
            discovered.as_ref(),
            "failed to compute local rustc fingerprint, bypassing local cache",
        )
        .await?;
        return Some(UnitPreparation::LocalOnly(LocalOnlyPreparation {
            env_base,
            target,
            custom_target: false,
            identity: stable_exact_identity,
            local_fingerprint,
            discovered,
        }));
    }

    let circuit_tripped = match env_cache.circuit_tripped(&env_base.config).await {
        Ok(tripped) => tripped,
        Err(error) => {
            tracing::warn!(error = %error, "failed to read stow circuit state, bypassing rust cache");
            return None;
        }
    };
    if circuit_tripped {
        tracing::debug!("circuit breaker tripped, serving local lookups only");
    }
    let Some(c_metadata) = parsed.c_metadata.as_deref() else {
        tracing::warn!("cacheable rustc invocation is missing -C metadata, bypassing rust cache");
        return None;
    };
    let rustc_version = env_base.rustc_version().to_owned();
    let cache_key = format!("{target}/{rustc_version}/{c_metadata}");
    let request_c_metadata = stable_exact_identity
        .as_ref()
        .map_or(c_metadata, |(identity, _)| identity.c_metadata.as_str())
        .to_owned();
    Some(UnitPreparation::Public(WrapperEnvironment {
        unit: unit_preference(ctx, parsed, source, &target),
        env_base,
        env_cache,
        circuit_tripped,
        source: source.clone(),
        target,
        rustc_version,
        cache_key,
        request_c_metadata,
        requires_expansion,
        semantic_request: tokio::sync::OnceCell::new(),
        local_fingerprint: tokio::sync::OnceCell::new(),
        host_glibc: env_cache.host_glibc().await,
    }))
}

/// The local-only preparation: the local base, decoupled local fingerprint,
/// plus the stable identity — resolved against the same `materialized_outputs`
/// table either config reads — for the local serve and store the decision runs.
/// `source_local_only` is the identity's own reach input — a public-cache-off
/// detour passes `false`, since the recorded reach must reflect the
/// identity, not this build's cache policy.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn prepare_local_only<'a>(
    ctx: &BuildContext,
    parsed: &rustc_args::ParsedRustcArgs,
    driver: &toolchain::InvocationDriver,
    source: &UnitSource,
    source_local_only: bool,
    discovered: Option<dep_info::DiscoveredInputs>,
    env_cache: &'a WrapperEnvCache,
    invocation_env: &daemon::wrapper::InvocationEnv,
    probed_dep_info: &mut Option<ProbedDepInfo>,
) -> Option<UnitPreparation<'a>> {
    let local_base = env_cache.base().await?;
    let resolved_target = match resolve_cache_target(
        parsed,
        &local_base.toolchain,
        env_cache.toolchain_file_hashes(),
        invocation_env,
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                "failed to resolve cache target specification, bypassing local artifact cache"
            );
            return None;
        }
    };
    let target = resolved_target.cache_target;
    let custom_target = resolved_target.custom_spec_digest.is_some();
    let ExactInputs {
        identity,
        requires_expansion,
    } = match build_stable_exact_identity(
        &local_base.config,
        &env_cache.macro_free,
        parsed,
        source,
        source_local_only,
        &target,
        local_base.rustc_version(),
    )
    .await
    {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(error = %error, "failed to resolve local artifact identity, bypassing local artifact cache");
            return None;
        }
    };
    if ctx.unit_nodes().is_none()
        && let Some((unit, _)) = &identity
        && env_cache
            .local_by_key(&local_base, &target, parsed, unit)
            .await
    {
        return None;
    }
    let reach = identity
        .as_ref()
        .map_or(Reach::LocalOnly, |(_, reach)| *reach);
    let tier = state_db::CacheTier::for_local_reach(reach);
    let c_metadata_filter = identity
        .as_ref()
        .map(|(identity, _)| identity.c_metadata.as_str());
    let discovered = match ensure_local_discovered_inputs(
        &local_base.config,
        tier,
        local_base.rustc_version(),
        &target,
        c_metadata_filter,
        parsed,
        source,
        requires_expansion,
        discovered,
        &local_base.toolchain,
        env_cache.toolchain_file_hashes(),
        invocation_env,
        probed_dep_info,
    )
    .await
    {
        Ok(Some(LocalInputDiscovery::FastMiss)) => {
            return Some(UnitPreparation::DirectFastMiss {
                env_base: local_base,
                target,
            });
        }
        Ok(Some(LocalInputDiscovery::NeedProbe(probe))) => {
            return Some(UnitPreparation::NeedProbe(probe));
        }
        Ok(Some(LocalInputDiscovery::Discovered(discovered))) => Some(discovered),
        Ok(None) => None,
        Err(error) => {
            tracing::debug!(
                error = %error,
                crate_name = %parsed.crate_name,
                "failed to discover compiler dep-info inputs, bypassing local artifact cache"
            );
            return None;
        }
    };
    let local_fingerprint = compute_local_fingerprint_or_warn(
        driver,
        &local_base.toolchain,
        env_cache.toolchain_file_hashes(),
        parsed,
        invocation_env,
        discovered.as_ref(),
        "failed to compute local rustc fingerprint, bypassing local artifact cache",
    )
    .await?;
    Some(UnitPreparation::LocalOnly(LocalOnlyPreparation {
        env_base: local_base,
        target,
        custom_target,
        identity,
        local_fingerprint,
        discovered,
    }))
}

/// Try the registry for this invocation: resolve the artifact identity
/// against the locally cached, verified index slice, then pull the bundle
/// blob it names straight from the OCI registry. The exact lookup runs
/// first, then the semantic fallback when it is enabled and the exact path
/// did not serve or disqualify the cache outright.
async fn try_remote_serves(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    ctx: &BuildContext,
    exact_public_cache_allowed: bool,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tally: &mut LookupTally,
) -> RemoteServe {
    if env.circuit_tripped {
        return RemoteServe::Miss;
    }
    // The slice read is cache-only: the driver's `ensure_slice` owns
    // freshness, and a registry round trip on every rustc invocation is
    // exactly the cost the local index exists to remove. Absence is a
    // miss — but only once `serve_map_ready` says the build's fetch has
    // settled (stow#735); a readable-but-stale slice whose fetch is
    // still in flight serves at once, flagged pending.
    let memo = match env
        .env_cache
        .slice(
            &env.env_base.config,
            &env.target,
            &env.rustc_version,
            &ctx.serve_map_ready,
        )
        .await
    {
        Ok(memo) => memo,
        Err(error) => {
            tracing::debug!(
                error = %error,
                target = %env.target,
                rustc_version = %env.rustc_version,
                "failed to read cached index slice, skipping registry serves"
            );
            return RemoteServe::Miss;
        }
    };
    let (slice, fetch_pending) = memo.read();
    let Some(slice) = slice else {
        tracing::debug!(
            target = %env.target,
            rustc_version = %env.rustc_version,
            "no cached index slice, skipping registry serves"
        );
        return RemoteServe::Miss;
    };
    let outcome = serves_against_slice(
        env,
        parsed,
        request,
        ctx,
        SliceLookup {
            slice: &slice,
            exact_public_cache_allowed,
            fetch_pending,
        },
        invocation_env,
        tally,
    )
    .await;
    // A miss on a pending slice is provisional: the fetch the memo's
    // flag saw still in flight can carry the row this lookup lacked.
    // Wait it out, make its answer the build's memo — every later
    // invocation reads it — and retry once. A hit never waits, and a
    // miss on a settled slice never does either (stow#797).
    if !matches!(outcome, RemoteServe::Miss) || !fetch_pending {
        return outcome;
    }
    let waited = std::time::Instant::now();
    ctx.serve_map_ready.wait().await;
    tracing::debug!(
        target = %env.target,
        rustc_version = %env.rustc_version,
        waited_ms = waited.elapsed().as_millis(),
        "index slice miss waited for the build's fetch, retrying on its answer"
    );
    match memo
        .refresh(
            &env.env_base.config,
            &index::slice_key(&env.env_base.config, &env.target, &env.rustc_version),
            &env.env_cache.held_slices,
            true,
        )
        .await
    {
        Ok(Some(slice)) => {
            serves_against_slice(
                env,
                parsed,
                request,
                ctx,
                SliceLookup {
                    slice: &slice,
                    exact_public_cache_allowed,
                    fetch_pending: false,
                },
                invocation_env,
                tally,
            )
            .await
        }
        Ok(None) => RemoteServe::Miss,
        Err(error) => {
            tracing::debug!(
                error = %error,
                target = %env.target,
                rustc_version = %env.rustc_version,
                "failed to re-read the index slice after the fetch settled"
            );
            RemoteServe::Miss
        }
    }
}

struct SliceLookup<'a> {
    slice: &'a SliceIndex,
    exact_public_cache_allowed: bool,
    fetch_pending: bool,
}

/// The two registry serves over one decoded slice: exact first, then
/// the semantic fallback when it is enabled and the exact path did not
/// serve or disqualify the cache outright. `fetch_pending` marks the
/// slice provisional — a miss on it records no negative-cache entry,
/// the settled retry's does (stow#797).
async fn serves_against_slice(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    ctx: &BuildContext,
    lookup: SliceLookup<'_>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tally: &mut LookupTally,
) -> RemoteServe {
    if !lookup
        .slice
        .matches_toolchain(env.env_base.toolchain.full_version())
    {
        return RemoteServe::Bypass;
    }
    // A refusal does not end the lookup: the exact row may be unservable
    // while a differently-shaped semantic candidate still loads. Either
    // way, one refusal anywhere means no build should be enqueued —
    // `Refused` outranks `Miss` in the merge.
    let mut refused = false;
    if lookup.exact_public_cache_allowed {
        match try_remote_exact_serve(
            env,
            parsed,
            request,
            lookup.slice,
            lookup.fetch_pending,
            invocation_env,
            tally,
        )
        .await
        {
            RemoteServe::Miss => {}
            RemoteServe::Refused => refused = true,
            outcome => return outcome,
        }
    }
    if ctx.analysis.get().is_none()
        && !ctx.analysis_ready.has_completed()
        && slice_has_semantic_candidate(parsed, lookup.slice)
    {
        let _ = tokio::time::timeout(
            crate::facade::SERVE_MAP_WAIT_TIMEOUT,
            ctx.analysis_ready.wait(),
        )
        .await;
    }
    if let Some(semantic_request) = env.semantic_request(parsed, ctx).await {
        return match try_remote_semantic_serve(
            env,
            parsed,
            semantic_request,
            lookup.slice,
            invocation_env,
            tally,
        )
        .await
        {
            RemoteServe::Miss | RemoteServe::Refused if refused => RemoteServe::Refused,
            outcome => outcome,
        };
    }
    if refused {
        RemoteServe::Refused
    } else {
        RemoteServe::Miss
    }
}

fn slice_has_semantic_candidate(parsed: &rustc_args::ParsedRustcArgs, slice: &SliceIndex) -> bool {
    if parsed.is_build_script() {
        return false;
    }
    let Some((crate_name, version)) = registry_unit_identity(parsed) else {
        return false;
    };
    let Ok(version) = semver::Version::parse(&version) else {
        return false;
    };
    slice.semantic_rows(&crate_name, &version).next().is_some()
}

/// Resolve the exact artifact identity against the index slice, stream its
/// bundle through the edge byte path, and serve it. `Miss` means the index
/// carries no such artifact (or the negative cache already says so);
/// `Bypass` means the artifact arrived but could not be used. While
/// `fetch_pending` marks the slice provisional the miss records nothing:
/// the negative cache asserts a settled absence (stow#797).
/// Outcome of waiting on another task's in-flight prefetch or download.
enum InflightWaitOutcome {
    /// The owner committed the bundle to the local `crates-io` catalog.
    Stored,
    /// The unit's compile-cost deadline fired before the owner finished
    /// (stow#676); compile locally without tripping the circuit breaker.
    Deadline(std::time::Duration),
    /// The build's circuit breaker opened while waiting.
    CircuitOpen,
    /// The owner failed or was cancelled without storing.
    Failed,
}

/// The wait starts when the invocation first claims or joins the download.
/// If the owner disappears, a replacement inherits the same deadline.
#[derive(Clone, Copy)]
struct DownloadWait {
    start: tokio::time::Instant,
    allowance: Option<std::time::Duration>,
}

impl DownloadWait {
    async fn expired(self) -> std::time::Duration {
        let Some(allowance) = self.allowance else {
            return std::future::pending().await;
        };
        tokio::time::sleep_until(self.start + allowance).await;
        allowance
    }
}

/// Await an in-flight prefetch or concurrent wrapper download, bounded by the
/// unit's compile-cost deadline (stow#676) and the build's circuit breaker.
async fn await_inflight_prefetch_bounded(
    env: &WrapperEnvironment<'_>,
    mut rx: tokio::sync::watch::Receiver<prefetch::InflightState>,
    wait: DownloadWait,
) -> InflightWaitOutcome {
    tokio::select! {
        result = rx.wait_for(|state| *state != prefetch::InflightState::InFlight) => {
            match result {
                Ok(state) if *state == prefetch::InflightState::Stored => {
                    InflightWaitOutcome::Stored
                }
                _ => InflightWaitOutcome::Failed,
            }
        }
        fired = wait.expired() => InflightWaitOutcome::Deadline(fired),
        () = env.env_cache.circuit.opened(&env.env_base.config) => InflightWaitOutcome::CircuitOpen,
    }
}

/// Download a bundle under `guard`, bounding the wrapper's wait by the unit's
/// compile-cost deadline (stow#676) and the build's circuit breaker (stow#977).
///
/// If the soft compile-cost deadline fires before the download completes, the
/// wrapper yields immediately to local compilation while the spawned task
/// continues in the background (up to `request_timeout` or circuit open) to
/// verify and store the bundle into `crates-io/` for subsequent builds.
async fn download_with_compile_cost_deadline(
    env: &WrapperEnvironment<'_>,
    row: &stow_types::index::ArtifactIndexRow,
    crate_name: &str,
    slot: OwnedDownload,
) -> Result<(fetch::ArtifactBundle, prefetch::InflightGuard), fetch::FetchError> {
    let config = env.env_base.config.clone();
    let circuit = env.env_cache.circuit.clone();
    let target = env.target.clone();
    let rustc_version = env.rustc_version.clone();
    let row = row.clone();
    let crate_name = crate_name.to_owned();
    let OwnedDownload { guard, wait } = slot;

    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let owned_ref = fetch::BundleRef::from_index_row(&target, &rustc_version, &row);
        let outcome = tokio::select! {
            result = fetch::download_bundle(&config, &owned_ref) => result.and_then(|bundle| {
                // Check the signed row before either the foreground serve
                // or a late download can install the bundle.
                row.verify_config(&bundle.manifest.config).map_err(fetch::FetchError::Binding)?;
                Ok(bundle)
            }),
            () = circuit.opened(&config) => Err(fetch::FetchError::CircuitOpen),
        };
        if let Err((Ok(bundle), guard)) = tx.send((outcome, guard)) {
            // The waiting wrapper yielded at its compile-cost deadline; finish
            // verifying and storing the bundle into local cache for the next
            // build.
            finish_background_bundle_store(&config, &owned_ref, &crate_name, &bundle, guard).await;
        }
    });

    tokio::select! {
        received = rx => match received {
            Ok((Ok(bundle), guard)) => Ok((bundle, guard)),
            Ok((Err(error), _guard)) => Err(error),
            Err(_) => Err(fetch::FetchError::Other(
                "bundle download task terminated unexpectedly".to_owned(),
            )),
        },
        fired = wait.expired() => Err(fetch::FetchError::CompileCostDeadline(fired)),
        () = env.env_cache.circuit.opened(&env.env_base.config) => {
            Err(fetch::FetchError::CircuitOpen)
        }
    }
}

async fn finish_background_bundle_store(
    config: &StowConfig,
    bundle_ref: &fetch::BundleRef<'_>,
    crate_name: &str,
    bundle: &fetch::ArtifactBundle,
    guard: prefetch::InflightGuard,
) {
    if let Err(error) = fetch::validate_bundle_identity(
        bundle,
        crate_name,
        bundle_ref.c_metadata,
        bundle_ref.target,
        bundle_ref.rustc_version,
    ) {
        tracing::debug!(
            error = %error,
            crate_name,
            c_metadata = bundle_ref.c_metadata,
            "background bundle store skipped: identity mismatch"
        );
        return;
    }
    if let Err(error) = verify::verify_bundle_signature(config, bundle).await {
        tracing::debug!(
            error = %error,
            crate_name,
            c_metadata = bundle_ref.c_metadata,
            "background bundle store skipped: signature verification failed"
        );
        return;
    }
    let fetch_request = bundle_ref.fetch_request();
    match verify::store_downloaded_bundle_with_trust_marker(config, &fetch_request, bundle).await {
        Ok(_) => guard.mark_stored(),
        Err(error) => {
            tracing::debug!(
                error = %error,
                crate_name,
                c_metadata = bundle_ref.c_metadata,
                "background bundle store failed after soft deadline"
            );
        }
    }
}

struct OwnedDownload {
    guard: prefetch::InflightGuard,
    wait: DownloadWait,
}

enum InflightClaim {
    Owner(OwnedDownload),
    CoalescedStored,
    Yield(RemoteServe),
}

async fn claim_inflight_slot(
    env: &WrapperEnvironment<'_>,
    crate_name: &str,
    row: &stow_types::index::ArtifactIndexRow,
    on_circuit_open: RemoteServe,
) -> InflightClaim {
    let inflight_key = prefetch::InflightPrefetchKey::new(
        &env.target,
        &env.rustc_version,
        row.c_metadata.as_str(),
        &row.bundle_digest,
    );
    let wait = DownloadWait {
        start: tokio::time::Instant::now(),
        allowance: fetch::download_wait_deadline(
            row.compile_millis,
            env.env_base.config.request_timeout,
        ),
    };
    let own = |guard| InflightClaim::Owner(OwnedDownload { guard, wait });
    match env
        .env_base
        .config
        .inflight_prefetches
        .try_begin(inflight_key.clone())
    {
        prefetch::InflightSlot::Owner(guard) => own(guard),
        prefetch::InflightSlot::Wait(rx) => {
            match await_inflight_prefetch_bounded(env, rx, wait).await {
                InflightWaitOutcome::Stored => InflightClaim::CoalescedStored,
                InflightWaitOutcome::Deadline(deadline) => {
                    tracing::info!(
                        crate_name,
                        c_metadata = %row.c_metadata,
                        compile_millis = row.compile_millis,
                        deadline_ms = deadline.as_millis(),
                        "in-flight prefetch exceeded unit compile-cost deadline; compiling locally"
                    );
                    InflightClaim::Yield(RemoteServe::Bypass)
                }
                InflightWaitOutcome::CircuitOpen => InflightClaim::Yield(on_circuit_open),
                InflightWaitOutcome::Failed => match env
                    .env_base
                    .config
                    .inflight_prefetches
                    .try_begin(inflight_key)
                {
                    prefetch::InflightSlot::Owner(guard) => own(guard),
                    prefetch::InflightSlot::Wait(_) => InflightClaim::Yield(on_circuit_open),
                },
            }
        }
    }
}

async fn try_remote_exact_serve(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    slice: &SliceIndex,
    fetch_pending: bool,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tally: &mut LookupTally,
) -> RemoteServe {
    if !slice.matches_toolchain(env.env_base.toolchain.full_version()) {
        return RemoteServe::Bypass;
    }
    let negative_cache_hit = match circuit::negative_cache_contains(
        &env.env_base.config,
        &env.cache_key,
    )
    .await
    {
        Ok(hit) => hit,
        Err(error) => {
            tracing::warn!(error = %error, cache_key = %env.cache_key, "failed to read stow negative cache");
            false
        }
    };
    if negative_cache_hit {
        tracing::debug!(cache_key = %env.cache_key, "negative cache hit, bypassing exact edge fetch");
        return RemoteServe::Miss;
    }
    let Some(row) = slice.preferred_row(request.c_metadata, env.unit) else {
        // While the slice's fetch is in flight this absence is provisional —
        // the fetched slice can carry the row — so the negative-cache write
        // waits for the settled retry (stow#797).
        if !fetch_pending {
            log_nonfatal_result(
                "failed to record stow negative cache entry",
                circuit::record_negative_cache(&env.env_base.config, &env.cache_key).await,
            );
        }
        return RemoteServe::Miss;
    };
    if let Some(reason) = resolve::row_refusal(row, env.host_glibc) {
        tracing::info!(
            crate_name = %parsed.crate_name,
            c_metadata = %row.c_metadata,
            min_glibc = ?row.min_glibc,
            host_glibc = ?env.host_glibc,
            reason, "stow artifact refused; compiling locally"
        );
        return RemoteServe::Refused;
    }

    let slot = match claim_inflight_slot(env, &parsed.crate_name, row, RemoteServe::Miss).await {
        InflightClaim::Owner(slot) => slot,
        InflightClaim::CoalescedStored => {
            return try_serve_local_cached_bundle_in_tiers(
                &env.env_base.config,
                parsed,
                &env.source,
                request,
                None,
                None,
                invocation_env,
                &[state_db::CacheTier::CratesIo],
                ClosureMemo::with_slice(env, slice),
                tally,
            )
            .await
            .map_or(RemoteServe::Bypass, RemoteServe::Served);
        }
        InflightClaim::Yield(outcome) => return outcome,
    };

    let package_name =
        expected_bundle_crate_name(parsed).unwrap_or_else(|| parsed.crate_name.clone());
    let outcome = download_with_compile_cost_deadline(env, row, &package_name, slot).await;
    match outcome {
        Ok((bundle, guard)) => {
            try_serve_downloaded_bundle(env, parsed, request, &bundle, slice, invocation_env, tally)
                .await
                .map_or(RemoteServe::Bypass, |notifications| {
                    guard.mark_stored();
                    RemoteServe::Served(notifications)
                })
        }
        Err(error) => {
            handle_exact_download_error(env, parsed, row, fetch_pending, tally, error).await
        }
    }
}

async fn handle_exact_download_error(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    row: &stow_types::index::ArtifactIndexRow,
    fetch_pending: bool,
    tally: &mut LookupTally,
    error: fetch::FetchError,
) -> RemoteServe {
    match error {
        fetch::FetchError::CompileCostDeadline(deadline) => {
            tracing::info!(
                crate_name = %parsed.crate_name,
                c_metadata = %row.c_metadata,
                compile_millis = row.compile_millis,
                deadline_ms = deadline.as_millis(),
                "exact bundle download exceeded unit compile-cost deadline; compiling locally"
            );
            RemoteServe::Bypass
        }
        fetch::FetchError::CircuitOpen => {
            tally.fail(
                ServeSource::ExactDownload,
                ServeStage::Fetch,
                "the circuit opened mid-download",
            );
            tracing::warn!(
                crate_name = %parsed.crate_name,
                target = %env.target,
                rustc_version = %env.rustc_version,
                bundle_digest = %row.bundle_digest,
                "stow exact bundle fetch abandoned: circuit opened mid-download"
            );
            RemoteServe::Miss
        }
        fetch::FetchError::Binding(error) => {
            tally.fail(ServeSource::ExactDownload, ServeStage::Identity, &error);
            RemoteServe::Miss
        }
        fetch::FetchError::NotFound => {
            if !fetch_pending {
                log_nonfatal_result(
                    "failed to record stow negative cache entry",
                    circuit::record_negative_cache(&env.env_base.config, &env.cache_key).await,
                );
            }
            RemoteServe::Miss
        }
        other => {
            env.env_cache
                .record_circuit_failure(&env.env_base.config)
                .await;
            tally.fail(ServeSource::ExactDownload, ServeStage::Fetch, &other);
            tracing::warn!(
                crate_name = %parsed.crate_name,
                target = %env.target,
                rustc_version = %env.rustc_version,
                bundle_digest = %row.bundle_digest,
                error = %other,
                "stow exact bundle fetch failed, falling back to semantic or rustc"
            );
            RemoteServe::Miss
        }
    }
}

/// Resolve the semantic fallback request against the index slice, stream
/// the winning bundle through the edge byte path, and serve it.
async fn try_remote_semantic_serve(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    semantic_request: &fetch::SemanticFetchRequest,
    slice: &SliceIndex,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tally: &mut LookupTally,
) -> RemoteServe {
    if !slice.matches_toolchain(env.env_base.toolchain.full_version()) {
        return RemoteServe::Bypass;
    }
    let Ok(requested_version) = semver::Version::parse(&semantic_request.version) else {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            semantic_crate_name = %semantic_request.crate_name,
            semantic_version = %semantic_request.version,
            "semantic request version did not parse, falling back to rustc"
        );
        return RemoteServe::Miss;
    };
    let row = match resolve::find_semantic_artifact(
        slice
            .semantic_rows(&semantic_request.crate_name, &requested_version)
            .filter(|row| slice.preferred_instance(row, env.unit)),
        semantic_request,
        env.host_glibc,
    ) {
        Ok(row) => row,
        Err(error) => {
            tracing::debug!(
                error = %error,
                crate_name = %parsed.crate_name,
                semantic_crate_name = %semantic_request.crate_name,
                "semantic index lookup failed, falling back to rustc"
            );
            return RemoteServe::Miss;
        }
    };
    let Some(row) = row else {
        // No servable candidate — but if an identity-matching row was
        // excluded by the host or cache policy, rebuilding cannot help.
        let refused = slice
            .semantic_rows(&semantic_request.crate_name, &requested_version)
            .filter(|row| resolve::semantic_identity_match(row, semantic_request))
            .find_map(|row| resolve::row_refusal(row, env.host_glibc));
        return refused.map_or(RemoteServe::Miss, |reason| {
            tracing::info!(
                crate_name = %parsed.crate_name,
                semantic_crate_name = %semantic_request.crate_name,
                host_glibc = ?env.host_glibc,
                reason, "stow artifact refused; compiling locally"
            );
            RemoteServe::Refused
        });
    };
    let allow_superset = semantic_request
        .allowed_supersets
        .contains(row.c_metadata.as_str());
    download_and_serve_semantic_row(
        env,
        parsed,
        semantic_request,
        row,
        allow_superset,
        slice,
        invocation_env,
        tally,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn download_and_serve_semantic_row(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    semantic_request: &fetch::SemanticFetchRequest,
    row: &stow_types::index::ArtifactIndexRow,
    allow_superset: bool,
    slice: &SliceIndex,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tally: &mut LookupTally,
) -> RemoteServe {
    let slot = match claim_inflight_slot(env, &parsed.crate_name, row, RemoteServe::Bypass).await {
        InflightClaim::Owner(slot) => slot,
        InflightClaim::CoalescedStored => {
            return try_serve_local_semantic_cached_bundle_in_tiers(
                &env.env_base.config,
                parsed,
                &env.source,
                semantic_request,
                None,
                None,
                invocation_env,
                &[state_db::CacheTier::CratesIo],
                ClosureMemo::with_slice(env, slice),
                tally,
            )
            .await
            .map_or(RemoteServe::Bypass, RemoteServe::Served);
        }
        InflightClaim::Yield(outcome) => return outcome,
    };

    let outcome =
        download_with_compile_cost_deadline(env, row, row.crate_name.as_str(), slot).await;
    match outcome {
        Ok((bundle, guard)) => try_serve_semantic_downloaded_bundle(
            env,
            parsed,
            semantic_request,
            allow_superset,
            &bundle,
            slice,
            invocation_env,
            tally,
        )
        .await
        .map_or(RemoteServe::Bypass, |notifications| {
            guard.mark_stored();
            RemoteServe::Served(notifications)
        }),
        Err(fetch::FetchError::CompileCostDeadline(deadline)) => {
            tracing::info!(
                crate_name = %parsed.crate_name,
                semantic_crate_name = %semantic_request.crate_name,
                semantic_version = %semantic_request.version,
                c_metadata = %row.c_metadata,
                compile_millis = row.compile_millis,
                deadline_ms = deadline.as_millis(),
                "semantic bundle download exceeded unit compile-cost deadline; compiling locally"
            );
            RemoteServe::Bypass
        }
        Err(fetch::FetchError::CircuitOpen) => {
            tally.fail(
                ServeSource::SemanticDownload,
                ServeStage::Fetch,
                "the circuit opened mid-download",
            );
            tracing::warn!(
                crate_name = %parsed.crate_name,
                semantic_crate_name = %semantic_request.crate_name,
                semantic_version = %semantic_request.version,
                target = %env.target,
                rustc_version = %env.rustc_version,
                bundle_digest = %row.bundle_digest,
                "stow semantic bundle fetch abandoned: circuit opened mid-download"
            );
            RemoteServe::Bypass
        }
        Err(fetch::FetchError::Binding(error)) => {
            tally.fail(ServeSource::SemanticDownload, ServeStage::Identity, &error);
            RemoteServe::Miss
        }
        Err(fetch::FetchError::NotFound) => RemoteServe::Miss,
        Err(error) => {
            env.env_cache
                .record_circuit_failure(&env.env_base.config)
                .await;
            tally.fail(ServeSource::SemanticDownload, ServeStage::Fetch, &error);
            tracing::warn!(
                crate_name = %parsed.crate_name,
                semantic_crate_name = %semantic_request.crate_name,
                semantic_version = %semantic_request.version,
                target = %env.target,
                rustc_version = %env.rustc_version,
                bundle_digest = %row.bundle_digest,
                error = %error,
                "stow semantic bundle fetch failed, falling back to rustc"
            );
            RemoteServe::Bypass
        }
    }
}

/// Owned by the daemon for the lifetime of one verified invocation, including
/// the round trip to the wrapper for compiler evidence.
#[derive(Debug, Default)]
struct RustcLookup {
    probed_dep_info: Option<ProbedDepInfo>,
    tally: LookupTally,
    completed_remote: Option<RemoteServe>,
}

/// What the lookup chain saw for one rustc invocation. The stages only
/// note it here; the outcome is counted once, when the chain has ended
/// (stow#696).
#[derive(Debug, Default)]
struct LookupTally {
    /// A running compiler owns the output paths until its wrapper acknowledges.
    writer: Option<daemon::session::handler::CompilerWriter>,
    /// The stages that should have worked and did not, in order: an entry
    /// that could not be read, verified or materialized, or a fetch that
    /// failed. Each carries why, for the build summary.
    failures: Vec<stats::ServeFailure>,
}

impl LookupTally {
    async fn acquire_outputs(&mut self) -> Option<()> {
        if let Some(writer) = self.writer.as_mut() {
            writer.acquire().await?;
            self.writer = None;
        }
        Some(())
    }

    /// Note a failed stage and why.
    fn fail(
        &mut self,
        source: stats::ServeSource,
        stage: stats::ServeStage,
        reason: impl std::fmt::Display,
    ) {
        self.failures
            .push(stats::ServeFailure::new(source, stage, reason));
    }
}

/// The one outcome an invocation contributes to the build's counts.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UnitOutcome {
    Hit,
    /// The stages that failed, which the build summary names.
    Error(Vec<stats::ServeFailure>),
    GlibcRefusal,
    Miss,
    /// The unit never reached a lookup: a dependency cargo hands it was
    /// compiled locally in this build, so its cached copy — compiled
    /// against CI's copy of that dependency — could not serve it
    /// (stow#734).
    LocalDependencyBuild,
}

impl UnitOutcome {
    /// Served wins: a unit that was served is a hit whatever failed on
    /// the way. Otherwise a failure outranks a refusal, and a refusal a
    /// miss.
    fn of(served: bool, tally: LookupTally, refused: bool) -> Self {
        if served {
            Self::Hit
        } else if !tally.failures.is_empty() {
            Self::Error(tally.failures)
        } else if refused {
            Self::GlibcRefusal
        } else {
            Self::Miss
        }
    }
}

/// Write the one outcome a rustc invocation contributes to the build's
/// counts. The lookup chain's stages report into a [`LookupTally`] and
/// only the end of the chain calls this, so an invocation whose lookup
/// visited several stages is still counted exactly once (stow#696). A
/// stats write never fails the invocation — it is not worth a missed
/// compile.
///
/// Only a registry package can be a miss: a workspace member is
/// first-party code the public cache never carries, so counting it
/// would report the project's own crates as failures and make a healthy
/// build look broken in the post-build summary. A glibc refusal is not
/// a miss either: the artifact exists, so counting it as one would
/// enqueue a build whose product cannot serve this host either. The
/// registry gate covers the local-dependency outcome the same way: a
/// non-registry unit could never have been served, so it joins no count.
async fn record_unit_outcome(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    target: &str,
    rustc_version: &str,
    outcome: UnitOutcome,
    missable: bool,
) {
    match outcome {
        UnitOutcome::Hit => log_nonfatal_result(
            "failed to record rust cache hit stats",
            stats::record_hit(config, &parsed.crate_name).await,
        ),
        UnitOutcome::Error(failures) => log_nonfatal_result(
            "failed to record rust cache error stats",
            stats::record_unit_error(config, &parsed.crate_name, &failures).await,
        ),
        UnitOutcome::GlibcRefusal => log_nonfatal_result(
            "failed to record rust glibc refusal stats",
            stats::record_glibc_refusal(config, &parsed.crate_name).await,
        ),
        UnitOutcome::Miss => {
            if missable {
                log_nonfatal_result(
                    "failed to record rust cache miss stats",
                    stats::record_miss(config, &parsed.crate_name).await,
                );
                tracing::debug!(
                    crate_name = %parsed.crate_name,
                    target,
                    rustc_version,
                    "stow cache miss, falling back to rustc"
                );
            }
        }
        UnitOutcome::LocalDependencyBuild => {
            if missable {
                log_nonfatal_result(
                    "failed to record rust local-dependency build stats",
                    stats::record_local_dependency_build(config, &parsed.crate_name).await,
                );
            }
        }
    }
}

/// Remember a profile divergence so the build summary can explain a build
/// that downloaded artifacts it was never able to use. Nothing else in the
/// wrapper's output survives to the parent process.
async fn record_profile_divergence(config: &StowConfig, mismatch: &BundleMismatch) {
    let BundleMismatch::Profile { cached, wanted } = mismatch else {
        return;
    };
    log_nonfatal_result(
        "failed to record the cache profile divergence",
        stats::record_profile_divergence(config, cached, wanted).await,
    );
}

/// Evict a local cache entry that can no longer be trusted to serve this
/// invocation, warning with the invocation identity when eviction itself
/// fails. `context` is the warning text for that failure.
async fn evict_cached_bundle(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    bundle: artifact_cache::CachedArtifactBundle,
    context: &'static str,
) {
    let target = bundle.target.clone();
    let rustc_version = bundle.rustc_version.clone();
    if let Err(error) = remove_loaded_bundle_entry(config, bundle).await {
        tracing::debug!(
            error = %error,
            crate_name = %parsed.crate_name,
            target = %target,
            rustc_version = %rustc_version,
            "{context}"
        );
    }
}

/// Wrapper path for invocations the remote cache does not cover — chiefly
/// release-profile crates, local workspace/path/git crates, lint overrides,
/// platform env overrides, and `clippy-driver` invocations. A self-produced
/// local entry covers all of these in the decoupled fingerprinted namespace;
/// on a miss the compile stores this build's outputs and diagnostics for the
/// next worktree (`stow#1879`).
fn local_only_lookup_tiers(
    config: &StowConfig,
    source: &UnitSource,
    is_clippy: bool,
) -> Vec<state_db::CacheTier> {
    if is_clippy {
        if config.cache.local(source) {
            vec![state_db::CacheTier::Local]
        } else {
            Vec::new()
        }
    } else {
        artifact_cache::enabled_lookup_tiers(config)
            .into_iter()
            .filter(|&tier| tier != state_db::CacheTier::CratesIo)
            .collect()
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn decide_local_only(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: toolchain::InvocationDriver,
    class: &UnitClass,
    prep: LocalOnlyPreparation,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    mut tally: LookupTally,
) -> Outcome {
    let UnitClass::Keyed { source, .. } = class else {
        unreachable!("decide_local_only only runs for a keyed unit");
    };
    let is_clippy = matches!(driver, toolchain::InvocationDriver::ClippyDriver(_));
    let target = prep.target;
    let is_apple_dylib =
        target.contains("-apple-") && (parsed.produces_dylib() || parsed.produces_cdylib());
    let bucket_allowed = !is_clippy && !is_apple_dylib && !prep.custom_target;
    let tracked_files = prep.discovered.as_ref().map(|d| d.tracked_files.as_slice());
    if must_build_locally(parsed, &target, ctx.local_marks.as_deref()) {
        // A remote-missable unit records the build against stats; a
        // local-only-by-source one is never reported (stow#1006).
        record_unit_outcome(
            &prep.env_base.config,
            parsed,
            &target,
            prep.env_base.rustc_version(),
            UnitOutcome::LocalDependencyBuild,
            class.remote_missable(),
        )
        .await;
        return compile_replacing_stale(
            parsed,
            driver,
            parsed.is_restorable_artifact(),
            Some(target.as_str()),
            ctx.local_marks.as_deref(),
            invocation_env,
            prep.discovered,
        );
    }
    if let Some((identity, reach)) = prep.identity {
        let closure = ClosureMemo::session(env_cache, &ctx.serve_map_ready, None);
        let request = FetchRequest {
            target: &target,
            rustc_version: prep.env_base.rustc_version(),
            c_metadata: identity.c_metadata.as_str(),
        };
        let tiers = local_only_lookup_tiers(&prep.env_base.config, source, is_clippy);
        let mut served = if tiers.is_empty() {
            None
        } else {
            Box::pin(try_serve_fingerprinted_local_in_tiers(
                &prep.env_base.config,
                parsed,
                source,
                &request,
                &prep.local_fingerprint,
                tracked_files,
                invocation_env,
                &tiers,
                closure,
                &mut tally,
            ))
            .await
        };
        if served.is_none() && bucket_allowed {
            let tier = state_db::CacheTier::for_local_reach(reach);
            let host_glibc = env_cache.host_glibc().await;
            served = Box::pin(try_serve_bucket_rust_artifact(
                &prep.env_base.config,
                parsed,
                source,
                &request,
                &prep.local_fingerprint,
                prep.env_base.toolchain.vv(),
                host_glibc,
                tracked_files,
                invocation_env,
                tier,
                closure,
                &mut tally,
            ))
            .await;
        }
        // A miss is never counted here: this path serves units the
        // public cache does not carry, so an unmet local lookup means
        // nothing was promised. A serve and a failed lookup are the
        // only outcomes.
        if served.is_some() || !tally.failures.is_empty() {
            record_unit_outcome(
                &prep.env_base.config,
                parsed,
                &target,
                prep.env_base.rustc_version(),
                UnitOutcome::of(served.is_some(), tally, false),
                false,
            )
            .await;
        }
        if let Some(output) = served {
            return Outcome::Served(output);
        }
    }
    compile(
        parsed,
        driver,
        parsed.is_restorable_artifact(),
        Some(target.as_str()),
        ctx.local_marks.as_deref(),
        invocation_env,
        prep.discovered,
    )
}

/// What `stow cc`'s executable argument asks for: an explicitly recorded
/// compiler execed verbatim, or the platform toolchain resolved per
/// invocation for the compilation's `TARGET`.
#[derive(Debug, PartialEq, Eq)]
enum CcResolution {
    Explicit(OsString),
    Resolve(cc::CcKind),
}

/// Classify `stow cc`'s executable argument. The compiler shims emit the
/// resolve markers when no `STOW_REAL_CC`/`STOW_REAL_CXX` was recorded.
/// A bare `cl` also resolves rather than execing verbatim: the `CMake`
/// launcher role hands the compiler cmake picked as argv[1], and `cl.exe`
/// cannot run without the toolchain env `find_msvc_tools` computes.
/// `clang-cl` is kept explicit so it is never silently rewritten to `cl.exe`.
fn classify_cc_executable(executable: &OsString, target: Option<&str>) -> CcResolution {
    let msvc_target = target.map_or(cfg!(all(windows, target_env = "msvc")), |t| {
        t.contains("msvc")
    });
    let stem = || {
        executable
            .to_str()
            .and_then(|raw| raw.rsplit(['/', '\\']).next())
            .filter(|name| !name.is_empty())
            .map(|name| {
                name.strip_suffix(".exe")
                    .or_else(|| name.strip_suffix(".EXE"))
                    .unwrap_or(name)
            })
    };
    match executable.to_str() {
        Some(wrapper_shim::RESOLVE_CC) => CcResolution::Resolve(cc::CcKind::C),
        Some(wrapper_shim::RESOLVE_CXX) => CcResolution::Resolve(cc::CcKind::Cxx),
        _ if msvc_target && stem().is_some_and(|stem| stem.eq_ignore_ascii_case("cl")) => {
            CcResolution::Resolve(cc::CcKind::C)
        }
        _ => CcResolution::Explicit(executable.clone()),
    }
}

/// The compiler a `stow cc` invocation execs — see
/// [`classify_cc_executable`] and `cc::resolve_compiler`.
#[cfg(windows)]
fn resolve_cc_compiler(executable: &OsString) -> stow_types::error::Result<cc::ResolvedCompiler> {
    let target = std::env::var("TARGET").ok();
    match classify_cc_executable(executable, target.as_deref()) {
        CcResolution::Resolve(kind) => cc::resolve_compiler(kind, target.as_deref()),
        CcResolution::Explicit(program) => Ok(cc::ResolvedCompiler::explicit(program)),
    }
}

/// The POSIX form: infallible, because resolution is always the `cc`/`c++`
/// driver name.
#[cfg(not(windows))]
fn resolve_cc_compiler(executable: &OsString) -> cc::ResolvedCompiler {
    match classify_cc_executable(executable, std::env::var("TARGET").ok().as_deref()) {
        CcResolution::Resolve(kind) => cc::resolve_compiler(kind, None),
        CcResolution::Explicit(program) => cc::ResolvedCompiler::explicit(program),
    }
}

/// The C/C++ compiler facade. Returns the status this process owes its
/// caller: success for a served object, else the real compiler's own.
///
/// The session's daemon owns the object cache and its records, and this
/// process never opens the state database or spins up a tokio runtime
/// (stow#610).
#[tracing::instrument(name = "stow.wrapper.cc_invoke", skip_all)]
fn run_cc_wrapper(
    command: &WrapperCommandArgs,
) -> stow_types::error::Result<std::process::ExitStatus> {
    #[cfg(not(windows))]
    let compiler = resolve_cc_compiler(&command.executable);
    #[cfg(windows)]
    let compiler = resolve_cc_compiler(&command.executable)?;
    // A daemon that cannot be reached fails the build, as it does for the
    // rustc facade.
    let link = daemon::client::SessionLink::from_env()
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    run_cc_session(&link, &compiler, &command.wrapped_args)
}

/// Thin-client wrapper for crates.io build-script executions: asks the daemon
/// whether the invocation hits (or succeeds inside a confined sandbox in) the
/// local build-script execution cache, replays `stdout` and `stderr` verbatim
/// on hit, or executes the real binary directly on passthrough. Pure std sync
/// fast path (zero Tokio/heel overhead in the wrapper).
fn run_build_script_wrapper(
    command: &WrapperCommandArgs,
) -> stow_types::error::Result<std::process::ExitStatus> {
    let link = daemon::client::SessionLink::from_env()
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    let mut connection = daemon::client::WrapperConnection::open(&link)
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    let cwd = std::env::current_dir().wrap_err("read build-script working directory")?;
    let env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let request = daemon::wrapper::BuildScriptPlanRequest::new(
        &command.executable,
        &command.wrapped_args,
        &env,
        &cwd,
    );
    let decision = connection
        .build_script_plan(request)
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    match decision {
        daemon::client::BuildScriptDecision::Hit { stdout, stderr } => {
            if !stdout.is_empty() {
                let mut out = io::stdout().lock();
                out.write_all(&stdout)
                    .wrap_err("write cached build-script stdout")?;
                out.flush().wrap_err("flush cached build-script stdout")?;
            }
            if !stderr.is_empty() {
                let mut err = io::stderr().lock();
                err.write_all(&stderr)
                    .wrap_err("write cached build-script stderr")?;
                err.flush().wrap_err("flush cached build-script stderr")?;
            }
            let _ = connection.close();
            Ok(std::process::ExitStatus::default())
        }
        daemon::client::BuildScriptDecision::Passthrough => {
            let _ = connection.close();
            run_passthrough_status(&command.executable, &[], &command.wrapped_args)
        }
    }
}

fn replay_cc_diagnostics(
    diagnostics: &daemon::wrapper::CcDiagnostics,
) -> stow_types::error::Result<()> {
    if !diagnostics.stdout.is_empty() {
        let mut out = io::stdout().lock();
        out.write_all(&diagnostics.stdout)
            .and_then(|()| out.flush())
            .wrap_err("replay cached C/C++ stdout diagnostics")?;
    }
    if !diagnostics.stderr.is_empty() {
        let mut err = io::stderr().lock();
        err.write_all(&diagnostics.stderr)
            .and_then(|()| err.flush())
            .wrap_err("replay cached C/C++ stderr diagnostics")?;
    }
    Ok(())
}

fn pipe_and_capture_stream<R: io::Read, W: io::Write>(
    mut reader: R,
    mut writer: W,
    limit: usize,
) -> io::Result<(Vec<u8>, bool)> {
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        let chunk = &buf[..read];
        writer.write_all(chunk)?;
        writer.flush()?;
        if !truncated {
            if captured.len().saturating_add(chunk.len()) <= limit {
                captured.extend_from_slice(chunk);
            } else {
                captured.clear();
                truncated = true;
            }
        }
    }
    Ok((captured, truncated))
}

fn run_cc_capturing_output(
    executable: &OsString,
    env: &[(OsString, OsString)],
    wrapped_args: &[OsString],
) -> stow_types::error::Result<(
    std::process::ExitStatus,
    daemon::wrapper::CcDiagnostics,
    bool,
)> {
    use std::process::Stdio;

    let mut child = std::process::Command::new(executable)
        .args(wrapped_args)
        .envs(env.iter().cloned())
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .wrap_err("failed to spawn wrapped compiler")?;
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let stdout_handle = scope.spawn(move || {
            child_stdout.map_or_else(
                || Ok((Vec::new(), false)),
                |reader| {
                    pipe_and_capture_stream(
                        reader,
                        io::stdout().lock(),
                        cc::MAX_CACHED_CC_DIAGNOSTIC_BYTES,
                    )
                },
            )
        });
        let stderr_res = child_stderr.map_or_else(
            || Ok((Vec::new(), false)),
            |reader| {
                pipe_and_capture_stream(
                    reader,
                    io::stderr().lock(),
                    cc::MAX_CACHED_CC_DIAGNOSTIC_BYTES,
                )
            },
        );
        let stdout_res = stdout_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stdout capture thread panicked")));
        (stdout_res, stderr_res)
    });

    let status = child
        .wait()
        .wrap_err("failed to wait for wrapped compiler")?;
    let (stdout, stdout_truncated) =
        stdout_res.wrap_err("capture wrapped C/C++ compiler stdout")?;
    let (stderr, stderr_truncated) =
        stderr_res.wrap_err("capture wrapped C/C++ compiler stderr")?;
    Ok((
        status,
        daemon::wrapper::CcDiagnostics { stdout, stderr },
        stdout_truncated || stderr_truncated,
    ))
}

#[allow(clippy::too_many_arguments)]
fn run_cc_preprocessed_step(
    connection: &mut daemon::client::WrapperConnection,
    compiler: &cc::ResolvedCompiler,
    ambient_env: &[(OsString, OsString)],
    path_env: Option<&std::ffi::OsStr>,
    compiler_args: &[OsString],
    cwd: &Path,
    out_dir: Option<&std::ffi::OsStr>,
    compiler_fingerprint: Option<Vec<u8>>,
) -> stow_types::error::Result<std::process::ExitStatus> {
    let prepared = match futures_lite::future::block_on(cc::preprocess_for_daemon(
        compiler,
        ambient_env,
        path_env,
        compiler_args,
        cwd,
        out_dir,
        compiler_fingerprint,
    )) {
        Ok(Some(prepared)) => prepared,
        Ok(None) => {
            return run_passthrough_status(&compiler.program, &compiler.env, compiler_args);
        }
        Err(error) => {
            tracing::warn!(error = %error, "stow C/C++ cache failed, bypassing cache");
            return run_passthrough_status(&compiler.program, &compiler.env, compiler_args);
        }
    };
    let cache_key = prepared.cache_key;
    let output_path = prepared.output_path;
    let prep_request = daemon::wrapper::CcPreprocessedRequest {
        cache_key: cache_key.clone(),
        learned_fingerprint: prepared.learned_fingerprint,
        direct: prepared.direct,
        included_paths: daemon::wrapper::CcPreprocessedRequest::encode_included_paths(
            &prepared.included_paths,
        ),
        start_of_compilation_ns: Some(prepared.start_of_compilation_ns),
        source_sha256: Some(prepared.source_sha256),
        bucket_portable: prepared.bucket_portable,
    };
    let decision = connection
        .cc_preprocessed(prep_request)
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    match decision {
        daemon::client::CcDecision::Hit {
            object,
            diagnostics,
        } => match futures_lite::future::block_on(cc::serve_cached_object(&object, &output_path)) {
            Ok(()) => {
                replay_cc_diagnostics(&diagnostics)?;
                Ok(std::process::ExitStatus::default())
            }
            Err(error) => {
                tracing::warn!(error = %error, "stow C/C++ cache failed, bypassing cache");
                run_passthrough_status(&compiler.program, &compiler.env, compiler_args)
            }
        },
        daemon::client::CcDecision::Bypass(reason) => {
            tracing::warn!(%reason, "stow C/C++ cache failed, bypassing cache");
            run_passthrough_status(&compiler.program, &compiler.env, compiler_args)
        }
        daemon::client::CcDecision::Miss => {
            let (status, diagnostics, diagnostics_truncated) =
                run_cc_capturing_output(&compiler.program, &compiler.env, compiler_args)?;
            // The compiler resolved its output against this process's
            // working directory, which is not the daemon's.
            let reported = std::path::absolute(&output_path)
                .wrap_err_with(|| format!("resolve C output path {}", output_path.display()))?;
            if let Some(reason) = connection
                .cc_report(
                    &cache_key,
                    &reported,
                    status.success(),
                    diagnostics,
                    diagnostics_truncated,
                )
                .map_err(|error| stow_types::stow_error!("{error}"))?
            {
                tracing::warn!(%reason, "the build's session did not take the C/C++ object");
            }
            Ok(status)
        }
    }
}

/// Ask the session about the object, then do what it says. On a warm direct
/// hit the daemon reuses its cached compiler fingerprint and verifies the
/// source and included headers against its manifest, so this process spawns
/// neither `cc --version` nor `cc -E`. Only on a miss does the wrapper run
/// the preprocessor (skipping fingerprinting whenever the daemon already cached
/// it) and, if the object itself is absent, the real compiler.
fn run_cc_session(
    link: &daemon::client::SessionLink,
    compiler: &cc::ResolvedCompiler,
    compiler_args: &[OsString],
) -> stow_types::error::Result<std::process::ExitStatus> {
    let mut connection = daemon::client::WrapperConnection::open(link)
        .map_err(|error| stow_types::stow_error!("{error}"))?;

    let cwd = std::env::current_dir().wrap_err("read the compiler working directory")?;
    let out_dir = std::env::var_os("OUT_DIR");
    let path_env = std::env::var_os("PATH");
    let ambient_env = cc::collect_compiler_ambient_env();
    let plan_request = daemon::wrapper::CcPlanRequest::new(
        &compiler.program,
        &compiler.env,
        &ambient_env,
        path_env.as_deref(),
        compiler_args,
        &cwd,
        out_dir.as_deref(),
    );

    let plan_decision = connection
        .cc_plan(plan_request)
        .map_err(|error| stow_types::stow_error!("{error}"))?;

    let status = match plan_decision {
        daemon::client::CcPlanDecision::Passthrough => {
            run_passthrough_status(&compiler.program, &compiler.env, compiler_args)?
        }
        daemon::client::CcPlanDecision::Bypass(reason) => {
            tracing::warn!(%reason, "stow C/C++ cache failed, bypassing cache");
            run_passthrough_status(&compiler.program, &compiler.env, compiler_args)?
        }
        daemon::client::CcPlanDecision::DirectHit {
            object,
            output_path,
            depfile,
            diagnostics,
        } => {
            let served = futures_lite::future::block_on(async {
                if let Some((dep_path, dep_bytes)) = depfile {
                    cc::write_depfile(&dep_path, &dep_bytes).await?;
                }
                cc::serve_cached_object(&object, &output_path).await
            });
            match served {
                Ok(()) => {
                    replay_cc_diagnostics(&diagnostics)?;
                    std::process::ExitStatus::default()
                }
                Err(error) => {
                    tracing::warn!(error = %error, "stow C/C++ direct cache failed, bypassing cache");
                    run_passthrough_status(&compiler.program, &compiler.env, compiler_args)?
                }
            }
        }
        daemon::client::CcPlanDecision::Preprocess {
            compiler_fingerprint,
        } => run_cc_preprocessed_step(
            &mut connection,
            compiler,
            &ambient_env,
            path_env.as_deref(),
            compiler_args,
            &cwd,
            out_dir.as_deref(),
            compiler_fingerprint,
        )?,
    };
    connection
        .close()
        .map_err(|error| stow_types::stow_error!("{error}"))?;
    Ok(status)
}

/// Look up a local-tier (`local-crates-io/` or `local/`) entry keyed by
/// `{c_metadata}-f{fp16}` first, then any env-scoped sibling
/// `{c_metadata}-f{fp16}-e{env16}` whose recorded `local_fingerprint` and
/// `# env-dep:` set match this invocation (`stow#1879`).
#[allow(clippy::too_many_arguments)]
async fn try_serve_fingerprinted_local_in_tiers(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    request: &FetchRequest<'_>,
    local_fingerprint: &str,
    tracked_files: Option<&[PathBuf]>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tiers: &[state_db::CacheTier],
    closure: ClosureMemo<'_>,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    let base_entry_key =
        artifact_cache::LocalEntryKey::fingerprinted(request.c_metadata, local_fingerprint);
    let fingerprinted_request = FetchRequest {
        target: request.target,
        rustc_version: request.rustc_version,
        c_metadata: base_entry_key.as_str(),
    };
    if let Some(output) = try_serve_local_cached_bundle_in_tiers(
        config,
        parsed,
        source,
        &fingerprinted_request,
        Some(local_fingerprint),
        tracked_files,
        invocation_env,
        tiers,
        closure,
        tally,
    )
    .await
    {
        return Some(output);
    }
    for &tier in tiers {
        if tier == state_db::CacheTier::CratesIo {
            continue;
        }
        let candidates = match artifact_cache::find_scoped_entries_in_tier(
            config,
            tier,
            request.rustc_version,
            request.target,
            request.c_metadata,
            local_fingerprint,
        )
        .await
        {
            Ok(candidates) => candidates,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    crate_name = %parsed.crate_name,
                    target = %request.target,
                    rustc_version = %request.rustc_version,
                    tier = tier.dir_name(),
                    "failed to query env-scoped local stow artifact cache entries"
                );
                tally.fail(ServeSource::LocalEntry, ServeStage::Read, &error);
                continue;
            }
        };
        for (entry_key, env_deps) in candidates {
            if !invocation_env.matches_env_deps(&env_deps) {
                continue;
            }
            let scoped_request = FetchRequest {
                target: request.target,
                rustc_version: request.rustc_version,
                c_metadata: entry_key.as_str(),
            };
            if let Some(output) = try_serve_local_cached_bundle_in_tiers(
                config,
                parsed,
                source,
                &scoped_request,
                Some(local_fingerprint),
                tracked_files,
                invocation_env,
                &[tier],
                closure,
                tally,
            )
            .await
            {
                return Some(output);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn try_serve_local_cached_bundle_in_tiers(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    request: &FetchRequest<'_>,
    expected_local_fingerprint: Option<&str>,
    tracked_files: Option<&[PathBuf]>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tiers: &[state_db::CacheTier],
    closure: ClosureMemo<'_>,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    let cached_bundle =
        match artifact_cache::load_cached_bundle_in_tiers(config, request, tiers).await {
            Ok(bundle) => bundle,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    crate_name = %parsed.crate_name,
                    target = %request.target,
                    rustc_version = %request.rustc_version,
                    "failed to read local stow artifact cache entry"
                );
                tally.fail(ServeSource::LocalEntry, ServeStage::Read, &error);
                return None;
            }
        };
    let cached_bundle = cached_bundle?;
    try_serve_loaded_local_cached_bundle_with_memo(
        config,
        parsed,
        source,
        request,
        expected_local_fingerprint,
        tracked_files,
        invocation_env,
        EntryOrigin::ExactKey,
        cached_bundle,
        closure,
        tally,
    )
    .await
}

/// Read-through a local-tier Rust artifact from the optional remote bucket
/// Pull a remote-bucket Rust artifact into staging, validate toolchain,
/// `min_glibc`, `local_fingerprint`, `env_deps`, `reach`, semantic shape,
/// externs, closure, and `dependency_instances` SVH bindings BEFORE installing
/// into L1 and running L1 eviction (`stow#1881`).
#[allow(clippy::too_many_arguments)]
async fn try_serve_bucket_rust_artifact(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    request: &FetchRequest<'_>,
    local_fingerprint: &str,
    expected_rustc_vv: &str,
    host_glibc: Option<stow_types::glibc::GlibcVersion>,
    tracked_files: Option<&[PathBuf]>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tier: state_db::CacheTier,
    closure: ClosureMemo<'_>,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    if !config
        .cache
        .serves(artifact_cache::ArtifactProvenance::Local, source)
    {
        return None;
    }
    let staged = match Box::pin(bucket_cache::stage_rust_artifact(
        config,
        tier,
        source,
        request,
        local_fingerprint,
        expected_rustc_vv,
        host_glibc,
        invocation_env,
    ))
    .await
    {
        Ok(Some(staged)) => staged,
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                target = %request.target,
                rustc_version = %request.rustc_version,
                tier = tier.dir_name(),
                "failed to pull Rust artifact from remote bucket; degrading to local compilation"
            );
            return None;
        }
    };

    let manifest = staged.manifest();
    if let Some(mismatch) = bundle_mismatch(
        parsed,
        &manifest.profile,
        &manifest.emit,
        &manifest.kind,
        &manifest.crate_types,
        &manifest.crate_version,
    ) {
        record_profile_divergence(config, &mismatch).await;
        tracing::warn!(
            error = %mismatch,
            crate_name = %parsed.crate_name,
            target = %request.target,
            rustc_version = %request.rustc_version,
            "discarding staged remote bucket Rust artifact whose shape mismatches this invocation"
        );
        // Never installed into L1: dropping `staged` leaves L1 untouched.
        return None;
    }

    let fingerprinted_key =
        artifact_cache::LocalEntryKey::fingerprinted(request.c_metadata, local_fingerprint);
    let entry_request = FetchRequest {
        target: request.target,
        rustc_version: request.rustc_version,
        c_metadata: fingerprinted_key.as_str(),
    };
    let closure = closure.with_bucket_fallback(expected_rustc_vv, host_glibc);
    let cached_bundle = match prune_materialized_aliases_for_closure_bundle(
        config,
        parsed,
        &entry_request,
        ClosureBundle::Staged(staged),
        closure,
    )
    .await
    {
        Ok(Some(bundle)) => bundle,
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                target = %request.target,
                rustc_version = %request.rustc_version,
                "failed to validate or install remote bucket Rust artifact closure"
            );
            tally.fail(ServeSource::LocalEntry, ServeStage::ClosureAliases, &error);
            return None;
        }
    };

    materialize_local_cached_bundle(
        config,
        parsed,
        tracked_files,
        &entry_request,
        cached_bundle,
        tally,
    )
    .await
}

/// Whether the cached remote index slice currently publishes an entry for
/// `request` (exact or semantic) while the network circuit is closed.
async fn remote_slice_covers_unit(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    ctx: &BuildContext,
    request: &FetchRequest<'_>,
    exact_public_cache_allowed: bool,
) -> bool {
    if !env.env_base.config.cache.reaches_network() || env.circuit_tripped {
        return false;
    }
    let Ok(memo) = env
        .env_cache
        .slice(
            &env.env_base.config,
            &env.target,
            &env.rustc_version,
            &ctx.serve_map_ready,
        )
        .await
    else {
        return false;
    };
    let (Some(slice), _) = memo.read() else {
        return false;
    };
    if !slice.matches_toolchain(env.env_base.toolchain.full_version()) {
        return false;
    }
    if exact_public_cache_allowed && slice.preferred_row(request.c_metadata, env.unit).is_some() {
        return true;
    }
    env.semantic_request(parsed, ctx)
        .await
        .is_some_and(|semantic| {
            let Ok(version) = semver::Version::parse(&semantic.version) else {
                return false;
            };
            resolve::find_semantic_artifact(
                slice
                    .semantic_rows(&semantic.crate_name, &version)
                    .filter(|row| slice.preferred_instance(row, env.unit)),
                semantic,
                env.host_glibc,
            )
            .ok()
            .flatten()
            .is_some()
        })
}

async fn prefetched_dependencies(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
) -> Option<String> {
    match resolve_dependency_c_metadata_json(config, parsed).await {
        Ok(DependencyCMetadataResolution::Resolved(resolved)) => Some(resolved.c_metadata_json),
        Ok(DependencyCMetadataResolution::Unrecorded(..)) => None,
        Err(error) => {
            tracing::debug!(%error, crate_name = %parsed.crate_name, "failed to resolve prefetched graph dependency identities");
            None
        }
    }
}

// The graph cannot establish the invocation's ordinary cfgs, native links
// or codegen options. Recompute with the candidate's covering emit set.
fn matches_prefetched_identity(
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    bundle: &artifact_cache::CachedArtifactBundle,
    dependencies: &str,
) -> bool {
    let mut invocation = parsed.clone();
    invocation.emit = bundle.emit.iter().cloned().collect();
    let Ok(features) = command_line_features_json(parsed) else {
        return false;
    };
    stow_types::public_cache::stable_unit_identity_for_package(
        &invocation,
        &bundle.crate_name,
        &bundle.crate_version,
        request.target,
        request.rustc_version,
        &features,
        dependencies,
    )
    .is_ok_and(|identity| identity.compile_key == bundle.compile_key)
}

#[allow(clippy::too_many_arguments)]
async fn try_serve_local_prefetched_graph_bundle(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    target: &str,
    rustc_version: &str,
    invocation_env: &daemon::wrapper::InvocationEnv,
    ctx: &BuildContext,
    closure: ClosureMemo<'_>,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    // A build script is an output of its crate's node: the prefetched
    // graph holds nodes, never a node's build script.
    if parsed.is_build_script() {
        return None;
    }
    // `Ok(None)` is the non-registry case, which can match no published
    // bundle.
    let (crate_name, version) = registry_unit_identity(parsed)?;
    // The bundle's features are the unit's cargo feature set — the unit
    // graph's node — never the argv scan (stow#615), verified against the
    // invocation's actual `--cfg feature="…"` scan and any build-script
    // `cargo:rustc-cfg=feature="…"` directives.
    let table = ctx.unit_nodes()?;
    let build_script_features = load_build_script_features(parsed, Some(invocation_env)).await;
    let expected_features_json = resolved_unit_features_json(
        table,
        &crate_name,
        &version,
        parsed,
        &build_script_features,
        target,
        rustc_version,
    )?;
    let expected_dependency_c_metadata_json = prefetched_dependencies(config, parsed).await?;
    // The driver indexed its prefetch payload by canonical PACKAGE name
    // before cargo started; a crate name's candidates are one map lookup.
    // The registry path's name, never `parsed.crate_name` — `[lib] name`
    // lets the two differ (stow#578).
    let candidate_c_metadatas = ctx
        .prefetch_candidates()
        .and_then(|candidates| candidates.get(&canonical_crate_name(&crate_name)))?;

    for c_metadata in &candidate_c_metadatas.artifacts {
        let request = FetchRequest {
            target,
            rustc_version,
            c_metadata: c_metadata.as_str(),
        };
        let cached_bundle = match artifact_cache::load_cached_bundle_in_tiers(
            config,
            &request,
            &[state_db::CacheTier::CratesIo],
        )
        .await
        {
            Ok(Some(bundle)) => bundle,
            Ok(None) => continue,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    crate_name = %parsed.crate_name,
                    target,
                    rustc_version,
                    candidate_c_metadata = %c_metadata,
                    "failed to read prefetched graph bundle from local cache"
                );
                return None;
            }
        };
        if let Err(error) = validate_prefetched_graph_bundle(
            &crate_name,
            &version,
            &expected_features_json,
            &expected_dependency_c_metadata_json,
            &parsed.features,
            &build_script_features,
            &cached_bundle,
        ) {
            tracing::debug!(
                error = %error,
                crate_name = %parsed.crate_name,
                target,
                rustc_version,
                candidate_c_metadata = %c_metadata,
                "skipping prefetched graph bundle that does not match current invocation"
            );
            continue;
        }
        if !matches_prefetched_identity(
            parsed,
            &request,
            &cached_bundle,
            &expected_dependency_c_metadata_json,
        ) {
            continue;
        }
        if let Some(output) = try_serve_loaded_local_cached_bundle_with_memo(
            config,
            parsed,
            source,
            &request,
            None,
            None,
            invocation_env,
            EntryOrigin::GraphCandidate,
            cached_bundle,
            closure,
            tally,
        )
        .await
        {
            return Some(output);
        }
    }
    None
}

/// Where a cache entry came from, which decides what a semantic mismatch
/// means.
#[derive(Clone, Copy)]
enum EntryOrigin {
    /// Looked up under this invocation's own compile key. That key encodes
    /// the profile and the emit set, so a bundle stored there that does not
    /// describe this invocation is a poisoned row: evict it.
    ExactKey,
    /// One of several bundles the prefetch warmed for this crate. The rest
    /// are legitimate artifacts for a different compile variant — the check
    /// phase, another profile — so a divergence means "not this candidate",
    /// never "throw it away". Evicting them deleted bytes the same build had
    /// just downloaded, and counted each one as a cache error.
    GraphCandidate,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn try_serve_loaded_local_cached_bundle(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    request: &FetchRequest<'_>,
    expected_local_fingerprint: Option<&str>,
    origin: EntryOrigin,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    let invocation_env = daemon::wrapper::InvocationEnv::default();
    try_serve_loaded_local_cached_bundle_with_memo(
        config,
        parsed,
        source,
        request,
        expected_local_fingerprint,
        None,
        &invocation_env,
        origin,
        cached_bundle,
        ClosureMemo::default(),
        tally,
    )
    .await
}

async fn local_cached_bundle_eligible(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    expected_local_fingerprint: Option<&str>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    cached_bundle: &artifact_cache::CachedArtifactBundle,
) -> bool {
    if !config.cache.serves(cached_bundle.provenance, source) {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            provenance = cached_bundle.provenance.as_column(),
            "cache layer off for this entry, compiling the unit locally"
        );
        return false;
    }
    if cached_bundle.provenance == artifact_cache::ArtifactProvenance::Local {
        let Some(expected) = expected_local_fingerprint.filter(|value| !value.is_empty()) else {
            return false;
        };
        if cached_bundle.local_fingerprint != expected {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                cache_key = %cached_bundle.cache_key,
                "skipping local cache entry whose local_fingerprint does not match this invocation"
            );
            return false;
        }
    }
    if !invocation_env.matches_env_deps(&cached_bundle.env_deps) {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            cache_key = %cached_bundle.cache_key,
            "skipping local cache entry whose recorded env-deps do not match this invocation"
        );
        return false;
    }
    if cached_bundle.provenance == artifact_cache::ArtifactProvenance::Remote {
        if !exact_public_native_matches(parsed, invocation_env, cached_bundle.native.as_deref())
            .await
        {
            return false;
        }
        if !remote_bundle_diagnostics_compatible(parsed, source, &cached_bundle.cache_key) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
async fn try_serve_loaded_local_cached_bundle_with_memo(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    request: &FetchRequest<'_>,
    expected_local_fingerprint: Option<&str>,
    tracked_files: Option<&[PathBuf]>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    origin: EntryOrigin,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    closure: ClosureMemo<'_>,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    if !local_cached_bundle_eligible(
        config,
        parsed,
        source,
        expected_local_fingerprint,
        invocation_env,
        &cached_bundle,
    )
    .await
    {
        return None;
    }
    if let Some(mismatch) = bundle_mismatch(
        parsed,
        &cached_bundle.profile,
        &cached_bundle.emit,
        &cached_bundle.kind,
        &cached_bundle.crate_types,
        &cached_bundle.crate_version,
    ) {
        handle_local_bundle_mismatch(config, parsed, cached_bundle, origin, &mismatch, tally).await;
        return None;
    }

    if let Err(error) = verify::verify_cached_bundle_signature(config, &cached_bundle).await {
        tracing::warn!(
            error = %error,
            crate_name = %parsed.crate_name,
            target = %request.target,
            rustc_version = %request.rustc_version,
            "local stow artifact cache entry failed verification, evicting and falling back to rustc"
        );
        tally.fail(ServeSource::LocalEntry, ServeStage::Verify, &error);
        evict_cached_bundle(
            config,
            parsed,
            cached_bundle,
            "failed to evict untrusted local stow artifact cache entry",
        )
        .await;
        return None;
    }

    let cached_bundle = match prune_materialized_aliases_for_cached_closure_with_memo(
        config,
        parsed,
        request,
        cached_bundle,
        closure,
    )
    .await
    {
        Ok(Some(bundle)) => bundle,
        // The binding no longer holds — a miss, not a path failure.
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                target = %request.target,
                rustc_version = %request.rustc_version,
                "failed to materialize dependency closure aliases for local stow artifact cache entry"
            );
            tally.fail(ServeSource::LocalEntry, ServeStage::ClosureAliases, &error);
            return None;
        }
    };

    materialize_local_cached_bundle(config, parsed, tracked_files, request, cached_bundle, tally)
        .await
}

async fn handle_local_bundle_mismatch(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    origin: EntryOrigin,
    mismatch: &BundleMismatch,
    tally: &mut LookupTally,
) {
    record_profile_divergence(config, mismatch).await;
    match origin {
        EntryOrigin::GraphCandidate => {
            tracing::debug!(
                error = %mismatch,
                crate_name = %parsed.crate_name,
                target = %cached_bundle.target,
                rustc_version = %cached_bundle.rustc_version,
                "prefetched candidate describes a different compile, trying the next one"
            );
            return;
        }
        EntryOrigin::ExactKey => {}
    }
    tracing::warn!(
        error = %mismatch,
        crate_name = %parsed.crate_name,
        target = %cached_bundle.target,
        rustc_version = %cached_bundle.rustc_version,
        "local stow artifact cache entry semantic mismatch, evicting and falling back to rustc"
    );
    tally.fail(ServeSource::LocalEntry, ServeStage::Identity, mismatch);
    evict_cached_bundle(
        config,
        parsed,
        cached_bundle,
        "failed to evict local stow artifact cache entry with semantic mismatch",
    )
    .await;
}

/// Write a verified local cache entry's artifacts and accurate `.d` dep-info
/// into the target dir in a single pass (`stow#1880`). Fails closed (returns
/// `None`, falling back to real `rustc`) on any materialization or `.d` write
/// error so an empty `<stem>:\n` is never left behind for a tracked unit.
async fn materialize_local_cached_bundle(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    tracked_files: Option<&[PathBuf]>,
    request: &FetchRequest<'_>,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    tally.acquire_outputs().await?;
    match inject::write_artifacts_with_tracked_files_gated(
        parsed,
        &cached_bundle,
        request.target,
        tracked_files,
        &config.exec_write_gate,
    )
    .await
    {
        Ok(written) => {
            finish_local_serve(config, parsed, request, cached_bundle, written, tally).await
        }
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                target = %request.target,
                rustc_version = %request.rustc_version,
                "failed to materialize local stow artifact cache entry, falling back to rustc"
            );
            tally.fail(ServeSource::LocalEntry, ServeStage::Materialize, &error);
            if let Some(dep_info_path) = parsed.output_dep_info_path() {
                let _ = async_fs::remove_file(&dep_info_path).await;
            }
            evict_cached_bundle(
                config,
                parsed,
                cached_bundle,
                "failed to evict broken local stow artifact cache entry",
            )
            .await;
            None
        }
    }
}

/// The bookkeeping that turns written artifacts into a served hit: record
/// what was materialized, compute the artifact notifications the unit
/// owes cargo — the process cargo spawned prints them at its `exit(0)`
/// (stow#633). The chain's end counts the hit itself (stow#696).
async fn finish_local_serve(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    written: inject::Materialized,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    if let Err(error) = record_materialized_bundle_outputs(config, &cached_bundle, written).await {
        tracing::warn!(
            error = %error,
            crate_name = %parsed.crate_name,
            target = %request.target,
            rustc_version = %request.rustc_version,
            "failed to record materialized local stow artifact outputs"
        );
        tally.fail(ServeSource::LocalEntry, ServeStage::RecordOutputs, &error);
        return None;
    }
    let served_output = match build_served_output(
        parsed,
        request.target,
        &cached_bundle.diagnostics,
    ) {
        Ok(output) => output,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                target = %request.target,
                rustc_version = %request.rustc_version,
                "failed to compute rustc artifact notifications for local stow artifact cache entry"
            );
            tally.fail(ServeSource::LocalEntry, ServeStage::Notifications, &error);
            evict_cached_bundle(
                config,
                parsed,
                cached_bundle,
                "failed to evict local stow artifact cache entry missing rustc artifact notifications",
            )
            .await;
            return None;
        }
    };
    artifact_cache::retire_superseded_local_crates_io_entry(config, &cached_bundle, request.target)
        .await;
    log_nonfatal_result(
        "failed to record local usage statistics",
        stats::record_served_bundle(
            config,
            cached_bundle.compile_millis,
            cached_bundle.size_bytes,
            stats::HitSource::Local,
        )
        .await,
    );
    tracing::info!(
        crate_name = %parsed.crate_name,
        target = %request.target,
        rustc_version = %request.rustc_version,
        provenance = %cached_bundle.provenance.as_column(),
        "served rustc invocation from local stow artifact cache"
    );
    Some(served_output)
}

#[derive(Default, Clone, Copy)]
enum HostGlibcOverride {
    #[default]
    Unset,
    Fixed(Option<stow_types::glibc::GlibcVersion>),
}

/// Session-scoped caches threaded into closure dependency resolution so
/// missing closure deps reuse the session's already-decoded [`SliceIndex`]
/// and memoized parsed `dependency_compile_keys_json` instead of re-reading
/// slices from disk or re-parsing JSON per unit (stow#650).
#[derive(Default, Clone, Copy)]
struct ClosureMemo<'a> {
    unit: Option<index::UnitPreference>,
    env_cache: Option<&'a WrapperEnvCache>,
    serve_map_ready: Option<&'a crate::facade::ServeMapSignal>,
    slice: Option<&'a SliceIndex>,
    rustc_vv_override: Option<&'a str>,
    host_glibc_override: HostGlibcOverride,
}

#[derive(Default)]
enum LazySlice {
    #[default]
    Unresolved,
    Resolved(Option<std::sync::Arc<SliceIndex>>),
}

impl<'a> ClosureMemo<'a> {
    // A dependency follows its parent's signed instance, even across sides.
    const fn dependencies(self) -> Self {
        Self { unit: None, ..self }
    }

    fn for_dependency<'b>(
        self,
        target: &str,
        root: &str,
        root_slice: &'b mut LazySlice,
        other: &'b mut LazySlice,
    ) -> (Self, &'b mut LazySlice) {
        if target == root {
            (self, root_slice)
        } else {
            (
                Self {
                    slice: None,
                    ..self
                },
                other,
            )
        }
    }

    const fn session(
        env_cache: &'a WrapperEnvCache,
        serve_map_ready: &'a crate::facade::ServeMapSignal,
        unit: Option<index::UnitPreference>,
    ) -> Self {
        Self {
            unit,
            env_cache: Some(env_cache),
            serve_map_ready: Some(serve_map_ready),
            slice: None,
            rustc_vv_override: None,
            host_glibc_override: HostGlibcOverride::Unset,
        }
    }

    const fn with_slice(env: &WrapperEnvironment<'a>, slice: &'a SliceIndex) -> Self {
        Self {
            unit: Some(env.unit),
            env_cache: Some(env.env_cache),
            serve_map_ready: None,
            slice: Some(slice),
            rustc_vv_override: None,
            host_glibc_override: HostGlibcOverride::Unset,
        }
    }

    const fn with_bucket_fallback(
        mut self,
        rustc_vv: &'a str,
        host_glibc: Option<stow_types::glibc::GlibcVersion>,
    ) -> Self {
        self.rustc_vv_override = Some(rustc_vv);
        self.host_glibc_override = HostGlibcOverride::Fixed(host_glibc);
        self
    }

    fn rustc_vv<'b>(&'a self, fallback: &'b str) -> Option<&'b str>
    where
        'a: 'b,
    {
        self.rustc_vv_override
            .or_else(|| self.env_cache.map(|cache| cache.toolchain.vv()))
            .or_else(|| (!fallback.is_empty()).then_some(fallback))
    }

    async fn host_glibc(&self) -> Option<stow_types::glibc::GlibcVersion> {
        if let HostGlibcOverride::Fixed(overridden) = self.host_glibc_override {
            return overridden;
        }
        if let Some(env_cache) = self.env_cache {
            return env_cache.host_glibc().await;
        }
        resolve::host_glibc()
    }

    // A public object stays bound to its original target even when reached
    // through a cross build. The session's signed slice is authoritative.
    async fn still_published(
        &self,
        config: &StowConfig,
        request: &FetchRequest<'_>,
        bundle: &ClosureBundle,
        lazy: &mut LazySlice,
    ) -> stow_types::error::Result<bool> {
        // A private bucket or local copy must not revive a unit that
        // the signed graph already proved must be built in this project.
        // A script belongs to a separate host invocation.
        if bundle.provenance() == artifact_cache::ArtifactProvenance::Local
            && !bundle.is_script()
            && let Some(cache) = self.env_cache
            && let Some(policy) = cache
                .verified_policy(config, bundle.target(), request.rustc_version)
                .await
            && policy.local.contains(bundle.compile_key())
        {
            tracing::debug!(crate_name=%bundle.crate_name(), "local closure contains a signed local-only unit");
            return Ok(false);
        }
        let ClosureBundle::Installed(entry) = bundle else {
            return Ok(true);
        };
        if let Some(required) = entry.min_glibc
            && self.host_glibc().await.is_some_and(|host| host < required)
        {
            return Ok(false);
        }
        if entry.provenance == artifact_cache::ArtifactProvenance::Local {
            return Ok(true);
        }
        let Some(cache) = self.env_cache else {
            return Ok(true);
        };
        let matches = |slice: &SliceIndex| {
            slice.matches_toolchain(cache.toolchain.full_version())
                && slice.exact_rows(&entry.c_metadata).any(|row| {
                    row.compile_key == entry.compile_key
                        && self
                            .unit
                            .is_none_or(|unit| slice.preferred_instance(row, unit))
                        && Some(row.bundle_digest.as_str()) == entry.bundle_digest.as_deref()
                        && row
                            .output_instance
                            .as_ref()
                            .is_some_and(|expected| *expected == entry.instance())
                        && row.verify_outputs(&entry.target, &entry.outputs).is_ok()
                })
        };
        if entry.target == request.target {
            if let Some(slice) = self.slice {
                return Ok(matches(slice));
            }
            return Ok(self
                .resolve_slice(config, &entry.target, request.rustc_version, lazy)
                .await?
                .as_deref()
                .is_some_and(matches));
        }
        Ok(self
            .resolve_slice(
                config,
                &entry.target,
                request.rustc_version,
                &mut LazySlice::Unresolved,
            )
            .await?
            .as_deref()
            .is_some_and(matches))
    }

    async fn resolve_slice(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
        lazy_loaded: &mut LazySlice,
    ) -> stow_types::error::Result<Option<std::sync::Arc<SliceIndex>>> {
        if let LazySlice::Resolved(cached) = lazy_loaded {
            return Ok(cached.clone());
        }
        let loaded = if let Some(env_cache) = self.env_cache {
            let settled = crate::facade::ServeMapSignal::settled();
            let signal = self.serve_map_ready.unwrap_or(&settled);
            let memo = env_cache
                .slice(config, target, rustc_version, signal)
                .await?;
            memo.read()
                .0
                .filter(|slice| slice.matches_toolchain(env_cache.toolchain.full_version()))
        } else {
            match index::cached_slice(config, target, rustc_version).await? {
                Some(slice) => {
                    let built = smol::unblock(move || SliceIndex::new(slice)).await;
                    Some(std::sync::Arc::new(built))
                }
                None => None,
            }
        };
        *lazy_loaded = LazySlice::Resolved(loaded.clone());
        Ok(loaded)
    }
}

/// Per-call memo over `dependency_compile_keys_json` backed by the session's
/// [`WrapperEnvCache`] when present (stow#650).
struct ParsedDepsMemo<'a> {
    session: Option<&'a WrapperEnvCache>,
    local: std::collections::HashMap<String, std::sync::Arc<[DependencyCompileKeyIdentity]>>,
}

impl<'a> ParsedDepsMemo<'a> {
    fn new(session: Option<&'a WrapperEnvCache>) -> Self {
        Self {
            session,
            local: std::collections::HashMap::new(),
        }
    }

    fn get(
        &mut self,
        compile_key: &str,
        json: &str,
    ) -> stow_types::error::Result<std::sync::Arc<[DependencyCompileKeyIdentity]>> {
        if let Some(session) = self.session {
            return session.parse_dependency_compile_keys(compile_key, json);
        }
        if json == "[]" {
            return Ok(std::sync::Arc::from([]));
        }
        if let Some(cached) = self.local.get(json) {
            return Ok(std::sync::Arc::clone(cached));
        }
        let parsed: Vec<DependencyCompileKeyIdentity> = serde_json::from_str(json)?;
        let arc: std::sync::Arc<[DependencyCompileKeyIdentity]> = parsed.into();
        self.local
            .insert(json.to_owned(), std::sync::Arc::clone(&arc));
        Ok(arc)
    }
}

/// Either an already-installed L1 cache bundle (holding its shared lease lock)
/// or a freshly pulled remote-bucket bundle still sitting in staging so
/// validation runs before any L1 mutation or eviction (`stow#1881`).
enum ClosureBundle {
    Installed(artifact_cache::CachedArtifactBundle),
    Staged(bucket_cache::StagedBucketRustArtifact),
}

impl ClosureBundle {
    fn is_script(&self) -> bool {
        let kind = match self {
            Self::Installed(entry) => &entry.kind,
            Self::Staged(staged) => &staged.manifest().kind,
        };
        *kind == stow_types::artifact::ArtifactKind::BuildScript
    }

    const fn is_installed(&self) -> bool {
        matches!(self, Self::Installed(_))
    }

    const fn provenance(&self) -> artifact_cache::ArtifactProvenance {
        match self {
            Self::Installed(bundle) => bundle.provenance,
            Self::Staged(_) => artifact_cache::ArtifactProvenance::Local,
        }
    }

    const fn compile_key(&self) -> &str {
        match self {
            Self::Installed(bundle) => bundle.compile_key.as_str(),
            Self::Staged(staged) => staged.manifest().compile_key.as_str(),
        }
    }

    const fn crate_name(&self) -> &str {
        match self {
            Self::Installed(bundle) => bundle.crate_name.as_str(),
            Self::Staged(staged) => staged.manifest().crate_name.as_str(),
        }
    }

    const fn c_metadata(&self) -> &str {
        match self {
            Self::Installed(bundle) => bundle.c_metadata.as_str(),
            Self::Staged(staged) => staged.manifest().c_metadata.as_str(),
        }
    }

    fn cache_key(&self) -> String {
        match self {
            Self::Installed(bundle) => bundle.cache_key.clone(),
            Self::Staged(staged) => staged.cache_key(),
        }
    }

    const fn rustc_vv(&self) -> &str {
        match self {
            Self::Installed(bundle) => bundle.rustc_vv.as_str(),
            Self::Staged(staged) => staged.manifest().rustc_vv.as_str(),
        }
    }

    const fn dependency_compile_keys_json(&self) -> &str {
        match self {
            Self::Installed(bundle) => bundle.dependency_compile_keys_json.as_str(),
            Self::Staged(staged) => staged.manifest().dependency_compile_keys_json.as_str(),
        }
    }

    const fn target(&self) -> &str {
        match self {
            Self::Installed(bundle) => bundle.target.as_str(),
            Self::Staged(staged) => staged.manifest().target.as_str(),
        }
    }

    const fn dependency_instances_json(&self) -> &str {
        match self {
            Self::Installed(bundle) => bundle.dependency_instances_json.as_str(),
            Self::Staged(staged) => staged.manifest().dependency_instances_json.as_str(),
        }
    }

    fn instance(&self) -> String {
        match self {
            Self::Installed(bundle) => bundle.instance(),
            Self::Staged(staged) => staged.instance(),
        }
    }

    async fn into_installed(
        self,
        config: &StowConfig,
    ) -> stow_types::error::Result<Option<artifact_cache::CachedArtifactBundle>> {
        match self {
            Self::Installed(bundle) => Ok(Some(bundle)),
            Self::Staged(staged) => staged.install(config).await,
        }
    }
}

/// Materialize the dependency closure of the cached bundle a serve path is
/// about to hand rustc — and first verify every entry the serve would hand
/// out is still bound to the exact dependency instances it was compiled
/// against (stow#836).
///
/// `Ok(Some(bundle))` serves; `Ok(None)` is a binding that no longer
/// holds — this invocation compiles — with every stale local entry already
/// evicted so a later local compile can store a consistent replacement;
/// `Err` is a failure of the cache path itself.
struct PendingClosureDep {
    key: DependencyCompileKeyIdentity,
    target: String,
    expected_instance: String,
    bucket_ref: Option<artifact_cache::DependencyBucketRef>,
}

struct ClosureWalk<'a, 'cache> {
    pending: Vec<PendingClosureDep>,
    lazy_slice: LazySlice,
    deps_memo: &'a mut ParsedDepsMemo<'cache>,
}

impl ClosureWalk<'_, '_> {
    async fn enqueue(
        &mut self,
        closure: ClosureMemo<'_>,
        config: &StowConfig,
        request: &FetchRequest<'_>,
        bundle: &ClosureBundle,
    ) -> stow_types::error::Result<bool> {
        if !closure
            .still_published(config, request, bundle, &mut self.lazy_slice)
            .await?
        {
            tracing::debug!(crate_name = %bundle.crate_name(), "public cache entry is absent from its signed slice");
            return Ok(false);
        }
        if bundle.provenance() == artifact_cache::ArtifactProvenance::Remote {
            for edge in serde_json::from_str::<Vec<stow_types::bundle::PublishedDependency>>(
                bundle.dependency_compile_keys_json(),
            )? {
                // A declared local program has no downloadable output. Reject
                // the entire candidate before looking up any of its children.
                let Some(instance) = edge.instance else {
                    return Ok(false);
                };
                self.pending.push(PendingClosureDep {
                    key: edge.key,
                    target: edge.target.to_string(),
                    expected_instance: instance,
                    bucket_ref: None,
                });
            }
        } else {
            let bound: Vec<DependencyInstanceIdentity> =
                serde_json::from_str(bundle.dependency_instances_json())?;
            let mut by_key = bound
                .into_iter()
                .map(|edge| ((edge.compile_key.clone(), edge.crate_name.clone()), edge))
                .collect::<BTreeMap<_, _>>();
            let deps = self
                .deps_memo
                .get(bundle.compile_key(), bundle.dependency_compile_keys_json())?;
            for key in deps.iter() {
                let Some(edge) =
                    by_key.remove(&(key.compile_key.clone(), key.crate_name.to_string()))
                else {
                    return Err(stow_types::stow_error!(
                        "missing binding for {}",
                        key.compile_key
                    ));
                };
                self.pending.push(PendingClosureDep {
                    key: key.clone(),
                    target: edge.target,
                    expected_instance: edge.instance,
                    bucket_ref: edge.bucket_ref,
                });
            }
        }
        Ok(true)
    }
}

async fn resolve_closure_dependency_bundles(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    cached_bundle: ClosureBundle,
    closure: ClosureMemo<'_>,
    deps_memo: &mut ParsedDepsMemo<'_>,
) -> stow_types::error::Result<Option<(ClosureBundle, BTreeMap<String, ClosureBundle>)>> {
    let mut bundles_by_compile_key: BTreeMap<String, ClosureBundle> = BTreeMap::new();
    let mut walk = ClosureWalk {
        pending: Vec::new(),
        lazy_slice: LazySlice::Unresolved,
        deps_memo,
    };
    let mut visited = BTreeSet::new();
    if !walk
        .enqueue(closure, config, request, &cached_bundle)
        .await?
    {
        return Ok(None);
    }
    let expected_rustc_vv = closure
        .rustc_vv(cached_bundle.rustc_vv())
        .map(str::to_owned);
    let mut cached_host_glibc = HostGlibcOverride::Unset;
    while let Some(edge) = walk.pending.pop() {
        let dependency = &edge.key;
        let target = edge.target.as_str();
        let expected = edge.expected_instance.as_str();
        if !visited.insert(dependency.compile_key.clone()) {
            continue;
        }
        let dependency_bundle = if let Some(bundle) =
            load_cached_bundle_by_compile_key_for_instance(
                config,
                request.rustc_version,
                &dependency.compile_key,
                Some(expected),
            )
            .await?
        {
            ClosureBundle::Installed(bundle)
        } else if let Some(staged_dep) = try_stage_missing_closure_dep_from_bucket(
            config,
            edge.bucket_ref.as_ref(),
            request.rustc_version,
            dependency,
            Some(expected),
            expected_rustc_vv.as_deref(),
            closure,
            &mut cached_host_glibc,
        )
        .await
        {
            ClosureBundle::Staged(staged_dep)
        } else {
            let mut other = LazySlice::Unresolved;
            let (dep_closure, dep_slice) =
                closure.for_dependency(target, request.target, &mut walk.lazy_slice, &mut other);
            let local = cached_bundle.provenance() == artifact_cache::ArtifactProvenance::Local;
            let downloaded = if local && !config.cache.reaches_network() {
                None
            } else {
                Box::pin(download_closure_dependency_bundle(
                    config,
                    target,
                    request.rustc_version,
                    dependency,
                    expected,
                    dep_closure,
                    dep_slice,
                ))
                .await?
            };
            let Some(bundle) = downloaded else {
                if local {
                    discard_incomplete_local_closure_bundle(
                        config,
                        &parsed.crate_name,
                        dependency,
                        cached_bundle,
                    )
                    .await;
                }
                return Ok(None);
            };
            ClosureBundle::Installed(bundle)
        };
        if !walk
            .enqueue(closure.dependencies(), config, request, &dependency_bundle)
            .await?
        {
            return Ok(None);
        }
        bundles_by_compile_key.insert(edge.key.compile_key, dependency_bundle);
    }
    Ok(Some((cached_bundle, bundles_by_compile_key)))
}

#[allow(clippy::too_many_arguments)]
async fn try_stage_missing_closure_dep_from_bucket(
    config: &StowConfig,
    bucket_ref: Option<&artifact_cache::DependencyBucketRef>,
    rustc_version: &str,
    dependency: &stow_types::identity::DependencyCompileKeyIdentity,
    expected_instance: Option<&str>,
    expected_rustc_vv: Option<&str>,
    closure: ClosureMemo<'_>,
    cached_host_glibc: &mut HostGlibcOverride,
) -> Option<bucket_cache::StagedBucketRustArtifact> {
    let (Some(bucket_ref), Some(rustc_vv)) = (bucket_ref, expected_rustc_vv) else {
        return None;
    };
    config.bucket.as_ref()?;
    let host_glibc = if let HostGlibcOverride::Fixed(glibc) = *cached_host_glibc {
        glibc
    } else {
        let glibc = closure.host_glibc().await;
        *cached_host_glibc = HostGlibcOverride::Fixed(glibc);
        glibc
    };
    match Box::pin(bucket_cache::stage_closure_dependency_artifact(
        config,
        bucket_ref,
        rustc_version,
        &dependency.compile_key,
        expected_instance,
        rustc_vv,
        host_glibc,
    ))
    .await
    {
        Ok(staged) => staged,
        Err(error) => {
            tracing::warn!(
                error = %error,
                dependency = %dependency.crate_name,
                dependency_compile_key = %dependency.compile_key,
                "failed to pull missing closure dependency from remote bucket"
            );
            None
        }
    }
}

async fn discard_incomplete_local_closure_bundle(
    config: &StowConfig,
    crate_name: &str,
    dependency: &stow_types::identity::DependencyCompileKeyIdentity,
    cached_bundle: ClosureBundle,
) {
    if let ClosureBundle::Installed(installed_bundle) = cached_bundle {
        tracing::debug!(
            crate_name,
            dependency = %dependency.crate_name,
            dependency_compile_key = %dependency.compile_key,
            "evicting local cached entry whose unindexed closure dependency is absent"
        );
        if let Err(error) =
            artifact_cache::remove_loaded_bundle_entry(config, installed_bundle).await
        {
            tracing::debug!(
                %error,
                "deferred evicting local cached entry missing closure dependency"
            );
        }
    } else {
        tracing::debug!(
            crate_name,
            dependency = %dependency.crate_name,
            dependency_compile_key = %dependency.compile_key,
            "discarding staged remote bucket entry whose closure dependency is absent"
        );
    }
}

#[cfg(test)]
pub(crate) async fn prune_materialized_aliases_for_cached_closure(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    cached_bundle: artifact_cache::CachedArtifactBundle,
) -> stow_types::error::Result<Option<artifact_cache::CachedArtifactBundle>> {
    prune_materialized_aliases_for_cached_closure_with_memo(
        config,
        parsed,
        request,
        cached_bundle,
        ClosureMemo::default(),
    )
    .await
}

async fn prune_materialized_aliases_for_cached_closure_with_memo(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    closure: ClosureMemo<'_>,
) -> stow_types::error::Result<Option<artifact_cache::CachedArtifactBundle>> {
    prune_materialized_aliases_for_closure_bundle(
        config,
        parsed,
        request,
        ClosureBundle::Installed(cached_bundle),
        closure,
    )
    .await
}

async fn prune_materialized_aliases_for_closure_bundle(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    cached_bundle: ClosureBundle,
    closure: ClosureMemo<'_>,
) -> stow_types::error::Result<Option<artifact_cache::CachedArtifactBundle>> {
    let Some(out_dir) = parsed.out_dir.as_ref() else {
        return cached_bundle.into_installed(config).await;
    };

    // The instances this build's --extern files carry — what the served
    // entry's binding is checked against. An unrecorded extern makes the
    // binding unverifiable: a miss, never a serve.
    let externs = match resolve_dependency_c_metadata_json(config, parsed).await? {
        DependencyCMetadataResolution::Resolved(resolved) => resolved.externs,
        DependencyCMetadataResolution::Unrecorded(extern_path) => {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                extern_path,
                "not serving stow artifact cache entry: an extern has no recorded instance"
            );
            return Ok(None);
        }
    };

    let mut deps_memo = ParsedDepsMemo::new(closure.env_cache);
    let Some((cached_bundle, bundles_by_compile_key)) = resolve_closure_dependency_bundles(
        config,
        parsed,
        request,
        cached_bundle,
        closure,
        &mut deps_memo,
    )
    .await?
    else {
        return Ok(None);
    };

    let binding = check_served_closure_binding(
        parsed,
        &cached_bundle,
        &externs,
        &bundles_by_compile_key,
        &mut deps_memo,
    )?;
    if binding.unbound || !binding.stale.is_empty() {
        // Only evict already-installed L1 entries when the root itself was
        // already in L1. When the root is a staged remote-bucket candidate,
        // failing validation leaves L1 completely untouched with zero
        // evictions (`stow#1881`).
        if cached_bundle.is_installed() {
            evict_closure_entries(
                config,
                cached_bundle,
                bundles_by_compile_key,
                &binding.stale,
            )
            .await;
        }
        return Ok(None);
    }

    // All semantic, closure, and SVH binding checks passed: commit any staged
    // remote-bucket closure dependencies into L1 first (each returns holding
    // its shared lease lock so subsequent evictions cannot drop it), then
    // commit the staged root bundle into L1 (`stow#1881`).
    let mut installed_deps = BTreeMap::new();
    for (compile_key, dep_bundle) in bundles_by_compile_key {
        let Some(installed) = dep_bundle.into_installed(config).await? else {
            return Ok(None);
        };
        installed_deps.insert(compile_key, installed);
    }
    let Some(cached_bundle) = cached_bundle.into_installed(config).await? else {
        return Ok(None);
    };

    let mut closure_compile_keys = BTreeSet::new();
    collect_dependency_closure_compile_keys(
        &cached_bundle,
        &installed_deps,
        &mut closure_compile_keys,
        &mut deps_memo,
    )?;

    for compile_key in &closure_compile_keys {
        let dependency_bundle = installed_deps.get(compile_key).ok_or_else(|| {
            stow_types::stow_error!(
                "missing prefetched cached bundle for compile key {compile_key}"
            )
        })?;
        let written = inject::materialize_original_outputs_gated(
            out_dir,
            dependency_bundle,
            #[cfg(unix)]
            closure.env_cache.map(|cache| &cache.closure_copies),
            &config.exec_write_gate,
        )
        .await?;
        // The closure materialization wrote dep outputs without a row
        // before; a dependent compiled against these paths resolves its
        // externs — and their instances — through them (stow#836).
        record_materialized_bundle_outputs(config, dependency_bundle, written).await?;
    }

    if let Some(cache) = closure.env_cache
        && !parsed.is_proc_macro()
        && std::iter::once(&cached_bundle)
            .chain(installed_deps.values())
            .all(|entry| {
                entry.kind != stow_types::artifact::ArtifactKind::ProcMacro
                    && !entry
                        .crate_types
                        .contains(&stow_types::artifact::RustCrateType::ProcMacro)
            })
    {
        cache
            .macro_free
            .record(&cached_bundle.c_metadata, cached_bundle.instance());
    }
    Ok(Some(cached_bundle))
}

/// Evict the closure entries a binding check marked (stow#836). A loaded
/// bundle holds its entry's shared lease, so each marked bundle is dropped
/// before the removal takes the entry's exclusive lock; a removal that
/// fails — the entry is in use by another process — is retried by a later
/// invocation that finds the same binding.
async fn evict_closure_entries(
    config: &StowConfig,
    cached_bundle: ClosureBundle,
    mut bundles_by_compile_key: BTreeMap<String, ClosureBundle>,
    stale: &[String],
) {
    let mut served = Some(cached_bundle);
    for cache_key in stale {
        let bundle = if served
            .as_ref()
            .is_some_and(|bundle| bundle.cache_key() == *cache_key)
        {
            served.take().expect("the served bundle is evicted once")
        } else if let Some(compile_key) = bundles_by_compile_key
            .iter()
            .find(|(_, bundle)| bundle.cache_key() == *cache_key)
            .map(|(compile_key, _)| compile_key.clone())
        {
            bundles_by_compile_key
                .remove(&compile_key)
                .expect("the found key is present")
        } else {
            continue;
        };
        let ClosureBundle::Installed(bundle) = bundle else {
            continue;
        };
        if let Err(error) = remove_loaded_bundle_entry(config, bundle).await {
            tracing::debug!(
                error = %error,
                cache_key = %cache_key,
                "failed to evict stale stow artifact cache entry"
            );
        }
    }
}

/// What comparing the served closure's bindings against the instances at
/// hand found (stow#836). Either field alone makes the invocation a miss.
struct ClosureBinding {
    /// Cache keys of local entries to evict: entries bound to dependency
    /// instances the cache no longer holds, and local dependency entries a
    /// remote entry sits on. Evicting the first lets a later local compile
    /// store a consistent replacement under the freed key; evicting the
    /// second lets the next build download the published instance, so the
    /// remote pair serves instead of missing for as long as the local
    /// entry lives.
    stale: Vec<String>,
    /// The serve is impossible: a remote entry sitting on a
    /// local-provenance dependency entry, or a served entry whose binding
    /// does not match this build's `--extern` files.
    unbound: bool,
}

/// The hard error a dep identity absent from the walked bundle map means —
/// the walk loads every key it will be asked for.
fn missing_closure_dep(dep: &DependencyCompileKeyIdentity) -> stow_types::error::Error {
    stow_types::stow_error!(
        "missing prefetched cached bundle for compile key {} ({})",
        dep.compile_key,
        dep.crate_name
    )
}

/// Verify every entry a serve would hand rustc — the served unit's entry
/// and each closure entry the walk loaded — is still bound to the exact
/// dependency instances it was compiled against (stow#836):
///
/// - a local entry's `dependency_instances_json` must equal, per dep, the
///   `instance()` of the dep's currently cached entry — a dep evicted and
///   re-stored from another build leaves the entry stale;
/// - a remote entry (binding `'[]'`) is bound to the published dep
///   instance by construction, so each dep's entry must be
///   remote-provenance — a local dep entry blocks the serve and is
///   evicted, since the published instance supersedes it: kept, it would
///   make the remote dependent miss on every build.
///
/// The served entry is additionally checked against this build's own
/// `--extern` files: the instances `resolve_dependency_c_metadata_json`
/// resolved are the only bytes this invocation can pair with it.
fn check_served_closure_binding(
    parsed: &rustc_args::ParsedRustcArgs,
    cached_bundle: &ClosureBundle,
    externs: &[artifact_cache::MaterializedDependency],
    bundles_by_compile_key: &BTreeMap<String, ClosureBundle>,
    deps_memo: &mut ParsedDepsMemo<'_>,
) -> stow_types::error::Result<ClosureBinding> {
    let mut stale = Vec::new();
    let mut unbound = false;
    for entry in std::iter::once(cached_bundle).chain(bundles_by_compile_key.values()) {
        let deps = deps_memo.get(entry.compile_key(), entry.dependency_compile_keys_json())?;
        match entry.provenance() {
            artifact_cache::ArtifactProvenance::Local => {
                let bound = serde_json::from_str::<Vec<DependencyInstanceIdentity>>(
                    entry.dependency_instances_json(),
                )?;
                let bound_by_key = bound
                    .iter()
                    .map(|edge| ((edge.compile_key.as_str(), edge.crate_name.as_str()), edge))
                    .collect::<BTreeMap<_, _>>();
                // The binding names exactly the dep set the entry was
                // compiled against; a gap or an extra is a stale row.
                let mut entry_stale = bound_by_key.len() != deps.len();
                for dep in deps.iter() {
                    if entry_stale {
                        break;
                    }
                    let dep_bundle = bundles_by_compile_key
                        .get(&dep.compile_key)
                        .ok_or_else(|| missing_closure_dep(dep))?;
                    let recorded = bound_by_key
                        .get(&(dep.compile_key.as_str(), dep.crate_name.as_str()))
                        .filter(|edge| edge.target == dep_bundle.target())
                        .map(|edge| edge.instance.as_str());
                    let current = dep_bundle.instance();
                    if recorded != Some(current.as_str()) {
                        tracing::debug!(
                            crate_name = %entry.crate_name(),
                            dependency = %dep.crate_name,
                            bound_instance = recorded.unwrap_or("<unbound>"),
                            entry_instance = %current,
                            "cached entry is bound to a dependency instance the cache no longer holds; evicting"
                        );
                        entry_stale = true;
                    }
                }
                if entry_stale {
                    stale.push(entry.cache_key());
                }
            }
            artifact_cache::ArtifactProvenance::Remote => {
                let edges: Vec<stow_types::bundle::PublishedDependency> =
                    serde_json::from_str(entry.dependency_compile_keys_json())?;
                for edge in edges {
                    let dep = &edge.key;
                    let dep_bundle = bundles_by_compile_key
                        .get(&dep.compile_key)
                        .ok_or_else(|| missing_closure_dep(dep))?;
                    if edge.instance.as_deref() != Some(dep_bundle.instance().as_str())
                        || edge.target.as_str() != dep_bundle.target()
                    {
                        unbound = true;
                    }
                    if dep_bundle.provenance() != artifact_cache::ArtifactProvenance::Remote {
                        tracing::debug!(
                            crate_name = %entry.crate_name(),
                            dependency = %dep.crate_name,
                            dep_instance = %dep_bundle.instance(),
                            dep_provenance = dep_bundle.provenance().as_column(),
                            "not serving remote cached entry: a dependency's cache entry is a local instance; evicting it"
                        );
                        stale.push(dep_bundle.cache_key());
                        unbound = true;
                    }
                }
            }
        }
    }

    if !served_binding_matches_externs(
        parsed,
        cached_bundle,
        externs,
        bundles_by_compile_key,
        deps_memo,
    )? {
        unbound = true;
    }

    Ok(ClosureBinding { stale, unbound })
}

/// Whether the served entry's binding matches the instances this build's
/// `--extern` files carry (stow#836) — the dep entries can be consistent
/// among themselves while the files cargo handed this invocation are
/// another instance. The dep a build extern resolved to is identified by
/// the dep entry's stable `c_metadata`: the crate name is not a join key —
/// a rename or a `[lib] name` rewrites it.
fn served_binding_matches_externs(
    parsed: &rustc_args::ParsedRustcArgs,
    cached_bundle: &ClosureBundle,
    externs: &[artifact_cache::MaterializedDependency],
    bundles_by_compile_key: &BTreeMap<String, ClosureBundle>,
    deps_memo: &mut ParsedDepsMemo<'_>,
) -> stow_types::error::Result<bool> {
    let mut matches = true;
    let served_deps = deps_memo.get(
        cached_bundle.compile_key(),
        cached_bundle.dependency_compile_keys_json(),
    )?;
    let mut served_dep_bundles = Vec::with_capacity(served_deps.len());
    for dep in served_deps.iter() {
        served_dep_bundles.push(
            bundles_by_compile_key
                .get(&dep.compile_key)
                .ok_or_else(|| missing_closure_dep(dep))?,
        );
    }
    let served_bound: BTreeMap<String, String> = match cached_bundle.provenance() {
        artifact_cache::ArtifactProvenance::Local => {
            serde_json::from_str::<Vec<DependencyInstanceIdentity>>(
                cached_bundle.dependency_instances_json(),
            )?
            .into_iter()
            .map(|identity| (identity.compile_key, identity.instance))
            .collect()
        }
        artifact_cache::ArtifactProvenance::Remote => BTreeMap::new(),
    };
    for extern_dep in externs {
        let Some(dep_bundle) = served_dep_bundles
            .iter()
            .find(|bundle| bundle.c_metadata() == extern_dep.c_metadata)
        else {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                dependency = %extern_dep.crate_name,
                c_metadata = %extern_dep.c_metadata,
                "not serving cached entry: an extern is not a direct dependency of the entry"
            );
            matches = false;
            continue;
        };
        match cached_bundle.provenance() {
            artifact_cache::ArtifactProvenance::Local => {
                let bound_instance = served_bound
                    .get(dep_bundle.compile_key())
                    .map(String::as_str);
                if bound_instance != Some(extern_dep.instance.as_str()) {
                    tracing::debug!(
                        crate_name = %parsed.crate_name,
                        dependency = %extern_dep.crate_name,
                        bound_instance = bound_instance.unwrap_or("<unbound>"),
                        extern_instance = %extern_dep.instance,
                        "not serving cached entry: it is bound to a different dependency instance than the extern carries"
                    );
                    matches = false;
                }
            }
            artifact_cache::ArtifactProvenance::Remote => {
                let entry_instance = dep_bundle.instance();
                if dep_bundle.provenance() != artifact_cache::ArtifactProvenance::Remote
                    || entry_instance != extern_dep.instance
                {
                    tracing::debug!(
                        crate_name = %parsed.crate_name,
                        dependency = %extern_dep.crate_name,
                        extern_instance = %extern_dep.instance,
                        entry_instance = %entry_instance,
                        dep_provenance = dep_bundle.provenance().as_column(),
                        "not serving remote cached entry: a direct dependency's instance is not the published one"
                    );
                    matches = false;
                }
            }
        }
    }

    Ok(matches)
}

async fn download_closure_dependency_bundle(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
    dependency: &DependencyCompileKeyIdentity,
    instance: &str,
    closure: ClosureMemo<'_>,
    lazy_slice: &mut LazySlice,
) -> stow_types::error::Result<Option<artifact_cache::CachedArtifactBundle>> {
    let owned_slice;
    let slice = if let Some(slice) = closure.slice {
        slice
    } else {
        owned_slice = closure
            .resolve_slice(config, target, rustc_version, lazy_slice)
            .await?;
        let Some(slice) = owned_slice.as_deref() else {
            return Ok(None);
        };
        slice
    };
    let Some(row) = slice.dependency_row(&dependency.compile_key, instance)? else {
        return Ok(None);
    };
    let bundle_ref = fetch::BundleRef::from_index_row(target, rustc_version, row);
    let bundle = fetch::download_bundle(config, &bundle_ref)
        .await
        .map_err(|error| {
            stow_types::stow_error!(
                "download closure dependency {} failed: {error}",
                dependency.compile_key
            )
        })?;
    fetch::validate_bundle_identity(
        &bundle,
        row.crate_name.as_str(),
        row.c_metadata.as_str(),
        target,
        rustc_version,
    )?;
    row.verify_config(&bundle.manifest.config)?;
    cache_verified_downloaded_bundle(config, &bundle_ref.fetch_request(), &bundle)
        .await
        .map(Some)
}

async fn cache_verified_downloaded_bundle(
    config: &StowConfig,
    request: &FetchRequest<'_>,
    bundle: &fetch::ArtifactBundle,
) -> stow_types::error::Result<artifact_cache::CachedArtifactBundle> {
    verify::verify_bundle_signature(config, bundle).await?;
    verify::store_downloaded_bundle_with_trust_marker(config, request, bundle).await
}

/// Every compile key in `bundle`'s dependency closure, each of whose
/// bundles `bundles_by_compile_key` must already hold.
fn collect_dependency_closure_compile_keys(
    bundle: &artifact_cache::CachedArtifactBundle,
    bundles_by_compile_key: &BTreeMap<String, artifact_cache::CachedArtifactBundle>,
    closure_compile_keys: &mut BTreeSet<String>,
    deps_memo: &mut ParsedDepsMemo<'_>,
) -> stow_types::error::Result<()> {
    let dependencies = deps_memo.get(&bundle.compile_key, &bundle.dependency_compile_keys_json)?;
    for dependency in dependencies.iter() {
        if !closure_compile_keys.insert(dependency.compile_key.clone()) {
            continue;
        }
        let dependency_bundle = bundles_by_compile_key
            .get(&dependency.compile_key)
            .ok_or_else(|| {
                stow_types::stow_error!(
                    "missing prefetched cached bundle for compile key {} ({})",
                    dependency.compile_key,
                    dependency.crate_name
                )
            })?;
        collect_dependency_closure_compile_keys(
            dependency_bundle,
            bundles_by_compile_key,
            closure_compile_keys,
            deps_memo,
        )?;
    }
    Ok(())
}

/// The name a downloaded bundle's `crate_name` must match: the package
/// name the invocation's registry source path carries. A bundle's
/// `crate_name` is the package, while `parsed.crate_name` is the lib
/// target `[lib] name` may rename (stow#578) — `None` for an invocation
/// with no registry identity, which has nothing a published bundle can
/// legitimately serve.
fn expected_bundle_crate_name(parsed: &rustc_args::ParsedRustcArgs) -> Option<String> {
    registry_unit_identity(parsed).map(|(name, _version)| name)
}

/// The `(package name, version)` an invocation's registry source path
/// carries — the package identity, where `parsed.crate_name` is the lib
/// target `[lib] name` may rename (stow#578). `None` for an invocation
/// with no registry identity, which no published artifact can serve.
///
/// The serve paths calling this return `bool` — no error channel — so a
/// probe error is logged and lands on the same miss as a mismatch.
fn registry_unit_identity(parsed: &rustc_args::ParsedRustcArgs) -> Option<(String, String)> {
    match shared_detect_registry_crate_version(parsed) {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                "registry identity probe failed; the invocation cannot match a published artifact"
            );
            None
        }
    }
}

fn validate_prefetched_graph_bundle(
    crate_name: &str,
    expected_version: &str,
    expected_features_json: &str,
    expected_dependency_c_metadata_json: &str,
    invocation_feature_scan: &BTreeSet<String>,
    build_script_features: &unit_node::BuildScriptFeatures,
    cached_bundle: &artifact_cache::CachedArtifactBundle,
) -> stow_types::error::Result<()> {
    // `crate_name` is the package name the invocation's registry path
    // carries — what a bundle's `crate_name` records — never the lib
    // target's name `[lib] name` may have changed (stow#578).
    if canonical_crate_name(&cached_bundle.crate_name) != canonical_crate_name(crate_name) {
        return Err(stow_types::stow_error!(
            "prefetched graph bundle crate name mismatch"
        ));
    }
    if cached_bundle.crate_version != expected_version {
        return Err(stow_types::stow_error!(
            "prefetched graph bundle crate version mismatch"
        ));
    }
    if cached_bundle.features_json != expected_features_json {
        return Err(stow_types::stow_error!(
            "prefetched graph bundle features mismatch"
        ));
    }
    let bundle_features: Vec<String> = serde_json::from_str(&cached_bundle.features_json)
        .wrap_err("parse prefetched graph bundle features_json")?;
    if !build_script_features.matches_node_features(&bundle_features, invocation_feature_scan) {
        return Err(stow_types::stow_error!(
            "prefetched graph bundle features {:?} do not match invocation feature scan {:?}",
            bundle_features,
            invocation_feature_scan,
        ));
    }
    if cached_bundle.dependency_c_metadata_json != expected_dependency_c_metadata_json {
        return Err(stow_types::stow_error!(
            "prefetched graph bundle dependency identities mismatch"
        ));
    }
    Ok(())
}

/// Whether a public GHCR bundle's captured build-script directives
/// (`link_args`, `link_libs`, `rustc_envs`) match this local invocation's
/// build-script output (`OUT_DIR/../output`), failing closed if the local
/// directives cannot be read (`stow#1878`).
async fn exact_public_native_matches(
    parsed: &rustc_args::ParsedRustcArgs,
    invocation_env: &daemon::wrapper::InvocationEnv,
    bundle_native: Option<&stow_types::artifact::NativeArtifacts>,
) -> bool {
    let out_dir = match parsed.build_script_out_dir.clone() {
        Some(dir) => Some(dir),
        None => match invocation_env.out_dir() {
            Ok(dir) => dir,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    crate_name = %parsed.crate_name,
                    "refusing public bundle serve: failed to decode invocation OUT_DIR"
                );
                return false;
            }
        },
    };
    if out_dir.is_none() && bundle_native.is_none() && parsed.native_link_search_dirs.is_empty() {
        return true;
    }
    let Ok(cwd) = invocation_env.cwd() else {
        return false;
    };
    let crate_name = parsed.crate_name.clone();
    let dirs = parsed.native_link_search_dirs.clone();
    let local_inputs = match smol::unblock(move || {
        stow_types::native_capture::compiler_inputs(
            &crate_name,
            out_dir.as_deref(),
            &dirs,
            cwd.as_deref(),
        )
    })
    .await
    {
        Ok(native) => stow_types::upload_plan::BuildScriptInputs::of(native.as_ref()),
        Err(error) => {
            tracing::debug!(%error,crate_name=%parsed.crate_name,"refusing unverified native inputs");
            return false;
        }
    };
    let bundle_inputs = stow_types::upload_plan::BuildScriptInputs::of(bundle_native);
    let Some((field, index)) = bundle_inputs.exact_mismatch(&local_inputs) else {
        return true;
    };
    tracing::debug!(
        crate_name = %parsed.crate_name,
        field,
        index,
        "refusing public bundle serve whose build-script inputs differ from local OUT_DIR"
    );
    false
}

async fn try_serve_downloaded_bundle(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    bundle: &fetch::ArtifactBundle,
    slice: &SliceIndex,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    let config = &env.env_base.config;
    // The bundle's `crate_name` is the package name — compare against the
    // registry path's name, not `parsed.crate_name`, which `[lib] name`
    // may have renamed (stow#578).
    let package_name = expected_bundle_crate_name(parsed)?;
    if let Err(error) = fetch::validate_bundle_identity(
        bundle,
        &package_name,
        request.c_metadata,
        request.target,
        request.rustc_version,
    ) {
        tracing::debug!(
            error = %error,
            crate_name = %parsed.crate_name,
            target = %request.target,
            rustc_version = %request.rustc_version,
            "downloaded stow bundle identity mismatch"
        );
        // A miss, not an outage: the artifact arrived intact, it just does
        // not describe this invocation. Counting identity divergence toward
        // the circuit breaker meant a handful of legitimately-unmatched units
        // (the proc-macro host graph, typically) tripped it five invocations
        // in, and every remaining crate in the build then bypassed the cache
        // for the full reset window. Only transport and materialization
        // failures say the cache path itself is unhealthy.
        return None;
    }
    if let Some(mismatch) = bundle_mismatch(
        parsed,
        &bundle.manifest.config.profile,
        &bundle.manifest.config.emit,
        &bundle.manifest.config.kind,
        &bundle.manifest.config.crate_types,
        &bundle.manifest.config.crate_version.to_string(),
    ) {
        record_profile_divergence(config, &mismatch).await;
        tracing::debug!(
            error = %mismatch,
            crate_name = %parsed.crate_name,
            target = %request.target,
            rustc_version = %request.rustc_version,
            "downloaded stow bundle semantic mismatch"
        );
        // A miss, not an outage: the artifact arrived intact, it just does
        // not describe this invocation. Counting identity divergence toward
        // the circuit breaker meant a handful of legitimately-unmatched units
        // (the proc-macro host graph, typically) tripped it five invocations
        // in, and every remaining crate in the build then bypassed the cache
        // for the full reset window. Only transport and materialization
        // failures say the cache path itself is unhealthy.
        return None;
    }
    if !exact_public_native_matches(
        parsed,
        invocation_env,
        bundle.manifest.config.native.as_ref(),
    )
    .await
    {
        return None;
    }
    try_serve_verified_downloaded_bundle(env, parsed, request, bundle, slice, invocation_env, tally)
        .await
}

#[allow(clippy::too_many_arguments)]
async fn try_serve_local_semantic_cached_bundle_in_tiers(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    semantic_request: &fetch::SemanticFetchRequest,
    expected_local_fingerprint: Option<&str>,
    tracked_files: Option<&[PathBuf]>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tiers: &[state_db::CacheTier],
    closure: ClosureMemo<'_>,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    let cached_bundle = load_semantic_bundle_with_tally(
        config,
        parsed,
        semantic_request,
        expected_local_fingerprint,
        invocation_env,
        tiers,
        tally,
    )
    .await?;
    if !config.cache.serves(cached_bundle.provenance, source) {
        return None;
    }
    if cached_bundle.provenance == artifact_cache::ArtifactProvenance::Remote
        && !remote_bundle_diagnostics_compatible(parsed, source, &cached_bundle.cache_key)
    {
        return None;
    }
    if let Some(mismatch) = bundle_mismatch(
        parsed,
        &cached_bundle.profile,
        &cached_bundle.emit,
        &cached_bundle.kind,
        &cached_bundle.crate_types,
        &cached_bundle.crate_version,
    ) {
        record_profile_divergence(config, &mismatch).await;
        tracing::debug!(
            error = %mismatch,
            crate_name = %parsed.crate_name,
            semantic_crate_name = %semantic_request.crate_name,
            semantic_version = %semantic_request.version,
            target = %semantic_request.target,
            rustc_version = %semantic_request.rustc_version,
            cached_c_metadata = %cached_bundle.c_metadata,
            "local semantic stow artifact cache entry semantic mismatch"
        );
        return None;
    }
    if let Err(error) = verify::verify_cached_bundle_signature(config, &cached_bundle).await {
        tracing::warn!(
            error = %error,
            crate_name = %parsed.crate_name,
            semantic_crate_name = %semantic_request.crate_name,
            semantic_version = %semantic_request.version,
            target = %semantic_request.target,
            rustc_version = %semantic_request.rustc_version,
            cached_c_metadata = %cached_bundle.c_metadata,
            "local semantic stow artifact cache entry failed verification"
        );
        tally.fail(ServeSource::LocalSemanticEntry, ServeStage::Verify, &error);
        return None;
    }
    let cached_c_metadata = cached_bundle.c_metadata.clone();
    let request = FetchRequest {
        target: &semantic_request.target,
        rustc_version: &semantic_request.rustc_version,
        c_metadata: &cached_c_metadata,
    };
    let cached_bundle = match prune_materialized_aliases_for_cached_closure_with_memo(
        config,
        parsed,
        &request,
        cached_bundle,
        closure,
    )
    .await
    {
        Ok(Some(bundle)) => bundle,
        // The binding no longer holds — a miss, not a path failure.
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                semantic_crate_name = %semantic_request.crate_name,
                semantic_version = %semantic_request.version,
                target = %semantic_request.target,
                rustc_version = %semantic_request.rustc_version,
                cached_c_metadata = %request.c_metadata,
                "failed to materialize dependency closure aliases for local semantic stow artifact cache entry"
            );
            tally.fail(
                ServeSource::LocalSemanticEntry,
                ServeStage::ClosureAliases,
                &error,
            );
            return None;
        }
    };

    materialize_semantic_cached_bundle(
        config,
        parsed,
        semantic_request,
        tracked_files,
        cached_bundle,
        tally,
    )
    .await
}

async fn load_semantic_bundle_with_tally(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    semantic_request: &fetch::SemanticFetchRequest,
    expected_local_fingerprint: Option<&str>,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tiers: &[state_db::CacheTier],
    tally: &mut LookupTally,
) -> Option<artifact_cache::CachedArtifactBundle> {
    match artifact_cache::load_semantic_cached_bundle_in_tiers(
        config,
        semantic_request,
        tiers,
        Some(invocation_env),
        expected_local_fingerprint,
    )
    .await
    {
        Ok(bundle) => bundle,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                semantic_crate_name = %semantic_request.crate_name,
                semantic_version = %semantic_request.version,
                target = %semantic_request.target,
                rustc_version = %semantic_request.rustc_version,
                "failed to read local semantic stow artifact cache entry"
            );
            tally.fail(ServeSource::LocalSemanticEntry, ServeStage::Read, &error);
            None
        }
    }
}

fn record_semantic_serve_failure(
    parsed: &rustc_args::ParsedRustcArgs,
    semantic_request: &fetch::SemanticFetchRequest,
    cached_bundle: &artifact_cache::CachedArtifactBundle,
    tally: &mut LookupTally,
    stage: ServeStage,
    error: &stow_types::error::Error,
    message: &str,
) {
    tracing::warn!(
        error = %error,
        crate_name = %parsed.crate_name,
        semantic_crate_name = %semantic_request.crate_name,
        semantic_version = %semantic_request.version,
        target = %semantic_request.target,
        rustc_version = %semantic_request.rustc_version,
        cached_c_metadata = %cached_bundle.c_metadata,
        "{message}"
    );
    tally.fail(ServeSource::LocalSemanticEntry, stage, error);
}

/// Write a verified semantic cache entry's artifacts into the target dir and
/// finish the bookkeeping that makes it a served hit. Unlike the exact-local
/// path the entry is not evicted on failure: the semantic lookup is
/// best-effort, so a broken entry just misses again next time.
async fn materialize_semantic_cached_bundle(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    semantic_request: &fetch::SemanticFetchRequest,
    tracked_files: Option<&[PathBuf]>,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    tally.acquire_outputs().await?;
    let written = match inject::write_artifacts_with_tracked_files_gated(
        parsed,
        &cached_bundle,
        &semantic_request.target,
        tracked_files,
        &config.exec_write_gate,
    )
    .await
    {
        Ok(written) => written,
        Err(error) => {
            record_semantic_serve_failure(
                parsed,
                semantic_request,
                &cached_bundle,
                tally,
                ServeStage::Materialize,
                &error,
                "failed to materialize local semantic stow artifact cache entry",
            );
            return None;
        }
    };
    if let Err(error) = record_materialized_bundle_outputs(config, &cached_bundle, written).await {
        record_semantic_serve_failure(
            parsed,
            semantic_request,
            &cached_bundle,
            tally,
            ServeStage::RecordOutputs,
            &error,
            "failed to record materialized local semantic stow artifact outputs",
        );
        return None;
    }
    let served_output = match build_served_output(
        parsed,
        &semantic_request.target,
        &cached_bundle.diagnostics,
    ) {
        Ok(output) => output,
        Err(error) => {
            record_semantic_serve_failure(
                parsed,
                semantic_request,
                &cached_bundle,
                tally,
                ServeStage::Notifications,
                &error,
                "failed to compute rustc artifact notifications for local semantic stow artifact cache entry",
            );
            return None;
        }
    };
    artifact_cache::retire_superseded_local_crates_io_entry(
        config,
        &cached_bundle,
        &semantic_request.target,
    )
    .await;
    log_nonfatal_result(
        "failed to record local usage statistics",
        stats::record_served_bundle(
            config,
            cached_bundle.compile_millis,
            cached_bundle.size_bytes,
            stats::HitSource::Local,
        )
        .await,
    );
    tracing::info!(
        crate_name = %parsed.crate_name,
        semantic_crate_name = %semantic_request.crate_name,
        semantic_version = %semantic_request.version,
        target = %semantic_request.target,
        rustc_version = %semantic_request.rustc_version,
        cached_c_metadata = %cached_bundle.c_metadata,
        provenance = %cached_bundle.provenance.as_column(),
        "served rustc invocation from local semantic stow artifact cache"
    );
    Some(served_output)
}

#[allow(clippy::too_many_arguments)]
async fn try_serve_semantic_downloaded_bundle(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    semantic_request: &fetch::SemanticFetchRequest,
    allow_superset: bool,
    bundle: &fetch::ArtifactBundle,
    slice: &SliceIndex,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    if let Err(error) =
        fetch::validate_semantic_bundle_identity(bundle, semantic_request, allow_superset)
    {
        tracing::debug!(
            error = %error,
            crate_name = %parsed.crate_name,
            semantic_crate_name = %semantic_request.crate_name,
            semantic_version = %semantic_request.version,
            target = %semantic_request.target,
            rustc_version = %semantic_request.rustc_version,
            "downloaded stow semantic bundle identity mismatch"
        );
        // A miss, not an outage: the artifact arrived intact, it just does
        // not describe this invocation. Counting identity divergence toward
        // the circuit breaker meant a handful of legitimately-unmatched units
        // (the proc-macro host graph, typically) tripped it five invocations
        // in, and every remaining crate in the build then bypassed the cache
        // for the full reset window. Only transport failures say the cache
        // path itself is unhealthy (stow#1044).
        return None;
    }

    let request = FetchRequest {
        target: bundle.manifest.config.target.as_str(),
        rustc_version: bundle.manifest.config.rustc_version.as_str(),
        c_metadata: bundle.manifest.config.c_metadata.as_str(),
    };
    try_serve_verified_downloaded_bundle(
        env,
        parsed,
        &request,
        bundle,
        slice,
        invocation_env,
        tally,
    )
    .await
}

async fn try_serve_verified_downloaded_bundle(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    bundle: &fetch::ArtifactBundle,
    slice: &SliceIndex,
    invocation_env: &daemon::wrapper::InvocationEnv,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    let config = &env.env_base.config;
    let cached_bundle = match cache_verified_downloaded_bundle(config, request, bundle).await {
        Ok(cached_bundle) => cached_bundle,
        Err(error) => {
            // A local store or verification failure — the transport worked,
            // so the circuit counts nothing for it (stow#1044).
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                target = %request.target,
                rustc_version = %request.rustc_version,
                "failed to cache verified stow bundle"
            );
            tally.fail(ServeSource::DownloadedBundle, ServeStage::Store, &error);
            return None;
        }
    };

    if !invocation_env.matches_env_deps(&cached_bundle.env_deps) {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            cache_key = %cached_bundle.cache_key,
            "skipping downloaded stow bundle whose recorded env-deps do not match this invocation"
        );
        return None;
    }
    if !exact_public_native_matches(parsed, invocation_env, cached_bundle.native.as_deref()).await {
        return None;
    }
    if !remote_bundle_diagnostics_compatible(parsed, &env.source, &cached_bundle.cache_key) {
        return None;
    }

    let cached_bundle = match prune_materialized_aliases_for_cached_closure_with_memo(
        config,
        parsed,
        request,
        cached_bundle,
        ClosureMemo::with_slice(env, slice),
    )
    .await
    {
        Ok(Some(bundle)) => bundle,
        // The binding no longer holds — a miss, not a path failure: the
        // freshly stored remote entry stays cached and the circuit
        // records nothing (stow#836).
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                target = %request.target,
                rustc_version = %request.rustc_version,
                "failed to materialize dependency closure aliases for downloaded stow bundle"
            );
            // A local materialization failure — the transport worked,
            // so the circuit counts nothing for it (stow#1044).
            tally.fail(
                ServeSource::DownloadedBundle,
                ServeStage::ClosureAliases,
                &error,
            );
            return None;
        }
    };

    materialize_downloaded_bundle(env, parsed, request, cached_bundle, tally).await
}

/// Write a verified downloaded bundle's artifacts into the target dir.
/// `false` means the freshly cached entry could not be materialized — it is
/// evicted; a local failure like this never opens the circuit (stow#1044).
async fn materialize_downloaded_bundle(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    let config = &env.env_base.config;
    tally.acquire_outputs().await?;
    match inject::write_artifacts_with_tracked_files_gated(
        parsed,
        &cached_bundle,
        request.target,
        None,
        &config.exec_write_gate,
    )
    .await
    {
        Ok(written) => {
            finish_downloaded_serve(env, parsed, request, cached_bundle, written, tally).await
        }
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                target = %request.target,
                rustc_version = %request.rustc_version,
                "failed to materialize verified stow bundle, evicting local cache entry"
            );
            tally.fail(
                ServeSource::DownloadedBundle,
                ServeStage::Materialize,
                &error,
            );
            evict_cached_bundle(
                config,
                parsed,
                cached_bundle,
                "failed to evict verified-but-unusable stow cache entry",
            )
            .await;
            // A local materialization failure — the transport worked, so
            // the circuit counts nothing for it (stow#1044).
            None
        }
    }
}

/// The bookkeeping that turns a materialized downloaded bundle into a served
/// hit: record outputs, compute the artifact notifications the unit owes
/// cargo — the process cargo spawned prints them at its `exit(0)`
/// (stow#633) — then count the circuit success. The chain's end counts the
/// hit itself (stow#696).
async fn finish_downloaded_serve(
    env: &WrapperEnvironment<'_>,
    parsed: &rustc_args::ParsedRustcArgs,
    request: &FetchRequest<'_>,
    cached_bundle: artifact_cache::CachedArtifactBundle,
    written: inject::Materialized,
    tally: &mut LookupTally,
) -> Option<ServedOutput> {
    let config = &env.env_base.config;
    if let Err(error) = record_materialized_bundle_outputs(config, &cached_bundle, written).await {
        tracing::warn!(
            error = %error,
            crate_name = %parsed.crate_name,
            target = %request.target,
            rustc_version = %request.rustc_version,
            "failed to record materialized downloaded stow artifact outputs"
        );
        tally.fail(
            ServeSource::DownloadedBundle,
            ServeStage::RecordOutputs,
            &error,
        );
        evict_cached_bundle(
            config,
            parsed,
            cached_bundle,
            "failed to evict downloaded stow bundle missing materialized output metadata",
        )
        .await;
        // A local bookkeeping failure — the transport worked, so the
        // circuit counts nothing for it (stow#1044).
        return None;
    }
    let served_output =
        match build_served_output(parsed, request.target, &cached_bundle.diagnostics) {
            Ok(output) => output,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    crate_name = %parsed.crate_name,
                    target = %request.target,
                    rustc_version = %request.rustc_version,
                    "failed to compute rustc artifact notifications for downloaded stow bundle"
                );
                tally.fail(
                    ServeSource::DownloadedBundle,
                    ServeStage::Notifications,
                    &error,
                );
                evict_cached_bundle(
                    config,
                    parsed,
                    cached_bundle,
                    "failed to evict downloaded stow bundle missing rustc artifact notifications",
                )
                .await;
                // A local bookkeeping failure — the transport worked, so the
                // circuit counts nothing for it (stow#1044).
                return None;
            }
        };
    artifact_cache::retire_superseded_local_crates_io_entry(config, &cached_bundle, request.target)
        .await;
    env.env_cache.record_circuit_success(config).await;
    log_nonfatal_result(
        "failed to record local usage statistics",
        stats::record_served_bundle(
            config,
            cached_bundle.compile_millis,
            cached_bundle.size_bytes,
            stats::HitSource::Downloaded,
        )
        .await,
    );
    tracing::info!(
        crate_name = %parsed.crate_name,
        target = %request.target,
        rustc_version = %request.rustc_version,
        provenance = %cached_bundle.provenance.as_column(),
        "served rustc invocation from downloaded stow artifact cache"
    );
    Some(served_output)
}

async fn build_semantic_fetch_request(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    target: &str,
    rustc_version: &str,
    unit_nodes: Option<&unit_node::UnitNodeTable>,
) -> stow_types::error::Result<Option<fetch::SemanticFetchRequest>> {
    // A build script is an output of its crate's node, never a node: the
    // semantic fallback substitutes whole nodes and has no feature set to
    // match a build script on.
    if parsed.is_build_script() {
        return Ok(None);
    }
    let Some((crate_name, version)) = shared_detect_registry_crate_version(parsed)? else {
        return Ok(None);
    };
    // The request's feature set is the unit's cargo feature set — the
    // build's own unit graph's node — never the argv `--cfg feature="…"`
    // scan, which a build script's `cargo:rustc-cfg=feature="…"` lines
    // inflate. No table (the analysis has not landed, or a plain cargo's
    // session with no graph) means no semantic request; a table that
    // does not hold the unit warns and compiles (stow#615).
    let Some(table) = unit_nodes else {
        return Ok(None);
    };
    let out_dir = parsed.build_script_out_dir.clone();
    let dirs = parsed.native_link_search_dirs.clone();
    let name = parsed.crate_name.clone();
    let native = if out_dir.is_some() || !dirs.is_empty() {
        match smol::unblock(move || {
            stow_types::native_capture::compiler_inputs(&name, out_dir.as_deref(), &dirs, None)
        })
        .await
        {
            Ok(native) => native,
            Err(error) => {
                tracing::debug!(%error,crate_name=%parsed.crate_name,"unverified semantic build inputs");
                return Ok(None);
            }
        }
    } else {
        None
    };
    let build_script = stow_types::upload_plan::BuildScriptInputs::of(native.as_ref());
    let build_script_features = if native.is_some() {
        unit_node::BuildScriptFeatures::Emitted(build_script.feature_cfgs.clone())
    } else {
        unit_node::BuildScriptFeatures::None
    };
    let Some(features_json) = resolved_unit_features_json(
        table,
        &crate_name,
        &version,
        parsed,
        &build_script_features,
        target,
        rustc_version,
    ) else {
        return Ok(None);
    };
    let dependency_c_metadata_json =
        match resolve_dependency_c_metadata_json(config, parsed).await? {
            DependencyCMetadataResolution::Resolved(resolved) => resolved.c_metadata_json,
            DependencyCMetadataResolution::Unrecorded(..) => return Ok(None),
        };
    let emit = parsed.emit.iter().cloned().collect::<Vec<_>>();
    let profile = semantic_request_profile(parsed)?;
    let kind = parsed_artifact_kind(parsed)?;
    let crate_types = parsed_crate_types(parsed)?;
    let consumer = stow_types::upload_plan::ConsumerInputs::of(parsed, &build_script, target);
    tracing::debug!(
        crate_name = %crate_name,
        version = %version,
        features_json = %features_json,
        dependency_c_metadata_json = %dependency_c_metadata_json,
        target = %target,
        rustc_version = %rustc_version,
        profile = ?profile,
        emit = ?emit,
        kind = %kind.as_str(),
        crate_types = ?crate_types,
        "constructed semantic fetch request"
    );
    let non_additive_features = match parsed
        .input_path
        .as_deref()
        .and_then(stow_types::non_additive::enclosing_package_dir)
    {
        Some(dir) => cached_non_additive_features(config, dir).await,
        None => stow_types::non_additive::FeatureEvidence::default(),
    };
    Ok(Some(fetch::SemanticFetchRequest {
        crate_name,
        version,
        features_json,
        dependency_c_metadata_json,
        target: target.to_owned(),
        rustc_version: rustc_version.to_owned(),
        profile,
        emit,
        kind,
        crate_types,
        consumer,
        build_script,
        non_additive_features,
        allowed_supersets: BTreeSet::new(),
    }))
}

async fn cached_non_additive_features(
    config: &StowConfig,
    dir: PathBuf,
) -> stow_types::non_additive::FeatureEvidence {
    // Publish one scan per source directory. Parallel host and target
    // requests must see the same evidence, even on an incomplete scan.
    let cached = config
        .non_additive_cache
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&dir)
        .cloned();
    let cell = cached.unwrap_or_else(|| {
        config
            .non_additive_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(dir.clone())
            .or_default()
            .clone()
    });
    cell.get_or_init(|| {
        smol::unblock(move || stow_types::non_additive::non_additive_features_in_package_dir(&dir))
    })
    .await
    .clone()
}

struct ExactInputs {
    identity: Option<(stow_types::public_cache::StableUnitIdentity, Reach)>,
    requires_expansion: bool,
}

async fn build_stable_exact_identity(
    config: &StowConfig,
    macro_free: &MacroFreeOutputs,
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    source_local_only: bool,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<ExactInputs> {
    let dependencies = match resolve_dependency_c_metadata_json(config, parsed).await? {
        DependencyCMetadataResolution::Resolved(resolved) => resolved,
        DependencyCMetadataResolution::Unrecorded(..) => {
            trace_identity_inputs(
                config,
                parsed,
                target,
                rustc_version,
                None,
                None,
                "dependency-identities-unresolved",
            )
            .await;
            return Ok(ExactInputs {
                identity: None,
                requires_expansion: true,
            });
        }
    };
    // The source's own reach — a git unit or extra codegen is local-only
    // — folded with the reaches the externs' `materialized_outputs` rows
    // recorded: a unit over a local-only dependency is local-only itself
    // (stow#1006).
    let reach = if source_local_only {
        Reach::LocalOnly
    } else {
        Reach::Public
    }
    .fold(dependencies.reach);
    // The compile key is the command line's: the feature cfgs are the
    // argv scan exactly as the builder's capture serializes them
    // (`ci/src/capture.rs` feeds `stable_unit_identity_for_package`
    // the same bytes) — a build script's `cargo:rustc-cfg=feature="…"`
    // output is part of the invocation's identity, and the graph's
    // resolved set never enters the key (stow#615).
    let features_json = command_line_features_json(parsed)?;
    let identity = stable_unit_identity(
        parsed,
        source,
        reach,
        target,
        rustc_version,
        &features_json,
        &dependencies.c_metadata_json,
    )?;
    trace_identity_inputs(
        config,
        parsed,
        target,
        rustc_version,
        Some(IdentityTraceInputs {
            crate_name: &identity.crate_name,
            version: &identity.version,
            features_json: &features_json,
            dependency_c_metadata_json: &dependencies.c_metadata_json,
        }),
        Some(&identity),
        "computed",
    )
    .await;
    Ok(ExactInputs {
        identity: Some((identity, reach)),
        requires_expansion: macro_free.requires_expansion(&dependencies.externs),
    })
}

/// Identity inputs captured by [`trace_identity_inputs`].
#[derive(serde::Serialize)]
struct IdentityTraceInputs<'a> {
    crate_name: &'a str,
    version: &'a str,
    features_json: &'a str,
    dependency_c_metadata_json: &'a str,
}

#[derive(serde::Serialize)]
struct IdentityTraceRecord<'a> {
    outcome: &'a str,
    parsed_crate_name: &'a str,
    cargo_c_metadata: Option<&'a str>,
    target: &'a str,
    rustc_version: &'a str,
    emit: Vec<&'a str>,
    crate_types: &'a [String],
    profile: Option<stow_types::platform::Profile>,
    inputs: Option<IdentityTraceInputs<'a>>,
    computed_compile_key: Option<&'a str>,
    computed_c_metadata: Option<&'a str>,
}

/// Debugging probe: when `STOW_IDENTITY_TRACE` names a directory, write one
/// JSON file per rustc invocation capturing every input that feeds the
/// stable compile key, so client-side keys can be diffed against D1 rows
/// field by field. Inert when the env var is unset.
async fn trace_identity_inputs(
    config: &StowConfig,
    parsed: &rustc_args::ParsedRustcArgs,
    target: &str,
    rustc_version: &str,
    inputs: Option<IdentityTraceInputs<'_>>,
    identity: Option<&stow_types::public_cache::StableUnitIdentity>,
    outcome: &str,
) {
    let Some(trace_dir) = config.switches.identity_trace.clone() else {
        return;
    };
    let record = IdentityTraceRecord {
        outcome,
        parsed_crate_name: &parsed.crate_name,
        cargo_c_metadata: parsed.c_metadata.as_deref(),
        target,
        rustc_version,
        emit: parsed.emit.iter().map(String::as_str).collect(),
        crate_types: &parsed.crate_types,
        profile: normalized_cache_profile(parsed).ok(),
        inputs,
        computed_compile_key: identity.map(|identity| identity.compile_key.as_str()),
        computed_c_metadata: identity.map(|identity| identity.c_metadata.as_str()),
    };
    let file_name = format!(
        "{}-{}-{}.json",
        parsed.crate_name,
        parsed.c_metadata.as_deref().unwrap_or("none"),
        std::process::id()
    );
    let Ok(payload) = serde_json::to_vec(&record) else {
        return;
    };
    let _ = async_fs::create_dir_all(&trace_dir).await;
    let _ = async_fs::write(trace_dir.join(file_name), payload).await;
}

/// What [`resolve_local_build_artifact`] concluded about a finished
/// compile — the store inputs, or why there are none worth warning about
/// (stow#618).
enum LocalBuildResolution {
    /// The unit's stable identity and the inputs `store_local_build_outputs`
    /// persists.
    Resolved(Box<artifact_cache::LocalBuildArtifact>),
    /// The invocation is not a unit the cache can hold — no restorable
    /// artifact shape, not a registry crate, or no stable identity —
    /// nothing was owed (stow#619).
    NotAnArtifactUnit,
    /// An `--extern` dependency's `materialized_outputs` row is absent
    /// after every in-flight unit completed: a dependency whose
    /// bookkeeping genuinely never landed — a path or git dependency, or
    /// a store that was skipped.
    UnrecordedExtern {
        /// The first extern path with no row, for the debug log.
        extern_path: String,
    },
}

#[allow(clippy::too_many_arguments)]
async fn detect_and_classify_local_build(
    parsed: &rustc_args::ParsedRustcArgs,
    driver: &toolchain::InvocationDriver,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    raw_target: &str,
    pre_discovered: Option<&dep_info::DiscoveredInputs>,
) -> stow_types::error::Result<Option<(UnitSource, bool, Option<dep_info::DiscoveredInputs>)>> {
    // Passthrough links use Cargo's own install name and debug paths.
    // Only the public builder links a verified, relocatable pair. Never
    // publish a bare local image under a key that also needs debug files.
    if parsed.proc_macro_debug(raw_target).is_some() {
        return Ok(None);
    }
    let manifest_dir = invocation_env
        .manifest_dir()
        .map_err(stow_types::error::Error::msg)?;
    let cwd = invocation_env
        .cwd()
        .map_err(stow_types::error::Error::msg)?;
    // A probe can expand macros against a different set of files than
    // the actual compile. Store the inputs rustc emitted for this artifact.
    let reusable = pre_discovered.filter(|_| parsed.extern_crates.is_empty());
    let (source, discovered) = detect_unit_source_post_compile(
        parsed,
        manifest_dir.as_deref(),
        cwd.as_deref(),
        env_cache,
        ctx,
        invocation_env,
        true,
        reusable,
    )
    .await?;
    let is_clippy = matches!(driver, toolchain::InvocationDriver::ClippyDriver(_));
    let class = classify_for_build(ctx, parsed, source, invocation_env, raw_target);
    let local_only = class.source_local_only() || is_clippy;
    let UnitClass::Keyed { source, .. } = class else {
        if let UnitClass::Uncached(reason) = &class {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                reason = ?reason,
                "not storing locally built unit"
            );
        }
        return Ok(None);
    };
    Ok(Some((
        source,
        local_only,
        discovered.or_else(|| reusable.cloned()),
    )))
}

fn bind_expansion(
    pre: Option<&dep_info::DiscoveredInputs>,
    post: Option<&mut dep_info::DiscoveredInputs>,
    actual: Option<[u8; 32]>,
) -> bool {
    let (Some(pre), Some(post)) = (pre, post) else {
        return false;
    };
    let dep_info::InputEvidence::Expanded(digest) = pre.evidence else {
        return false;
    };
    if Some(digest) != actual
        || pre.source_digest != post.source_digest
        || pre.out_dir_digest != post.out_dir_digest
        || pre.env_deps != post.env_deps
    {
        return false;
    }
    post.evidence = dep_info::InputEvidence::Expanded(digest);
    true
}

/// Resolve the stable identity a finished local build would carry as a cache
/// entry, plus the identity inputs `store_local_build_outputs` persists with
/// it.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn resolve_local_build_artifact(
    base: &WrapperEnvBase,
    parsed: &rustc_args::ParsedRustcArgs,
    driver: &toolchain::InvocationDriver,
    in_flight: &crate::daemon::session::handler::InFlightUnits,
    unit_nodes: Option<&unit_node::UnitNodeTable>,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    pre_discovered: Option<&dep_info::DiscoveredInputs>,
) -> stow_types::error::Result<LocalBuildResolution> {
    // Whether the cache can hold this unit at all — the same predicate
    // `artifact_cache::materialized_output_paths` gates on — comes first:
    // project binaries are never cache units, while build-script binaries
    // are outputs of their owning crate. Excluded units never wait on
    // dependency bookkeeping or enter artifact identity resolution.
    if !parsed.is_restorable_artifact()
        || matches!(
            driver,
            toolchain::InvocationDriver::CustomWorkspaceWrapper(_)
        )
    {
        return Ok(LocalBuildResolution::NotAnArtifactUnit);
    }
    // The identity resolution reads each `--extern` dependency's
    // `materialized_outputs` row, which that dependency's own
    // post-compile writes on another connection. A dependency
    // still in flight — rustc running or bookkeeping unfinished
    // — has not written its rows yet, so wait for it rather than
    // misread a pending write as a missing one (stow#618). The
    // waits follow dependency edges, and those form a DAG: a
    // unit can only block on units it was compiled against, which
    // can never transitively be waiting on it, so no cycle can
    // form.
    in_flight.wait_for_externs(parsed).await;
    let config = &base.config;
    // The unit's own platform — the compiling rustc's real host triple
    // when cargo passed no `--target`, never the
    // `STOW_PUBLIC_CACHE_TARGET` consumer shortcut (stow#317).
    let raw_target = parsed
        .target
        .clone()
        .unwrap_or_else(|| base.host_target().to_owned());
    let resolved_target = match resolve_cache_target(
        parsed,
        &base.toolchain,
        env_cache.toolchain_file_hashes(),
        invocation_env,
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %parsed.crate_name,
                "failed to resolve cache target specification after compile; not storing locally built unit"
            );
            return Ok(LocalBuildResolution::NotAnArtifactUnit);
        }
    };
    let target = resolved_target.cache_target;
    let is_custom_target = resolved_target.custom_spec_digest.is_some();
    let rustc_version = base.rustc_version().to_owned();
    let dependencies = match resolve_dependency_c_metadata_json(config, parsed).await? {
        DependencyCMetadataResolution::Resolved(dependencies) => dependencies,
        DependencyCMetadataResolution::Unrecorded(extern_path) => {
            return Ok(LocalBuildResolution::UnrecordedExtern { extern_path });
        }
    };
    let parsed_with_out_dir = parsed_with_invocation_out_dir(parsed, invocation_env)?;
    let effective_parsed = parsed_with_out_dir.as_ref().unwrap_or(parsed);
    let Some((source, local_only, discovered)) = detect_and_classify_local_build(
        effective_parsed,
        driver,
        env_cache,
        ctx,
        invocation_env,
        &raw_target,
        pre_discovered,
    )
    .await?
    else {
        return Ok(LocalBuildResolution::NotAnArtifactUnit);
    };
    // Cargo can pipeline this unit before an extern has finished recording.
    // Always check a requested witness, even if the completed closure now
    // proves that no procedural macro could have run.
    let requires_expansion = env_cache
        .macro_free
        .requires_expansion(&dependencies.externs);
    let check_expansion = requires_expansion
        || pre_discovered
            .is_some_and(|d| matches!(d.evidence, dep_info::InputEvidence::Expanded(_)));
    let mut discovered = match ensure_post_compile_discovered_inputs(
        effective_parsed,
        &source,
        discovered,
        check_expansion,
        base.toolchain.vv(),
        env_cache.toolchain_file_hashes(),
        invocation_env,
    )
    .await
    {
        Ok(discovered) => discovered,
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %effective_parsed.crate_name,
                "failed to discover compiler dep-info inputs after compile; not storing locally built unit"
            );
            return Ok(LocalBuildResolution::NotAnArtifactUnit);
        }
    };
    let witness = if check_expansion {
        if !matches!(
            pre_discovered.map(|pre| &pre.evidence),
            Some(dep_info::InputEvidence::Expanded(_))
        ) {
            return Ok(LocalBuildResolution::NotAnArtifactUnit);
        }
        dep_info::expansion_output(effective_parsed, base.host_target())
    } else {
        None
    };
    let is_clippy = matches!(driver, toolchain::InvocationDriver::ClippyDriver(_));
    let is_apple_dylib = raw_target.contains("-apple-")
        && (effective_parsed.produces_dylib() || effective_parsed.produces_cdylib());
    let reach = if local_only {
        Reach::LocalOnly
    } else {
        Reach::Public
    }
    .fold(dependencies.reach);
    // The compile key is the command line's scan, always — a build
    // script's `cargo:rustc-cfg=feature="…"` output is part of the
    // invocation's identity (stow#615).
    let scan_features_json = command_line_features_json(effective_parsed)?;
    let identity = stable_unit_identity(
        effective_parsed,
        &source,
        reach,
        &target,
        &rustc_version,
        &scan_features_json,
        &dependencies.c_metadata_json,
    )?;
    if unit_nodes.is_none()
        && env_cache
            .local_by_key(base, &target, effective_parsed, &identity)
            .await
    {
        return Ok(LocalBuildResolution::NotAnArtifactUnit);
    }
    let crate_name = identity.crate_name.clone();
    let version = identity.version.clone();
    // The stored row's label is the unit's cargo feature set when the
    // build's unit graph names the unit, the scan otherwise — a unit
    // that finished before the analysis landed, or a plain cargo's
    // session with no graph, has no other answer. Both are sound labels for a
    // local row: two units of one crate whose scans agree compiled with
    // the same feature cfgs, so a scan-labelled row still serves exact
    // lookups. The scan only costs semantic matches for a crate whose
    // build script adds feature cfgs when its unit finished before the
    // analysis landed.
    // A build script is compiled from the same source whatever features
    // its crate is built with, so it carries no feature set of its own:
    // the crate's unit in the table is the library's, not the script's.
    // Local path/workspace units carry an empty registry version and live
    // outside the registry unit node table, so skip the table lookup rather
    // than logging a spurious semver parse warning for every workspace crate.
    let features_json =
        match unit_nodes.filter(|_| !effective_parsed.is_build_script() && !version.is_empty()) {
            Some(table) => {
                let build_script_features =
                    load_build_script_features(effective_parsed, Some(invocation_env)).await;
                resolved_local_unit_features_json(
                    table,
                    &crate_name,
                    &version,
                    effective_parsed,
                    &build_script_features,
                    &target,
                    &rustc_version,
                )
                .unwrap_or(scan_features_json)
            }
            None => scan_features_json,
        };
    let (outputs, min_glibc, bucket_eligible, observed) =
        finalize_local_build_outputs(base, effective_parsed, &identity, is_clippy, witness).await?;
    if check_expansion && !bind_expansion(pre_discovered, discovered.as_mut(), observed) {
        tracing::debug!(crate_name = %effective_parsed.crate_name, "macro expansion did not repeat, skipping local cache");
        return Ok(LocalBuildResolution::NotAnArtifactUnit);
    }
    if check_expansion && !requires_expansion {
        // Match a later lookup of these now known macro-free instances.
        if matches!(source, UnitSource::Path { .. })
            || tracks_local_dep_info(effective_parsed, &source)
        {
            if let Some(inputs) = &mut discovered {
                inputs.evidence = dep_info::InputEvidence::DepInfoOnly;
            }
        } else {
            discovered = None;
        }
    }
    let Some(local_fingerprint) = compute_local_fingerprint_or_warn(
        driver,
        &base.toolchain,
        env_cache.toolchain_file_hashes(),
        effective_parsed,
        invocation_env,
        discovered.as_ref(),
        "failed to compute local rustc fingerprint after compile; not storing locally built unit",
    )
    .await
    else {
        return Ok(LocalBuildResolution::NotAnArtifactUnit);
    };
    Ok(LocalBuildResolution::Resolved(Box::new(
        artifact_cache::LocalBuildArtifact {
            compile_millis: 0,
            target,
            rustc_version,
            rustc_vv: base.toolchain.vv().to_owned(),
            min_glibc,
            identity,
            reach,
            features_json,
            dependencies,
            outputs,
            env_deps: Vec::new(),
            local_fingerprint,
            diagnostics: RustcDiagnostics::default(),
            bucket_eligible: bucket_eligible && !is_apple_dylib && !is_custom_target,
            replace_existing: false,
            resolved_entry_key: None,
            dep_info_snapshot: discovered.and_then(dep_info::DiscoveredInputs::into_snapshot),
        },
    )))
}

async fn finalize_local_build_outputs(
    base: &WrapperEnvBase,
    parsed: &rustc_args::ParsedRustcArgs,
    identity: &stow_types::public_cache::StableUnitIdentity,
    is_clippy: bool,
    witness: Option<daemon::wrapper::ExpansionOutput>,
) -> stow_types::error::Result<(
    Vec<artifact_cache::LocalBuildOutput>,
    Option<stow_types::glibc::GlibcVersion>,
    bool,
    Option<[u8; 32]>,
)> {
    let stable_parsed =
        inject::parsed_with_stable_identity(parsed, &identity.c_metadata, &identity.extra_filename);
    let specs =
        artifact_cache::local_build_output_specs(parsed, &stable_parsed, base.host_target())?;
    let (outputs, observed) = artifact_cache::hash_local_build_outputs(specs, witness).await?;
    let min_glibc = artifact_cache::min_glibc_of_outputs(&outputs);
    let bucket_eligible = !is_clippy
        && parsed.has_complete_bucket_remaps(base.toolchain.rustup_home().is_some())
        && !parsed.has_unresolved_native_target_cpu();
    Ok((outputs, min_glibc, bucket_eligible, observed))
}

fn parsed_with_invocation_out_dir(
    parsed: &rustc_args::ParsedRustcArgs,
    invocation_env: &daemon::wrapper::InvocationEnv,
) -> stow_types::error::Result<Option<rustc_args::ParsedRustcArgs>> {
    if parsed.build_script_out_dir.is_some() {
        return Ok(None);
    }
    Ok(invocation_env
        .out_dir()
        .map_err(stow_types::error::Error::msg)?
        .map(|out_dir| {
            let mut cloned = parsed.clone();
            cloned.build_script_out_dir = Some(out_dir);
            cloned
        }))
}

fn semantic_request_profile(
    parsed: &rustc_args::ParsedRustcArgs,
) -> stow_types::error::Result<stow_types::platform::Profile> {
    normalized_requested_profile(parsed)
}

/// The argv `--cfg feature="…"` scan serialized for the compile key —
/// exactly the bytes the builder's capture serializes
/// (`ci/src/capture.rs` hands `stable_unit_identity_for_package`
/// the same string). The scan is a fact about the command line: it may
/// carry a build script's `cargo:rustc-cfg=feature="…"` additions, which
/// is why it is a compile-key input and never a semantic label (stow#615).
fn command_line_features_json(
    parsed: &rustc_args::ParsedRustcArgs,
) -> stow_types::error::Result<String> {
    serde_json::to_string(&parsed.features.iter().cloned().collect::<Vec<_>>())
        .wrap_err("serialize the command line's feature cfgs")
}

async fn load_build_script_features(
    parsed: &rustc_args::ParsedRustcArgs,
    invocation_env: Option<&daemon::wrapper::InvocationEnv>,
) -> unit_node::BuildScriptFeatures {
    let out_dir = match parsed.build_script_out_dir.clone() {
        Some(dir) => Some(dir),
        None => match invocation_env {
            Some(env) => match env.out_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    tracing::debug!(
                        error = %error,
                        crate_name = %parsed.crate_name,
                        "failed to decode invocation OUT_DIR for feature verification"
                    );
                    return unit_node::BuildScriptFeatures::Unverified;
                }
            },
            None => None,
        },
    };
    let Some(out_dir) = out_dir else {
        return unit_node::BuildScriptFeatures::None;
    };
    let crate_name = parsed.crate_name.clone();
    smol::unblock(move || unit_node::BuildScriptFeatures::from_out_dir(&crate_name, Some(&out_dir)))
        .await
}

/// Resolve a compiled unit's Cargo feature set and named-profile status against
/// the build's unit node table, verified against the invocation's actual argv
/// `--cfg feature="…"` scan and any build-script `cargo:rustc-cfg=feature="…"`
/// emissions.
fn resolved_unit_features_status<'a>(
    table: &'a unit_node::UnitNodeTable,
    crate_name: &str,
    version: &str,
    parsed: &rustc_args::ParsedRustcArgs,
    build_script_features: &unit_node::BuildScriptFeatures,
    target: &str,
    rustc_version: &str,
) -> Option<unit_node::ResolvedUnitFeatures<'a>> {
    let evidence =
        match crate::unit_node::UnitEvidence::from_invocation(crate_name, version, parsed) {
            Ok(evidence) => evidence,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    crate_name = %crate_name,
                    version = %version,
                    target,
                    rustc_version,
                    "compiled unit's profile did not parse"
                );
                return None;
            }
        };
    match table.resolve_unit_features(&evidence, build_script_features) {
        Ok(resolved) => Some(resolved),
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %crate_name,
                version = %version,
                target,
                rustc_version,
                "compiled unit does not resolve against the build's unit graph"
            );
            None
        }
    }
}

fn serialize_resolved_features(
    features: &[String],
    crate_name: &str,
    version: &str,
    target: &str,
    rustc_version: &str,
) -> Option<String> {
    match serde_json::to_string(features) {
        Ok(features_json) => Some(features_json),
        Err(error) => {
            tracing::warn!(
                error = %error,
                crate_name = %crate_name,
                version = %version,
                target,
                rustc_version,
                "failed to serialize the unit's resolved feature set"
            );
            None
        }
    }
}

/// The unit's cargo feature set serialized for public-cache lookups — only
/// named-profile nodes qualify; unnamed-profile units quietly return `None`
/// (they are served locally only, never from the public remote cache).
fn resolved_unit_features_json(
    table: &unit_node::UnitNodeTable,
    crate_name: &str,
    version: &str,
    parsed: &rustc_args::ParsedRustcArgs,
    build_script_features: &unit_node::BuildScriptFeatures,
    target: &str,
    rustc_version: &str,
) -> Option<String> {
    let resolved = resolved_unit_features_status(
        table,
        crate_name,
        version,
        parsed,
        build_script_features,
        target,
        rustc_version,
    )?;
    if resolved.named {
        serialize_resolved_features(
            resolved.features,
            crate_name,
            version,
            target,
            rustc_version,
        )
    } else {
        None
    }
}

/// The unit's cargo feature set serialized for local-cache (`local-crates-io`)
/// storage: both named-profile nodes and unnamed-profile units (e.g.
/// `[profile.dev.package."*"] opt-level = 3`) resolve cleanly without warning.
fn resolved_local_unit_features_json(
    table: &unit_node::UnitNodeTable,
    crate_name: &str,
    version: &str,
    parsed: &rustc_args::ParsedRustcArgs,
    build_script_features: &unit_node::BuildScriptFeatures,
    target: &str,
    rustc_version: &str,
) -> Option<String> {
    let resolved = resolved_unit_features_status(
        table,
        crate_name,
        version,
        parsed,
        build_script_features,
        target,
        rustc_version,
    )?;
    serialize_resolved_features(
        resolved.features,
        crate_name,
        version,
        target,
        rustc_version,
    )
}

fn resolve_invocation_cargo_home(
    invocation_env: &daemon::wrapper::InvocationEnv,
    ctx: &BuildContext,
    cwd: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(Some(raw)) = invocation_env.lookup_var("CARGO_HOME")
        && !raw.is_empty()
    {
        let path = PathBuf::from(raw);
        return Some(if path.is_relative() {
            if let Some(base) = cwd {
                base.join(&path)
            } else {
                path
            }
        } else {
            path
        });
    }
    if let Some(cargo_home) = ctx.cargo_home.as_ref() {
        return Some(cargo_home.clone());
    }
    let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    if let Some(Some(home)) = invocation_env.lookup_var(home_var)
        && !home.is_empty()
    {
        return Some(PathBuf::from(home).join(".cargo"));
    }
    None
}

enum DepInfoDiscoveryMode<'a> {
    /// Pre-compile lookup: check direct-mode snapshots first, delegating a
    /// sandboxed `rustc --emit=dep-info` probe to the wrapper when needed (or
    /// finalizing the wrapper's probe result on the follow-up pass,
    /// `stow#1927`).
    PreCompileProbe(&'a mut Option<ProbedDepInfo>),
    /// Post-compile after a successful compile: reuse any pre-compile
    /// discovery, else parse the `.d` file rustc just wrote (never spawning a
    /// post-exit `rustc` process).
    PostCompileExisting(Option<&'a dep_info::DiscoveredInputs>),
    /// Post-compile after a failed compile: skip path discovery (only
    /// crates.io / clean git classification is needed for miss accounting).
    PostCompileNoProbe,
}

enum PreCompileSource {
    Resolved(
        Result<UnitSource, UncachedReason>,
        Option<Box<dep_info::DiscoveredInputs>>,
    ),
    DirectFastMiss {
        env_base: std::sync::Arc<WrapperEnvBase>,
        target: String,
    },
    NeedProbe(Box<DepInfoProbeRequest>),
}

/// The unit's source identity, or the reason its source is uncached
/// (stow#1006, stow#978, stow#1880): a crates.io registry slot, a verified
/// clean git checkout anchored under `$CARGO_HOME/git/checkouts`, or a
/// compiler-discovered local path/workspace package (`rustc --emit=dep-info`).
async fn detect_unit_source(
    parsed: &rustc_args::ParsedRustcArgs,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    probed_dep_info: &mut Option<ProbedDepInfo>,
) -> stow_types::error::Result<PreCompileSource> {
    detect_unit_source_with_mode(
        parsed,
        manifest_dir,
        cwd,
        env_cache,
        ctx,
        invocation_env,
        DepInfoDiscoveryMode::PreCompileProbe(probed_dep_info),
    )
    .await
}

/// Post-compile variant of [`detect_unit_source`] that reads the `.d` file
/// written by the finished compile (when `compile_succeeded`) instead of
/// spawning `rustc` after the wrapper has exited (`stow#1880`).
#[allow(clippy::too_many_arguments)]
async fn detect_unit_source_post_compile(
    parsed: &rustc_args::ParsedRustcArgs,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    compile_succeeded: bool,
    pre_discovered: Option<&dep_info::DiscoveredInputs>,
) -> stow_types::error::Result<(
    Result<UnitSource, UncachedReason>,
    Option<dep_info::DiscoveredInputs>,
)> {
    let mode = if compile_succeeded {
        DepInfoDiscoveryMode::PostCompileExisting(pre_discovered)
    } else {
        DepInfoDiscoveryMode::PostCompileNoProbe
    };
    match detect_unit_source_with_mode(
        parsed,
        manifest_dir,
        cwd,
        env_cache,
        ctx,
        invocation_env,
        mode,
    )
    .await?
    {
        PreCompileSource::Resolved(source, discovered) => {
            Ok((source, discovered.map(|boxed| *boxed)))
        }
        PreCompileSource::DirectFastMiss { .. } => {
            unreachable!("post-compile unit source detection never emits DirectFastMiss")
        }
        PreCompileSource::NeedProbe(_) => {
            unreachable!("post-compile unit source detection never requests a dep-info probe")
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn detect_unit_source_with_mode(
    parsed: &rustc_args::ParsedRustcArgs,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
    env_cache: &WrapperEnvCache,
    ctx: &BuildContext,
    invocation_env: &daemon::wrapper::InvocationEnv,
    mode: DepInfoDiscoveryMode<'_>,
) -> stow_types::error::Result<PreCompileSource> {
    if let Some(slot) = stow_types::public_cache::detect_registry_package_slot(parsed)? {
        let source =
            if ctx
                .registry_sources
                .is_crates_io(&slot.package, &slot.version, &slot.index_dir)
            {
                Ok(UnitSource::CratesIo {
                    package: slot.package,
                    version: slot.version,
                })
            } else {
                Err(UncachedReason::NonCratesIoRegistry)
            };
        return Ok(PreCompileSource::Resolved(source, None));
    }
    if let Some(cargo_home) = resolve_invocation_cargo_home(invocation_env, ctx, cwd)
        && let Some(checkout) = detect_git_checkout(parsed, &cargo_home, cwd)
    {
        // The manifest path inside the repository is cargo's own
        // `CARGO_MANIFEST_DIR` — the package root inside the checkout —
        // relative to the checkout root (`""` for a root package), normalized
        // to forward slashes across platforms. One that escapes the root, or
        // an absent manifest dir, is a git identity that cannot be verified.
        let resolved_manifest_dir = manifest_dir.map(|dir| {
            let resolved = if dir.is_relative() {
                cwd.map_or_else(|| dir.to_path_buf(), |base| base.join(dir))
            } else {
                dir.to_path_buf()
            };
            std::fs::canonicalize(&resolved).unwrap_or(resolved)
        });
        let canonical_checkout =
            std::fs::canonicalize(&checkout.root).unwrap_or_else(|_| checkout.root.clone());
        let manifest_path_in_repo = resolved_manifest_dir.as_deref().and_then(|dir| {
            dep_info::relative_unix_path(&canonical_checkout, dir)
                .ok()
                .flatten()
        });
        let Some(manifest_path_in_repo) = manifest_path_in_repo else {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                checkout = %checkout.root.display(),
                manifest_dir = ?manifest_dir,
                "git checkout's manifest dir is not inside the checkout; unit compiles uncached"
            );
            return Ok(PreCompileSource::Resolved(
                Err(UncachedReason::GitIdentityFailed),
                None,
            ));
        };
        match env_cache.git_checkout_state(&checkout.root).await {
            // The checkout's `<short id>` directory is a prefix of the
            // resolved commit — cargo hashes the source id for the name,
            // so the check both proves the read landed on the right
            // checkout and pins the commit the identity keys under.
            GitCheckoutState::Clean(commit) if commit.starts_with(&checkout.short_id) => {
                return Ok(PreCompileSource::Resolved(
                    Ok(UnitSource::Git {
                        commit,
                        manifest_path_in_repo,
                    }),
                    None,
                ));
            }
            GitCheckoutState::Clean(commit) => {
                tracing::debug!(
                    crate_name = %parsed.crate_name,
                    checkout = %checkout.root.display(),
                    resolved = %commit,
                    short_id = %checkout.short_id,
                    "git checkout's short id is not a prefix of its resolved commit; unit compiles uncached"
                );
                return Ok(PreCompileSource::Resolved(
                    Err(UncachedReason::GitIdentityFailed),
                    None,
                ));
            }
            GitCheckoutState::Unreadable(reason) => {
                tracing::debug!(
                    crate_name = %parsed.crate_name,
                    checkout = %checkout.root.display(),
                    reason = %reason,
                    "could not verify the git checkout's commit; unit compiles uncached"
                );
                return Ok(PreCompileSource::Resolved(
                    Err(UncachedReason::GitIdentityFailed),
                    None,
                ));
            }
            GitCheckoutState::Dirty(reason) => {
                tracing::debug!(
                    crate_name = %parsed.crate_name,
                    checkout = %checkout.root.display(),
                    reason = %reason,
                    "git checkout is dirty; falling back to compiler-driven path input discovery"
                );
            }
        }
    }

    // Avoid delegating `rustc --emit=dep-info` for units that are already
    // uncacheable by their crate type, args, incremental mode, or sidecars
    // (such as project binaries, tests, benches, or incremental builds).
    let raw_target = parsed
        .target
        .as_deref()
        .unwrap_or_else(|| env_cache.toolchain.host_target());
    if parsed.input_path.is_none()
        || matches!(
            parsed.unit_class(
                Ok(UnitSource::Path {
                    source_digest: String::new(),
                }),
                invocation_env.primary_package,
                raw_target,
            ),
            UnitClass::Uncached(_)
        )
    {
        return Ok(PreCompileSource::Resolved(
            Err(UncachedReason::PathSource),
            None,
        ));
    }

    let discovery = match mode {
        DepInfoDiscoveryMode::PostCompileNoProbe => {
            return Ok(PreCompileSource::Resolved(
                Err(UncachedReason::PathSource),
                None,
            ));
        }
        DepInfoDiscoveryMode::PostCompileExisting(Some(pre)) => Ok(pre.clone()),
        DepInfoDiscoveryMode::PostCompileExisting(None) => {
            let Some(dep_info_path) = parsed.output_dep_info_path() else {
                return Ok(PreCompileSource::Resolved(
                    Err(UncachedReason::PathSource),
                    None,
                ));
            };
            dep_info::discover_unit_inputs_from_dep_info_file(
                &dep_info_path,
                parsed,
                Some(env_cache.toolchain.vv()),
                env_cache.toolchain_file_hashes(),
                manifest_dir,
                cwd,
            )
            .await
        }
        DepInfoDiscoveryMode::PreCompileProbe(probed_dep_info) => {
            if let Some(env_base) = env_cache.base().await
                && let Ok(resolved_target) = resolve_cache_target(
                    parsed,
                    &env_base.toolchain,
                    env_cache.toolchain_file_hashes(),
                    invocation_env,
                )
                .await
            {
                let cache_target = resolved_target.cache_target;
                // A path source needs dep-info before it has a stable identity.
                // Apply the same instance checks as for git and registry units.
                // Recheck after the probe, since externs can change in flight.
                if probed_dep_info.is_none()
                    && !parsed.extern_crates.is_empty()
                    && match resolve_dependency_c_metadata_json(&env_base.config, parsed).await? {
                        DependencyCMetadataResolution::Resolved(deps) => {
                            env_cache.macro_free.requires_expansion(&deps.externs)
                        }
                        DependencyCMetadataResolution::Unrecorded(_) => true,
                    }
                {
                    let Some(output) = dep_info::expansion_output(parsed, env_base.host_target())
                    else {
                        return Ok(PreCompileSource::Resolved(
                            Err(UncachedReason::PathSource),
                            None,
                        ));
                    };
                    let request = build_dep_info_probe_request(
                        &env_base.toolchain,
                        parsed,
                        cwd,
                        Some(output),
                    )
                    .map_err(stow_types::error::Error::msg)?;
                    return Ok(PreCompileSource::NeedProbe(Box::new(request)));
                }
                match discover_local_unit_inputs_direct_or_probe(
                    &env_base.config,
                    state_db::CacheTier::Local,
                    env_base.rustc_version(),
                    &cache_target,
                    None,
                    &env_base.toolchain,
                    parsed,
                    invocation_env,
                    env_cache.toolchain_file_hashes(),
                    manifest_dir,
                    cwd,
                    probed_dep_info.take(),
                )
                .await
                {
                    Ok(LocalInputDiscovery::Discovered(discovered)) => Ok(discovered),
                    Ok(LocalInputDiscovery::FastMiss) => {
                        return Ok(PreCompileSource::DirectFastMiss {
                            env_base,
                            target: cache_target,
                        });
                    }
                    Ok(LocalInputDiscovery::NeedProbe(probe)) => {
                        return Ok(PreCompileSource::NeedProbe(probe));
                    }
                    Err(error) => Err(error),
                }
            } else {
                // Without a session cache base or resolvable cache target,
                // nothing can be served from cache; bypass without requesting
                // a wrapper dep-info probe.
                return Ok(PreCompileSource::Resolved(
                    Err(UncachedReason::PathSource),
                    None,
                ));
            }
        }
    };

    match discovery {
        Ok(discovered) => {
            let source_digest = discovered.source_digest.clone();
            Ok(PreCompileSource::Resolved(
                Ok(UnitSource::Path { source_digest }),
                Some(Box::new(discovered)),
            ))
        }
        Err(error) => {
            tracing::debug!(
                error = %error,
                crate_name = %parsed.crate_name,
                "compiler-driven dep-info discovery failed; bypassing cache"
            );
            Ok(PreCompileSource::Resolved(
                Err(UncachedReason::PathSource),
                None,
            ))
        }
    }
}

/// Resolve `-C target-cpu=native` to the concrete CPU the host rustc
/// reports — the only value that makes the option deterministic across
/// machines (stow#1006). An unresolved `native` survives in the option
/// set and classifies unfoldable.
async fn resolve_native_target_cpu(
    parsed: &mut rustc_args::ParsedRustcArgs,
    env_cache: &WrapperEnvCache,
) {
    if !parsed
        .extra_codegen
        .iter()
        .any(|option| option == "-C target-cpu=native")
    {
        return;
    }
    if let Some(cpu) = env_cache.toolchain.native_cpu().await {
        // Replaced where it stood: option order is compile identity.
        for option in &mut parsed.extra_codegen {
            if option == "-C target-cpu=native" {
                *option = format!("-C target-cpu={cpu}");
            }
        }
    }
}

pub(crate) fn canonical_crate_name(name: &str) -> String {
    stow_types::public_cache::canonical_crate_name(name)
}

/// Why a cached bundle cannot serve the invocation in hand.
#[derive(Debug)]
enum BundleMismatch {
    /// The artifact was compiled under a different profile. Dev profiles
    /// are configurable per machine, so this one is routine, systematic
    /// when it happens, and the only mismatch a user can act on — it is
    /// carried separately so the build summary can name it.
    Profile {
        /// The cached artifact's diverging fields, as `k=v`.
        cached: String,
        /// The same fields as this compile requests them.
        wanted: String,
    },
    /// Anything else: crate version, emit set, artifact kind, crate types,
    /// or a failure to classify the invocation at all.
    Other(stow_types::error::Error),
}

impl std::fmt::Display for BundleMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Profile { cached, wanted } => write!(
                formatter,
                "exact bundle profile mismatch: cached {cached}, invocation wants {wanted}"
            ),
            Self::Other(error) => write!(formatter, "{error}"),
        }
    }
}

/// Classify a cached bundle against this invocation, folding a failure to
/// classify into the mismatch itself: either way the bundle cannot serve.
fn bundle_mismatch(
    parsed: &rustc_args::ParsedRustcArgs,
    profile: &stow_types::platform::Profile,
    emit: &[String],
    kind: &stow_types::artifact::ArtifactKind,
    crate_types: &[stow_types::artifact::RustCrateType],
    crate_version: &str,
) -> Option<BundleMismatch> {
    match validate_exact_bundle_semantics(parsed, profile, emit, kind, crate_types, crate_version) {
        Ok(mismatch) => mismatch,
        Err(error) => Some(BundleMismatch::Other(error)),
    }
}

fn validate_exact_bundle_semantics(
    parsed: &rustc_args::ParsedRustcArgs,
    profile: &stow_types::platform::Profile,
    emit: &[String],
    kind: &stow_types::artifact::ArtifactKind,
    crate_types: &[stow_types::artifact::RustCrateType],
    crate_version: &str,
) -> stow_types::error::Result<Option<BundleMismatch>> {
    // Version first, and unconditionally. The exact lookup is keyed on
    // `c_metadata`, which is supposed to encode the crate version — but
    // "supposed to" is not a check, and a collision serves one version's
    // compiled code for another's. That is how bitflags 2.5.0 came to be
    // injected into a bitflags 1.3.2 unit on dust, breaking the build with 126
    // conflicting-impl errors inside `nix`. Nothing downstream can detect it,
    // so it has to fail closed here.
    if let Some((_, requested_version)) = shared_detect_registry_crate_version(parsed)?
        && requested_version != crate_version
    {
        return Ok(Some(BundleMismatch::Other(stow_types::stow_error!(
            "exact bundle version mismatch: cached {crate_version}, invocation wants {requested_version}"
        ))));
    }
    let expected_profile = normalized_requested_profile(parsed)?;
    if let Some((cached, wanted)) = profile.divergence(&expected_profile) {
        // Name the diverging field. A profile mismatch is systematic — one
        // `[profile.dev]` line in the user's cargo config rejects every
        // artifact the public cache holds — so "which knob" is the whole
        // diagnosis, and the build summary repeats it.
        return Ok(Some(BundleMismatch::Profile { cached, wanted }));
    }
    let expected_emit = parsed
        .emit
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let actual_emit = emit
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if !expected_emit.iter().all(|emit| actual_emit.contains(emit)) {
        return Ok(Some(BundleMismatch::Other(stow_types::stow_error!(
            "exact bundle emit mismatch"
        ))));
    }
    let expected_kind = parsed_artifact_kind(parsed)?;
    if kind != &expected_kind {
        return Ok(Some(BundleMismatch::Other(stow_types::stow_error!(
            "exact bundle artifact kind mismatch: expected {}, got {}",
            expected_kind.as_str(),
            kind.as_str()
        ))));
    }
    let expected_crate_types = parsed_crate_types(parsed)?;
    if crate_types != expected_crate_types.as_slice() {
        return Ok(Some(BundleMismatch::Other(stow_types::stow_error!(
            "exact bundle crate types mismatch"
        ))));
    }
    Ok(None)
}

fn normalized_requested_profile(
    parsed: &rustc_args::ParsedRustcArgs,
) -> stow_types::error::Result<stow_types::platform::Profile> {
    normalized_cache_profile(parsed)
}

pub(crate) fn parsed_artifact_kind(
    parsed: &rustc_args::ParsedRustcArgs,
) -> stow_types::error::Result<stow_types::artifact::ArtifactKind> {
    let crate_types = parsed_crate_types(parsed)?;
    if parsed.is_build_script() {
        return Ok(stow_types::artifact::ArtifactKind::BuildScript);
    }
    if crate_types
        .iter()
        .any(|crate_type| matches!(crate_type, stow_types::artifact::RustCrateType::ProcMacro))
    {
        return Ok(stow_types::artifact::ArtifactKind::ProcMacro);
    }
    if crate_types
        .iter()
        .any(|crate_type| matches!(crate_type, stow_types::artifact::RustCrateType::Dylib))
    {
        return Ok(stow_types::artifact::ArtifactKind::Dylib);
    }
    if crate_types.iter().any(|crate_type| {
        matches!(
            crate_type,
            stow_types::artifact::RustCrateType::Lib | stow_types::artifact::RustCrateType::Rlib
        )
    }) {
        return Ok(stow_types::artifact::ArtifactKind::Rlib);
    }
    if crate_types
        .iter()
        .any(|crate_type| matches!(crate_type, stow_types::artifact::RustCrateType::Cdylib))
    {
        return Ok(stow_types::artifact::ArtifactKind::Cdylib);
    }
    if crate_types
        .iter()
        .any(|crate_type| matches!(crate_type, stow_types::artifact::RustCrateType::Staticlib))
    {
        return Ok(stow_types::artifact::ArtifactKind::Staticlib);
    }
    Err(stow_types::stow_error!(
        "unsupported semantic artifact kind for crate types {:?}",
        parsed.crate_types
    ))
}

pub(crate) fn parsed_crate_types(
    parsed: &rustc_args::ParsedRustcArgs,
) -> stow_types::error::Result<Vec<stow_types::artifact::RustCrateType>> {
    // Index rows and bundle manifests carry a sorted set.
    let mut kinds = stow_types::public_cache::invocation_crate_types(&parsed.crate_types)?;
    kinds.sort();
    kinds.dedup();
    Ok(kinds)
}

pub(crate) fn log_nonfatal_result(context: &'static str, result: stow_types::error::Result<()>) {
    if let Err(error) = result {
        tracing::warn!(error = %error, "{context}");
    }
}

fn parse_cli_or_exit(args: &[std::ffi::OsString]) -> stow_types::error::Result<Cli> {
    match Cli::try_parse_normalized(args.iter().cloned()) {
        Ok(cli) => Ok(cli),
        Err(error) => {
            let kind = error.kind();
            error.print()?;
            if matches!(
                kind,
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                std::process::exit(0);
            }
            std::process::exit(2);
        }
    }
}

pub(crate) use commands::detect_wrapper_commands;

/// One artifact notification exactly as rustc prints it under
/// `--json=…artifacts…` — the field order in this struct is the byte
/// order of the line, and a rename of `$message_type` fails the build
/// rather than the consumer (stow#633).
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct RustcArtifactNotification<'a> {
    #[serde(rename = "$message_type")]
    message_type: &'a str,
    artifact: PathBuf,
    emit: &'a str,
}

/// Whether a public GHCR bundle (`provenance == Remote`, which carries no
/// captured compiler `stdout`/`stderr`) may safely serve `parsed` (`stow#1871`,
/// `stow#1878`, `stow#1879`).
///
/// Rejects `--json=timings`, consumer lint overrides, non-silent
/// `--json=unused-externs`, non-crates.io units, and silent
/// `--json=unused-externs-silent` paired with non-canonical lint flags.
fn remote_bundle_diagnostics_compatible(
    parsed: &rustc_args::ParsedRustcArgs,
    source: &UnitSource,
    cache_key: &str,
) -> bool {
    if parsed.json.contains("timings") || parsed.has_consumer_lint_override() {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            cache_key,
            "skipping remote cached entry whose diagnostics cannot satisfy this invocation"
        );
        return false;
    }
    if let Some(requested) = parsed.unused_externs_request()
        && !(requested.silent
            && matches!(source, UnitSource::CratesIo { .. })
            && remote_silent_unused_externs_allowed(&requested))
    {
        tracing::debug!(
            crate_name = %parsed.crate_name,
            cache_key,
            "skipping remote cached entry whose unused_externs contract cannot satisfy this invocation"
        );
        return false;
    }
    true
}

/// Whether a silent `--json=…unused-externs-silent…` request on a remote
/// crates.io bundle carries only Cargo's canonical dependency lint flags
/// (`--cap-lints=allow`, `--cap-lints=warn` under `cargo -vv`, `-A`, or
/// `--force-warn=unused_crate_dependencies`), with no consumer override such as
/// `-D unused_crate_dependencies`, `-D warnings`, or `--cap-lints=deny` that
/// could change compilation outcome (`stow#1878`).
fn remote_silent_unused_externs_allowed(
    requested: &stow_types::rustc::UnusedExternsRequest,
) -> bool {
    requested.lint_flags.iter().all(|flag| {
        matches!(
            flag.as_str(),
            "--cap-lints=allow"
                | "--cap-lints=warn"
                | "--force-warn=unused_crate_dependencies"
                | "-A=unused_crate_dependencies"
                | "-A=warnings"
        )
    })
}

/// Build the exact `stdout` and `stderr` bytes a served invocation owes Cargo
/// (`stow#633`, `stow#1871`, `stow#1879`).
///
/// - `stdout` replays `diagnostics.stdout` verbatim.
/// - When `--json=…artifacts…` is not requested, `stderr` replays
///   `diagnostics.stderr` verbatim.
/// - When `--json=…artifacts…` is requested, `stderr` interleaves synthesized
///   artifact notifications for this invocation's `--out-dir` and
///   `-C extra-filename` in rustc's emission order: `dep-info`, stored
///   non-artifact `stderr` diagnostics/JSON messages, then `metadata` and
///   `link` artifacts.
pub(crate) fn build_served_output(
    parsed: &rustc_args::ParsedRustcArgs,
    host: &str,
    diagnostics: &RustcDiagnostics,
) -> stow_types::error::Result<ServedOutput> {
    let wants_artifacts = parsed.requests_json_artifact_notifications();
    if !wants_artifacts {
        return checked_served_output(&diagnostics.stdout, diagnostics.stderr.clone());
    }

    let push_artifact = |stderr: &mut Vec<u8>,
                         artifact: PathBuf,
                         emit: &'static str|
     -> stow_types::error::Result<()> {
        let notification = RustcArtifactNotification {
            message_type: "artifact",
            artifact,
            emit,
        };
        serde_json::to_writer(&mut *stderr, &notification)
            .wrap_err("serialize rustc artifact notification")?;
        stderr.push(b'\n');
        Ok(())
    };

    let mut stderr = Vec::with_capacity(diagnostics.stderr.len() + 256);
    if parsed.emit.contains("dep-info") {
        let artifact = parsed.output_dep_info_path().ok_or_else(|| {
            stow_types::stow_error!("cached rustc invocation is missing dep-info path")
        })?;
        push_artifact(&mut stderr, artifact, "dep-info")?;
    }
    if !diagnostics.stderr.is_empty() {
        stderr.extend_from_slice(&diagnostics.stderr);
    }

    let mut tail_artifacts = Vec::new();
    if parsed.emit.contains("metadata") {
        let artifact = parsed.output_rmeta_path().ok_or_else(|| {
            stow_types::stow_error!(
                "cached rustc invocation cannot emit metadata for crate types {:?}",
                parsed.crate_types
            )
        })?;
        push_artifact(&mut tail_artifacts, artifact, "metadata")?;
    }
    if parsed.emits_link() {
        let before_link = tail_artifacts.len();
        if parsed.produces_rlib() {
            let artifact = parsed.output_rlib_path().ok_or_else(|| {
                stow_types::stow_error!(
                    "cached rustc invocation cannot emit rlib artifact for crate types {:?}",
                    parsed.crate_types
                )
            })?;
            push_artifact(&mut tail_artifacts, artifact, "link")?;
        }
        if parsed.produces_cdylib() {
            let artifact = parsed
                .output_cdylib_path(host)
                .map_err(stow_types::error::Error::msg)?
                .ok_or_else(|| {
                    stow_types::stow_error!(
                        "cached rustc invocation cannot emit cdylib artifact for crate types {:?}",
                        parsed.crate_types
                    )
                })?;
            push_artifact(&mut tail_artifacts, artifact, "link")?;
        }
        if parsed.produces_staticlib() {
            let artifact = parsed
                .output_staticlib_path(host)
                .map_err(stow_types::error::Error::msg)?
                .ok_or_else(|| {
                    stow_types::stow_error!(
                        "cached rustc invocation cannot emit staticlib artifact for crate types {:?}",
                        parsed.crate_types
                    )
                })?;
            push_artifact(&mut tail_artifacts, artifact, "link")?;
        }
        if let Some(artifact) = parsed
            .output_linked_image_path(host)
            .map_err(stow_types::error::Error::msg)?
        {
            push_artifact(&mut tail_artifacts, artifact, "link")?;
        }
        if tail_artifacts.len() == before_link {
            return Err(stow_types::stow_error!(
                "cached rustc invocation cannot emit link artifact for crate types {:?}",
                parsed.crate_types
            ));
        }
    }
    if !tail_artifacts.is_empty() {
        if !stderr.is_empty() && !stderr.ends_with(b"\n") {
            stderr.push(b'\n');
        }
        stderr.extend_from_slice(&tail_artifacts);
    }
    checked_served_output(&diagnostics.stdout, stderr)
}

fn checked_served_output(
    stdout: &[u8],
    stderr: Vec<u8>,
) -> stow_types::error::Result<ServedOutput> {
    if !daemon::protocol::rustc_output_fits(stdout, &stderr) {
        return Err(stow_types::stow_error!(
            "compiler output exceeds the daemon frame budget"
        ));
    }
    Ok(ServedOutput {
        stdout: stdout.to_vec(),
        stderr,
    })
}

/// Write the `stdout` and `stderr` bytes a served decision carried to this
/// process's own streams and flush them — this is the process Cargo spawned,
/// and the session's replayed diagnostics and artifact notifications travel
/// here because Cargo reads them from its child, not from the build's terminal
/// (`stow#633`, `stow#1879`).
///
/// # Errors
///
/// A write or flush failure is an error: Cargo is owed these bytes, and
/// exiting 0 without them leaves it blind to emitted artifacts or warnings.
pub(crate) fn write_served_output(output: &ServedOutput) -> stow_types::error::Result<()> {
    if !output.stdout.is_empty() {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(&output.stdout)
            .and_then(|()| stdout.flush())
            .wrap_err("write served rustc stdout")?;
    }
    if !output.stderr.is_empty() {
        let mut stderr = io::stderr().lock();
        stderr
            .write_all(&output.stderr)
            .and_then(|()| stderr.flush())
            .wrap_err("write served rustc stderr")?;
    }
    Ok(())
}

pub(crate) fn write_stdout(message: &str) -> stow_types::error::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(message.as_bytes())?;
    stdout.flush()?;
    Ok(())
}

/// The subscriber [`install_tracing`] installs, built from the values the
/// environment supplied.
fn tracing_subscriber_for<W>(
    rust_log: Option<&str>,
    trace_file: Option<PathBuf>,
    terminal: W,
) -> (
    impl tracing::Subscriber + Send + Sync + 'static,
    TracingGuard,
)
where
    W: for<'writer> tracing_subscriber::fmt::MakeWriter<'writer> + Send + Sync + 'static,
{
    // `warn` by default: what reaches the terminal without `RUST_LOG` is
    // a once-per-condition signal — the per-unit and per-attempt detail
    // lives at `debug` (stow#633).
    let terminal_filter = rust_log
        .and_then(|value| EnvFilter::try_new(value).ok())
        .unwrap_or_else(|| EnvFilter::new(daemon::events::TERMINAL_DEFAULT));
    // stderr, never stdout: `run()` also serves the `rustc` / `cc` wrapper
    // subcommands, whose stdout must stay byte-identical to the wrapped
    // compiler's. Cargo hashes `rustc -vV` stdout into every unit's
    // `-C metadata`, so a single log line there changes the cache key of
    // every crate in the build on every invocation.
    //
    // Colour only for a person's terminal: a wrapper's stderr is cargo's
    // pipe, which would show the escape codes as text.
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(terminal)
        .with_filter(terminal_filter);

    // The trace is an explicit request for stow's own spans, most of
    // them recorded at `debug`; one filter for both outputs wrote an
    // empty trace (stow#698), and a filter `RUST_LOG` could narrow
    // would do it again. The layer sees stow's crates at `trace` and
    // nothing else.
    let (chrome_layer, chrome_guard) = trace_file.map_or_default(|path| {
        let (layer, guard) = tracing_chrome::ChromeLayerBuilder::new()
            .file(path)
            .include_args(true)
            // The daemon's decision spans are opened here as their
            // records arrive, from whichever task reads them and with
            // no thread to enter them on: an async trace records a
            // span from its creation to its close.
            .trace_style(tracing_chrome::TraceStyle::Async)
            // A mirrored span is named for the daemon span it copies.
            .name_fn(Box::new(|event_or_span| match event_or_span {
                tracing_chrome::EventOrSpan::Span(span) => span
                    .extensions()
                    .get::<crate::daemon::events::MirroredName>()
                    .map_or_else(|| span.metadata().name().to_owned(), |name| name.0.clone()),
                tracing_chrome::EventOrSpan::Event(event) => event.metadata().name().to_owned(),
            }))
            .build();
        (
            Some(
                layer.with_filter(
                    tracing_subscriber::filter::Targets::new()
                        .with_target("stow_", tracing::Level::TRACE),
                ),
            ),
            Some(guard),
        )
    });

    (
        tracing_subscriber::registry()
            .with(fmt_layer)
            // Before the trace layer, which names a mirrored span from what
            // this records.
            .with(crate::daemon::events::MirroredNames)
            .with(chrome_layer),
        TracingGuard {
            _chrome: chrome_guard,
        },
    )
}

fn install_tracing() -> TracingGuard {
    let (rust_log, trace_file) = tracing_inputs(
        is_wrapper_invocation(),
        wrapper_tracing_requested(std::env::var_os(STOW_TRACE_WRAPPED_COMPILERS_ENV).as_deref()),
        std::env::var("RUST_LOG").ok(),
        std::env::var_os(STOW_TRACE_FILE_ENV).map(PathBuf::from),
    );
    let (subscriber, guard) =
        tracing_subscriber_for(rust_log.as_deref(), trace_file, std::io::stderr);
    // `try_init` installs the global default and — `tracing-subscriber`'s
    // `tracing-log` feature is on — the `LogTracer` bridge routing `log`
    // records into tracing; the already-set error stays ignored.
    let _ = subscriber.try_init();
    guard
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{
        UnparseableInvocation, build_served_output, classify_invocation, expand_wrapper_role,
        should_install_tracing_for_args, strip_cargo_subcommand_word, tracing_inputs,
        tracing_subscriber_for, wrapper_tracing_requested,
    };
    use crate::rustc_args::ParsedRustcArgs;

    fn args(parts: &[&str]) -> Vec<std::ffi::OsString> {
        parts.iter().map(std::ffi::OsString::from).collect()
    }

    /// A request running in the test's own working directory.
    fn here() -> crate::daemon::wrapper::InvocationEnv {
        crate::daemon::wrapper::InvocationEnv::in_dir(
            &std::env::current_dir().expect("the test's working directory"),
        )
    }

    /// A session over the test machine's own rustc with an empty
    /// `BuildContext`, its directory in the returned tempdir, which is
    /// also its target directory: the fixtures' `--out-dir`s lie under it.
    async fn test_session(
        resolution_done: super::ResolutionDone,
        refusal_policy: crate::daemon::session::invocation::RefusalPolicy,
    ) -> (
        tempfile::TempDir,
        std::sync::Arc<crate::daemon::session::Session>,
    ) {
        let sessions = tempfile::tempdir().expect("sessions directory");
        let session = crate::daemon::session::Session::from_parts_for_tests(
            crate::daemon::session::TestParts {
                ctx: serve_ctx(&std::sync::Arc::new(
                    crate::facade::ServeMapSignal::settled(),
                )),
                env_cache: super::WrapperEnvCache::for_session(
                    None,
                    crate::toolchain::BuildToolchain::for_tests().await,
                    crate::index::HeldSlices::default(),
                    crate::toolchain::ToolchainFileHashCache::default(),
                ),
                roots: crate::daemon::session::invocation::OutputRoots::new(
                    sessions.path().to_path_buf(),
                    None,
                ),
                refusal_policy,
                resolution_done,
            },
            sessions.path(),
        );
        (sessions, session)
    }

    /// An invocation of the build's own rustc, which the handler verifies
    /// against its own toolchain and output roots, as a request is.
    async fn verified_rustc(
        handler: &std::sync::Arc<crate::daemon::session::Session>,
        args: Vec<OsString>,
    ) -> crate::daemon::session::invocation::VerifiedInvocation {
        let toolchain = crate::daemon::session::handler::Handler::toolchain(handler);
        crate::daemon::session::invocation::VerifiedInvocation::verify(
            toolchain,
            crate::daemon::session::handler::Handler::output_roots(handler),
            OsString::from("rustc"),
            args,
            &here(),
        )
        .await
        .expect("the build's own rustc passes verification")
    }

    fn env_value(value: Option<&str>) -> Option<OsString> {
        value.map(OsString::from)
    }

    /// A one-commit git repository at `<root>/git/checkouts/demo-9f9f/<name>`
    /// — `name` is the commit's 7-hex prefix when `None`, else the given
    /// (wrong) directory name — and the commit it resolves to.
    fn git_checkout_slot(root: &std::path::Path, name: Option<&str>) -> (PathBuf, String) {
        let work = root.join("work");
        std::fs::create_dir_all(work.join("src")).expect("create work tree");
        std::fs::write(work.join("src").join("lib.rs"), "pub fn leaf() {}\n").expect("write lib");
        let git = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .args(args)
                .current_dir(&work)
                .output()
                .expect("run git");
            assert!(
                output.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).expect("utf8 git output")
        };
        git(&["init", "--quiet"]);
        git(&["add", "--all"]);
        git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "--quiet",
            "--message=m",
        ]);
        let commit = git(&["rev-parse", "HEAD"]).trim().to_owned();
        let slot_name = name.unwrap_or(&commit[..7]);
        let slot = root.join("git/checkouts/demo-9f9f").join(slot_name);
        std::fs::create_dir_all(slot.parent().expect("slot parent")).expect("create slot parent");
        std::fs::rename(&work, &slot).expect("move the checkout into its slot");
        (slot, commit)
    }

    /// Runs `detect_unit_source` for a synthetic git checkout slot and asserts
    /// that it resolves to a `PreCompileSource::Resolved` outcome.
    async fn detect_git_checkout_unit_source(
        slot: &std::path::Path,
        manifest_dir: &std::path::Path,
        cache: &super::WrapperEnvCache,
        ctx: &super::BuildContext,
        env: &crate::daemon::wrapper::InvocationEnv,
    ) -> Result<stow_types::public_cache::UnitSource, stow_types::rustc::UncachedReason> {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            slot.join("src/lib.rs").to_str().expect("utf8 path"),
        ]))
        .expect("parse");
        let super::PreCompileSource::Resolved(source, _) = super::detect_unit_source(
            &parsed,
            Some(manifest_dir),
            None,
            cache,
            ctx,
            env,
            &mut None,
        )
        .await
        .expect("detection reads the checkout") else {
            panic!("expected resolved git checkout source");
        };
        source
    }

    /// The identity of a git unit is the commit its checkout resolves
    /// to: a `<short id>` directory that is a prefix of it keys the
    /// unit, one that is not fails the identity (stow#1006).
    #[tokio::test]
    async fn a_git_checkout_keys_by_its_resolved_commit() {
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());
        let ctx = serve_ctx(&signal);
        let cache = test_cache().await;

        let matching = tempfile::tempdir().expect("tempdir");
        let (slot, commit) = git_checkout_slot(matching.path(), None);
        let matching_env = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_HOME", matching.path().to_str().expect("utf8 path"));
        let source =
            detect_git_checkout_unit_source(&slot, &slot, &cache, &ctx, &matching_env).await;
        assert_eq!(
            source,
            Ok(stow_types::public_cache::UnitSource::Git {
                commit: commit.clone(),
                manifest_path_in_repo: String::new(),
            })
        );

        // A manifest dir below the root names its forward-slash path inside the repo.
        let nested = slot.join("tools/demo");
        std::fs::create_dir_all(&nested).expect("create nested dir");
        let source =
            detect_git_checkout_unit_source(&slot, &nested, &cache, &ctx, &matching_env).await;
        assert!(
            matches!(
                source,
                Ok(stow_types::public_cache::UnitSource::Git { ref manifest_path_in_repo, .. })
                    if manifest_path_in_repo == "tools/demo"
            ),
            "{source:?}"
        );

        // A `git/checkouts/...` path OUTSIDE `$CARGO_HOME` is NEVER classified as `UnitSource::Git`.
        let other_cargo_home = tempfile::tempdir().expect("other cargo home");
        let other_env = crate::daemon::wrapper::InvocationEnv::default().with_var(
            "CARGO_HOME",
            other_cargo_home.path().to_str().expect("utf8 path"),
        );
        let outside_source =
            detect_git_checkout_unit_source(&slot, &slot, &cache, &ctx, &other_env).await;
        assert!(
            !matches!(
                outside_source,
                Ok(stow_types::public_cache::UnitSource::Git { .. })
            ),
            "path outside CARGO_HOME must not classify as UnitSource::Git: {outside_source:?}"
        );

        let mismatched = tempfile::tempdir().expect("tempdir");
        let (slot, _) = git_checkout_slot(mismatched.path(), Some("0000000"));
        let mismatched_env = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_HOME", mismatched.path().to_str().expect("utf8 path"));
        let source =
            detect_git_checkout_unit_source(&slot, &slot, &cache, &ctx, &mismatched_env).await;
        assert_eq!(
            source,
            Err(stow_types::rustc::UncachedReason::GitIdentityFailed)
        );
    }

    fn expansion_inputs() -> super::dep_info::DiscoveredInputs {
        super::dep_info::DiscoveredInputs {
            source_digest: "abc".into(),
            out_dir_digest: None,
            tracked_files: vec![],
            env_deps: vec![],
            evidence: super::dep_info::InputEvidence::DepInfoOnly,
        }
    }

    #[test]
    fn expansion_binding_needs_the_actual_output_and_unchanged_inputs() {
        use super::dep_info::InputEvidence;
        let hash = [7; 32];
        let mut probe = expansion_inputs();
        let mut compiled = probe.clone();
        assert!(!super::bind_expansion(
            Some(&probe),
            Some(&mut compiled),
            Some(hash)
        ));
        probe.evidence = InputEvidence::Expanded(hash);
        for actual in [None, Some([8; 32])] {
            assert!(!super::bind_expansion(
                Some(&probe),
                Some(&mut compiled),
                actual
            ));
            assert_eq!(compiled.evidence, InputEvidence::DepInfoOnly);
        }
        let mut source = compiled.clone();
        source.source_digest.push('d');
        let mut out = compiled.clone();
        out.out_dir_digest = Some("out".into());
        let mut env = compiled.clone();
        env.env_deps.push(stow_types::rustc::EnvDep {
            name: "MODE".into(),
            value: None,
        });
        for mut changed in [source, out, env] {
            assert!(!super::bind_expansion(
                Some(&probe),
                Some(&mut changed),
                Some(hash)
            ));
            assert_eq!(changed.evidence, InputEvidence::DepInfoOnly);
        }
        assert!(super::bind_expansion(
            Some(&probe),
            Some(&mut compiled),
            Some(hash)
        ));
        assert_eq!(compiled, probe);
    }

    #[test]
    fn expansion_changes_only_macro_keys_in_local_and_bucket_storage() {
        use super::artifact_cache::LocalEntryKey;
        use super::dep_info::InputEvidence;
        use super::state_db::CacheTier;
        let keys = |hash: blake3::Hash| {
            let key = LocalEntryKey::fingerprinted("metadata", hash.to_hex().as_str());
            let bucket = |tier| {
                super::bucket_cache::rust_object_key(
                    "",
                    tier,
                    "1.99.0",
                    "aarch64-apple-darwin",
                    key.as_str(),
                )
            };
            let objects = [bucket(CacheTier::Local), bucket(CacheTier::LocalCratesIo)];
            (key, objects)
        };
        let fingerprint = |inputs: &super::dep_info::DiscoveredInputs| {
            let mut hash = blake3::Hasher::new();
            super::hash_discovered_dep_info_into_fingerprint(&mut hash, Some(inputs));
            keys(hash.finalize())
        };
        // Reproduce the old fingerprint contribution for identical source,
        // no OUT_DIR and no tracked environment variables.
        let prior = |digest: Option<[u8; 32]>| {
            let mut hash = blake3::Hasher::new();
            hash.update(b"discovered-dep-info-v2\0");
            super::hash_len_str(&mut hash, "abc");
            if let Some(value) = digest {
                hash.update(b"expanded-mir-and-metadata\0");
                hash.update(&value);
            }
            super::hash_opt_str(&mut hash, None);
            hash.update(&0_u64.to_le_bytes());
            keys(hash.finalize())
        };
        let mut inputs = expansion_inputs();
        assert_eq!(fingerprint(&inputs), prior(None));
        inputs.evidence = InputEvidence::Expanded([3; 32]);
        let (key, objects) = fingerprint(&inputs);
        let (old, previous) = prior(Some([3; 32]));
        assert_ne!(key, old);
        assert!(objects.iter().zip(previous).all(|(a, b)| *a != b));
        inputs.evidence = InputEvidence::Expanded([4; 32]);
        assert_ne!(key, fingerprint(&inputs).0);
    }

    #[test]
    fn expansion_exemption_is_limited_to_an_observed_identity_and_output() {
        let facts = super::MacroFreeOutputs::default();
        let mut dep = super::artifact_cache::MaterializedDependency {
            crate_name: "renamed".into(),
            c_metadata: "a".repeat(16),
            instance: "b".repeat(64),
        };
        assert!(!facts.requires_expansion(&[]));
        assert!(facts.requires_expansion(std::slice::from_ref(&dep)));
        facts.record(&dep.c_metadata, dep.instance.clone());
        assert!(!facts.requires_expansion(std::slice::from_ref(&dep)));
        assert!(super::MacroFreeOutputs::default().requires_expansion(std::slice::from_ref(&dep)));
        let mut other = dep.clone();
        other.instance = "c".repeat(64);
        assert!(facts.requires_expansion(&[dep.clone(), other]));
        dep.c_metadata = "d".repeat(16);
        assert!(facts.requires_expansion(&[dep]));
    }

    #[test]
    fn registry_sources_classify_only_crates_io() {
        // The lockfile map is authoritative: a package whose source is a
        // crates.io entry classifies; the same `(name, version)` under
        // another registry does not (stow#1006).
        let hosts_set = std::iter::once("index.crates.io".to_owned()).collect();
        let lockfile = super::RegistrySources::parse_lockfile(
            r#"
            [[package]]
            name = "itoa"
            version = "1.0.15"
            source = "registry+https://github.com/rust-lang/crates.io-index"

            [[package]]
            name = "mycrate"
            version = "0.2.0"
            source = "sparse+https://index.crates.io/"

            [[package]]
            name = "mirrored"
            version = "0.3.0"
            source = "registry+https://my-mirror.example.com/index"

            [[package]]
            name = "patched"
            version = "0.4.0"
            "#,
            &hosts_set,
        )
        .expect("lockfile parses");
        assert!(lockfile.is_crates_io("itoa", "1.0.15", "index.crates.io-0123abcd"));
        assert!(lockfile.is_crates_io("mycrate", "0.2.0", "index.crates.io-0123abcd"));
        assert!(!lockfile.is_crates_io("mirrored", "0.3.0", "my-mirror.example.com-deadbeef"));
        assert!(!lockfile.is_crates_io("patched", "0.4.0", "index.crates.io-0123abcd"));
        assert!(!lockfile.is_crates_io("itoa", "9.9.9", "index.crates.io-0123abcd"));

        // An unparseable lockfile is an error, never a degraded map.
        assert!(
            super::RegistrySources::parse_lockfile("not [toml", &hosts_set).is_err(),
            "an unparseable lockfile must fail, not degrade"
        );

        // Two registries shipping the same `(name, version)`: the slot's
        // index dir settles which source this unit came from — a
        // crates.io answer under the crates.io slot, a non-crates.io
        // answer under the mirror's (the D1 case).
        let shared = super::RegistrySources::parse_lockfile(
            r#"
            [[package]]
            name = "shared"
            version = "1.0.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"

            [[package]]
            name = "shared"
            version = "1.0.0"
            source = "sparse+https://my-alt.example.com/index"
            "#,
            &hosts_set,
        )
        .expect("shared-source lockfile parses");
        assert!(shared.is_crates_io("shared", "1.0.0", "index.crates.io-0123abcd"));
        assert!(!shared.is_crates_io("shared", "1.0.0", "my-alt.example.com-deadbeef"));

        // A stale lockfile: `foo` records crates.io alone, but the slot
        // this build extracted it into sits under the alternative
        // registry's index dir. The single recorded source is no answer
        // — the dir must name a crates.io host too.
        let stale = super::RegistrySources::parse_lockfile(
            r#"
            [[package]]
            name = "foo"
            version = "1.0.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            "#,
            &hosts_set,
        )
        .expect("stale lockfile parses");
        assert!(stale.is_crates_io("foo", "1.0.0", "index.crates.io-0123abcd"));
        assert!(!stale.is_crates_io("foo", "1.0.0", "my-alt.example.com-deadbeef"));

        // The cargo-config map matches on the slot's host component:
        // crates.io's own slot, plus every host the replace-with chain
        // resolved to, counts as crates.io.
        let hosts = super::RegistrySources::CargoConfig(
            [
                "index.crates.io".to_owned(),
                "my-mirror.example.com".to_owned(),
            ]
            .into_iter()
            .collect(),
        );
        assert!(hosts.is_crates_io("itoa", "1.0.15", "index.crates.io-0123abcd"));
        assert!(hosts.is_crates_io("mirrored", "0.3.0", "my-mirror.example.com-deadbeef"));
        assert!(!hosts.is_crates_io("other", "1.0.0", "other.example.com-abcdef12"));
    }

    #[test]
    fn cargo_subcommand_invocation_drops_the_repeated_subcommand_word() {
        assert_eq!(
            strip_cargo_subcommand_word(args(&["/usr/bin/cargo-stow", "stow", "check"])),
            args(&["/usr/bin/cargo-stow", "check"])
        );
        assert_eq!(
            strip_cargo_subcommand_word(args(&["cargo-stow.exe", "stow", "check"])),
            args(&["cargo-stow.exe", "check"])
        );
        // Only cargo repeats the word; a direct `stow stow` is a user error
        // clap reports, and `cargo-stow check` stays as typed.
        assert_eq!(
            strip_cargo_subcommand_word(args(&["stow", "stow", "check"])),
            args(&["stow", "stow", "check"])
        );
        assert_eq!(
            strip_cargo_subcommand_word(args(&["cargo-stow", "check"])),
            args(&["cargo-stow", "check"])
        );
    }

    #[test]
    fn wrapper_role_names_expand_to_runtime_subcommands() {
        assert_eq!(
            expand_wrapper_role(args(&[
                "C:/Users/ci/AppData/Local/stow/tools/stow-rustc-wrapper.exe",
                "C:/rustc.exe",
                "-vV"
            ])),
            args(&[
                "C:/Users/ci/AppData/Local/stow/tools/stow-rustc-wrapper.exe",
                "rustc",
                "C:/rustc.exe",
                "-vV"
            ])
        );
        assert_eq!(
            expand_wrapper_role(args(&[
                "/home/ci/.local/share/stow/tools/stow-cc-launcher",
                "cl.exe",
                "/c"
            ])),
            args(&[
                "/home/ci/.local/share/stow/tools/stow-cc-launcher",
                "cc",
                "cl.exe",
                "/c"
            ])
        );
        assert_eq!(
            expand_wrapper_role(args(&["stow", "check"])),
            args(&["stow", "check"]),
            "an ordinary invocation is untouched"
        );
        assert_eq!(
            expand_wrapper_role(args(&[
                "/home/ci/.local/share/stow/tools/stow-rustc-wrapper",
                "__drain-misses",
                "/ws/target"
            ])),
            args(&[
                "/home/ci/.local/share/stow/tools/stow-rustc-wrapper",
                "__drain-misses",
                "/ws/target"
            ]),
            "an internal subcommand under a shim's name stays the runtime"
        );
    }

    #[test]
    fn a_wrapper_holds_the_default_filter_unless_asked_to_trace() {
        let rust_log = || Some("debug".to_owned());
        let trace_file = || Some(PathBuf::from("/tmp/trace.json"));
        for is_wrapper_trace_requested in [false, true] {
            assert_eq!(
                tracing_inputs(true, is_wrapper_trace_requested, rust_log(), trace_file()),
                if is_wrapper_trace_requested {
                    (rust_log(), trace_file())
                } else {
                    (None, None)
                },
            );
        }
        // Every other command reads its environment whatever the variable.
        assert_eq!(
            tracing_inputs(false, false, rust_log(), trace_file()),
            (rust_log(), trace_file())
        );
    }

    #[test]
    fn wrapper_tracing_requires_explicit_opt_in() {
        assert!(!wrapper_tracing_requested(None));
        assert!(!wrapper_tracing_requested(env_value(Some("0")).as_deref()));
        assert!(wrapper_tracing_requested(env_value(Some("1")).as_deref()));
    }

    #[test]
    fn wrappers_skip_tracing_unless_explicitly_requested() {
        assert!(should_install_tracing_for_args(
            &args(&["stow", "check"]),
            false
        ));
        for command in [["stow", "rustc"], ["stow", "cc"]] {
            assert!(!should_install_tracing_for_args(&args(&command), false));
            assert!(should_install_tracing_for_args(&args(&command), true));
        }
        assert!(!should_install_tracing_for_args(
            &args(&["stow", "daemon", "--ready", "x"]),
            true
        ));
        assert!(should_install_tracing_for_args(
            &args(&["stow", "daemon", "status"]),
            false
        ));
    }

    #[test]
    fn unparseable_rustc_invocation_passes_through_instead_of_failing() {
        // A flag stow does not model must never fail the unit: the
        // invocation goes to the real rustc verbatim.
        let invocation = classify_invocation(
            &args(&["--crate-name", "itoa", "-Z", "embed-metadata=banana"]),
            None,
            &crate::daemon::wrapper::InvocationEnv::default(),
        );

        assert!(
            matches!(invocation, Err(UnparseableInvocation::Passthrough(_))),
            "an unsupported flag is a passthrough, not a build failure"
        );
    }

    #[test]
    fn crate_name_less_probe_stays_a_quiet_passthrough() {
        assert!(matches!(
            classify_invocation(
                &args(&["-vV"]),
                None,
                &crate::daemon::wrapper::InvocationEnv::default()
            ),
            Err(UnparseableInvocation::Probe(_))
        ));
    }

    #[test]
    fn custom_build_script_and_bin_target_sharing_prefix_classify_apart() {
        let argv = args(&[
            "--crate-name",
            "build_script_main",
            "--crate-type",
            "bin",
            "-C",
            "metadata=deadbeefdeadbeef",
            "--out-dir",
            "/tmp/out",
        ]);
        let script = classify_invocation(
            &argv,
            None,
            &crate::daemon::wrapper::InvocationEnv::default(),
        )
        .expect("parse custom build script");
        assert!(script.is_build_script());
        assert!(script.is_restorable_artifact());

        let bin = classify_invocation(
            &argv,
            None,
            &crate::daemon::wrapper::InvocationEnv {
                cargo_bin_name: true,
                ..Default::default()
            },
        )
        .expect("parse bin target");
        assert!(!bin.is_build_script());
        assert!(!bin.is_restorable_artifact());
    }

    /// Cargo's probes reach the session as `Plan` frames — `rustc -vV`
    /// and the `--crate-name ___ --print=file-names` target-info query —
    /// but they run before resolution and must not complete
    /// `ResolutionDone`; only a real compile unit's frame may (stow#608).
    #[tokio::test]
    async fn resolution_done_fires_only_on_a_compile_unit_plan() {
        let resolution_done = super::ResolutionDone::pending();
        let (sessions, handler) = test_session(
            resolution_done.clone(),
            crate::daemon::session::invocation::RefusalPolicy::FailBuild,
        )
        .await;
        let out_dir = sessions.path().join("out");
        let out_dir = out_dir.to_str().expect("a UTF-8 temporary directory");

        let _ = crate::daemon::session::handler::Handler::plan(
            &handler,
            verified_rustc(&handler, args(&["-vV"])).await,
            crate::daemon::wrapper::InvocationEnv::for_tests(),
        )
        .await;
        assert!(!resolution_done.has_completed());

        let _ = crate::daemon::session::handler::Handler::plan(
            &handler,
            verified_rustc(
                &handler,
                args(&[
                    "--crate-name",
                    "___",
                    "--crate-type",
                    "lib",
                    "--print",
                    "file-names",
                ]),
            )
            .await,
            crate::daemon::wrapper::InvocationEnv::for_tests(),
        )
        .await;
        assert!(!resolution_done.has_completed());

        let _ = crate::daemon::session::handler::Handler::plan(
            &handler,
            verified_rustc(
                &handler,
                args(&[
                    "--crate-name",
                    "demo",
                    "--crate-type",
                    "lib",
                    "--out-dir",
                    out_dir,
                    "--emit",
                    "metadata",
                    "-C",
                    "metadata=abc123",
                ]),
            )
            .await,
            crate::daemon::wrapper::InvocationEnv::for_tests(),
        )
        .await;
        assert!(resolution_done.has_completed());
        // A waiter armed after completion resolves at once.
        resolution_done.wait().await;
    }

    /// A refusal the session recorded is reported when the build ends,
    /// naming the field, for the driver to fail the build on.
    #[tokio::test]
    async fn a_recorded_refusal_is_reported_naming_the_field() {
        let (_sessions, handler) = test_session(
            super::ResolutionDone::pending(),
            crate::daemon::session::invocation::RefusalPolicy::FailBuild,
        )
        .await;

        let toolchain = crate::daemon::session::handler::Handler::toolchain(&handler);
        let refusal = crate::daemon::session::invocation::VerifiedInvocation::verify(
            toolchain,
            None,
            OsString::from("/nonexistent/not-rustc"),
            Vec::new(),
            &here(),
        )
        .await
        .expect_err("another executable is refused");
        crate::daemon::session::handler::Handler::refused(&handler, refusal);
        let end = handler.end().await.expect("end the session");
        assert_eq!(end.refusals.len(), 1, "{:?}", end.refusals);
        assert!(end.refusals[0].contains("executable"), "{:?}", end.refusals);
    }

    /// Compiling uncached, the session records no refusal, so the
    /// build is not failed, and the pending its refused plan carries has
    /// no unit to do bookkeeping for.
    #[tokio::test]
    async fn a_build_compiling_uncached_has_no_refusal_to_fail_on() {
        let (_sessions, handler) = test_session(
            super::ResolutionDone::pending(),
            crate::daemon::session::invocation::RefusalPolicy::CompileUncached,
        )
        .await;
        assert_eq!(
            crate::daemon::session::handler::Handler::refusal_policy(&handler),
            crate::daemon::session::invocation::RefusalPolicy::CompileUncached
        );
        let end = handler.end().await.expect("end the session");
        assert!(end.refusals.is_empty(), "nothing was recorded");
        assert!(super::PostCompile::default().parsed.is_none());
    }

    /// The line rustc prints for `file` under the fixtures' `/tmp/out`
    /// out-dir: the path is spelled the way this platform joins it and
    /// escaped as JSON, everything around it is the literal protocol.
    fn notification_line(file: &str, emit: &str) -> String {
        let artifact = serde_json::to_string(&PathBuf::from("/tmp/out").join(file))
            .expect("a UTF-8 path serializes");
        format!(r#"{{"$message_type":"artifact","artifact":{artifact},"emit":"{emit}"}}"#)
    }

    fn served_lines(output: &crate::daemon::wrapper::ServedOutput) -> Vec<String> {
        String::from_utf8(output.stderr.clone())
            .expect("utf8 stderr")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn cached_rlib_notifications_match_rustc_protocol() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "autocfg",
            "--crate-type",
            "lib",
            "--out-dir",
            "/tmp/out",
            "--emit",
            "dep-info,metadata,link",
            "--json",
            "diagnostic-rendered-ansi,artifacts,future-incompat",
            "-C",
            "metadata=abc123",
            "-C",
            "extra-filename=-xyz789",
        ]))
        .expect("parse rustc args");

        let output = build_served_output(
            &parsed,
            "aarch64-apple-darwin",
            &crate::daemon::wrapper::RustcDiagnostics::default(),
        )
        .expect("build served output");

        // Byte-identical to the lines rustc itself prints: field order
        // and the `$message_type` tag included (stow#633).
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert_eq!(
            served_lines(&output),
            vec![
                notification_line("autocfg-xyz789.d", "dep-info"),
                notification_line("libautocfg-xyz789.rmeta", "metadata"),
                notification_line("libautocfg-xyz789.rlib", "link"),
            ]
        );
        assert!(parsed.requests_json_artifact_notifications());
    }

    #[test]
    fn cached_proc_macro_notifications_use_dylib_output() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "serde_derive",
            "--crate-type",
            "proc-macro",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "--emit",
            "dep-info,link",
            "--json",
            "artifacts",
            "-C",
            "metadata=pm123",
            "-C",
            "extra-filename=-xyz789",
        ]))
        .expect("parse rustc args");

        let output = build_served_output(
            &parsed,
            "aarch64-apple-darwin",
            &crate::daemon::wrapper::RustcDiagnostics::default(),
        )
        .expect("build served output");

        assert_eq!(output.stdout, [] as [u8; 0]);
        assert_eq!(
            served_lines(&output),
            vec![
                notification_line("serde_derive-xyz789.d", "dep-info"),
                notification_line("libserde_derive-xyz789.dylib", "link"),
            ]
        );
    }

    /// Cargo only reads artifact notifications from a unit whose `--json`
    /// asks for them — a served invocation that never asked owes nothing
    /// (stow#633).
    #[test]
    fn an_invocation_without_artifacts_requests_no_notifications() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "autocfg",
            "--crate-type",
            "lib",
            "--out-dir",
            "/tmp/out",
            "--emit",
            "dep-info,metadata,link",
            "--json",
            "diagnostic-rendered-ansi,future-incompat",
            "-C",
            "metadata=abc123",
        ]))
        .expect("parse rustc args");

        let output = build_served_output(
            &parsed,
            "aarch64-apple-darwin",
            &crate::daemon::wrapper::RustcDiagnostics::default(),
        )
        .expect("build served output");

        assert_eq!(output, crate::daemon::wrapper::ServedOutput::default());
    }

    #[test]
    fn cached_notifications_interleave_diagnostics_and_resynthesize_paths() {
        let build_one_stderr = concat!(
            r#"{"$message_type":"artifact","artifact":"/old/out/repro-old111.d","emit":"dep-info"}"#,
            "\n",
            r#"{"$message_type":"future_incompat","future_incompat_report":[]}"#,
            "\n",
            r#"{"$message_type":"unused_extern","lint_level":"force-warn","unused_extern_names":["dep_b"]}"#,
            "\n",
            r#"{"$message_type":"artifact","artifact":"/old/out/librepro-old111.rmeta","emit":"metadata"}"#,
            "\n",
            r#"{"$message_type":"artifact","artifact":"/old/out/librepro-old111.rlib","emit":"link"}"#,
            "\n",
        );
        let stripped =
            stow_types::rustc::strip_artifact_notification_lines(build_one_stderr.as_bytes());
        let diagnostics = crate::daemon::wrapper::RustcDiagnostics {
            stdout: b"raw-rustc-stdout\n".to_vec(),
            stderr: stripped,
        };

        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--crate-type",
            "lib",
            "--out-dir",
            "/tmp/out",
            "--emit",
            "dep-info,metadata,link",
            "--json=diagnostic-rendered-ansi,artifacts,future-incompat,unused-externs-silent",
            "-C",
            "metadata=abc123",
            "-C",
            "extra-filename=-xyz789",
            "--force-warn=unused_crate_dependencies",
        ]))
        .expect("parse rustc args");

        let output =
            build_served_output(&parsed, "aarch64-apple-darwin", &diagnostics).expect("served");
        assert_eq!(output.stdout, b"raw-rustc-stdout\n");
        let lines = served_lines(&output);
        assert_eq!(
            lines,
            vec![
                notification_line("repro-xyz789.d", "dep-info"),
                r#"{"$message_type":"future_incompat","future_incompat_report":[]}"#.to_owned(),
                r#"{"$message_type":"unused_extern","lint_level":"force-warn","unused_extern_names":["dep_b"]}"#
                    .to_owned(),
                notification_line("librepro-xyz789.rmeta", "metadata"),
                notification_line("librepro-xyz789.rlib", "link"),
            ]
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("/old/out"),
            "build #1 artifact paths must never leak into build #2 stderr"
        );

        let without_artifacts = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--crate-type",
            "lib",
            "--out-dir",
            "/tmp/out",
            "--emit",
            "dep-info,metadata,link",
            "--json=unused-externs-silent",
            "-C",
            "metadata=abc123",
            "--force-warn=unused_crate_dependencies",
        ]))
        .expect("parse rustc args without artifacts");
        let only_diagnostics =
            build_served_output(&without_artifacts, "aarch64-apple-darwin", &diagnostics)
                .expect("build non-artifact served output");
        assert_eq!(only_diagnostics.stdout, diagnostics.stdout);
        assert_eq!(only_diagnostics.stderr, diagnostics.stderr);
    }

    #[test]
    fn remote_bundle_diagnostics_compatible_gates_timings_lints_and_unused_externs() {
        let silent_parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--crate-type",
            "lib",
            "--json=artifacts,unused-externs-silent",
            "--force-warn=unused_crate_dependencies",
        ]))
        .expect("parse silent args");
        let strict_parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--crate-type",
            "lib",
            "--json=artifacts,unused-externs",
            "-D",
            "unused_crate_dependencies",
        ]))
        .expect("parse strict args");
        let timings_parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--crate-type",
            "lib",
            "--json=artifacts,timings",
        ]))
        .expect("parse timings args");
        let plain_parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--crate-type",
            "lib",
            "--json=artifacts,future-incompat",
        ]))
        .expect("parse plain args");

        let path_source = stow_types::public_cache::UnitSource::Path {
            source_digest: "deadbeef".to_owned(),
        };
        let crates_io_source = stow_types::public_cache::UnitSource::CratesIo {
            package: "serde".to_owned(),
            version: "1.0.229".to_owned(),
        };

        assert!(super::remote_bundle_diagnostics_compatible(
            &silent_parsed,
            &crates_io_source,
            "k"
        ));
        assert!(!super::remote_bundle_diagnostics_compatible(
            &silent_parsed,
            &path_source,
            "k"
        ));
        assert!(!super::remote_bundle_diagnostics_compatible(
            &strict_parsed,
            &crates_io_source,
            "k"
        ));
        assert!(!super::remote_bundle_diagnostics_compatible(
            &timings_parsed,
            &crates_io_source,
            "k"
        ));
        assert!(super::remote_bundle_diagnostics_compatible(
            &plain_parsed,
            &crates_io_source,
            "k"
        ));
    }

    /// stow#578: the name a bundle's `crate_name` is checked against is
    /// the package name the registry source path carries — the lib
    /// target's name a `[lib] name` rename changes is never it.
    #[test]
    fn the_expected_bundle_name_is_the_registry_package_name() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "debug_unreachable",
            "--crate-type",
            "lib",
            "/root/.cargo/registry/src/index.crates.io-0123abcd/new_debug_unreachable-1.0.6/src/lib.rs",
        ]))
        .expect("parse rustc args");
        assert_eq!(parsed.crate_name, "debug_unreachable");
        assert_eq!(
            super::expected_bundle_crate_name(&parsed).as_deref(),
            Some("new_debug_unreachable")
        );
    }

    /// An invocation with no registry source path is the non-registry
    /// case: `Ok(None)`, no bundle name to match — the miss path.
    #[test]
    fn the_expected_bundle_name_is_none_for_a_non_registry_unit() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "mycrate",
            "--crate-type",
            "lib",
            "src/lib.rs",
        ]))
        .expect("parse rustc args");
        assert_eq!(super::expected_bundle_crate_name(&parsed), None);
    }

    /// stow#696: a unit that was served is a hit even when a stage
    /// failed earlier in the chain — the tally never turns a serve
    /// into an error.
    #[test]
    fn a_served_unit_is_a_hit_whatever_failed_on_the_way() {
        let tally = super::LookupTally::default();
        assert_eq!(
            super::UnitOutcome::of(true, tally, false),
            super::UnitOutcome::Hit
        );
        assert_eq!(
            super::UnitOutcome::of(true, failed_tally(), true),
            super::UnitOutcome::Hit
        );
    }

    fn failed_tally() -> super::LookupTally {
        let mut tally = super::LookupTally::default();
        tally.fail(
            crate::stats::ServeSource::ExactDownload,
            crate::stats::ServeStage::Fetch,
            "boom",
        );
        tally
    }

    /// stow#696: an unserved unit whose chain saw a failure is an error
    /// — outranking both the refusal and the plain miss.
    #[test]
    fn a_failure_outranks_a_refusal_and_a_miss() {
        let failures = failed_tally().failures;
        assert_eq!(
            super::UnitOutcome::of(false, failed_tally(), false),
            super::UnitOutcome::Error(failures.clone())
        );
        assert_eq!(
            super::UnitOutcome::of(false, failed_tally(), true),
            super::UnitOutcome::Error(failures)
        );
    }

    /// stow#696: a glibc refusal is still a refusal, not a miss — the
    /// artifact exists, no build can change it.
    #[test]
    fn a_refusal_outranks_a_miss() {
        let tally = super::LookupTally::default();
        assert_eq!(
            super::UnitOutcome::of(false, tally, true),
            super::UnitOutcome::GlibcRefusal
        );
    }

    /// stow#696: a chain that served nothing and failed nothing is the
    /// plain miss the build enqueues.
    #[test]
    fn nothing_seen_is_a_miss() {
        let tally = super::LookupTally::default();
        assert_eq!(
            super::UnitOutcome::of(false, tally, false),
            super::UnitOutcome::Miss
        );
    }

    /// stow#696: a semantic lookup that returns the entry of another
    /// version has found no entry for this invocation — it is not a
    /// failure, and nothing is counted. The regression counted it an
    /// error, after which a later stage's serve counted the same
    /// invocation a hit: one invocation, two outcomes.
    #[tokio::test]
    async fn a_semantic_entry_of_another_version_is_not_a_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;
        let mut bundle = crate::artifact_cache::tests::sample_bundle(
            "aaaabbbbccccdddd",
            "libanyhow-aaaabbbbccccdddd.rmeta",
        );
        bundle.manifest.config.crate_name =
            stow_types::identity::CrateName::parse("anyhow").unwrap();
        bundle.manifest.config.crate_version =
            stow_types::identity::CrateVersion::new(semver::Version::parse("1.0.104").unwrap());

        crate::artifact_cache::prepare_local_cache(&config, "1.91.1")
            .await
            .expect("prepare cache");
        let request = crate::fetch::FetchRequest {
            target: "aarch64-apple-darwin",
            rustc_version: "1.91.1",
            c_metadata: "aaaabbbbccccdddd",
        };
        let stored = crate::artifact_cache::store_downloaded_bundle(&config, &request, &bundle)
            .await
            .expect("store bundle");
        drop(stored);

        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "anyhow",
            "--crate-type",
            "lib",
            "--emit",
            "metadata",
            "-C",
            "metadata=bbbbccccddddeeee",
            "/root/.cargo/registry/src/index.crates.io-0123abcd/anyhow-1.0.103/src/lib.rs",
        ]))
        .expect("parse rustc args");
        let semantic_request = crate::fetch::SemanticFetchRequest {
            crate_name: "anyhow".to_owned(),
            version: "1.0.103".to_owned(),
            features_json: bundle.manifest.config.features_json.raw(),
            dependency_c_metadata_json: bundle.manifest.config.dependency_c_metadata_json.raw(),
            target: "aarch64-apple-darwin".to_owned(),
            rustc_version: "1.91.1".to_owned(),
            profile: bundle.manifest.config.profile.clone(),
            emit: bundle.manifest.config.emit.clone(),
            kind: bundle.manifest.config.kind.clone(),
            crate_types: bundle.manifest.config.crate_types.clone(),
            consumer: stow_types::upload_plan::ConsumerInputs::stock(),
            build_script: stow_types::upload_plan::BuildScriptInputs::default(),
            allowed_supersets: std::collections::BTreeSet::new(),
            non_additive_features: std::collections::BTreeSet::new().into(),
        };

        let mut tally = super::LookupTally::default();
        let inv_env = crate::daemon::wrapper::InvocationEnv::default();
        let served = super::try_serve_local_semantic_cached_bundle_in_tiers(
            &config,
            &parsed,
            &super::UnitSource::CratesIo {
                package: "anyhow".to_owned(),
                version: "1.0.103".to_owned(),
            },
            &semantic_request,
            None,
            None,
            &inv_env,
            &[crate::state_db::CacheTier::CratesIo],
            super::ClosureMemo::default(),
            &mut tally,
        )
        .await;
        assert!(served.is_none(), "another version's entry cannot serve");
        assert!(
            tally.failures.is_empty(),
            "finding no entry for this invocation is not a failure"
        );

        let summary = crate::stats::read_summary(&config)
            .await
            .expect("read the stats summary");
        assert_eq!(
            summary.rust_lookups(),
            0,
            "an entry of another version records no outcome for the crate"
        );
    }

    /// A `StowConfig` whose every path and endpoint is a throwaway — the
    /// env-base tests' shared fixture. Its windows outlast any test, so a
    /// slice written fresh stays fresh and a negative-cache entry stays
    /// recorded however slow the runner; a test that wants either expired
    /// sets it to zero (stow#806).
    fn env_base_test_config(dir: &tempfile::TempDir) -> crate::config::StowConfig {
        crate::config::StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url: "http://127.0.0.1:9".to_owned(),
            registry_base_url: "http://127.0.0.1:9".to_owned(),
            cache_dir: dir.path().join("cache"),
            request_timeout: std::time::Duration::from_millis(50),
            negative_cache_ttl: std::time::Duration::from_mins(10),
            circuit_reset_after: std::time::Duration::from_mins(10),
            circuit_trip_threshold: 1,
            artifact_cache_max_bytes: 1,
            index_refresh_interval: std::time::Duration::from_mins(10),
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: crate::config::VerifyMode::GithubCi,
            switches: crate::config::Switches::default(),
            state_db: crate::state_db::StateDb::default(),
            trust_material: std::sync::Arc::default(),
            registry_http: std::sync::Arc::default(),
            artifact_cache_staging: std::sync::Arc::default(),
            version_leases: crate::artifact_cache::SharedVersionLeases::default(),
            bucket: None,
            bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
            non_additive_cache: std::sync::Arc::default(),
            stats_buffer: None,
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
        }
    }

    #[tokio::test]
    async fn parallel_feature_lookups_share_one_scan_per_source() {
        use stow_types::non_additive::FeatureEvidence;
        let tmp = tempfile::tempdir().unwrap();
        let config = env_base_test_config(&tmp);
        let dir = tmp.path().join("source");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("Cargo.toml"), "[features]\nmode = []\n").unwrap();
        std::fs::write(
            dir.join("src/lib.rs"),
            "#[cfg(not(feature = \"mode\"))] pub fn f() {}",
        )
        .unwrap();
        let load = || super::cached_non_additive_features(&config, dir.clone());
        let expected = FeatureEvidence::from(std::collections::BTreeSet::from(["mode".to_owned()]));
        let (host, target) = tokio::join!(load(), load());
        assert_eq!(host, expected);
        assert_eq!(target, expected);
        let missing = tmp.path().join("missing");
        assert_eq!(
            super::cached_non_additive_features(&config, missing).await,
            FeatureEvidence::default()
        );
        let cache = config.non_additive_cache.read().unwrap();
        assert_eq!(cache.len(), 2);
        assert_eq!(cache[&dir].get(), Some(&expected));
    }

    /// The shared `rustc -vV` the driver hands these tests.
    fn test_shared_vv() -> crate::rustc_args::SharedRustcVv {
        crate::rustc_args::shared_rustc_vv(
            std::ffi::OsString::from("rustc"),
            crate::session_env::SessionEnv::of_this_process()
                .expect("the test process's environment"),
        )
    }

    /// A build's `WrapperEnvCache` over the test machine's own rustc,
    /// with no config and no base.
    async fn test_cache() -> super::WrapperEnvCache {
        cache_with_toolchain(crate::toolchain::BuildToolchain::for_tests().await)
    }

    async fn serve_cache(target: &str, release: &str) -> super::WrapperEnvCache {
        cache_with_toolchain(
            crate::toolchain::BuildToolchain::for_tests_with_facts(target, release).await,
        )
    }

    fn cache_with_toolchain(
        toolchain: std::sync::Arc<crate::toolchain::BuildToolchain>,
    ) -> super::WrapperEnvCache {
        super::WrapperEnvCache::for_session(
            None,
            toolchain,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        )
    }

    /// The driver's toolchain and a cargo session's, resolved from the
    /// same rustc by the same code, carry the same facts — the
    /// machine's own host triple (never the consumer target a `--target`
    /// build compiles for) and the same release string — and the base
    /// built over the toolchain reads them from it.
    #[tokio::test]
    async fn the_driver_and_cargo_session_toolchains_agree() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = env_base_test_config(&dir);
        let build_rustc =
            crate::rustc_args::BuildRustc::Configured(std::ffi::OsString::from("rustc"));
        let env = crate::session_env::SessionEnv::of_this_process()
            .expect("the test process's environment");
        let driver = crate::toolchain::BuildToolchain::for_build(
            &build_rustc,
            None,
            &test_shared_vv(),
            &env,
        )
        .await
        .expect("the driver's toolchain resolves on a machine with rustc");
        let rustc = std::ffi::OsStr::new("rustc");
        let vv = crate::rustc_args::rustc_vv(rustc, &env)
            .await
            .expect("the opener's rustc answers -vV");
        let opener = crate::toolchain::BuildToolchain::for_opener(rustc, None, &vv, &env)
            .await
            .expect("the opener's toolchain resolves on the same rustc");
        assert_eq!(driver.rustc(), opener.rustc());
        assert_eq!(driver.host_target(), opener.host_target());
        assert_eq!(driver.release(), opener.release());
        let driver = std::sync::Arc::new(driver);
        let base = super::load_wrapper_env_base(config, &driver)
            .await
            .expect("the env base builds over the toolchain");
        assert_eq!(base.host_target(), driver.host_target());
        assert_eq!(base.rustc_version(), driver.release());
    }

    /// An empty index under the fixture header — the slice-memo tests
    /// need a cached slice's presence, not its rows (stow#735).
    fn empty_test_index(target: &str, rustc: &str) -> stow_types::index::ArtifactIndex {
        stow_types::index::ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: stow_types::index::ArtifactIndexHeader {
                format_version: stow_types::index::ARTIFACT_INDEX_FORMAT_VERSION,
                target: stow_types::identity::TargetTriple::parse(target).expect("target"),
                rustc_version: stow_types::identity::WireRustcVersion::parse(rustc)
                    .expect("rustc version"),
                rustc_full_version: Some(crate::toolchain::BuildToolchain::test_full_version(
                    rustc,
                )),
                provisional: false,
                generated_at: "2026-10-14T00:00:00Z".to_owned(),
                generation: 1,
                row_count: 0,
            },
            rows: Vec::new(),
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        }
    }

    /// stow#735: a slice the build is still fetching is not "absent"
    /// yet — the first lookup parks on `serve_map_ready`, reads the
    /// cache once more when the fetch settles, and that second answer
    /// is what the memo keeps.
    #[tokio::test]
    async fn a_missing_slice_waits_for_the_builds_fetch() {
        const TARGET: &str = "x86_64-unknown-linux-gnu";
        const RUSTC: &str = "1.91.1";
        let dir = tempfile::tempdir().expect("tempdir");
        let config = env_base_test_config(&dir);
        let cache = test_cache().await;
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::pending());

        // The lookup starts while the slice is still absent: it must
        // not answer before the build's fetch has settled — it parks on
        // the signal, and from there only the settle answers it.
        let mut lookup = std::pin::pin!(cache.slice(&config, TARGET, RUSTC, &signal));
        tokio::select! {
            biased;
            _ = &mut lookup => {
                panic!("the lookup answered while the build's fetch was still in flight")
            }
            () = signal.parked(1) => {}
        }
        let digest = crate::index::write_cached_test_slice(
            &config,
            TARGET,
            RUSTC,
            &empty_test_index(TARGET, RUSTC),
        )
        .await
        .expect("write the slice the fetch landed");
        signal.complete();
        let memo = lookup.await.expect("read the cached slice");
        let (slice, fetch_pending) = memo.read();
        assert_eq!(
            slice
                .expect("the slice the fetch landed is served")
                .slice
                .manifest_digest
                .as_deref(),
            Some(digest.as_str())
        );
        assert!(
            !fetch_pending,
            "the fetch the fill-time wait covered has settled"
        );
    }

    /// stow#735: once the build's fetch has settled, absence is final —
    /// the memoized `None` answers every later lookup for the build,
    /// even after a slice lands.
    #[tokio::test]
    async fn a_settled_absence_is_memoized_for_the_build() {
        const TARGET: &str = "x86_64-unknown-linux-gnu";
        const RUSTC: &str = "1.91.1";
        let dir = tempfile::tempdir().expect("tempdir");
        let config = env_base_test_config(&dir);
        let cache = test_cache().await;
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());

        assert!(
            cache
                .slice(&config, TARGET, RUSTC, &signal)
                .await
                .expect("read the cached slice")
                .read()
                .0
                .is_none(),
            "no slice once the fetch has settled reads as absent"
        );
        crate::index::write_cached_test_slice(
            &config,
            TARGET,
            RUSTC,
            &empty_test_index(TARGET, RUSTC),
        )
        .await
        .expect("write a slice after the settled answer");
        assert!(
            cache
                .slice(&config, TARGET, RUSTC, &signal)
                .await
                .expect("read the cached slice")
                .read()
                .0
                .is_none(),
            "the settled absence is memoized for the rest of the build"
        );
    }

    /// stow#797: a stale-but-readable slice memoizes at once — a hit on
    /// it never waits for the in-flight fetch — and the memo carries the
    /// pending flag the miss path reads.
    #[tokio::test]
    async fn a_pending_slice_memoizes_at_once_flagged() {
        const TARGET: &str = "x86_64-unknown-linux-gnu";
        const RUSTC: &str = "1.91.1";
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = env_base_test_config(&dir);
        // A zero interval keeps every cached slice's fetch pending —
        // the rule `fetch_slice` itself applies (stow#788).
        config.index_refresh_interval = std::time::Duration::ZERO;
        let digest = crate::index::write_cached_test_slice(
            &config,
            TARGET,
            RUSTC,
            &empty_test_index(TARGET, RUSTC),
        )
        .await
        .expect("write the stale slice");
        let cache = test_cache().await;
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::pending());

        // The signal stays pending for the whole test: if the fill
        // waited on it, this read could never answer.
        let memo = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            cache.slice(&config, TARGET, RUSTC, &signal),
        )
        .await
        .expect("a readable slice answers without waiting on the fetch")
        .expect("read the cached slice");
        let (slice, fetch_pending) = memo.read();
        assert_eq!(
            slice
                .expect("the stale slice serves")
                .slice
                .manifest_digest
                .as_deref(),
            Some(digest.as_str())
        );
        assert!(
            fetch_pending,
            "a slice whose fetch is in flight memoizes flagged pending"
        );
    }

    #[tokio::test]
    async fn a_cached_hit_tracks_replacements_during_and_after_a_fetch() {
        let target = "x86_64-unknown-linux-gnu";
        let rustc = "1.91.1";
        let metadata = "0123456789abcdef";
        let dir = tempfile::tempdir().unwrap();
        let mut config = env_base_test_config(&dir);
        config.index_refresh_interval = std::time::Duration::ZERO;
        let mut index = empty_test_index(target, rustc);
        index.rows.push(crate::index::index_test_row(metadata));
        index.header.row_count = 1;
        crate::index::write_cached_test_slice(&config, target, rustc, &index)
            .await
            .unwrap();
        let cache = test_cache().await;
        let signal = crate::facade::ServeMapSignal::pending();
        let lookup = || cache.slice(&config, target, rustc, &signal);
        let memo = lookup().await.unwrap();
        let (old, pending) = memo.read();
        let old = old.unwrap();
        assert!(pending && old.exact_rows(metadata).next().is_some());

        // A different session has already verified another instance.
        index.header.generation += 1;
        index.rows[0].output_instance = Some("b".repeat(64));
        crate::index::write_cached_test_slice(&config, target, rustc, &index)
            .await
            .unwrap();
        cache
            .held_slices
            .cached_slice(&config, target, rustc)
            .await
            .unwrap()
            .unwrap();
        let (other, pending) = lookup().await.unwrap().read();
        let other = other.unwrap();
        assert!(pending);
        assert_eq!(
            other.exact_rows(metadata).next().unwrap().output_instance,
            index.rows[0].output_instance
        );

        // Our fetch removes the row. There has been no intervening miss.
        index.header.generation += 1;
        index.rows.clear();
        index.header.row_count = 0;
        crate::index::write_cached_test_slice(&config, target, rustc, &index)
            .await
            .unwrap();
        signal.complete();
        let (latest, pending) = lookup().await.unwrap().read();
        let latest = latest.unwrap();
        assert!(!pending && latest.exact_rows(metadata).next().is_none());
        assert!(std::sync::Arc::ptr_eq(
            &latest,
            &lookup().await.unwrap().read().0.unwrap()
        ));

        // A later build can also republish after this session settled.
        index.header.generation += 1;
        index.rows.push(crate::index::index_test_row(metadata));
        index.header.row_count = 1;
        crate::index::write_cached_test_slice(&config, target, rustc, &index)
            .await
            .unwrap();
        let republished = cache
            .held_slices
            .cached_slice_index(&config, target, rustc)
            .await
            .unwrap()
            .unwrap();
        let (current, pending) = lookup().await.unwrap().read();
        assert!(!pending && std::sync::Arc::ptr_eq(&republished, &current.unwrap()));
    }

    /// The wrapper environment a remote-serve test needs: a real env
    /// base over `config`, the build's `env_cache`, and an exact-only
    /// request keyed by `c_metadata` — the dead test registry stands in
    /// for the edge (stow#797).
    async fn serve_env<'a>(
        config: &crate::config::StowConfig,
        env_cache: &'a super::WrapperEnvCache,
        target: &str,
        rustc_version: &str,
        c_metadata: &str,
    ) -> super::WrapperEnvironment<'a> {
        config.ensure_dirs().await.expect("ensure cache dirs");
        let env_base = std::sync::Arc::new(super::WrapperEnvBase {
            toolchain: env_cache.toolchain.clone(),
            config: config.clone(),
            _version_lease: crate::prepare_local_cache(config, rustc_version)
                .await
                .expect("prepare local cache"),
        });
        super::WrapperEnvironment {
            unit: crate::index::UnitPreference {
                side: None,
                invocation: super::UnitInvocation::Native,
            },
            env_base,
            env_cache,
            circuit_tripped: false,
            target: target.to_owned(),
            rustc_version: rustc_version.to_owned(),
            cache_key: format!("{target}/{rustc_version}/{c_metadata}"),
            request_c_metadata: c_metadata.to_owned(),
            requires_expansion: false,
            semantic_request: tokio::sync::OnceCell::new(),
            local_fingerprint: tokio::sync::OnceCell::new(),
            host_glibc: None,
            source: super::UnitSource::CratesIo {
                package: "anyhow".to_owned(),
                version: "1.0.104".to_owned(),
            },
        }
    }

    /// The `BuildContext` the serve tests drive — no policy, no
    /// analysis facts, `serve_map_ready` under the test's control.
    fn serve_ctx(
        serve_map_ready: &std::sync::Arc<crate::facade::ServeMapSignal>,
    ) -> super::BuildContext {
        super::BuildContext {
            local_marks: None,
            allowed: None,
            public_cache_target: None,
            public_cache_disabled: false,
            cache: crate::config::CacheLayers::default(),
            analysis: std::sync::Arc::new(std::sync::OnceLock::from(super::AnalysisFacts {
                semantic_fallback_enabled: false,
                unit_nodes: None,
                prefetch_candidates: std::collections::BTreeMap::new(),
            })),
            serve_map: crate::facade::ServeMapView::absent(),
            serve_map_ready: std::sync::Arc::clone(serve_map_ready),
            policy_ready: std::sync::Arc::new(crate::facade::ServeMapSignal::settled()),
            analysis_ready: std::sync::Arc::new(crate::facade::ServeMapSignal::settled()),
            in_flight: crate::daemon::session::handler::InFlightUnits::default(),
            registry_sources: crate::RegistrySources::CargoConfig(
                std::iter::once("index.crates.io".to_owned()).collect(),
            ),
            cargo_home: None,
        }
    }

    /// The argv of one registry lib unit — enough for the parser; the
    /// serves themselves key on `request.c_metadata`.
    fn serve_args(target: &str, c_metadata: &str) -> Vec<OsString> {
        vec![
            OsString::from("--crate-name"),
            OsString::from("demo"),
            OsString::from("--crate-type"),
            OsString::from("lib"),
            OsString::from("--emit"),
            OsString::from("dep-info,metadata,link"),
            OsString::from("-C"),
            OsString::from(format!("metadata={c_metadata}")),
            OsString::from("--target"),
            OsString::from(target),
            OsString::from("lib.rs"),
        ]
    }

    /// stow#1044: a downloaded bundle that cannot be materialized locally
    /// is a local failure — the transport worked — so it is reported and
    /// evicted but never counted against the circuit breaker (threshold 1
    /// here, so a single recorded failure would trip it).
    #[tokio::test]
    async fn a_local_materialization_failure_leaves_the_circuit_closed() {
        const TARGET: &str = "aarch64-apple-darwin";
        const RUSTC: &str = "1.91.1";
        const C_METADATA: &str = "aabbccddeeff0011";
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;
        let env_cache = serve_cache(TARGET, RUSTC).await;
        let env = serve_env(&config, &env_cache, TARGET, RUSTC, C_METADATA).await;
        let request = crate::fetch::FetchRequest {
            target: TARGET,
            rustc_version: RUSTC,
            c_metadata: C_METADATA,
        };
        let bundle = crate::artifact_cache::tests::sample_bundle(
            C_METADATA,
            "libdemo-aabbccddeeff0011.rmeta",
        );
        let cached = crate::artifact_cache::store_downloaded_bundle(&config, &request, &bundle)
            .await
            .expect("store the bundle");
        // The argv carries no `--out-dir`, so materializing must fail.
        let parsed =
            ParsedRustcArgs::parse(&serve_args(TARGET, C_METADATA)).expect("parse the unit args");
        let mut tally = super::LookupTally::default();

        let served =
            super::materialize_downloaded_bundle(&env, &parsed, &request, cached, &mut tally).await;

        assert!(served.is_none());
        assert_eq!(
            tally.failures.len(),
            1,
            "the failure is still reported: {:?}",
            tally.failures
        );
        let reported = tally.failures[0].to_string();
        assert!(
            reported.starts_with("downloaded bundle materialize failed: "),
            "the report names the stage and the reason: {reported}"
        );
        assert!(
            !crate::circuit::is_tripped(&config)
                .await
                .expect("read the circuit"),
            "a local materialization failure opened the circuit"
        );
    }

    /// The exact-serve lookup of the sample bundle's row against `edge`,
    /// in a build whose circuit trips only at five failures: the lookup's
    /// tally and the failures the circuit counted afterwards.
    async fn exact_serve_against(
        edge: &crate::test_edge::StubEdge,
        row_digest: String,
    ) -> (super::LookupTally, i64) {
        const TARGET: &str = "aarch64-apple-darwin";
        const RUSTC: &str = "1.91.1";
        const C_METADATA: &str = "aabbccddeeff0011";
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = env_base_test_config(&dir);
        edge.configure(&mut config);
        config.circuit_trip_threshold = 5;
        let mut index = empty_test_index(TARGET, RUSTC);
        let mut row = crate::index::index_test_row(C_METADATA);
        row.bundle_digest = row_digest;
        index.rows.push(row);
        index.header.row_count = 1;
        crate::index::write_cached_test_slice(&config, TARGET, RUSTC, &index)
            .await
            .expect("write the slice");
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());
        let env_cache = serve_cache(TARGET, RUSTC).await;
        let env = serve_env(&config, &env_cache, TARGET, RUSTC, C_METADATA).await;
        let ctx = serve_ctx(&signal);
        let parsed =
            ParsedRustcArgs::parse(&serve_args(TARGET, C_METADATA)).expect("parse the unit args");
        let request = crate::fetch::FetchRequest {
            target: TARGET,
            rustc_version: RUSTC,
            c_metadata: C_METADATA,
        };
        let invocation_env = crate::daemon::wrapper::InvocationEnv::default();
        let mut tally = super::LookupTally::default();
        Box::pin(super::try_remote_serves(
            &env,
            &parsed,
            &request,
            &ctx,
            true,
            &invocation_env,
            &mut tally,
        ))
        .await;
        let pool = config.state_db_pool().await.expect("state db");
        let failures = sqlx::query_scalar::<_, i64>(
            "SELECT consecutive_failures FROM circuit_state WHERE singleton = 1",
        )
        .fetch_optional(&pool)
        .await
        .expect("read the circuit row")
        .unwrap_or(0);
        (tally, failures)
    }

    /// stow#1455: a download that fails on every attempt counts against
    /// the circuit once — after its retries — not once per attempt.
    #[tokio::test]
    async fn an_exhausted_download_charges_the_circuit_once() {
        let digest = format!("sha256:{:0>64}", "ab");
        let edge = crate::test_edge::serve(vec![crate::test_edge::Route {
            path: "",
            status: "503 Service Unavailable",
            body: Vec::new(),
        }]);
        let (tally, failures) = exact_serve_against(&edge, digest).await;
        assert_eq!(edge.requests().len(), 4, "the first try and three retries");
        assert_eq!(failures, 1, "the circuit counted each attempt");
        assert_eq!(tally.failures.len(), 1, "{:?}", tally.failures);
        assert!(
            tally.failures[0]
                .to_string()
                .starts_with("exact bundle fetch failed: "),
            "{:?}",
            tally.failures
        );
    }

    /// stow#1455: a download whose first answer is cut off mid-body and
    /// whose retry succeeds is a transport success — nothing counts
    /// against the circuit and no fetch failure is reported.
    #[tokio::test]
    async fn a_download_that_recovers_leaves_the_circuit_untouched() {
        let tar = crate::fetch::tests::sample_bundle_tar();
        let digest = format!(
            "sha256:{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&tar))
        );
        let edge = crate::test_edge::serve_with(move |_, answered| {
            let mut reply = crate::test_edge::Reply::new("200 OK", tar.clone());
            if answered == 0 {
                reply.cut_body_at = Some(tar.len() / 2);
            }
            reply
        });
        let (tally, failures) = exact_serve_against(&edge, digest).await;
        assert_eq!(edge.requests().len(), 2, "one cut-off answer, one retry");
        assert_eq!(failures, 0, "a recovered download charged the circuit");
        // The sample has the pinned digest but does not match the row's
        // compiler inputs. Neither that mismatch nor the recovered first
        // attempt is evidence of a network outage.
        let [failure] = tally.failures.as_slice() else {
            panic!("unexpected failures: {:?}", tally.failures);
        };
        assert!(
            failure
                .to_string()
                .starts_with("exact bundle identity check failed"),
            "{failure}"
        );
    }

    /// stow#797: a lookup that misses on a stale slice whose fetch is
    /// still in flight parks on `serve_map_ready`, writes no
    /// negative-cache entry while parked, and retries once on the
    /// fetched slice. Here the retry reaches the row's bundle fetch —
    /// which the dead test registry refuses (`tally.failures`) — and the
    /// memo serves the fresh row to every later invocation.
    #[tokio::test]
    async fn a_miss_on_a_pending_slice_retries_the_fetched_answer() {
        const TARGET: &str = "x86_64-unknown-linux-gnu";
        const RUSTC: &str = "1.91.1";
        const C_METADATA: &str = "cd800a14379e5df9";
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = env_base_test_config(&dir);
        // A zero interval keeps the cached slice's fetch pending — the
        // stale-slice miss this test drives (stow#788).
        config.index_refresh_interval = std::time::Duration::ZERO;
        crate::index::write_cached_test_slice(
            &config,
            TARGET,
            RUSTC,
            &empty_test_index(TARGET, RUSTC),
        )
        .await
        .expect("write the stale slice the build starts with");
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::pending());
        let env_cache = serve_cache(TARGET, RUSTC).await;
        let env = serve_env(&config, &env_cache, TARGET, RUSTC, C_METADATA).await;
        let ctx = serve_ctx(&signal);
        let parsed =
            ParsedRustcArgs::parse(&serve_args(TARGET, C_METADATA)).expect("parse the unit args");
        let request = crate::fetch::FetchRequest {
            target: TARGET,
            rustc_version: RUSTC,
            c_metadata: C_METADATA,
        };
        let mut tally = super::LookupTally::default();

        // The stale slice lacks the row, but its fetch is still in
        // flight — the miss must wait for it, not answer. The block
        // scopes the pinned future so its `tally` borrow ends before
        // the tally is checked.
        let invocation_env = crate::daemon::wrapper::InvocationEnv::default();
        let outcome = {
            let mut serve = std::pin::pin!(super::try_remote_serves(
                &env,
                &parsed,
                &request,
                &ctx,
                true,
                &invocation_env,
                &mut tally,
            ));
            tokio::select! {
                biased;
                _ = &mut serve => {
                    panic!("the lookup missed on a pending slice without waiting for the fetch")
                }
                () = signal.parked(1) => {}
            }
            assert!(
                !crate::circuit::negative_cache_contains(&config, &env.cache_key)
                    .await
                    .expect("read the negative cache"),
                "a pending miss wrote a negative-cache entry"
            );

            // The fetch lands the row the stale slice lacked, then the
            // map settles — the order the enrichment writes it.
            let mut index = empty_test_index(TARGET, RUSTC);
            index.rows.push(crate::index::index_test_row(C_METADATA));
            index.header.row_count = 1;
            crate::index::write_cached_test_slice(&config, TARGET, RUSTC, &index)
                .await
                .expect("write the slice the fetch landed");
            signal.complete();
            serve.await
        };

        // The retry finds the row: the bundle fetch it then pays fails
        // on the dead test registry, which `tally.failures` records.
        assert!(matches!(outcome, super::RemoteServe::Miss));
        assert!(
            !tally.failures.is_empty(),
            "the retry must reach the fetched row's bundle fetch"
        );

        // And the memo now serves the fetched slice to the whole build.
        let (slice, fetch_pending) = env_cache
            .slice(&config, TARGET, RUSTC, &signal)
            .await
            .expect("read the memoized slice")
            .read();
        assert!(!fetch_pending, "the settled fetch is no longer pending");
        assert!(
            slice
                .expect("the fetched slice")
                .exact_rows(C_METADATA)
                .next()
                .is_some(),
            "later invocations see the row the fetch landed"
        );
    }

    /// stow#797: a miss on a slice whose fetch is not pending is the old
    /// answer — immediate, `serve_map_ready` never awaited, and the
    /// negative cache records it as it always has.
    #[tokio::test]
    async fn a_miss_on_a_settled_slice_never_waits() {
        const TARGET: &str = "x86_64-unknown-linux-gnu";
        const RUSTC: &str = "1.91.1";
        const C_METADATA: &str = "cd800a14379e5df9";
        let dir = tempfile::tempdir().expect("tempdir");
        let config = env_base_test_config(&dir);
        crate::index::write_cached_test_slice(
            &config,
            TARGET,
            RUSTC,
            &empty_test_index(TARGET, RUSTC),
        )
        .await
        .expect("write the fresh slice");
        // The signal stays pending for the whole test — a wait on it
        // would hang, so the timeout *is* the assertion.
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::pending());
        let env_cache = serve_cache(TARGET, RUSTC).await;
        let env = serve_env(&config, &env_cache, TARGET, RUSTC, C_METADATA).await;
        let ctx = serve_ctx(&signal);
        let parsed =
            ParsedRustcArgs::parse(&serve_args(TARGET, C_METADATA)).expect("parse the unit args");
        let request = crate::fetch::FetchRequest {
            target: TARGET,
            rustc_version: RUSTC,
            c_metadata: C_METADATA,
        };
        let mut tally = super::LookupTally::default();

        let invocation_env = crate::daemon::wrapper::InvocationEnv::default();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            super::try_remote_serves(
                &env,
                &parsed,
                &request,
                &ctx,
                true,
                &invocation_env,
                &mut tally,
            ),
        )
        .await
        .expect("a miss on a settled slice must not wait on serve_map_ready");
        assert!(matches!(outcome, super::RemoteServe::Miss));
        assert_eq!(tally.failures, []);
        assert!(
            crate::circuit::negative_cache_contains(&config, &env.cache_key)
                .await
                .expect("read the negative cache"),
            "a settled miss records its negative-cache entry"
        );
    }

    /// Plain `cargo` sessions have an already-settled `serve_map_ready` with
    /// no background fetch in flight, so even a stale on-disk slice must never
    /// mark `fetch_pending = true` and trigger redundant refresh decodes.
    #[tokio::test]
    async fn settled_serve_map_never_marks_stale_slice_pending() {
        const TARGET: &str = "x86_64-unknown-linux-gnu";
        const RUSTC: &str = "1.91.1";
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = env_base_test_config(&dir);
        config.index_refresh_interval = std::time::Duration::ZERO;
        crate::index::write_cached_test_slice(
            &config,
            TARGET,
            RUSTC,
            &empty_test_index(TARGET, RUSTC),
        )
        .await
        .expect("write stale slice");

        let env_cache = test_cache().await;
        let settled = crate::facade::ServeMapSignal::settled();
        let memo = env_cache
            .slice(&config, TARGET, RUSTC, &settled)
            .await
            .expect("load stale slice with settled signal");
        let (slice, fetch_pending) = memo.read();
        assert!(slice.is_some());
        assert!(
            !fetch_pending,
            "an already-settled serve_map_ready has no in-flight fetch to wait for"
        );
    }

    /// Concurrent misses racing into `SliceMemo::refresh` after a pending
    /// fetch settles must coalesce to a single load and return the same
    /// shared `Arc<SliceIndex>`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_slice_memo_refresh_coalesces_to_one_slice() {
        const TARGET: &str = "x86_64-unknown-linux-gnu";
        const RUSTC: &str = "1.91.1";
        const C_METADATA: &str = "abcdef0123456789";
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = env_base_test_config(&dir);
        config.index_refresh_interval = std::time::Duration::ZERO;
        crate::index::write_cached_test_slice(
            &config,
            TARGET,
            RUSTC,
            &empty_test_index(TARGET, RUSTC),
        )
        .await
        .expect("write initial stale slice");

        let held = crate::index::HeldSlices::default();
        let env_cache = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            crate::toolchain::BuildToolchain::for_tests().await,
            held.clone(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::pending());
        let memo = env_cache
            .slice(&config, TARGET, RUSTC, &signal)
            .await
            .expect("load pending slice");
        assert!(
            memo.read().1,
            "pending signal with stale slice marks pending"
        );

        let mut updated = empty_test_index(TARGET, RUSTC);
        updated.rows.push(crate::index::index_test_row(C_METADATA));
        updated.header.row_count = 1;
        crate::index::write_cached_test_slice(&config, TARGET, RUSTC, &updated)
            .await
            .expect("commit updated slice");
        signal.complete();

        let results = futures_util::future::try_join_all((0..8).map(|_| {
            let memo = std::sync::Arc::clone(&memo);
            let config = config.clone();
            let held = held.clone();
            async move {
                memo.refresh(
                    &config,
                    &crate::index::slice_key(&config, TARGET, RUSTC),
                    &held,
                    true,
                )
                .await
            }
        }))
        .await
        .expect("all concurrent refreshes succeed");

        let first = results[0].as_ref().expect("refreshed slice");
        assert!(first.exact_rows(C_METADATA).next().is_some());
        for other in &results[1..] {
            let other = other.as_ref().expect("sibling refreshed slice");
            assert!(
                std::sync::Arc::ptr_eq(first, other),
                "concurrent refreshes must coalesce onto the same Arc<SliceIndex>"
            );
        }
        assert!(!memo.read().1, "fetch_pending must clear after refresh");
    }

    /// stow#615: the consumer's compile key is computed over the command
    /// line's `--cfg feature="…"` scan — the same bytes the builder's
    /// capture hands
    /// `stable_unit_identity_for_package` — whatever the
    /// unit graph's resolved set says. A build script's
    /// `cargo:rustc-cfg=feature="…"` output rides the scan and lands in
    /// the key; the graph never enters the identity at all.
    #[tokio::test]
    async fn the_compile_key_is_the_command_lines_scan() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = crate::config::StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url: "http://127.0.0.1:9".to_owned(),
            registry_base_url: "http://127.0.0.1:9".to_owned(),
            cache_dir: tempdir.path().to_path_buf(),
            request_timeout: std::time::Duration::from_millis(200),
            negative_cache_ttl: std::time::Duration::ZERO,
            circuit_reset_after: std::time::Duration::ZERO,
            circuit_trip_threshold: 1,
            artifact_cache_max_bytes: 0,
            index_refresh_interval: std::time::Duration::ZERO,
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: crate::config::VerifyMode::GithubCi,
            switches: crate::config::Switches::default(),
            state_db: crate::state_db::StateDb::default(),
            trust_material: std::sync::Arc::default(),
            registry_http: std::sync::Arc::default(),
            artifact_cache_staging: std::sync::Arc::default(),
            version_leases: crate::artifact_cache::SharedVersionLeases::default(),
            bucket: None,
            bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
            non_additive_cache: std::sync::Arc::default(),
            stats_buffer: None,
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
        };
        // A scan shaped like a build-script crate's: `default` resolved
        // plus `probe_from_build_script` the script printed itself.
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "lexicon",
            "--crate-type",
            "lib",
            "--emit",
            "dep-info,metadata,link",
            "--cfg",
            "feature=\"default\"",
            "--cfg",
            "feature=\"probe_from_build_script\"",
            "-C",
            "metadata=abc123",
            "-C",
            "extra-filename=-xyz789",
            "/root/.cargo/registry/src/index.crates.io-0123abcd/lexicon-0.9.6/src/lib.rs",
        ]))
        .expect("parse rustc args");

        let (identity, _reach) = super::build_stable_exact_identity(
            &config,
            &super::MacroFreeOutputs::default(),
            &parsed,
            &stow_types::public_cache::UnitSource::CratesIo {
                package: "lexicon".to_owned(),
                version: "0.9.6".to_owned(),
            },
            false,
            "x86_64-unknown-linux-gnu",
            "1.99.0",
        )
        .await
        .expect("identity resolves")
        .identity
        .expect("registry unit");

        // The builder's key for the same command line: the capture path
        // serializes the scan and hashes it into the compile key
        // verbatim.
        let scan_features_json =
            serde_json::to_string(&parsed.features.iter().cloned().collect::<Vec<_>>())
                .expect("serialize the scan");
        let builder_identity = stow_types::public_cache::stable_unit_identity_for_package(
            &parsed,
            "lexicon",
            "0.9.6",
            "x86_64-unknown-linux-gnu",
            "1.99.0",
            &scan_features_json,
            "[]",
        )
        .expect("builder identity");
        assert_eq!(identity.compile_key, builder_identity.compile_key);
        assert_eq!(identity.c_metadata, builder_identity.c_metadata);
        assert_eq!(
            scan_features_json, "[\"default\",\"probe_from_build_script\"]",
            "the scan, not the resolved set, is what the key covers"
        );
    }

    /// stow#618: a dependent's post-compile bookkeeping must wait for the
    /// bookkeeping of the dependencies it was built against — an
    /// `--extern` whose rows are still being written is a pending write,
    /// not a missing one. These tests drive the daemon's request path —
    /// the same `answer_and_book` every wrapper connection runs — with
    /// `Plan` and `Compiled` requests, a real `Session`, and a temp-dir
    /// cache: cargo-free end to end, one [`Conn`] per wrapper connection.
    mod in_flight_ordering {
        use std::ffi::{OsStr, OsString};
        use std::path::Path;
        use std::sync::Arc;
        use std::time::Duration;

        use crate::daemon::session::Session;
        use crate::daemon::session::handler::{self as server, Handler as _};
        use crate::daemon::wrapper::{Answer, Compiled, DepInfoProbed, Plan, Request};
        use crate::{AnalysisFacts, BuildContext};

        /// A `tracing` writer whose buffer the test can inspect — the
        /// assertions on what the post-compile logged read it back.
        #[derive(Clone)]
        struct SharedLog(Arc<std::sync::Mutex<Vec<u8>>>);

        impl SharedLog {
            fn text(&self) -> String {
                String::from_utf8_lossy(&self.0.lock().expect("log buffer")).into_owned()
            }
        }

        impl std::io::Write for SharedLog {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("log buffer").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        /// The global default under every capture: it enables nothing and
        /// answers every callsite "sometimes", so each event asks the
        /// dispatcher current on its own thread.
        ///
        /// tracing-core caches a callsite's interest process-wide when the
        /// callsite is first reached. While a single dispatcher is
        /// registered it takes that interest from whichever thread got
        /// there first: a concurrent test thread with no subscriber caches
        /// `never` for a production callsite a capture on another thread is
        /// waiting for, and the capture never sees the event. With this
        /// subscriber as the global default no thread answers `never`.
        struct UndecidedInterest;

        impl tracing::Subscriber for UndecidedInterest {
            fn register_callsite(
                &self,
                _: &'static tracing::Metadata<'static>,
            ) -> tracing::subscriber::Interest {
                tracing::subscriber::Interest::sometimes()
            }
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                false
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, _: &tracing::Event<'_>) {}
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }

        /// Capture this thread's events at `level` and above until the
        /// guard drops, immune to other tests reaching the same callsites
        /// first (see [`UndecidedInterest`]).
        fn capture_logs(level: tracing::Level) -> (SharedLog, tracing::subscriber::DefaultGuard) {
            // The first capture installs it and every later one finds it
            // in place: nothing else in the lib tests sets a global
            // default, so a refusal only means it is already there.
            let _ = tracing::subscriber::set_global_default(UndecidedInterest);
            let log = SharedLog(Arc::new(std::sync::Mutex::new(Vec::new())));
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(level)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            (log, tracing::subscriber::set_default(subscriber))
        }

        /// The shared `--out-dir` both fixture units compile into, cargo's
        /// deps-dir shape.
        const HOST_TARGET: &str = "aarch64-apple-darwin";
        const RUSTC_VERSION: &str = "1.91.1";

        fn test_config(root: &Path) -> crate::config::StowConfig {
            crate::config::StowConfig {
                cache: crate::config::CacheLayers::default(),
                edge_url: "http://127.0.0.1:9".to_owned(),
                registry_base_url: "http://127.0.0.1:9".to_owned(),
                cache_dir: root.join(".stow"),
                request_timeout: Duration::from_millis(200),
                // Long enough that a recorded miss is still there when a
                // test reads it back.
                negative_cache_ttl: Duration::from_mins(10),
                circuit_reset_after: Duration::ZERO,
                circuit_trip_threshold: 1,
                artifact_cache_max_bytes: u64::MAX,
                index_refresh_interval: Duration::ZERO,
                build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
                build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
                build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
                fuse: false,
                verify_mode: crate::config::VerifyMode::GithubCi,
                switches: crate::config::Switches::default(),
                state_db: crate::state_db::StateDb::default(),
                trust_material: std::sync::Arc::default(),
                registry_http: std::sync::Arc::default(),
                artifact_cache_staging: std::sync::Arc::default(),
                version_leases: crate::artifact_cache::SharedVersionLeases::default(),
                bucket: None,
                bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
                non_additive_cache: std::sync::Arc::default(),
                stats_buffer: None,
                inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
                exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
            }
        }

        /// The argv a rustc-wrapper frame carries for one registry lib
        /// unit; `metadata` is cargo's `-C metadata`, which names the
        /// output files and the externs that point at them.
        fn unit_args(
            registry_src: &Path,
            out_dir: &Path,
            package: &str,
            version: &str,
            metadata: &str,
            externs: &[(&str, &Path)],
        ) -> Vec<OsString> {
            let mut argv = vec![
                OsString::from("--crate-name"),
                OsString::from(package.replace('-', "_")),
                OsString::from("--crate-type"),
                OsString::from("lib"),
                OsString::from("--emit"),
                OsString::from("dep-info,metadata,link"),
                OsString::from("--out-dir"),
                out_dir.as_os_str().to_os_string(),
                OsString::from("-C"),
                OsString::from(format!("metadata={metadata}")),
                OsString::from("-C"),
                OsString::from(format!("extra-filename=-{metadata}")),
                OsString::from("--target"),
                OsString::from(HOST_TARGET),
                registry_src
                    .join(format!(
                        "index.crates.io-0123abcd/{package}-{version}/src/lib.rs"
                    ))
                    .into_os_string(),
            ];
            for (name, path) in externs {
                argv.push(OsString::from(format!(
                    "--extern={name}={}",
                    path.display()
                )));
            }
            argv
        }

        fn fixture_source(args: &[OsString]) -> &Path {
            args.iter()
                .map(Path::new)
                .find(|path| path.extension().is_some_and(|ext| ext == "rs"))
                .expect("fixture source")
        }

        fn fixture_dep_info(args: &[OsString]) -> String {
            let escaped = crate::dep_info::escape_dep_info_path(fixture_source(args)).unwrap();
            format!("unit: {escaped}\n")
        }

        /// The output files a successful rustc would have left behind.
        fn write_outputs(out_dir: &Path, package: &str, metadata: &str, args: &[OsString]) {
            let stem = package.replace('-', "_");
            std::fs::write(
                out_dir.join(format!("lib{stem}-{metadata}.rlib")),
                b"rlib-bytes",
            )
            .expect("write rlib");
            std::fs::write(
                out_dir.join(format!("lib{stem}-{metadata}.rmeta")),
                b"rmeta-bytes",
            )
            .expect("write rmeta");
            std::fs::write(
                out_dir.join(format!("{stem}-{metadata}.d")),
                fixture_dep_info(args),
            )
            .expect("write dep-info");
        }

        /// A `Session` over a temp-dir config and the fixture's
        /// toolchain facts, so `observed` and `plan` never touch the
        /// process environment or probe a toolchain.
        async fn fixture(
            root: &Path,
        ) -> (
            crate::config::StowConfig,
            server::InFlightUnits,
            Arc<Session>,
        ) {
            fixture_covering(root, &[]).await
        }

        /// A serve map that covers exactly the target-side crates in
        /// `names`, at any version: the plans of every other registry
        /// unit compile without a lookup.
        fn serve_map_covering(names: &[&str]) -> crate::facade::ServeMapView {
            crate::facade::serve_map_cell(Some(crate::facade::ServeMap {
                target: names
                    .iter()
                    .map(|name| ((*name).to_owned(), "*".to_owned()))
                    .collect(),
                host: Vec::new(),
                pending: false,
            }))
            .1
        }

        /// [`fixture`] whose serve map covers the crates in `covered`.
        async fn fixture_covering(
            root: &Path,
            covered: &[&str],
        ) -> (
            crate::config::StowConfig,
            server::InFlightUnits,
            Arc<Session>,
        ) {
            fixture_ctx(root, |in_flight| {
                build_ctx(in_flight, serve_map_covering(covered), None)
            })
            .await
        }

        /// The fixtures' `BuildContext`: everything settled, the given
        /// serve map, and the cache policy gate on `policy_dir` when
        /// there is one.
        fn build_ctx(
            in_flight: &server::InFlightUnits,
            serve_map: crate::facade::ServeMapView,
            local_marks: Option<Arc<crate::provenance::LocalBuildMarks>>,
        ) -> BuildContext {
            BuildContext {
                serve_map,
                local_marks,
                allowed: None,
                public_cache_target: Some(HOST_TARGET.to_owned()),
                public_cache_disabled: false,
                cache: crate::config::CacheLayers::default(),
                analysis: std::sync::Arc::new(std::sync::OnceLock::from(AnalysisFacts {
                    semantic_fallback_enabled: false,
                    unit_nodes: None,
                    prefetch_candidates: std::collections::BTreeMap::new(),
                })),
                serve_map_ready: std::sync::Arc::new(crate::facade::ServeMapSignal::settled()),
                policy_ready: std::sync::Arc::new(crate::facade::ServeMapSignal::settled()),
                analysis_ready: std::sync::Arc::new(crate::facade::ServeMapSignal::settled()),
                in_flight: in_flight.clone(),
                registry_sources: crate::RegistrySources::CargoConfig(
                    std::iter::once("index.crates.io".to_owned()).collect(),
                ),
                cargo_home: None,
            }
        }

        /// [`fixture`] with the caller's `BuildContext` — the
        /// policy-race tests drive `policy_dir`/`policy_ready`
        /// (stow#788).
        async fn fixture_ctx(
            root: &Path,
            ctx: impl FnOnce(&server::InFlightUnits) -> BuildContext,
        ) -> (
            crate::config::StowConfig,
            server::InFlightUnits,
            Arc<Session>,
        ) {
            let config = test_config(root);
            config.ensure_dirs().await.expect("ensure cache dirs");
            // The fixture's toolchain carries the fixture's facts, not the
            // machine rustc's a probe would read.
            let toolchain =
                crate::toolchain::BuildToolchain::for_tests_with_facts(HOST_TARGET, RUSTC_VERSION)
                    .await;
            let in_flight = server::InFlightUnits::default();
            let env_cache = crate::WrapperEnvCache::for_session(
                Some(config.clone()),
                toolchain,
                crate::index::HeldSlices::default(),
                crate::toolchain::ToolchainFileHashCache::default(),
            );
            let handler = crate::daemon::session::Session::from_parts_for_tests(
                crate::daemon::session::TestParts {
                    env_cache,
                    ctx: ctx(&in_flight),
                    resolution_done: crate::ResolutionDone::pending(),
                    // The fixtures' units compile into `<root>/deps`.
                    roots: crate::daemon::session::invocation::OutputRoots::new(
                        root.to_path_buf(),
                        None,
                    ),
                    refusal_policy: crate::daemon::session::invocation::RefusalPolicy::FailBuild,
                },
                &root.join("sessions"),
            );
            (config, in_flight, handler)
        }

        /// One wrapper connection to the session: its requests go through
        /// the daemon's own `answer_and_book`, and dropping it is the
        /// connection ending — a compile it never reported completes its
        /// flight.
        struct Conn {
            session: Arc<Session>,
            flight: Option<server::Flight<<Session as server::Handler>::Pending>>,
        }

        impl Conn {
            fn open(session: &Arc<Session>) -> Self {
                Self {
                    session: Arc::clone(session),
                    flight: None,
                }
            }

            async fn ask(&mut self, request: Request) -> crate::daemon::wrapper::Answer {
                server::answer_and_book(
                    &self.session,
                    self.session.in_flight(),
                    self.session.reports(),
                    &mut self.flight,
                    request,
                )
                .await
            }

            /// Ask the session to plan one unit, which the fixtures' serve
            /// maps make a compile: the unit is in flight from here,
            /// until the connection reports it or ends.
            async fn plan(&mut self, args: &[OsString]) {
                let source = fixture_source(args);
                std::fs::create_dir_all(source.parent().unwrap()).unwrap();
                std::fs::write(source, "fn main() {}").unwrap();
                let plan = Plan::new(
                    OsStr::new("rustc"),
                    args,
                    crate::daemon::wrapper::InvocationEnv::for_tests(),
                );
                let mut answer = self.ask(Request::Plan(plan)).await;
                if let Answer::DepInfoProbe { ref expansion, .. } = answer {
                    use sha2::Digest as _;
                    let expansion_sha256 = expansion
                        .as_ref()
                        .map(|_| sha2::Sha256::digest(b"rmeta-bytes").into());
                    answer = self
                        .ask(Request::DepInfoProbed(DepInfoProbed {
                            dep_info: Some(fixture_dep_info(args)),
                            expansion_sha256,
                            error: None,
                        }))
                        .await;
                }
                assert!(
                    matches!(answer, Answer::Compile(_) | Answer::ContinueCompiler { .. }),
                    "a fixture miss is told to compile: {answer:?}"
                );
            }

            /// Report the compile the plan asked for and read the receipt —
            /// the receipt precedes the report's bookkeeping, so it
            /// returns while the bookkeeping may still be running.
            async fn compiled(&mut self, success: bool) {
                let answer = self
                    .ask(Request::Compiled(Compiled {
                        repeated_expansion: None,
                        success,
                        compile_millis: 0,
                        diagnostics: crate::daemon::wrapper::RustcDiagnostics::default(),
                        diagnostics_truncated: false,
                    }))
                    .await;
                assert_eq!(
                    answer,
                    crate::daemon::wrapper::Answer::Received,
                    "a report is answered with a receipt"
                );
            }
        }

        /// Wait until every report's bookkeeping the session spawned has
        /// run to its end, store included.
        async fn flush(session: &Session) {
            let abandoned = session.reports().drain(Duration::from_secs(30)).await;
            assert_eq!(abandoned, 0, "bookkeeping hung past the drain budget");
        }

        async fn stored_crates(config: &crate::config::StowConfig) -> Vec<String> {
            let mut crates = Vec::new();
            for tier in crate::state_db::CacheTier::ALL {
                let Some(connection) = config
                    .existing_tier_db_pool(tier)
                    .await
                    .expect("tier db pool")
                else {
                    continue;
                };
                crates.extend(
                    sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(
                        "SELECT crate_name FROM artifact_cache_entries ORDER BY crate_name"
                            .to_owned(),
                    ))
                    .fetch_all(&connection)
                    .await
                    .expect("list stored crates"),
                );
            }
            crates.sort();
            crates
        }

        /// The `BuildContext` a deferred build hands its session when
        /// the policy directory is seeded empty and the enrichment still
        /// owes it the coarse allow commit (stow#788).
        fn pending_policy_ctx(
            local_marks: Arc<crate::provenance::LocalBuildMarks>,
            allowed: crate::cache_policy::AllowSet,
            ready: &Arc<crate::facade::ServeMapSignal>,
            in_flight: &server::InFlightUnits,
        ) -> BuildContext {
            BuildContext {
                allowed: Some(allowed),
                policy_ready: std::sync::Arc::clone(ready),
                ..build_ctx(
                    in_flight,
                    crate::facade::ServeMapView::absent(),
                    Some(local_marks),
                )
            }
        }

        /// stow#788: a covered unit that reaches the policy check before
        /// its allow marker lands waits out the commit instead of being
        /// denied by timing — the marker lands mid-wait, and the unit
        /// takes the allowed path: its exact registry lookup runs against
        /// the build's index slice.
        #[tokio::test]
        async fn a_unit_before_its_allow_marker_waits_and_serves() {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create deps dir");
            let registry_src = tempdir.path().join("cargo_home/registry/src");
            let local_marks = Arc::new(crate::provenance::LocalBuildMarks::default());
            let policy_ready = Arc::new(crate::facade::ServeMapSignal::pending());
            let (allow, allowed) = crate::cache_policy::allow_cell(&[]);
            let (config, _in_flight, handler) = fixture_ctx(tempdir.path(), |in_flight| {
                pending_policy_ctx(Arc::clone(&local_marks), allowed, &policy_ready, in_flight)
            })
            .await;
            // The build's slice carries no row for the unit: the exact
            // lookup — which only the allowed path runs — misses on it and
            // records that miss in the negative cache. A denied unit never
            // asks the slice, so it records nothing.
            crate::index::write_cached_test_slice(
                &config,
                HOST_TARGET,
                RUSTC_VERSION,
                &super::empty_test_index(HOST_TARGET, RUSTC_VERSION),
            )
            .await
            .expect("write the build's index slice");

            let args = unit_args(&registry_src, &out_dir, "demo", "1.0.0", "demometa", &[]);

            let deciding = {
                let handler = Arc::clone(&handler);
                let args = args.clone();
                tokio::spawn(async move {
                    handler
                        .plan(
                            super::verified_rustc(&handler, args).await,
                            crate::daemon::wrapper::InvocationEnv::for_tests(),
                        )
                        .await
                })
            };
            // The decision found no marker and parked on the owed
            // commit: from here only the commit can answer it.
            policy_ready.parked(1).await;

            // The enrichment's commit: the entry lands, then the latch
            // releases — the order `run_build_enrichment` writes it.
            allow.commit(&[crate::cache_policy::CachePolicyEntry {
                target: HOST_TARGET.to_owned(),
                crate_name: "demo".to_owned(),
            }]);
            policy_ready.complete();

            let decision = deciding.await.expect("join the plan");
            drop(decision);
            // The marker was honored: the unit's exact lookup asked the
            // slice — rather than being denied by timing. With no row it
            // still compiles, but the allow it waited for was real.
            assert!(
                crate::circuit::negative_cache_contains(
                    &config,
                    &format!("{HOST_TARGET}/{RUSTC_VERSION}/demometa"),
                )
                .await
                .expect("read the negative cache"),
                "the waited unit must take the allowed path to its exact lookup"
            );

            // A served leaf mints no local-build marker: a dependent
            // carrying its rlib is not forced to compile behind it.
            let dependent_args = unit_args(
                &registry_src,
                &out_dir,
                "consumer",
                "2.0.0",
                "consmeta",
                &[("demo", &out_dir.join("libdemo-demometa.rlib"))],
            );
            let dependent = crate::rustc_args::ParsedRustcArgs::parse(&dependent_args)
                .expect("parse dependent");
            assert!(
                !crate::must_build_locally(&dependent, HOST_TARGET, Some(&local_marks)),
                "a served dependency must not start the local-build cascade"
            );
        }

        /// stow#788: once the commit lands without the unit's marker the
        /// deny is final and immediate — an all-miss build's answer is
        /// the old path's: one `exists()`, no wait.
        #[tokio::test]
        async fn a_marker_absent_after_the_commit_denies_without_waiting() {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create deps dir");
            let registry_src = tempdir.path().join("cargo_home/registry/src");
            let local_marks = Arc::new(crate::provenance::LocalBuildMarks::default());
            let policy_ready = Arc::new(crate::facade::ServeMapSignal::pending());
            let (_allow, allowed) = crate::cache_policy::allow_cell(&[]);
            let (_config, _in_flight, handler) = fixture_ctx(tempdir.path(), |in_flight| {
                pending_policy_ctx(local_marks, allowed, &policy_ready, in_flight)
            })
            .await;
            let args = unit_args(&registry_src, &out_dir, "demo", "1.0.0", "demometa", &[]);

            // While the commit is owed, the decision parks on it.
            let deciding = {
                let handler = Arc::clone(&handler);
                let args = args.clone();
                tokio::spawn(async move {
                    handler
                        .plan(
                            super::verified_rustc(&handler, args).await,
                            crate::daemon::wrapper::InvocationEnv::for_tests(),
                        )
                        .await
                })
            };
            policy_ready.parked(1).await;
            policy_ready.complete();
            let decision = deciding.await.expect("join the plan");
            assert!(
                matches!(decision, server::Decision::Compile(_)),
                "no marker after the commit is a real deny"
            );

            // Once the latch is settled the same question costs one
            // marker check — an all-miss build waits on nothing.
            let started = std::time::Instant::now();
            let decision = handler
                .plan(
                    super::verified_rustc(&handler, args).await,
                    crate::daemon::wrapper::InvocationEnv::for_tests(),
                )
                .await;
            assert!(
                matches!(decision, server::Decision::Compile(_)),
                "the settled deny still compiles"
            );
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "a settled latch is not a wait: {:?}",
                started.elapsed()
            );
        }

        /// A dependent whose report the session handles while its
        /// dependency is still in flight is stored only once the
        /// dependency's bookkeeping has landed (stow#618).
        #[tokio::test]
        async fn a_dependent_waits_for_its_dependencys_bookkeeping() {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create deps dir");
            let registry_src = tempdir.path().join("cargo_home/registry/src");

            let (config, in_flight, handler) = fixture(tempdir.path()).await;

            let dep_args = unit_args(&registry_src, &out_dir, "dep", "1.0.0", "depmeta", &[]);
            write_outputs(&out_dir, "dep", "depmeta", &dep_args);
            let consumer_args = unit_args(
                &registry_src,
                &out_dir,
                "consumer",
                "2.0.0",
                "consmeta",
                &[("dep", &out_dir.join("libdep-depmeta.rlib"))],
            );
            write_outputs(&out_dir, "consumer", "consmeta", &consumer_args);

            // The dependency's plan is answered first: the unit is in
            // flight before the dependent's frames are written.
            let mut dep_conn = Conn::open(&handler);
            dep_conn.plan(&dep_args).await;

            let mut consumer_conn = Conn::open(&handler);
            consumer_conn.plan(&consumer_args).await;
            consumer_conn.compiled(true).await;

            // No flush here — the report's bookkeeping is what waits. The
            // dependent's bookkeeping parks on the dependency's flight;
            // from there nothing may be stored while it is in flight.
            let dep_rlib =
                crate::artifact_cache::path_to_string(&out_dir.join("libdep-depmeta.rlib"))
                    .expect("utf-8 extern path");
            in_flight.parked_on(&dep_rlib, 1).await;
            assert!(
                stored_crates(&config).await.is_empty(),
                "nothing may be stored while the dependency is in flight"
            );

            dep_conn.compiled(true).await;
            // The flush returns only after every bookkeeping — the
            // dependency's, then the dependent's released wait — has run
            // to its end, store included.
            flush(&handler).await;
            assert_eq!(stored_crates(&config).await, vec!["consumer", "dep"]);
        }

        /// A unit the serve map rules out compiles without a lookup, still
        /// marks its flight, and owes the miss a lookup would have
        /// recorded: its report counts one miss and stores the unit.
        #[tokio::test]
        async fn an_uncovered_unit_compiles_without_a_lookup_and_records_its_miss() {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create deps dir");
            let registry_src = tempdir.path().join("cargo_home/registry/src");

            let (config, _in_flight, handler) = fixture(tempdir.path()).await;

            let args = unit_args(&registry_src, &out_dir, "solo", "1.0.0", "solometa", &[]);
            write_outputs(&out_dir, "solo", "solometa", &args);
            let mut conn = Conn::open(&handler);
            conn.plan(&args).await;
            conn.compiled(true).await;
            flush(&handler).await;

            assert_eq!(stored_crates(&config).await, vec!["solo"]);
            assert_eq!(handler.observations().len(), 1, "the compile is observed");
            let pool = config.state_db_pool().await.expect("state db pool");
            let misses: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(
                "SELECT misses FROM crate_stats WHERE crate_name = 'solo'".to_owned(),
            ))
            .fetch_one(&pool)
            .await
            .expect("the miss is recorded");
            assert_eq!(misses, 1);
        }

        /// A pending serve map holds the plan of a unit it does not cover
        /// until the map is final: the fetch it waits on may be about to
        /// cover the unit (stow#347, stow#788).
        #[tokio::test]
        async fn a_pending_map_holds_an_uncovered_registry_unit_until_final() {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create deps dir");
            let registry_src = tempdir.path().join("cargo_home/registry/src");

            let ready = Arc::new(crate::facade::ServeMapSignal::pending());
            let (writer, view) = crate::facade::serve_map_cell(Some(crate::facade::ServeMap {
                pending: true,
                ..crate::facade::ServeMap::default()
            }));
            let (_config, _in_flight, handler) = fixture_ctx(tempdir.path(), |in_flight| {
                let mut ctx = build_ctx(in_flight, view, None);
                ctx.serve_map_ready = Arc::clone(&ready);
                ctx
            })
            .await;
            let args = unit_args(&registry_src, &out_dir, "held", "1.0.0", "heldmeta", &[]);
            let plan = {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    handler
                        .plan(
                            super::verified_rustc(&handler, args).await,
                            crate::daemon::wrapper::InvocationEnv::for_tests(),
                        )
                        .await
                })
            };
            ready.parked(1).await;
            assert!(!plan.is_finished(), "the plan ran before the map was final");

            // The final map covers the unit: the plan leaves the shortcut
            // for the full decision rather than compiling uncovered.
            writer.publish(crate::facade::ServeMap {
                target: vec![("held".to_owned(), "*".to_owned())],
                ..crate::facade::ServeMap::default()
            });
            ready.complete();
            let decision = tokio::time::timeout(Duration::from_secs(30), plan)
                .await
                .expect("the plan is released by the final map")
                .expect("join the plan");
            let server::Decision::Compile(post) = decision else {
                panic!("a registry unit nothing serves compiles");
            };
            assert!(
                !post.owes_miss,
                "a covered unit takes the lookup chain, not the shortcut"
            );
        }

        /// A facade whose connection ends between the mark and the report
        /// completes the unit's flight anyway — the dependent is
        /// released, finds the bookkeeping genuinely absent, and the
        /// debug line says which extern was never recorded (stow#618).
        #[tokio::test]
        async fn a_dead_connection_releases_the_dependent() {
            let (log, _capture) = capture_logs(tracing::Level::DEBUG);

            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create deps dir");
            let registry_src = tempdir.path().join("cargo_home/registry/src");

            let (config, _in_flight, handler) = fixture(tempdir.path()).await;

            let dep_args = unit_args(&registry_src, &out_dir, "dep2", "1.0.0", "dep2meta", &[]);
            write_outputs(&out_dir, "dep2", "dep2meta", &dep_args);
            let consumer_args = unit_args(
                &registry_src,
                &out_dir,
                "consumer2",
                "2.0.0",
                "cons2meta",
                &[("dep2", &out_dir.join("libdep2-dep2meta.rlib"))],
            );
            write_outputs(&out_dir, "consumer2", "cons2meta", &consumer_args);

            // The dependency's plan is answered — the unit is in flight —
            // then the facade's connection dies with no report ever
            // coming.
            let mut dep_conn = Conn::open(&handler);
            dep_conn.plan(&dep_args).await;
            drop(dep_conn);

            let mut consumer_conn = Conn::open(&handler);
            consumer_conn.plan(&consumer_args).await;
            consumer_conn.compiled(true).await;
            // The dependent's bookkeeping waits only until the dead
            // connection's flight completes — then the flush returns, and
            // the bookkeeping that logs the skip has run to its end.
            flush(&handler).await;

            let captured = log.text();
            assert!(
                captured.contains("bookkeeping was never recorded"),
                "the unrecorded-dependency debug line:\n{captured}"
            );
            assert!(
                captured.contains("consumer2"),
                "the debug line names the skipped unit:\n{captured}"
            );
            assert!(
                stored_crates(&config).await.is_empty(),
                "a dependent whose dependency never recorded is not stored"
            );
        }

        /// A facade exits with its rustc, so a dependent cargo starts
        /// after a unit finished can plan before the unit's rows are
        /// written: the plan waits for a unit whose rustc has exited, and
        /// does not wait for one that is still compiling (stow#1431).
        #[tokio::test]
        async fn a_plan_waits_for_an_exited_dependencys_rows() {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create deps dir");
            let registry_src = tempdir.path().join("cargo_home/registry/src");

            // `top` is covered by the serve map, so its plan runs the full
            // decision — the one that waits on its externs' rows; `base`
            // and `mid` are ruled out and compile at once.
            let (_config, in_flight, handler) = fixture_covering(tempdir.path(), &["top"]).await;

            // `base` compiles; `mid` is compiled against it; `top` is
            // planned against `mid`.
            let base_args = unit_args(&registry_src, &out_dir, "base", "1.0.0", "basemeta", &[]);
            let base_rlib = out_dir.join("libbase-basemeta.rlib");
            let mid_args = unit_args(
                &registry_src,
                &out_dir,
                "mid",
                "1.0.0",
                "midmeta",
                &[("base", &base_rlib)],
            );
            write_outputs(&out_dir, "mid", "midmeta", &mid_args);
            let mid_rlib = out_dir.join("libmid-midmeta.rlib");
            let top_args = unit_args(
                &registry_src,
                &out_dir,
                "top",
                "1.0.0",
                "topmeta",
                &[("mid", &mid_rlib)],
            );
            let plan_top = |handler: &Arc<Session>| {
                let mut conn = Conn::open(handler);
                let args = top_args.clone();
                tokio::spawn(async move { conn.plan(&args).await })
            };

            // `base` is compiling for the whole test until its connection
            // ends, and `mid`'s mark has landed: both are in flight.
            let mut base_conn = Conn::open(&handler);
            base_conn.plan(&base_args).await;
            let mut mid_conn = Conn::open(&handler);
            mid_conn.plan(&mid_args).await;

            // `mid` is still compiling: a plan against it is not held.
            tokio::time::timeout(Duration::from_secs(10), plan_top(&handler))
                .await
                .expect("a plan against a unit still compiling is not held")
                .expect("join the plan");

            // `mid`'s rustc exits. Its bookkeeping parks on `base`'s
            // flight, so its rows are pending while its facade is gone.
            mid_conn.compiled(true).await;
            let base_rlib =
                crate::artifact_cache::path_to_string(&base_rlib).expect("utf-8 extern path");
            in_flight.parked_on(&base_rlib, 1).await;

            let mid_rlib =
                crate::artifact_cache::path_to_string(&mid_rlib).expect("utf-8 extern path");
            let planning = plan_top(&handler);
            in_flight.parked_on(&mid_rlib, 1).await;
            assert!(
                !planning.is_finished(),
                "the plan ran before the dependency's rows landed"
            );

            // `base`'s flight ends: `mid`'s bookkeeping runs to its end,
            // and the plan is released.
            drop(base_conn);
            tokio::time::timeout(Duration::from_secs(10), planning)
                .await
                .expect("the plan is released once the rows' leg ends")
                .expect("join the plan");
        }

        /// A build script is an output of its crate's node, so its
        /// post-compile resolves the identity of the build-dependencies it
        /// was compiled against like any other unit's: it holds while an
        /// extern is in flight, and once that flight ends with no report it
        /// stores nothing and names the unit in the debug line.
        #[tokio::test]
        async fn a_build_script_units_post_compile_resolves_its_externs() {
            let (log, _capture) = capture_logs(tracing::Level::DEBUG);

            let tempdir = tempfile::tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create deps dir");
            let registry_src = tempdir.path().join("cargo_home/registry/src");

            let (config, in_flight, handler) = fixture(tempdir.path()).await;

            // The extern the build-script unit was compiled against is
            // in flight for the whole test: its plan is answered — the
            // registration — and its report never comes.
            let dep_args = unit_args(&registry_src, &out_dir, "dep3", "1.0.0", "dep3meta", &[]);
            write_outputs(&out_dir, "dep3", "dep3meta", &dep_args);
            let mut dep_conn = Conn::open(&handler);
            dep_conn.plan(&dep_args).await;

            // The invocation cargo runs for a registry crate's build
            // script: `--crate-type bin`, the `build.rs` source, the
            // deps dir, and the build-dependencies as `--extern`s.
            let build_script_args = vec![
                OsString::from("--crate-name"),
                OsString::from("build_script_build"),
                OsString::from("--crate-type"),
                OsString::from("bin"),
                OsString::from("--emit"),
                OsString::from("link"),
                OsString::from("--out-dir"),
                out_dir.as_os_str().to_os_string(),
                OsString::from("-C"),
                OsString::from("metadata=bsmeta"),
                OsString::from("-C"),
                OsString::from("extra-filename=-bsmeta"),
                OsString::from("--target"),
                OsString::from(HOST_TARGET),
                OsString::from(format!(
                    "--extern=dep3={}",
                    out_dir.join("libdep3-dep3meta.rlib").display()
                )),
                registry_src
                    .join("index.crates.io-0123abcd/proc-macro2-1.0.0/build.rs")
                    .into_os_string(),
            ];
            // rustc succeeded: its binary is where the post-compile's
            // build-script check looks for it.
            std::fs::write(out_dir.join("build_script_build-bsmeta"), b"bin-bytes")
                .expect("write build script binary");

            let mut script_conn = Conn::open(&handler);
            script_conn.plan(&build_script_args).await;
            script_conn.compiled(true).await;
            // The post-compile holds while the extern is in flight: its
            // bookkeeping parks on the extern's flight.
            let dep_rlib =
                crate::artifact_cache::path_to_string(&out_dir.join("libdep3-dep3meta.rlib"))
                    .expect("utf-8 extern path");
            in_flight.parked_on(&dep_rlib, 1).await;
            drop(dep_conn);
            flush(&handler).await;

            assert!(
                stored_crates(&config).await.is_empty(),
                "a build script whose extern never recorded is not stored"
            );
            let captured = log.text();
            assert!(
                captured.contains("bookkeeping was never recorded")
                    && captured.contains("build_script_build"),
                "the unrecorded-dependency debug line names the build script:\n{captured}"
            );
        }
    }

    /// An in-memory stderr for the `tracing_subscriber_for` tests — a
    /// shared byte buffer the fmt layer writes through `MakeWriter`.
    #[derive(Clone, Default)]
    struct Terminal(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Terminal {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("terminal buffer").clone())
                .expect("fmt output is UTF-8")
        }
    }

    impl std::io::Write for Terminal {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("terminal buffer").write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.0.lock().expect("terminal buffer").flush()
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for Terminal {
        type Writer = Self;

        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    /// The two outputs are filtered separately: the terminal keeps the
    /// `warn` default (stow#633) while the trace — an explicit request —
    /// records every span and event of stow's own crates, including the
    /// `debug` spans it exists to show (stow#698).
    #[test]
    fn the_trace_file_records_what_the_terminal_does_not_print() {
        let dir = tempfile::tempdir().expect("tempdir");
        let trace = dir.path().join("trace.json");
        let terminal = Terminal::default();
        let (subscriber, guard) =
            tracing_subscriber_for(None, Some(trace.clone()), terminal.clone());

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::debug_span!("stow.test.span");
            let _entered = span.enter();
            tracing::info!("an info line");
            tracing::warn!("a warn line");
            tracing::warn!(target: "hyper", "a foreign line");
            tracing::warn!(target: "sqlx::query", "slow statement");
            tracing::error!(target: "sqlx::query", "query failed");
        });
        // Dropping the guard flushes the trace writer's queue to disk.
        drop(guard);

        let trace_text = std::fs::read_to_string(&trace).expect("read the trace file");
        assert!(
            trace_text.contains("stow.test.span"),
            "the trace records the debug span: {trace_text}"
        );
        assert!(
            trace_text.contains("an info line"),
            "the trace records stow's own events below warn: {trace_text}"
        );
        assert!(
            !trace_text.contains("a foreign line"),
            "the trace ignores non-stow targets: {trace_text}"
        );

        let terminal_text = terminal.text();
        assert!(!terminal_text.contains("slow statement"));
        assert!(terminal_text.contains("query failed"));
        assert!(
            terminal_text.contains("a warn line"),
            "the terminal prints warn events: {terminal_text}"
        );
        assert!(
            terminal_text.contains("a foreign line"),
            "the terminal's warn default covers foreign targets: {terminal_text}"
        );
        assert!(
            !terminal_text.contains("an info line"),
            "the terminal does not print info: {terminal_text}"
        );
    }

    /// The decision spans a session records in the daemon cross the control
    /// connection as events, and the driver's trace file records them
    /// under the daemon span's own name.
    #[test]
    fn a_sessions_decision_spans_reach_the_drivers_trace_file() {
        use crate::daemon::events::{LogInterest, SESSION_SPAN, SessionLogs, SpanMirror};
        use crate::daemon::protocol::Event;
        use crate::daemon::session::SessionId;
        use tracing_subscriber::layer::SubscriberExt as _;

        // The daemon's side: spans under the session's span.
        let logs = SessionLogs::default();
        let id = SessionId::mint();
        let mut receiver = logs.register(id, LogInterest::new(None, true).expect("filter"));
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(logs.layer()),
            || {
                let session = tracing::info_span!(SESSION_SPAN, session = %id);
                let _session = session.enter();
                let decide = tracing::debug_span!(
                    target: "stow_cli::daemon",
                    "stow.session.decide",
                    crate_name = "demo"
                );
                let _decide = decide.enter();
                drop(
                    tracing::debug_span!(target: "stow_cli::daemon", "stow.session.serve")
                        .entered(),
                );
            },
        );

        // The driver's side: the events a control connection delivers.
        let dir = tempfile::tempdir().expect("tempdir");
        let trace = dir.path().join("trace.json");
        let (subscriber, guard) =
            tracing_subscriber_for(None, Some(trace.clone()), Terminal::default());
        tracing::subscriber::with_default(subscriber, || {
            let mut mirror = SpanMirror::under(tracing::debug_span!("stow.cargo_cmd.run"));
            while let Ok(event) = receiver.try_recv() {
                match event {
                    Event::SpanOpened(record) => mirror.opened(&record),
                    Event::SpanClosed { id } => mirror.closed(id),
                    Event::Log(_) | Event::ResolutionDone => {}
                }
            }
        });
        drop(guard);

        let trace_text = std::fs::read_to_string(&trace).expect("read the trace file");
        for expected in ["stow.session.decide", "stow.session.serve", "demo"] {
            assert!(
                trace_text.contains(expected),
                "the trace records the daemon's {expected}: {trace_text}"
            );
        }
    }

    /// `RUST_LOG` selects the terminal's level only — a restrictive
    /// value must not write an empty trace (stow#698).
    #[test]
    fn rust_log_does_not_narrow_the_trace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let trace = dir.path().join("trace.json");
        let terminal = Terminal::default();
        let (subscriber, guard) =
            tracing_subscriber_for(Some("error"), Some(trace.clone()), terminal.clone());

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::debug_span!("stow.test.span");
            let _entered = span.enter();
            tracing::info!("an info line");
            tracing::warn!("a warn line");
            tracing::warn!(target: "hyper", "a foreign line");
        });
        drop(guard);

        let trace_text = std::fs::read_to_string(&trace).expect("read the trace file");
        assert!(
            trace_text.contains("stow.test.span"),
            "RUST_LOG does not narrow the trace: {trace_text}"
        );
        assert!(
            !trace_text.contains("a foreign line"),
            "the trace ignores non-stow targets: {trace_text}"
        );

        let terminal_text = terminal.text();
        assert!(
            !terminal_text.contains("a warn line"),
            "RUST_LOG=error hides warn on the terminal: {terminal_text}"
        );
        assert!(
            !terminal_text.contains("an info line"),
            "RUST_LOG=error hides info on the terminal: {terminal_text}"
        );
    }

    /// A handler that tells every plan to compile and whose bookkeeping
    /// waits for a latch nobody completes.
    struct Parked {
        toolchain: std::sync::Arc<crate::toolchain::BuildToolchain>,
        roots: crate::daemon::session::invocation::OutputRoots,
        bookkeeping: crate::Latch,
    }

    impl crate::daemon::session::handler::Handler for Parked {
        type Pending = ();

        fn plan(
            self: &std::sync::Arc<Self>,
            _invocation: crate::daemon::session::invocation::VerifiedInvocation,
            _env: crate::daemon::wrapper::InvocationEnv,
        ) -> impl std::future::Future<Output = crate::daemon::session::handler::Decision<()>> + Send
        {
            std::future::ready(crate::daemon::session::handler::Decision::Compile(()))
        }

        async fn compiled(
            self: &std::sync::Arc<Self>,
            (): (),
            _success: bool,
            _compile_time: std::time::Duration,
            _diagnostics: crate::daemon::wrapper::RustcDiagnostics,
            _diagnostics_truncated: bool,
        ) {
            self.bookkeeping.wait().await;
        }

        fn toolchain(
            self: &std::sync::Arc<Self>,
        ) -> &std::sync::Arc<crate::toolchain::BuildToolchain> {
            &self.toolchain
        }

        fn refusal_policy(
            self: &std::sync::Arc<Self>,
        ) -> crate::daemon::session::invocation::RefusalPolicy {
            crate::daemon::session::invocation::RefusalPolicy::FailBuild
        }

        fn refused(
            self: &std::sync::Arc<Self>,
            _refusal: crate::daemon::session::invocation::Refusal,
        ) {
        }

        fn output_roots(
            self: &std::sync::Arc<Self>,
        ) -> Option<&crate::daemon::session::invocation::OutputRoots> {
            Some(&self.roots)
        }
    }

    /// A locally compiled unit's wrapper leaves as soon as its compiler has:
    /// the daemon answers the report with a receipt, and the bookkeeping it
    /// owes runs on afterwards. Here the bookkeeping never finishes, so the
    /// wrapper returning at all is the proof it did not wait for it.
    #[tokio::test]
    async fn the_wrapper_returns_its_compilers_status_while_bookkeeping_is_parked() {
        use crate::daemon::protocol::{
            Response, SessionRef, WrapperRequest, read_frame_async, write_frame_async,
        };
        use crate::daemon::session::handler::{Flight, InFlightUnits, Reports, answer_and_book};

        let toolchain = std::sync::Arc::new(crate::toolchain::BuildToolchain::for_tests().await);
        let bookkeeping = crate::Latch::pending();
        let project = tempfile::tempdir().expect("project");
        let handler = std::sync::Arc::new(Parked {
            toolchain: std::sync::Arc::clone(&toolchain),
            roots: crate::daemon::session::invocation::OutputRoots::new(
                project.path().to_owned(),
                None,
            ),
            bookkeeping: bookkeeping.clone(),
        });
        let source = project.path().join("lib.rs");
        std::fs::write(&source, "pub fn one() -> u8 { 1 }\n").expect("source");
        let command = crate::cli_args::WrapperCommandArgs {
            executable: toolchain.rustc().as_os_str().to_owned(),
            wrapped_args: [
                "--crate-name",
                "demo",
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "--emit=metadata",
                "--out-dir",
            ]
            .into_iter()
            .map(OsString::from)
            .chain([
                project.path().as_os_str().to_owned(),
                source.into_os_string(),
            ])
            .collect(),
        };

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let daemon = tokio::spawn(async move {
            let (mut daemon_end, _) = listener.accept().await.expect("accept wrapper");
            let in_flight = InFlightUnits::default();
            let reports = Reports::default();
            let mut flight: Option<Flight<()>> = None;
            // The first frame is the wrapper's `Hello`.
            read_frame_async(&mut daemon_end).await.expect("hello");
            while let Some(frame) = read_frame_async(&mut daemon_end).await.expect("request") {
                let request = frame.decode::<WrapperRequest>().expect("a wrapper request");
                let answer =
                    answer_and_book(&handler, &in_flight, &reports, &mut flight, request).await;
                write_frame_async(
                    &mut daemon_end,
                    crate::daemon::protocol::Negotiated::for_tests(),
                    &Response::Answer(answer),
                )
                .await
                .expect("answer");
            }
            // The reports outlive the connection, still holding the parked
            // bookkeeping.
            reports
        });

        let (status, conversation) = tokio::task::spawn_blocking(move || {
            let wrapper_end = std::net::TcpStream::connect(addr).expect("connect to test daemon");
            wrapper_end
                .set_read_timeout(Some(std::time::Duration::from_secs(30)))
                .expect("set timeout");
            let mut conversation = crate::daemon::client::SyncWrapperStream::new(
                wrapper_end,
                SessionRef::Cargo {
                    cargo: None,
                    rust_log: None,
                },
                std::time::Duration::from_secs(30),
                std::path::Path::new("/stow"),
            );
            let status =
                super::run_decided(&mut conversation, &command).expect("the wrapper ran its unit");
            (status, conversation)
        })
        .await
        .expect("join blocking wrapper");
        assert!(status.success(), "rustc compiled the unit");
        // The daemon holds the unit's bookkeeping, parked, and the wrapper
        // already has what it owes cargo.
        bookkeeping.parked(1).await;
        assert!(!bookkeeping.has_completed());

        conversation.close().expect("close");
        let reports = daemon.await.expect("the daemon's task");
        bookkeeping.complete();
        reports.drain(std::time::Duration::from_secs(30)).await;
    }

    /// stow#610: wrapper fast-path parser recognizes real `rustc` and `cc`
    /// invocations without clap, while falling through for `--help` and normal
    /// subcommands.
    #[test]
    fn parse_wrapper_fast_path_recognizes_real_wrapper_invocations() {
        let rustc = super::parse_wrapper_fast_path(&args(&[
            "stow",
            "rustc",
            "/usr/bin/rustc",
            "--crate-name",
            "serde",
        ]));
        assert!(
            matches!(rustc, Some(super::FastWrapper::Rustc(cmd)) if cmd.executable == "/usr/bin/rustc" && cmd.wrapped_args.len() == 2)
        );

        let rustc_sep = super::parse_wrapper_fast_path(&args(&[
            "stow",
            "rustc",
            "--",
            "/usr/bin/rustc",
            "-vV",
        ]));
        assert!(
            matches!(rustc_sep, Some(super::FastWrapper::Rustc(cmd)) if cmd.executable == "/usr/bin/rustc" && cmd.wrapped_args.len() == 1)
        );

        let cc = super::parse_wrapper_fast_path(&args(&["stow", "cc", "clang", "-c", "a.c"]));
        assert!(
            matches!(cc, Some(super::FastWrapper::Cc(cmd)) if cmd.executable == "clang" && cmd.wrapped_args.len() == 2)
        );

        let bs = super::parse_wrapper_fast_path(&args(&[
            "stow",
            "build-script",
            "/tmp/build_script_build-abc.stow-real",
        ]));
        assert!(
            matches!(bs, Some(super::FastWrapper::BuildScript(cmd)) if cmd.executable == "/tmp/build_script_build-abc.stow-real" && cmd.wrapped_args.is_empty())
        );

        assert!(super::parse_wrapper_fast_path(&args(&["stow", "rustc", "--help"])).is_none());
        assert!(super::parse_wrapper_fast_path(&args(&["stow", "rustc"])).is_none());
        assert!(super::parse_wrapper_fast_path(&args(&["stow", "check"])).is_none());
    }

    fn single_row_slice(
        target: &str,
        rustc_version: &str,
        crate_name: &str,
        version: semver::Version,
        c_metadata: &str,
        compile_millis: u64,
    ) -> super::SliceIndex {
        let mut row = crate::index::index_test_row(c_metadata);
        row.crate_name = stow_types::identity::CrateName::parse(crate_name).expect("crate name");
        row.version = stow_types::identity::CrateVersion::new(version);
        row.compile_millis = compile_millis;
        row.compile_key = c_metadata.repeat(4);
        let index = stow_types::index::ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: stow_types::index::ArtifactIndexHeader {
                format_version: stow_types::index::ARTIFACT_INDEX_FORMAT_VERSION,
                target: stow_types::identity::TargetTriple::parse(target).expect("target"),
                rustc_version: stow_types::identity::WireRustcVersion::parse(rustc_version)
                    .expect("rustc"),
                generated_at: "2026-09-24T12:00:00Z".to_owned(),
                generation: 1,
                row_count: 1,
                provisional: false,
                rustc_full_version: Some(crate::toolchain::BuildToolchain::test_full_version(
                    rustc_version,
                )),
            },
            rows: vec![row],
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        };
        super::SliceIndex::new(crate::index::IndexSlice {
            manifest_digest: Some(format!("sha256:{c_metadata}")),
            index: std::sync::Arc::new(index),
        })
    }

    #[test]
    fn same_key_host_and_target_bind_to_their_own_published_outputs() {
        let meta = "493381dfdae4fe41";
        let mut slice = single_row_slice(
            "x86_64-unknown-linux-gnu",
            "1.100.1",
            "unicode-ident",
            semver::Version::new(1, 0, 27),
            meta,
            0,
        )
        .slice;
        let index = std::sync::Arc::make_mut(&mut slice.index);
        let mut host = index.rows[0].clone();
        host.unit_shape.side = super::UnitSide::Host;
        host.unit_shape.invocation = super::UnitInvocation::Target;
        host.output_instance = Some("a".repeat(64));
        host.bundle_digest = format!("sha256:{}", "0".repeat(64));
        index.rows.push(host);
        index.header.row_count = 2;
        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::default());
        let mut ctx = serve_ctx(&signal);
        let parsed = demo_registry_parsed(
            std::path::Path::new("deps"),
            "unicode-ident",
            "1.0.27",
            meta,
            &[],
        );
        let source = super::UnitSource::CratesIo {
            package: "unicode-ident".into(),
            version: "1.0.27".into(),
        };
        let native = super::unit_preference(&ctx, &parsed, &source, "x86_64-unknown-linux-gnu");
        ctx.public_cache_target = Some("wasm32-unknown-unknown".to_owned());
        let cross = super::unit_preference(&ctx, &parsed, &source, "x86_64-unknown-linux-gnu");
        for _ in 0..2 {
            let rows = super::SliceIndex::new(slice.clone());
            let target = &slice.index.rows[0];
            let host = &slice.index.rows[1];
            assert_eq!(rows.preferred_row(meta, native), Some(target));
            assert_eq!(rows.preferred_row(meta, cross), Some(host));
            for row in [target, host] {
                let instance = row.output_instance.as_deref().unwrap();
                assert_eq!(
                    rows.dependency_row(&row.compile_key, instance).unwrap(),
                    Some(row)
                );
            }
            assert!(!rows.preferred_instance(target, cross));
            assert!(!rows.preferred_instance(host, native));
            std::sync::Arc::make_mut(&mut slice.index).rows[1].bundle_digest =
                format!("sha256:{}", "f".repeat(64));
        }
        let rows = std::sync::Arc::make_mut(&mut slice.index);
        rows.rows.pop();
        rows.header.row_count = 1;
        let rows = super::SliceIndex::new(slice);
        let explicit_target = crate::index::UnitPreference {
            side: Some(super::UnitSide::Target),
            invocation: super::UnitInvocation::Target,
        };
        assert_eq!(
            rows.preferred_row(meta, explicit_target),
            rows.preferred_row(meta, native)
        );
    }

    #[tokio::test]
    async fn missing_closure_instance_is_a_miss_without_a_download() {
        let dir = tempfile::tempdir().unwrap();
        let stub = crate::test_edge::serve(Vec::new());
        let mut config = env_base_test_config(&dir);
        stub.configure(&mut config);
        let target = "x86_64-unknown-linux-gnu";
        let rustc = "1.100.1";
        let meta = "493381dfdae4fe41";
        let slice = single_row_slice(
            target,
            rustc,
            "unicode-ident",
            semver::Version::new(1, 0, 27),
            meta,
            0,
        );
        let current = &slice.slice.index.rows[0];
        let dependency = stow_types::identity::DependencyCompileKeyIdentity {
            crate_name: current.crate_name.clone(),
            compile_key: current.compile_key.clone(),
        };
        let other = "a".repeat(64);
        assert_ne!(current.output_instance.as_deref(), Some(other.as_str()));
        let memo = super::ClosureMemo {
            slice: Some(&slice),
            ..Default::default()
        };
        config.artifact_cache_max_bytes = u64::MAX;
        let request = crate::fetch::FetchRequest {
            target,
            rustc_version: rustc,
            c_metadata: "0123456789abcdef",
        };
        let parsed = demo_registry_parsed(dir.path(), "demo", "1.0.0", request.c_metadata, &[]);
        let mut parent = installed_local_fixture(&config, dir.path(), &request).await;
        let super::ClosureBundle::Installed(entry) = &mut parent else {
            unreachable!()
        };
        entry.dependency_compile_keys_json =
            serde_json::to_string(std::slice::from_ref(&dependency)).unwrap();
        entry.dependency_instances_json =
            serde_json::to_string(&[super::DependencyInstanceIdentity {
                target: target.to_owned(),
                crate_name: dependency.crate_name.to_string(),
                compile_key: dependency.compile_key.clone(),
                instance: other,
                bucket_ref: None,
            }])
            .unwrap();
        let load = || crate::artifact_cache::load_cached_bundle(&config, &request);
        assert!(load().await.unwrap().is_some());
        let resolved = super::resolve_closure_dependency_bundles(
            &config,
            &parsed,
            &request,
            parent,
            memo,
            &mut super::ParsedDepsMemo::new(None),
        )
        .await
        .unwrap();
        assert!(resolved.is_none());
        assert!(load().await.unwrap().is_none());
        assert_eq!(stub.requests(), [] as [std::string::String; 0]);
        let result = super::download_closure_dependency_bundle(
            &config,
            target,
            rustc,
            &dependency,
            current.output_instance.as_deref().unwrap(),
            memo,
            &mut super::LazySlice::Unresolved,
        )
        .await;
        assert!(
            result.is_err(),
            "a failed request for a matching instance must surface"
        );
        assert_ne!(stub.requests(), [] as [std::string::String; 0]);
    }

    /// Upgrade 1a: when a background prefetch already owns `(target, rustc,
    /// c_metadata)` in `config.inflight_prefetches`, a wrapper reaching
    /// `try_remote_exact_serve` waits for that prefetch to commit into local
    /// cache and serves straight from SQLite with zero duplicate HTTP GETs.
    #[tokio::test]
    async fn try_remote_exact_serve_coalesces_with_inflight_prefetch_without_duplicate_fetch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_dir = dir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps");
        let stub = crate::test_edge::serve(Vec::new());
        let mut config = env_base_test_config(&dir);
        stub.configure(&mut config);
        config.artifact_cache_max_bytes = u64::MAX;

        let target = "aarch64-apple-darwin";
        let rustc_version = "1.91.1";
        let c_metadata = "0123456789abcdef";

        let env_cache = serve_cache(target, rustc_version).await;
        let mut env = serve_env(&config, &env_cache, target, rustc_version, c_metadata).await;
        env.source = super::UnitSource::CratesIo {
            package: "demo".to_owned(),
            version: "1.0.0".to_owned(),
        };
        let parsed = demo_registry_parsed(&out_dir, "demo", "1.0.0", c_metadata, &[]);
        let bundle = demo_bundle_for(&parsed, c_metadata);
        let mut index = index_for_test_bundle(&bundle, stow_types::public_cache::UnitSide::Target);
        index.rows[0].compile_millis = 2_000;
        let slice = super::SliceIndex::new(crate::index::IndexSlice {
            manifest_digest: Some(format!("sha256:{c_metadata}")),
            index: std::sync::Arc::new(index),
        });

        // Simulate an active background prefetch holding the inflight slot.
        let inflight_key = crate::prefetch::InflightPrefetchKey::new(
            target,
            rustc_version,
            c_metadata,
            &slice.slice.index.rows[0].bundle_digest,
        );
        let crate::prefetch::InflightSlot::Owner(guard) =
            config.inflight_prefetches.try_begin(inflight_key)
        else {
            panic!("test owns the initial inflight slot");
        };

        let store_config = config.clone();
        let store_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let req = crate::fetch::FetchRequest {
                target,
                rustc_version,
                c_metadata,
            };
            let (ver, policy) = crate::verify::trust_marker_for(&store_config);
            let staged = crate::artifact_cache::stage_prefetched_bundle_files(
                &store_config,
                &req,
                bundle,
                ver,
                policy,
            )
            .await
            .expect("stage prefetched bundle");
            let outcomes = crate::artifact_cache::commit_staged_prefetched_bundles(
                &store_config,
                vec![staged],
            )
            .await;
            assert!(outcomes.len() == 1 && outcomes[0].1.is_ok());
            guard.mark_stored();
        });

        let req = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata,
        };
        let invocation_env = crate::daemon::wrapper::InvocationEnv::default();
        let mut tally = super::LookupTally::default();
        let outcome = super::try_remote_exact_serve(
            &env,
            &parsed,
            &req,
            &slice,
            false,
            &invocation_env,
            &mut tally,
        )
        .await;
        store_task.await.expect("store task joins");

        assert!(
            matches!(outcome, super::RemoteServe::Served(_)),
            "got {outcome:?}, failures={:?}",
            tally.failures
        );
        assert!(stub.requests().is_empty(), "saw {:?}", stub.requests());
        assert!(out_dir.join("libdemo-0123456789abcdef.rmeta").is_file());
    }

    /// stow#676: a stalled bundle download exceeding the unit's compile-cost
    /// deadline yields promptly to local compilation without tripping the
    /// circuit breaker or writing a negative-cache entry.
    #[tokio::test]
    async fn try_remote_exact_serve_yields_at_compile_cost_deadline_without_tripping_circuit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_dir = dir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps");
        let slow_edge = crate::test_edge::serve_with(|_req, _n| {
            std::thread::sleep(std::time::Duration::from_secs(4));
            crate::test_edge::Reply::new("404 Not Found", Vec::new())
        });
        let mut config = env_base_test_config(&dir);
        slow_edge.configure(&mut config);
        config.request_timeout = std::time::Duration::from_secs(15);
        config.circuit_trip_threshold = 1;

        let target = "aarch64-apple-darwin";
        let rustc_version = "1.91.1";
        let c_metadata = "fedcba9876543210";
        // 50ms compile cost -> 500ms floor deadline (well below 4s stall & 15s request_timeout).
        let slice = single_row_slice(
            target,
            rustc_version,
            "tiny",
            semver::Version::new(0, 1, 0),
            c_metadata,
            50,
        );

        let env_cache = serve_cache(target, rustc_version).await;
        let mut env = serve_env(&config, &env_cache, target, rustc_version, c_metadata).await;
        env.source = super::UnitSource::CratesIo {
            package: "tiny".to_owned(),
            version: "0.1.0".to_owned(),
        };
        let parsed = demo_registry_parsed(&out_dir, "tiny", "0.1.0", c_metadata, &[]);

        let started = std::time::Instant::now();
        let request = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata,
        };
        let invocation_env = crate::daemon::wrapper::InvocationEnv::default();
        let mut tally = super::LookupTally::default();
        let outcome = super::try_remote_exact_serve(
            &env,
            &parsed,
            &request,
            &slice,
            false,
            &invocation_env,
            &mut tally,
        )
        .await;
        let elapsed = started.elapsed();
        assert!(!slow_edge.requests().is_empty(), "download never started");

        assert!(
            matches!(outcome, super::RemoteServe::Bypass),
            "soft compile-cost deadline must yield RemoteServe::Bypass, got {outcome:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "wrapper waited {elapsed:?} instead of yielding near the 500ms compile-cost deadline"
        );
        assert!(
            tally.failures.is_empty(),
            "soft deadline must not record a serve failure: {:?}",
            tally.failures
        );
        assert!(
            !crate::circuit::is_tripped(&config)
                .await
                .expect("read circuit"),
            "soft compile-cost deadline must not trip the circuit breaker"
        );
        assert!(
            !crate::circuit::negative_cache_contains(&config, &env.cache_key)
                .await
                .expect("read negative cache"),
            "soft compile-cost deadline must not write a negative-cache entry"
        );
    }

    #[test]
    fn expansion_needs_dependency_info_and_a_restorable_compiler_output() {
        let dir = tempfile::tempdir().unwrap();
        let output = |extra: &[&str]| {
            let parsed =
                demo_registry_parsed(dir.path(), "demo", "1.0.0", "0123456789abcdef", extra);
            super::dep_info::expansion_output(&parsed, "x86_64-unknown-linux-gnu")
        };
        assert_eq!(output(&[]), None);
        assert_eq!(output(&["--emit=dep-info", "-Cincremental=cache"]), None);
        assert_eq!(output(&["--emit=dep-info", "--emit=metadata=custom"]), None);
        assert_eq!(
            output(&["--emit=dep-info"]),
            Some(crate::daemon::wrapper::ExpansionOutput::Metadata(
                "libdemo-0123456789abcdef.rmeta".into()
            ))
        );
    }

    struct ProbeLookup {
        config: crate::config::StowConfig,
        cache: super::WrapperEnvCache,
        context: super::BuildContext,
        parsed: ParsedRustcArgs,
        bundle: crate::fetch::ArtifactBundle,
        row: stow_types::index::ArtifactIndexRow,
    }

    impl ProbeLookup {
        async fn new(
            dir: &tempfile::TempDir,
            edge: &crate::test_edge::StubEdge,
            min_glibc: Option<stow_types::glibc::GlibcVersion>,
        ) -> Self {
            let mut config = env_base_test_config(dir);
            edge.configure(&mut config);
            config.artifact_cache_max_bytes = u64::MAX;
            config.request_timeout = std::time::Duration::from_secs(10);
            // A second attempt must be observable even after a failed fetch.
            config.circuit_trip_threshold = 2;
            let out = dir.path().join("deps");
            std::fs::create_dir_all(&out).unwrap();
            let metadata = "0123456789abcdef";
            let parsed =
                demo_registry_parsed(&out, "demo", "1.0.0", metadata, &["--emit=dep-info"]);
            let mut bundle = demo_bundle_for(&parsed, metadata);
            bundle.manifest.config.emit = parsed.emit.iter().cloned().collect();
            let mut index =
                index_for_test_bundle(&bundle, stow_types::public_cache::UnitSide::Target);
            index.rows[0].compile_millis = 50;
            index.rows[0].min_glibc = min_glibc;
            let cfg = &bundle.manifest.config;
            let target = cfg.target.as_str();
            let version = cfg.rustc_version.as_str();
            crate::index::write_cached_test_slice(&config, target, version, &index)
                .await
                .unwrap();
            let cache = serve_cache(target, version).await;
            let context = serve_ctx(&std::sync::Arc::new(
                crate::facade::ServeMapSignal::settled(),
            ));
            Self {
                config,
                cache,
                context,
                parsed,
                bundle,
                row: index.rows.remove(0),
            }
        }

        fn key(&self) -> crate::prefetch::InflightPrefetchKey {
            let cfg = &self.bundle.manifest.config;
            crate::prefetch::InflightPrefetchKey::new(
                cfg.target.as_str(),
                cfg.rustc_version.as_str(),
                cfg.c_metadata.as_str(),
                &self.bundle.bundle_digest,
            )
        }

        async fn plan(&self, lookup: &mut super::RustcLookup, exact: bool) -> super::Outcome {
            let key = self.key();
            let mut env = serve_env(
                &self.config,
                &self.cache,
                &key.target,
                &key.rustc_version,
                &key.c_metadata,
            )
            .await;
            env.source = super::UnitSource::CratesIo {
                package: "demo".into(),
                version: "1.0.0".into(),
            };
            env.requires_expansion = true;
            env.host_glibc = Some("2.17".parse().unwrap());
            super::serve_or_compile(
                &self.parsed,
                crate::toolchain::InvocationDriver::Rustc,
                &env,
                &self.context,
                exact,
                &crate::daemon::wrapper::InvocationEnv::default(),
                lookup,
            )
            .await
        }

        async fn probe(&self, exact: bool) -> super::RustcLookup {
            let mut lookup = super::RustcLookup::default();
            assert!(matches!(
                self.plan(&mut lookup, exact).await,
                super::Outcome::NeedDepInfoProbe(_)
            ));
            assert_eq!(self.stats().await, crate::stats::StatsSummary::default());
            // Failed compiler evidence rules out the local fingerprint. It cannot
            // authorize a serve or tell the daemon if a public lookup took place.
            lookup.probed_dep_info = Some(super::ProbedDepInfo::Failed("probe failed".into()));
            lookup
        }

        async fn stats(&self) -> crate::stats::StatsSummary {
            crate::stats::read_summary(&self.config).await.unwrap()
        }
    }

    #[tokio::test]
    async fn taking_over_a_cancelled_prefetch_keeps_the_original_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let edge = crate::test_edge::serve(Vec::new());
        let fixture = ProbeLookup::new(&dir, &edge, None).await;
        let key = fixture.key();
        let env = serve_env(
            &fixture.config,
            &fixture.cache,
            &key.target,
            &key.rustc_version,
            &key.c_metadata,
        )
        .await;
        let crate::prefetch::InflightSlot::Owner(owner) =
            fixture.config.inflight_prefetches.try_begin(key)
        else {
            panic!("prefetch should own the first slot");
        };
        let allowance = crate::fetch::download_wait_deadline(
            fixture.row.compile_millis,
            fixture.config.request_timeout,
        )
        .unwrap();
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let mut claim = std::pin::pin!(super::claim_inflight_slot(
            &env,
            &fixture.parsed.crate_name,
            &fixture.row,
            super::RemoteServe::Miss,
        ));
        assert!(futures_util::poll!(&mut claim).is_pending());
        tokio::time::advance(allowance / 2).await;
        drop(owner);
        let super::InflightClaim::Owner(slot) = claim.await else {
            panic!("failed prefetch should hand over the slot");
        };
        assert_eq!(slot.wait.start, start);
        assert_eq!(slot.wait.expired().await, allowance);
        assert!(start.elapsed() < allowance + allowance / 2);
    }

    #[tokio::test]
    async fn probe_after_download_deadline_does_not_restart_the_download() {
        let dir = tempfile::tempdir().unwrap();
        let (release, gate) = std::sync::mpsc::channel();
        let edge = crate::test_edge::serve_with(move |_, attempt| {
            if attempt == 0 {
                gate.recv_timeout(std::time::Duration::from_secs(10))
                    .unwrap();
            }
            crate::test_edge::Reply::new("404 Not Found", Vec::new())
        });
        let fixture = ProbeLookup::new(&dir, &edge, None).await;
        let mut lookup = fixture.probe(true).await;
        let mut pending = fixture
            .config
            .inflight_prefetches
            .subscribe(&fixture.key())
            .unwrap();
        release.send(()).unwrap();
        tokio::time::timeout(fixture.config.request_timeout, pending.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*pending.borrow(), crate::prefetch::InflightState::Failed);
        assert!(matches!(
            fixture.plan(&mut lookup, true).await,
            super::Outcome::Compile(_)
        ));
        assert_eq!(edge.requests().len(), 1);
        assert_eq!(
            fixture.stats().await,
            crate::stats::StatsSummary {
                rust_misses: 1,
                ..Default::default()
            }
        );
    }

    #[tokio::test]
    async fn probe_after_prefetch_deadline_rechecks_local_public_entries_without_retrying() {
        for arrived in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let edge = crate::test_edge::serve(Vec::new());
            let fixture = ProbeLookup::new(&dir, &edge, None).await;
            let key = fixture.key();
            let crate::prefetch::InflightSlot::Owner(guard) =
                fixture.config.inflight_prefetches.try_begin(key.clone())
            else {
                panic!("expected the first prefetch slot");
            };
            let mut lookup = fixture.probe(true).await;
            if arrived {
                let request = crate::fetch::FetchRequest {
                    target: &key.target,
                    rustc_version: &key.rustc_version,
                    c_metadata: &key.c_metadata,
                };
                crate::verify::store_downloaded_bundle_with_trust_marker(
                    &fixture.config,
                    &request,
                    &fixture.bundle,
                )
                .await
                .unwrap();
                guard.mark_stored();
            } else {
                drop(guard);
            }
            let outcome = fixture.plan(&mut lookup, true).await;
            assert_eq!(matches!(outcome, super::Outcome::Served(_)), arrived);
            assert_eq!(matches!(outcome, super::Outcome::Compile(_)), !arrived);
            assert_eq!(
                dir.path()
                    .join("deps/libdemo-0123456789abcdef.rmeta")
                    .is_file(),
                arrived
            );
            assert_eq!(
                fixture.parsed.output_dep_info_path().unwrap().is_file(),
                arrived
            );
            assert_eq!(edge.requests(), [] as [std::string::String; 0]);
            assert_eq!(
                fixture.stats().await,
                crate::stats::StatsSummary {
                    rust_hits: u64::from(arrived),
                    rust_misses: u64::from(!arrived),
                    ..Default::default()
                }
            );
        }
    }

    #[tokio::test]
    async fn probe_before_or_after_a_fetch_failure_records_one_error_and_one_attempt() {
        for exact in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let edge = crate::test_edge::serve_with(|_, _| {
                crate::test_edge::Reply::new("200 OK", b"wrong digest".to_vec())
            });
            let fixture = ProbeLookup::new(&dir, &edge, None).await;
            let mut lookup = fixture.probe(exact).await;
            assert_eq!(edge.requests().len(), usize::from(exact));
            assert!(matches!(
                fixture.plan(&mut lookup, true).await,
                super::Outcome::Compile(_)
            ));
            assert_eq!(edge.requests().len(), 1);
            assert_eq!(
                fixture.stats().await,
                crate::stats::StatsSummary {
                    rust_errors: 1,
                    ..Default::default()
                }
            );
        }
    }

    #[tokio::test]
    async fn probe_preserves_a_public_refusal_without_recording_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let edge = crate::test_edge::serve(Vec::new());
        let fixture = ProbeLookup::new(&dir, &edge, Some("2.28".parse().unwrap())).await;
        let mut lookup = fixture.probe(true).await;
        assert!(matches!(
            fixture.plan(&mut lookup, false).await,
            super::Outcome::Compile(_)
        ));
        assert_eq!(edge.requests(), [] as [std::string::String; 0]);
        assert_eq!(
            fixture.stats().await,
            crate::stats::StatsSummary {
                rust_glibc_refusals: 1,
                ..Default::default()
            }
        );
    }

    fn unnamed_profile_test_config(cache_dir: std::path::PathBuf) -> crate::config::StowConfig {
        crate::config::StowConfig {
            cache: crate::config::CacheLayers {
                remote: false,
                local_crates_io: true,
                ..crate::config::CacheLayers::default()
            },
            edge_url: "http://127.0.0.1:9".to_owned(),
            registry_base_url: "http://127.0.0.1:9".to_owned(),
            cache_dir,
            request_timeout: std::time::Duration::from_millis(200),
            negative_cache_ttl: std::time::Duration::from_mins(10),
            circuit_reset_after: std::time::Duration::ZERO,
            circuit_trip_threshold: 1,
            artifact_cache_max_bytes: u64::MAX,
            index_refresh_interval: std::time::Duration::ZERO,
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: crate::config::VerifyMode::GithubCi,
            switches: crate::config::Switches::default(),
            state_db: crate::state_db::StateDb::default(),
            trust_material: std::sync::Arc::default(),
            registry_http: std::sync::Arc::default(),
            artifact_cache_staging: std::sync::Arc::default(),
            version_leases: crate::artifact_cache::SharedVersionLeases::default(),
            bucket: None,
            bucket_handles: crate::bucket_cache::BucketCacheHandles::default(),
            non_additive_cache: std::sync::Arc::default(),
            stats_buffer: None,
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
        }
    }

    fn unnamed_profile_test_args(
        src_file: &std::path::Path,
        out_dir: &std::path::Path,
        metadata: &str,
    ) -> Vec<OsString> {
        vec![
            "--crate-name",
            "demo",
            "--edition=2021",
            src_file.to_str().expect("utf8 path"),
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=3",
            "-C",
            "debuginfo=2",
            "-C",
            "debug-assertions=on",
            "-C",
            "overflow-checks=on",
            "--cfg",
            "feature=\"default\"",
            "-C",
            &format!("metadata={metadata}"),
            "-C",
            &format!("extra-filename=-{metadata}"),
            "--out-dir",
            out_dir.to_str().expect("utf8 out_dir"),
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }

    fn unnamed_profile_test_ctx(
        host_target: &str,
        cache: crate::config::CacheLayers,
    ) -> super::BuildContext {
        let table = crate::unit_node::UnitNodeTable {
            consumer_spelled_target: false,
            nodes: vec![crate::unit_node::UnitNode {
                requires_local: false,
                crate_name: stow_types::identity::CrateName::parse("demo").unwrap(),
                version: semver::Version::parse("0.1.0").unwrap(),
                host_side: false,
                features: vec!["default".to_owned()],
                profile: Some(stow_types::platform::Profile {
                    opt_level: "3".to_owned(),
                    debuginfo: 2,
                    debug_assertions: true,
                    overflow_checks: true,
                    panic: stow_types::platform::PanicStrategy::Unwind,
                    strip: stow_types::platform::StripLevel::None,
                }),
                node_profile: None,
            }],
        };
        super::BuildContext {
            local_marks: Some(std::sync::Arc::new(
                crate::provenance::LocalBuildMarks::default(),
            )),
            allowed: None,
            public_cache_target: Some(host_target.to_owned()),
            public_cache_disabled: false,
            cache,
            analysis: std::sync::Arc::new(std::sync::OnceLock::from(super::AnalysisFacts {
                semantic_fallback_enabled: true,
                unit_nodes: Some(table),
                prefetch_candidates: std::collections::BTreeMap::new(),
            })),
            serve_map: crate::facade::ServeMapView::absent(),
            serve_map_ready: std::sync::Arc::new(crate::facade::ServeMapSignal::settled()),
            policy_ready: std::sync::Arc::new(crate::facade::ServeMapSignal::settled()),
            analysis_ready: std::sync::Arc::new(crate::facade::ServeMapSignal::settled()),
            in_flight: crate::daemon::session::handler::InFlightUnits::default(),
            registry_sources: crate::RegistrySources::CargoConfig(
                std::iter::once("index.crates.io".to_owned()).collect(),
            ),
            cargo_home: None,
        }
    }

    /// `[profile.dev.package."*"] opt-level = 3` (like `bottom`): an
    /// unnamed-profile crates.io dependency (`named: false` in `UnitNodeTable`)
    /// stores cleanly into `local-crates-io/` on a cold build and serves as a
    /// cache hit from `local-crates-io/` on a warm build in a fresh target dir.
    #[tokio::test]
    async fn unnamed_profile_opt_level_3_stores_and_serves_from_local_crates_io() {
        let temp = tempfile::tempdir().expect("tempdir");
        let registry_src = temp
            .path()
            .join("cargo_home/registry/src/index.crates.io-1949cf8c6b5b557f");
        let crate_dir = registry_src.join("demo-0.1.0/src");
        std::fs::create_dir_all(&crate_dir).expect("create crate dir");
        let src_file = crate_dir.join("lib.rs");
        std::fs::write(&src_file, "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

        let rustc_path = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
        let env = crate::session_env::SessionEnv::of_this_process().expect("env");
        let vv = crate::rustc_args::rustc_vv(&rustc_path, &env)
            .await
            .expect("rustc -vV");
        let host_target = crate::rustc_args::vv_host(&vv).expect("host target");
        let toolchain = std::sync::Arc::new(
            crate::toolchain::BuildToolchain::for_opener(&rustc_path, None, &vv, &env)
                .await
                .expect("toolchain"),
        );

        let config = unnamed_profile_test_config(temp.path().join("cache"));
        let inv_env = crate::daemon::wrapper::InvocationEnv {
            manifest_dir: Some(crate::daemon::session::os_bytes::encode(
                registry_src.join("demo-0.1.0").as_os_str(),
            )),
            ..crate::daemon::wrapper::InvocationEnv::for_tests()
        };

        // Cold build: miss -> compile -> store into `local-crates-io/`.
        let cold_out = temp.path().join("target-cold/debug/deps");
        std::fs::create_dir_all(&cold_out).expect("cold out dir");
        let cold_args = unnamed_profile_test_args(&src_file, &cold_out, "0123456789abcdef");
        let cold_parsed =
            crate::rustc_args::ParsedRustcArgs::parse(&cold_args).expect("parse cold args");
        let env_cache = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            std::sync::Arc::clone(&toolchain),
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let ctx1 = unnamed_profile_test_ctx(&host_target, config.cache);
        let outcome1 = super::decide_rustc_invocation(
            cold_parsed,
            crate::toolchain::InvocationDriver::Rustc,
            &env_cache,
            &ctx1,
            &inv_env,
            &mut super::RustcLookup::default(),
        )
        .await;
        let super::Outcome::Compile(post) = outcome1 else {
            panic!("cold build must compile");
        };
        let status = std::process::Command::new(&rustc_path)
            .args(&cold_args)
            .status()
            .expect("run rustc");
        assert!(status.success(), "cold rustc must succeed");
        let base = env_cache.base().await.expect("env base");
        let built = super::finish_rustc_compile(&post, true, Some(&base), &env_cache, &ctx1)
            .await
            .expect("finish_rustc_compile")
            .expect("unnamed-profile crates.io unit must resolve and store");
        assert_eq!(built.features_json, "[\"default\"]");

        // Warm build in a fresh target dir: must serve directly from `local-crates-io/`.
        let warm_out = temp.path().join("target-warm/debug/deps");
        std::fs::create_dir_all(&warm_out).expect("warm out dir");
        let warm_args = unnamed_profile_test_args(&src_file, &warm_out, "fedcba9876543210");
        let warm_parsed =
            crate::rustc_args::ParsedRustcArgs::parse(&warm_args).expect("parse warm args");
        let env_cache2 = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            toolchain,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let ctx2 = unnamed_profile_test_ctx(&host_target, config.cache);
        let outcome2 = super::decide_rustc_invocation(
            warm_parsed,
            crate::toolchain::InvocationDriver::Rustc,
            &env_cache2,
            &ctx2,
            &inv_env,
            &mut super::RustcLookup::default(),
        )
        .await;
        assert!(
            matches!(outcome2, super::Outcome::Served(_)),
            "warm build of unnamed-profile opt-level=3 unit must hit local-crates-io"
        );
        assert!(
            warm_out.join("libdemo-fedcba9876543210.rlib").exists(),
            "served rlib must be materialized in warm target dir"
        );
    }

    /// Compiler-driven dep-info discovery checks canonical target contents for
    /// `rerun-if-changed` symlinks while recording the declared lexical path
    /// in `tracked_files` so `.d` dep-info watches the symlink itself.
    #[cfg(unix)]
    #[tokio::test]
    async fn dep_info_discovery_tracks_lexical_symlink_for_rerun_if_changed() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize tempdir");
        let manifest_dir = root.join("pkg");
        let src_dir = manifest_dir.join("src");
        let build_out = root.join("target/debug/build/pkg-0123456789abcdef/out");
        let external = root.join("external");
        std::fs::create_dir_all(&src_dir).expect("mkdir src");
        std::fs::create_dir_all(&build_out).expect("mkdir build out");
        std::fs::create_dir_all(&external).expect("mkdir external");

        let input_path = src_dir.join("lib.rs");
        std::fs::write(&input_path, "pub fn x() {}\n").expect("write lib.rs");

        // External target + symlink outside manifest_dir.
        let ext_target = external.join("target_v1.txt");
        std::fs::write(&ext_target, "v1").expect("write ext_target");
        let ext_link = external.join("link.txt");
        std::os::unix::fs::symlink(&ext_target, &ext_link).expect("symlink ext_link");

        let output_file = build_out.parent().expect("parent").join("output");
        std::fs::write(
            &output_file,
            format!("cargo::rerun-if-changed={}\n", ext_link.display()),
        )
        .expect("write build script output");

        let deps_dir = root.join("target/debug/deps");
        std::fs::create_dir_all(&deps_dir).expect("mkdir deps");
        let mut parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=sym12345",
            "--out-dir",
            deps_dir.to_str().expect("out_dir"),
            input_path.to_str().expect("input_path"),
        ]))
        .expect("parse");
        parsed.build_script_out_dir = Some(build_out);

        let tc = crate::toolchain::BuildToolchain::for_tests().await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let base_args = crate::dep_info::build_dep_info_probe_base_args(&parsed)
            .expect("build dep-info probe base args");

        let (content1, _) =
            crate::dep_info::run_dep_info_probe_in_wrapper(tc.rustc(), &base_args, &deps_dir)
                .expect("probe v1");
        let first = crate::dep_info::finalize_probed_unit_inputs(
            content1,
            &parsed,
            None,
            &hashes,
            Some(&manifest_dir),
            Some(&manifest_dir),
        )
        .await
        .expect("discover v1");

        assert!(
            first.tracked_files.contains(&ext_link),
            "tracked_files must contain declared symlink {}: {:?}",
            ext_link.display(),
            first.tracked_files
        );
        assert!(
            !first.tracked_files.contains(&ext_target),
            "tracked_files must record lexical symlink, not canonical target {}: {:?}",
            ext_target.display(),
            first.tracked_files
        );

        // Retargeting the symlink changes the digest.
        let ext_target_v2 = external.join("target_v2.txt");
        std::fs::write(&ext_target_v2, "v2").expect("write ext_target_v2");
        std::fs::remove_file(&ext_link).expect("remove old symlink");
        std::os::unix::fs::symlink(&ext_target_v2, &ext_link).expect("retarget symlink");
        let (content2, _) =
            crate::dep_info::run_dep_info_probe_in_wrapper(tc.rustc(), &base_args, &deps_dir)
                .expect("probe v2");
        let second = crate::dep_info::finalize_probed_unit_inputs(
            content2,
            &parsed,
            None,
            &hashes,
            Some(&manifest_dir),
            Some(&manifest_dir),
        )
        .await
        .expect("discover v2");
        assert_ne!(first.source_digest, second.source_digest);
    }

    fn run_dep_info_probe_with_env(
        rustc: &std::path::Path,
        base_args: &[OsString],
        temp_dir: &std::path::Path,
        cwd: &std::path::Path,
        extra_env: (&str, &str),
    ) -> String {
        let tmp = tempfile::Builder::new()
            .prefix("stow-test-dep-")
            .suffix(".d")
            .tempfile_in(temp_dir)
            .expect("temp dep-info")
            .into_temp_path();
        let mut emit = OsString::from("--emit=dep-info=");
        emit.push(tmp.as_os_str());
        let output = std::process::Command::new(rustc)
            .arg(&emit)
            .args(base_args)
            .current_dir(cwd)
            .env(extra_env.0, extra_env.1)
            .output()
            .expect("spawn rustc dep-info probe");
        assert!(
            output.status.success(),
            "rustc probe failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::read_to_string(&tmp).expect("read probe dep-info")
    }

    /// Cargo 1.100+ (`Layout::BuildUnit`) stores a build script's stdout at
    /// `<profile>/build/<pkg>/<hash>/run/stdout` instead of `<unit>/output`.
    /// Compiler-driven dep-info discovery must fold its `cargo:rustc-env` and
    /// `cargo:rerun-if-changed=` directives (stow#1857, stow#1880).
    #[tokio::test]
    async fn dep_info_discovery_reads_build_unit_layout_run_stdout() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonicalize tempdir");
        let manifest_dir = root.join("pkg");
        let src_dir = manifest_dir.join("src");
        let unit_dir = root.join("target/debug/build/pkg/0123456789abcdef");
        let build_out = unit_dir.join("out");
        let run_dir = unit_dir.join("run");
        let deps_dir = root.join("target/debug/deps");
        let external = root.join("external.txt");
        std::fs::create_dir_all(&src_dir).expect("mkdir src");
        std::fs::create_dir_all(&build_out).expect("mkdir build out");
        std::fs::create_dir_all(&run_dir).expect("mkdir run dir");
        std::fs::create_dir_all(&deps_dir).expect("mkdir deps");
        std::fs::write(&external, "ext-v1").expect("write external");

        let input_path = src_dir.join("lib.rs");
        std::fs::write(
            &input_path,
            "pub fn port() -> &'static str { env!(\"PORT\") }\n",
        )
        .expect("write lib.rs");

        let stdout_file = run_dir.join("stdout");
        std::fs::write(
            &stdout_file,
            format!(
                "cargo:rerun-if-changed={}\ncargo:rustc-env=PORT=33333\n",
                external.display()
            ),
        )
        .expect("write run/stdout v1");

        let mut parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=bunit1234",
            "--out-dir",
            deps_dir.to_str().expect("out_dir"),
            input_path.to_str().expect("input_path"),
        ]))
        .expect("parse");
        parsed.build_script_out_dir = Some(build_out);

        let tc = crate::toolchain::BuildToolchain::for_tests().await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let base_args = crate::dep_info::build_dep_info_probe_base_args(&parsed)
            .expect("build dep-info probe base args");

        let first = crate::dep_info::finalize_probed_unit_inputs(
            run_dep_info_probe_with_env(
                tc.rustc(),
                &base_args,
                &deps_dir,
                &manifest_dir,
                ("PORT", "33333"),
            ),
            &parsed,
            None,
            &hashes,
            Some(&manifest_dir),
            Some(&manifest_dir),
        )
        .await
        .expect("discover v1");
        assert!(
            first.tracked_files.contains(&external),
            "Layout::BuildUnit run/stdout rerun-if-changed path must be tracked: {:?}",
            first.tracked_files
        );

        std::fs::write(
            &stdout_file,
            format!(
                "cargo:rerun-if-changed={}\ncargo:rustc-env=PORT=44444\n",
                external.display()
            ),
        )
        .expect("write run/stdout v2");
        let second = crate::dep_info::finalize_probed_unit_inputs(
            run_dep_info_probe_with_env(
                tc.rustc(),
                &base_args,
                &deps_dir,
                &manifest_dir,
                ("PORT", "44444"),
            ),
            &parsed,
            None,
            &hashes,
            Some(&manifest_dir),
            Some(&manifest_dir),
        )
        .await
        .expect("discover v2");
        assert_ne!(
            first.source_digest, second.source_digest,
            "cargo:rustc-env change in Layout::BuildUnit run/stdout must change path source digest"
        );
    }

    #[test]
    fn platform_env_vars_route_public_unit_to_local_only() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "lib",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ]))
        .expect("parse");
        let source = super::UnitSource::CratesIo {
            package: "itoa".to_owned(),
            version: "1.0.15".to_owned(),
        };

        let clean = crate::daemon::wrapper::InvocationEnv::default();
        assert!(
            !super::classify_with_invocation_env(
                &parsed,
                Ok(source.clone()),
                &clean,
                "aarch64-apple-darwin",
                None,
            )
            .source_local_only()
        );

        // Empty value is treated as unset (canonical).
        let empty =
            crate::daemon::wrapper::InvocationEnv::default().with_var("RUSTC_BOOTSTRAP", "");
        assert!(
            !super::classify_with_invocation_env(
                &parsed,
                Ok(source.clone()),
                &empty,
                "aarch64-apple-darwin",
                None,
            )
            .source_local_only()
        );

        for (name, value) in [
            ("RUSTC_BOOTSTRAP", "1"),
            ("MACOSX_DEPLOYMENT_TARGET", "13.0"),
            ("IPHONEOS_DEPLOYMENT_TARGET", "16.0"),
            (
                "SDKROOT",
                "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
            ),
            ("SOURCE_DATE_EPOCH", "1700000000"),
        ] {
            let env = crate::daemon::wrapper::InvocationEnv::default().with_var(name, value);
            assert!(
                super::classify_with_invocation_env(
                    &parsed,
                    Ok(source.clone()),
                    &env,
                    "aarch64-apple-darwin",
                    None,
                )
                .source_local_only(),
                "{name}={value} must route unit to LocalOnly"
            );
        }
    }

    #[test]
    fn configured_deployment_needs_the_compiler_environment_and_the_same_graph() {
        let argv = args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "lib",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ]);
        let original = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("MACOSX_DEPLOYMENT_TARGET", "12.0");
        let parsed = classify_invocation(&argv, None, &original).unwrap();
        assert!(!parsed.deployment.is_empty());
        let source = super::UnitSource::CratesIo {
            package: "itoa".to_owned(),
            version: "1.0.15".to_owned(),
        };
        let settings = stow_types::node_profile::UnitSettings {
            profile: parsed.profile().unwrap(),
            codegen_units: None,
            split_debuginfo: None,
            rustflags: Vec::new(),
            deployment: parsed.deployment,
        };
        let local =
            |env: &crate::daemon::wrapper::InvocationEnv,
             settings: Option<&stow_types::node_profile::UnitSettings>| {
                let actual = classify_invocation(&argv, None, env).unwrap();
                super::classify_with_invocation_env(
                    &actual,
                    Ok(source.clone()),
                    env,
                    "aarch64-apple-darwin",
                    settings,
                )
                .source_local_only()
            };
        assert!(!local(&original, Some(&settings)));
        assert!(local(&original, None));
        assert!(local(
            &crate::daemon::wrapper::InvocationEnv::default(),
            Some(&settings)
        ));
        assert!(local(
            &original
                .clone()
                .with_var("MACOSX_DEPLOYMENT_TARGET", "12.1"),
            Some(&settings)
        ));
        assert!(local(
            &original.clone().with_var("SDKROOT", "/sdk"),
            Some(&settings)
        ));
        assert!(
            classify_invocation(
                &argv,
                None,
                &original.with_non_utf8_var("MACOSX_DEPLOYMENT_TARGET")
            )
            .is_err()
        );
    }

    fn demo_registry_parsed(
        out_dir: &std::path::Path,
        crate_name: &str,
        version: &str,
        c_metadata: &str,
        extra: &[&str],
    ) -> ParsedRustcArgs {
        let meta = format!("metadata={c_metadata}");
        let extra_fn = format!("extra-filename=-{c_metadata}");
        let src = format!(
            "/root/.cargo/registry/src/index.crates.io-0123abcd/{crate_name}-{version}/src/lib.rs"
        );
        let mut argv = vec![
            "--crate-name",
            crate_name,
            "--crate-type",
            "lib",
            "--emit",
            "metadata",
            "--out-dir",
            out_dir.to_str().expect("out_dir"),
            "-C",
            meta.as_str(),
            "-C",
            extra_fn.as_str(),
            src.as_str(),
        ];
        argv.extend_from_slice(extra);
        ParsedRustcArgs::parse(&args(&argv)).expect("parse registry args")
    }

    #[test]
    fn requires_local_compile_respects_side_version_and_script_identity() {
        let target = "x86_64-unknown-linux-gnu";
        let mut ctx = unnamed_profile_test_ctx(target, crate::config::CacheLayers::default());
        let table = std::sync::Arc::get_mut(&mut ctx.analysis)
            .unwrap()
            .get_mut()
            .unwrap()
            .unit_nodes
            .as_mut()
            .unwrap();
        table.consumer_spelled_target = true;
        table.nodes[0].node_profile = Some(stow_types::node_profile::NodeProfile::Dev);
        table.nodes[0].requires_local = true;
        let classify = |parsed: &ParsedRustcArgs, version: &str| {
            super::classify_for_build(
                &ctx,
                parsed,
                Ok(super::UnitSource::CratesIo {
                    package: "demo".into(),
                    version: version.into(),
                }),
                &crate::daemon::wrapper::InvocationEnv::default(),
                target,
            )
        };
        let mut parsed = demo_registry_parsed(
            std::path::Path::new("out"),
            "demo",
            "0.1.0",
            "0123456789abcdef",
            &["--target", target],
        );
        assert!(matches!(
            classify(&parsed, "0.1.0"),
            super::UnitClass::Uncached(super::UncachedReason::UnshareableGeneratedInputs)
        ));
        assert!(matches!(
            classify(&parsed, "0.1.1"),
            super::UnitClass::Keyed { .. }
        ));
        parsed.target = None;
        assert!(matches!(
            classify(&parsed, "0.1.0"),
            super::UnitClass::Keyed { .. }
        ));
        parsed.crate_types = vec!["bin".into()];
        parsed.crate_name = "build_script_build".into();
        assert!(parsed.is_build_script());
        assert!(!super::requires_local_compile(
            &ctx,
            &parsed,
            &super::UnitSource::CratesIo {
                package: "demo".into(),
                version: "0.1.0".into()
            },
            target
        ));
    }

    fn index_for_test_bundle(
        bundle: &crate::fetch::ArtifactBundle,
        side: stow_types::public_cache::UnitSide,
    ) -> stow_types::index::ArtifactIndex {
        let cfg = &bundle.manifest.config;
        let mut index = empty_test_index(cfg.target.as_str(), cfg.rustc_version.as_str());
        let mut row = crate::index::index_test_row(cfg.c_metadata.as_str());
        row.compile_key.clone_from(&cfg.compile_key);
        row.crate_name.clone_from(&cfg.crate_name);
        row.version.clone_from(&cfg.crate_version);
        row.features_json.clone_from(&cfg.features_json);
        row.artifact_kind.clone_from(&cfg.kind);
        row.crate_types.clone_from(&cfg.crate_types);
        row.profile.clone_from(&cfg.profile);
        row.emit.clone_from(&cfg.emit);
        row.unit_shape.kind = stow_types::public_cache::UnitKind::from_emit(&row.emit);
        row.unit_shape.side = side;
        row.output_instance = Some(cfg.output_instance());
        row.bundle_digest.clone_from(&bundle.bundle_digest);
        row.verify_config(cfg).unwrap();
        index.header.row_count = 1;
        index.rows.push(row);
        index
    }

    fn demo_bundle_for(parsed: &ParsedRustcArgs, c_metadata: &str) -> crate::fetch::ArtifactBundle {
        let mut bundle = crate::artifact_cache::tests::sample_bundle(
            c_metadata,
            &format!("lib{}-{c_metadata}.rmeta", parsed.crate_name),
        );
        bundle.manifest.config.compile_key =
            format!("{c_metadata}{c_metadata}{c_metadata}{c_metadata}");
        bundle.manifest.config.profile =
            stow_types::public_cache::normalized_cache_profile(parsed).expect("profile");
        bundle
    }

    fn native_directives(directives: &[&str]) -> stow_types::artifact::NativeArtifacts {
        stow_types::artifact::NativeArtifacts {
            static_libs: Vec::new(),
            cargo_directives: directives.iter().map(|line| (*line).to_owned()).collect(),
            dep_env_vars: std::collections::BTreeMap::new(),
            out_dir_files: Vec::new(),
            original_out_dir: PathBuf::new(),
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn installed_public_hit_respects_toolchain_and_withdrawals() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_dir = dir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps");
        let stub = crate::test_edge::serve(Vec::new());
        let mut config = env_base_test_config(&dir);
        stub.configure(&mut config);
        config.artifact_cache_max_bytes = u64::MAX;

        let (target, rustc_version, c_metadata) =
            ("aarch64-apple-darwin", "1.91.1", "0123456789abcdef");
        let matching_tc =
            crate::toolchain::BuildToolchain::for_tests_with_facts(target, rustc_version).await;
        let official_full = matching_tc.full_version();
        let distro_full = "rustc 1.91.1 (distro-patched 2025-11-08)";

        let parsed = demo_registry_parsed(&out_dir, "demo", "1.0.0", c_metadata, &[]);
        let bundle = demo_bundle_for(&parsed, c_metadata);
        let index = index_for_test_bundle(&bundle, stow_types::public_cache::UnitSide::Target);
        assert_eq!(
            index.header.rustc_full_version.as_deref(),
            Some(official_full)
        );
        crate::index::write_cached_test_slice(&config, target, rustc_version, &index)
            .await
            .expect("write cached slice");

        let req = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata,
        };
        crate::verify::store_downloaded_bundle_with_trust_marker(&config, &req, &bundle)
            .await
            .expect("store crates-io bundle");

        let settled = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());
        let ctx = serve_ctx(&settled);
        let inv_env = crate::daemon::wrapper::InvocationEnv::default();
        let source = super::UnitSource::CratesIo {
            package: "demo".to_owned(),
            version: "1.0.0".to_owned(),
        };

        let matching_cache = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            matching_tc,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let mut matching_env =
            serve_env(&config, &matching_cache, target, rustc_version, c_metadata).await;
        matching_env.source = source.clone();
        let mut lookup = super::RustcLookup::default();
        let matched =
            super::lookup_chain(&parsed, &matching_env, &ctx, true, &inv_env, &mut lookup).await;
        assert!(
            matches!(matched, super::RemoteServe::Served(_)),
            "got {matched:?}"
        );

        let distro_tc = crate::toolchain::BuildToolchain::for_tests_with_full_version(
            target,
            rustc_version,
            distro_full,
        )
        .await;
        let distro_cache = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            distro_tc,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let mut distro_env =
            serve_env(&config, &distro_cache, target, rustc_version, c_metadata).await;
        distro_env.source = source;
        let refused = super::lookup_chain(
            &parsed,
            &distro_env,
            &ctx,
            true,
            &inv_env,
            &mut super::RustcLookup::default(),
        )
        .await;
        assert!(
            matches!(refused, super::RemoteServe::Bypass),
            "got {refused:?}"
        );
        // A later session verifies a withdrawal. This session has a
        // successful public hit in its local tier and a settled memo.
        let mut withdrawn = index;
        withdrawn.header.generation += 1;
        withdrawn.header.row_count = 0;
        withdrawn.rows.clear();
        crate::index::write_cached_test_slice(&config, target, rustc_version, &withdrawn)
            .await
            .unwrap();
        matching_cache
            .held_slices
            .cached_slice(&config, target, rustc_version)
            .await
            .unwrap()
            .unwrap();
        let removed =
            super::lookup_chain(&parsed, &matching_env, &ctx, true, &inv_env, &mut lookup).await;
        assert!(
            matches!(removed, super::RemoteServe::Miss),
            "got {removed:?}"
        );
        assert!(stub.requests().is_empty(), "saw {:?}", stub.requests());
    }

    #[tokio::test]
    async fn installed_macro_dependency_must_have_the_invocations_debug_files() {
        use stow_types::artifact::{ArtifactKind, RustCrateType};
        use stow_types::public_cache::{UnitInvocation, UnitSide};
        let dir = tempfile::tempdir().unwrap();
        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;
        let request = crate::fetch::FetchRequest {
            target: "aarch64-apple-darwin",
            rustc_version: "1.91.1",
            c_metadata: "0123456789abcdef",
        };
        let toolchain = crate::toolchain::BuildToolchain::for_tests_with_facts(
            request.target,
            request.rustc_version,
        )
        .await;
        let cache = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            toolchain,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );

        let name = format!("libdemo-{}.dylib", request.c_metadata);
        let mut bundle = crate::artifact_cache::tests::sample_bundle(request.c_metadata, &name);
        let cfg = &mut bundle.manifest.config;
        cfg.kind = ArtifactKind::ProcMacro;
        cfg.crate_types = vec![RustCrateType::ProcMacro];
        cfg.emit = vec!["link".into()];
        cfg.outputs[0].media_type = stow_types::bundle::STOW_PROC_MACRO_MEDIA_TYPE.into();
        let mut index = index_for_test_bundle(&bundle, UnitSide::Host);
        let entry =
            crate::verify::store_downloaded_bundle_with_trust_marker(&config, &request, &bundle)
                .await
                .unwrap();
        let dep = super::ClosureBundle::Installed(entry);
        for (invocation, valid) in [
            (UnitInvocation::Target, false),
            (UnitInvocation::Native, true),
        ] {
            index.rows[0].unit_shape.invocation = invocation;
            let slice = crate::index::SliceIndex::new(crate::index::IndexSlice {
                manifest_digest: None,
                index: std::sync::Arc::new(index.clone()),
            });
            let memo = super::ClosureMemo {
                env_cache: Some(&cache),
                slice: Some(&slice),
                ..Default::default()
            };
            assert_eq!(
                memo.still_published(&config, &request, &dep, &mut super::LazySlice::Unresolved)
                    .await
                    .unwrap(),
                valid
            );
        }
    }

    #[tokio::test]
    async fn unbound_closure_rejects_before_resolving_siblings_in_either_order() {
        use stow_types::bundle::PublishedDependency;
        use stow_types::identity::{CrateName, DependencyCompileKeyIdentity, TargetTriple};
        let dir = tempfile::tempdir().unwrap();
        let stub = crate::test_edge::serve(Vec::new());
        let mut config = env_base_test_config(&dir);
        stub.configure(&mut config);
        config.artifact_cache_max_bytes = u64::MAX;
        let request = crate::fetch::FetchRequest {
            target: "aarch64-apple-darwin",
            rustc_version: "1.91.1",
            c_metadata: "0123456789abcdef",
        };
        let parsed = demo_registry_parsed(dir.path(), "demo", "1.0.0", request.c_metadata, &[]);
        let bundle = demo_bundle_for(&parsed, request.c_metadata);
        for missing in [0, 1] {
            let mut cached = crate::verify::store_downloaded_bundle_with_trust_marker(
                &config, &request, &bundle,
            )
            .await
            .unwrap();
            let mut edges =
                [("alpha", "a"), ("beta", "b")].map(|(name, digit)| PublishedDependency {
                    key: DependencyCompileKeyIdentity {
                        crate_name: CrateName::parse(name).unwrap(),
                        compile_key: digit.repeat(64),
                    },
                    target: TargetTriple::parse(request.target).unwrap(),
                    instance: Some("c".repeat(64)),
                });
            edges[missing].instance = None;
            cached.dependency_compile_keys_json = serde_json::to_string(&edges).unwrap();
            let resolved = super::resolve_closure_dependency_bundles(
                &config,
                &parsed,
                &request,
                super::ClosureBundle::Installed(cached),
                super::ClosureMemo::default(),
                &mut super::ParsedDepsMemo::new(None),
            )
            .await
            .unwrap();
            assert!(resolved.is_none());
            assert_eq!(stub.requests(), [] as [std::string::String; 0]);
        }
    }

    async fn installed_local_fixture(
        config: &crate::config::StowConfig,
        root: &std::path::Path,
        request: &crate::fetch::FetchRequest<'_>,
    ) -> super::ClosureBundle {
        let parsed = demo_registry_parsed(root, "demo", "1.0.0", request.c_metadata, &[]);
        let bundle = demo_bundle_for(&parsed, request.c_metadata);
        let mut cached =
            crate::verify::store_downloaded_bundle_with_trust_marker(config, request, &bundle)
                .await
                .unwrap();
        cached.provenance = crate::artifact_cache::ArtifactProvenance::Local;
        super::ClosureBundle::Installed(cached)
    }

    fn check_compiler_scoped_evidence(slice: &crate::index::IndexSlice, full: &str) {
        let mut original = slice.clone();
        let index = std::sync::Arc::make_mut(&mut original.index);
        let mut row = crate::index::index_test_row("aaaaaaaaaaaaaaaa");
        row.unit_shape.side = stow_types::public_cache::UnitSide::Host;
        let program = stow_types::records::LocalProcMacro {
            node: index.row_node(&row),
            dependency_task_ids: row.dependency_task_ids,
            dependency_c_metadata_json: row.dependency_c_metadata_json,
            compile_key: "a".repeat(64),
            c_metadata: row.c_metadata,
            unit_shape: row.unit_shape,
        };
        program.verified_task_id().unwrap();
        index.local_programs.push(program);
        let different = "rustc 1.91.1 (aabbccdde 2025-11-08)";
        let other = super::SlicePolicy::from_slice(&original, different);
        assert!(other.mismatch && other.local.is_empty());
        let view = original.clone().consumer_view(different);
        assert!(view.index.outputs.local_builds.is_empty());
        assert_eq!(
            view.index.local_programs,
            [] as [stow_types::records::LocalProcMacro; 0]
        );
        assert_eq!(view.manifest_digest, original.manifest_digest);
        let same = super::SlicePolicy::from_slice(&original, full);
        assert!(!same.mismatch);
        assert!(same.local.contains(&"a".repeat(64)));
        assert_eq!(same.local.len(), 3);
    }

    #[test]
    fn signed_slice_requires_the_exact_compiler_build() {
        let mut index = empty_test_index("aarch64-apple-darwin", "1.91.1");
        index.header.rustc_full_version = None;
        let full = "rustc 1.91.1 (ed61e7d7e 2025-11-07)";
        assert!(!super::index_slice_matches_toolchain(&index.header, full));
        let mut slice = crate::index::IndexSlice {
            manifest_digest: None,
            index: std::sync::Arc::new(index.clone()),
        };
        assert!(!super::SlicePolicy::from_slice(&slice, full).mismatch);
        slice.manifest_digest = Some(format!("sha256:{}", "a".repeat(64)));
        assert!(super::SlicePolicy::from_slice(&slice, full).mismatch);
        index.header.rustc_full_version = Some(full.into());
        assert!(super::index_slice_matches_toolchain(&index.header, full));
        assert!(!super::index_slice_matches_toolchain(
            &index.header,
            "rustc 1.91.1 (aabbccdde 2025-11-08)"
        ));
    }

    #[tokio::test]
    async fn plain_cargo_evidence_tracks_full_keys_toolchain_and_generation() {
        use stow_types::api::BuildTaskPayload;
        use stow_types::eligibility::GeneratedConflict;
        let dir = tempfile::tempdir().unwrap();
        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;
        let target = "aarch64-apple-darwin";
        let version = "1.91.1";
        let full = "rustc 1.91.1 (ed61e7d7e 2025-11-07)";
        let mut index = empty_test_index(target, version);
        index.header.rustc_full_version = Some(full.into());
        let row = crate::index::index_test_row("0123456789abcdef");
        let task = BuildTaskPayload {
            task_id: index.row_task_id(&row).unwrap(),
            crate_name: row.crate_name,
            version: row.version,
            features_json: row.features_json,
            target: index.header.target.clone(),
            rustc_version: index.header.rustc_version.clone(),
            host_side: false,
            profile: row.node_profile,
            attempt: 1,
            preserve_lockfile: false,
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::default(),
        };
        let keys = ["1".repeat(64), "2".repeat(64)];
        let proof = GeneratedConflict::observed(
            &task,
            full,
            stow_types::public_cache::UnitInvocation::Native,
            std::collections::BTreeSet::new(),
            "a".repeat(64),
            ["b".repeat(64), "c".repeat(64)],
            keys.clone(),
        )
        .unwrap();
        index.outputs.local_builds.insert(task.task_id, proof);
        crate::index::write_cached_test_slice(&config, target, version, &index)
            .await
            .unwrap();
        let held = crate::index::HeldSlices::default();
        let tc =
            crate::toolchain::BuildToolchain::for_tests_with_full_version(target, version, full)
                .await;
        let cache = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            tc,
            held.clone(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let signal = crate::facade::ServeMapSignal::settled();
        let old = cache
            .slice(&config, target, version, &signal)
            .await
            .unwrap();
        let policy = cache
            .verified_policy(&config, target, version)
            .await
            .unwrap();
        assert_eq!(policy.local, std::collections::BTreeSet::from(keys));
        let request = crate::fetch::FetchRequest {
            target,
            rustc_version: version,
            c_metadata: "1111111111111111",
        };
        let local = installed_local_fixture(&config, dir.path(), &request).await;
        let closure = super::ClosureMemo::session(&cache, &signal, None).dependencies();
        assert!(
            !closure
                .still_published(&config, &request, &local, &mut super::LazySlice::Unresolved)
                .await
                .unwrap()
        );
        let prior = old.read().0.unwrap();
        check_compiler_scoped_evidence(&prior.slice, full);
        index.header.generation += 1;
        index.outputs.local_builds.clear();
        crate::index::write_cached_test_slice(&config, target, version, &index)
            .await
            .unwrap();
        held.cached_slice(&config, target, version)
            .await
            .unwrap()
            .unwrap();
        let current = cache
            .verified_policy(&config, target, version)
            .await
            .unwrap();
        assert_ne!(policy.digest, current.digest);
        assert!(current.local.is_empty());
        assert!(
            closure
                .still_published(&config, &request, &local, &mut super::LazySlice::Unresolved)
                .await
                .unwrap()
        );
    }

    /// `WrapperEnvCache::public_slice_mismatches_toolchain` must memoize per
    /// build AND share decoded slices across builds via `HeldSlices`, never
    /// re-reading or re-decoding the cached slice blob while `current.json`
    /// keeps the same `manifest_digest`, and never permanently poisoning the
    /// memo when no `current.json` exists yet.
    #[tokio::test]
    async fn public_slice_mismatches_toolchain_memoizes_without_rereading_blob() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = env_base_test_config(&dir);
        let (target, rustc_version) = ("aarch64-apple-darwin", "1.91.1");
        let official_full = "rustc 1.91.1 (ed61e7d7e 2025-11-07)";
        let distro_full = "rustc 1.91.1 (distro-patched 2025-11-08)";
        let held = crate::index::HeldSlices::default();
        let make_cache = |tc| {
            super::WrapperEnvCache::for_session(
                Some(config.clone()),
                tc,
                held.clone(),
                crate::toolchain::ToolchainFileHashCache::default(),
            )
        };
        let matching_tc = crate::toolchain::BuildToolchain::for_tests_with_full_version(
            target,
            rustc_version,
            official_full,
        )
        .await;
        let distro_tc = crate::toolchain::BuildToolchain::for_tests_with_full_version(
            target,
            rustc_version,
            distro_full,
        )
        .await;
        let matching_cache = make_cache(std::sync::Arc::clone(&matching_tc));
        let distro_cache = make_cache(std::sync::Arc::clone(&distro_tc));

        // Before any `current.json` exists on disk, returns `false` without
        // permanently poisoning the per-build memo.
        assert!(
            !distro_cache
                .public_slice_mismatches_toolchain(&config, target, rustc_version)
                .await
        );

        let index = stow_types::index::ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: stow_types::index::ArtifactIndexHeader {
                format_version: stow_types::index::ARTIFACT_INDEX_FORMAT_VERSION,
                target: stow_types::identity::TargetTriple::parse(target).expect("target"),
                rustc_version: stow_types::identity::WireRustcVersion::parse(rustc_version)
                    .expect("rustc"),
                generated_at: "2026-09-24T12:00:00Z".to_owned(),
                generation: 1,
                row_count: 1,
                provisional: false,
                rustc_full_version: Some(official_full.to_owned()),
            },
            rows: vec![crate::index::index_test_row("0123456789abcdef")],
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        };
        let digest = crate::index::write_cached_test_slice(&config, target, rustc_version, &index)
            .await
            .expect("write cached slice");

        assert!(
            !matching_cache
                .public_slice_mismatches_toolchain(&config, target, rustc_version)
                .await
        );
        assert!(
            distro_cache
                .public_slice_mismatches_toolchain(&config, target, rustc_version)
                .await
        );

        // Remove the cached blob while keeping `current.json`: repeated calls on
        // the same `WrapperEnvCache` AND a second build sharing `held` must
        // serve the cached verdict without re-reading the blob from disk.
        let blob_path = config
            .cache_dir
            .join("index")
            .join(crate::verify::index_cache_namespace(&config))
            .join(target)
            .join(rustc_version)
            .join(digest.replace(':', "_"));
        std::fs::remove_file(&blob_path).expect("remove cached blob");

        assert!(
            !matching_cache
                .public_slice_mismatches_toolchain(&config, target, rustc_version)
                .await
        );
        assert!(
            distro_cache
                .public_slice_mismatches_toolchain(&config, target, rustc_version)
                .await
        );
        assert!(
            make_cache(distro_tc)
                .public_slice_mismatches_toolchain(&config, target, rustc_version)
                .await,
            "second warm build sharing HeldSlices must reuse decoded slice without reading blob"
        );
    }

    /// Reproduces the `bat` / `syn 3.0.10` stale-`UnitNodeTable` bug end-to-end:
    /// a prefetched bundle compiled without `extra-traits` must never be served
    /// when Cargo's actual argv carries `--cfg feature="extra-traits"`, while a
    /// build-script crate (`target-lexicon`) whose `OUT_DIR/../output` emits
    /// `cargo:rustc-cfg=feature="rust_1_40"` still serves cleanly (`stow#615`).
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn prefetched_graph_bundle_rejects_stale_feature_mismatch_and_honours_build_script_cfgs()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_dir = dir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps");
        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;
        let (target, rustc_version) = ("aarch64-apple-darwin", "1.91.1");
        let settled = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());

        // 1. Store a verified public `syn 3.0.10` bundle compiled WITHOUT `extra-traits`.
        let syn_meta = "aaaa1111bbbb2222";
        let syn_matching_parsed = demo_registry_parsed(
            &out_dir,
            "syn",
            "3.0.10",
            syn_meta,
            &["--cfg", "feature=\"default\""],
        );
        let mut syn_bundle = demo_bundle_for(&syn_matching_parsed, syn_meta);
        syn_bundle.manifest.config.crate_name =
            stow_types::identity::CrateName::parse("syn").expect("syn");
        syn_bundle.manifest.config.crate_version =
            stow_types::identity::CrateVersion::new(semver::Version::parse("3.0.10").expect("v"));
        syn_bundle.manifest.config.features_json =
            stow_types::identity::FeaturesJson::canonicalize(vec!["default".to_owned()])
                .expect("features");
        syn_bundle.manifest.config.dependency_c_metadata_json =
            stow_types::identity::DependencyCMetadataJson::default();
        syn_bundle.manifest.config.compile_key =
            stow_types::public_cache::stable_unit_identity_for_package(
                &syn_matching_parsed,
                "syn",
                "3.0.10",
                target,
                rustc_version,
                &super::command_line_features_json(&syn_matching_parsed).unwrap(),
                "[]",
            )
            .unwrap()
            .compile_key;
        let syn_req = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata: syn_meta,
        };
        let stored_syn = crate::verify::store_downloaded_bundle_with_trust_marker(
            &config,
            &syn_req,
            &syn_bundle,
        )
        .await
        .expect("store syn bundle");

        let syn_profile = syn_matching_parsed.profile().expect("syn profile");
        let table = crate::unit_node::UnitNodeTable {
            consumer_spelled_target: false,
            nodes: vec![crate::unit_node::UnitNode {
                requires_local: false,
                crate_name: stow_types::identity::CrateName::parse("syn").expect("syn"),
                version: semver::Version::parse("3.0.10").expect("version"),
                host_side: false,
                features: vec!["default".to_owned()],
                profile: Some(syn_profile),
                node_profile: Some(stow_types::node_profile::NodeProfile::Dev),
            }],
        };
        let mut candidates = std::collections::BTreeMap::new();
        candidates.insert(
            "syn".to_owned(),
            super::PrefetchCandidates {
                artifacts: std::collections::BTreeSet::from([syn_meta.to_owned()]),
                ..Default::default()
            },
        );
        let ctx = super::BuildContext {
            analysis: std::sync::Arc::new(std::sync::OnceLock::from(super::AnalysisFacts {
                semantic_fallback_enabled: true,
                unit_nodes: Some(table),
                prefetch_candidates: candidates,
            })),
            ..serve_ctx(&settled)
        };
        let source = super::UnitSource::CratesIo {
            package: "syn".to_owned(),
            version: "3.0.10".to_owned(),
        };
        let inv_env = crate::daemon::wrapper::InvocationEnv::default();

        // Invocation with `--cfg feature="extra-traits"` against stale table -> MUST NOT serve.
        let syn_stale_parsed = demo_registry_parsed(
            &out_dir,
            "syn",
            "3.0.10",
            "cccc3333dddd4444",
            &[
                "--cfg",
                "feature=\"default\"",
                "--cfg",
                "feature=\"extra-traits\"",
            ],
        );
        let mut tally = super::LookupTally::default();
        let rejected = super::try_serve_local_prefetched_graph_bundle(
            &config,
            &syn_stale_parsed,
            &source,
            target,
            rustc_version,
            &inv_env,
            &ctx,
            super::ClosureMemo::default(),
            &mut tally,
        )
        .await;
        assert!(
            rejected.is_none(),
            "stale UnitNodeTable lacking extra-traits must never serve a bundle missing extra-traits"
        );

        // Defense-in-depth: `validate_prefetched_graph_bundle` itself rejects
        // even when handed a stale `expected_features_json` matching the bundle.
        super::validate_prefetched_graph_bundle(
            "syn",
            "3.0.10",
            "[\"default\"]",
            "[]",
            &syn_stale_parsed.features,
            &crate::unit_node::BuildScriptFeatures::None,
            &stored_syn,
        )
        .expect_err("validate_prefetched_graph_bundle must reject unverified extra argv features");
        super::validate_prefetched_graph_bundle(
            "syn",
            "3.0.10",
            "[\"default\"]",
            "[]",
            &syn_matching_parsed.features,
            &crate::unit_node::BuildScriptFeatures::Unverified,
            &stored_syn,
        )
        .expect_err(
            "validate_prefetched_graph_bundle must fail closed when build script is unverified",
        );

        // Control: when argv matches `["default"]`, the prefetched bundle serves cleanly.
        let served = super::try_serve_local_prefetched_graph_bundle(
            &config,
            &syn_matching_parsed,
            &source,
            target,
            rustc_version,
            &inv_env,
            &ctx,
            super::ClosureMemo::default(),
            &mut tally,
        )
        .await;
        assert!(
            served.is_some(),
            "matching features must still serve from prefetched graph bundle"
        );

        let changed = demo_registry_parsed(
            &out_dir,
            "syn",
            "3.0.10",
            "cccc3333dddd4444",
            &["--cfg", "feature=\"default\"", "--cfg", "custom"],
        );
        assert!(
            super::try_serve_local_prefetched_graph_bundle(
                &config,
                &changed,
                &source,
                target,
                rustc_version,
                &inv_env,
                &ctx,
                super::ClosureMemo::default(),
                &mut tally
            )
            .await
            .is_none()
        );

        // 2. Build-script crate (`target-lexicon`) emitting `rust_1_40` in `OUT_DIR/../output`.
        let build_run = dir
            .path()
            .join("debug/build/target-lexicon-0123456789abcdef");
        let build_out = build_run.join("out");
        std::fs::create_dir_all(&build_out).expect("create build_out");
        std::fs::write(
            build_run.join("output"),
            "cargo:rustc-cfg=feature=\"rust_1_40\"\n",
        )
        .expect("write build script output");

        let tl_meta = "eeee5555ffff6666";
        let mut tl_parsed = demo_registry_parsed(
            &out_dir,
            "target_lexicon",
            "0.12.16",
            tl_meta,
            &[
                "--cfg",
                "feature=\"default\"",
                "--cfg",
                "feature=\"rust_1_40\"",
            ],
        );
        // Registry path uses hyphenated package name `target-lexicon`.
        tl_parsed.input_path = Some(PathBuf::from(
            "/root/.cargo/registry/src/index.crates.io-0123abcd/target-lexicon-0.12.16/src/lib.rs",
        ));
        tl_parsed.build_script_out_dir = Some(build_out.clone());

        let mut tl_bundle = demo_bundle_for(&tl_parsed, tl_meta);
        tl_bundle.manifest.config.crate_name =
            stow_types::identity::CrateName::parse("target-lexicon").expect("target-lexicon");
        tl_bundle.manifest.config.crate_version =
            stow_types::identity::CrateVersion::new(semver::Version::parse("0.12.16").expect("v"));
        tl_bundle.manifest.config.features_json =
            stow_types::identity::FeaturesJson::canonicalize(vec!["default".to_owned()])
                .expect("features");
        tl_bundle.manifest.config.dependency_c_metadata_json =
            stow_types::identity::DependencyCMetadataJson::default();
        tl_bundle.manifest.config.native = Some(native_directives(&[
            "cargo:rustc-cfg=feature=\"rust_1_40\"",
        ]));
        tl_bundle.manifest.config.compile_key =
            stow_types::public_cache::stable_unit_identity_for_package(
                &tl_parsed,
                "target-lexicon",
                "0.12.16",
                target,
                rustc_version,
                &super::command_line_features_json(&tl_parsed).unwrap(),
                "[]",
            )
            .unwrap()
            .compile_key;
        let tl_req = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata: tl_meta,
        };
        drop(
            crate::verify::store_downloaded_bundle_with_trust_marker(&config, &tl_req, &tl_bundle)
                .await
                .expect("store target-lexicon bundle"),
        );

        let tl_profile = tl_parsed.profile().expect("tl profile");
        let tl_table = crate::unit_node::UnitNodeTable {
            consumer_spelled_target: false,
            nodes: vec![crate::unit_node::UnitNode {
                requires_local: false,
                crate_name: stow_types::identity::CrateName::parse("target-lexicon")
                    .expect("target-lexicon"),
                version: semver::Version::parse("0.12.16").expect("version"),
                host_side: false,
                features: vec!["default".to_owned()],
                profile: Some(tl_profile),
                node_profile: Some(stow_types::node_profile::NodeProfile::Dev),
            }],
        };
        let mut tl_candidates = std::collections::BTreeMap::new();
        tl_candidates.insert(
            "target_lexicon".to_owned(),
            super::PrefetchCandidates {
                artifacts: std::collections::BTreeSet::from([tl_meta.to_owned()]),
                ..Default::default()
            },
        );
        let tl_ctx = super::BuildContext {
            analysis: std::sync::Arc::new(std::sync::OnceLock::from(super::AnalysisFacts {
                semantic_fallback_enabled: true,
                unit_nodes: Some(tl_table),
                prefetch_candidates: tl_candidates,
            })),
            ..serve_ctx(&settled)
        };
        let tl_source = super::UnitSource::CratesIo {
            package: "target-lexicon".to_owned(),
            version: "0.12.16".to_owned(),
        };

        let tl_served = super::try_serve_local_prefetched_graph_bundle(
            &config,
            &tl_parsed,
            &tl_source,
            target,
            rustc_version,
            &inv_env,
            &tl_ctx,
            super::ClosureMemo::default(),
            &mut tally,
        )
        .await;
        assert!(
            tl_served.is_some(),
            "build-script crate with verified cargo:rustc-cfg=feature must serve cleanly (stow#615)"
        );

        // Adding an unemitted Cargo feature (`extra-traits`) must reject the serve.
        let mut tl_stale = tl_parsed.clone();
        tl_stale.features.insert("extra-traits".to_owned());
        let tl_rejected = super::try_serve_local_prefetched_graph_bundle(
            &config,
            &tl_stale,
            &tl_source,
            target,
            rustc_version,
            &inv_env,
            &tl_ctx,
            super::ClosureMemo::default(),
            &mut tally,
        )
        .await;
        assert!(
            tl_rejected.is_none(),
            "build-script crate with unemitted extra-traits on argv must be rejected"
        );
    }

    async fn store_and_try_serve_cached_public(
        parsed: &ParsedRustcArgs,
        source: &super::UnitSource,
        req: &crate::fetch::FetchRequest<'_>,
        bundle: &crate::fetch::ArtifactBundle,
        inv_env: &crate::daemon::wrapper::InvocationEnv,
        tally: &mut super::LookupTally,
    ) -> bool {
        let cache_dir = tempfile::tempdir().expect("cache tempdir");
        let mut config = env_base_test_config(&cache_dir);
        config.artifact_cache_max_bytes = u64::MAX;
        drop(
            crate::verify::store_downloaded_bundle_with_trust_marker(&config, req, bundle)
                .await
                .expect("store remote bundle"),
        );
        let loaded = crate::artifact_cache::load_cached_bundle_in_tiers(
            &config,
            req,
            &[crate::state_db::CacheTier::CratesIo],
        )
        .await
        .expect("load cached")
        .expect("cached entry present");
        super::try_serve_loaded_local_cached_bundle_with_memo(
            &config,
            parsed,
            source,
            req,
            None,
            None,
            inv_env,
            super::EntryOrigin::ExactKey,
            loaded,
            super::ClosureMemo::default(),
            tally,
        )
        .await
        .is_some()
    }

    #[tokio::test]
    async fn exact_public_serve_rejects_mismatched_native_build_script_directives() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_dir = dir.path().join("debug/deps");
        let build_out = dir.path().join("debug/build/demo-0123456789abcdef/out");
        std::fs::create_dir_all(&out_dir).expect("create deps");
        std::fs::create_dir_all(&build_out).expect("create build out");
        std::fs::write(
            build_out.parent().expect("build dir").join("output"),
            "cargo:rustc-env=SYS_VERSION=local-2.0\ncargo:rustc-link-lib=dylib=localfoo\n",
        )
        .expect("write local build-script output");

        let (target, rustc_version, c_metadata) =
            ("aarch64-apple-darwin", "1.91.1", "0123456789abcdef");
        let mut parsed = demo_registry_parsed(&out_dir, "demo", "1.0.0", c_metadata, &[]);
        parsed.build_script_out_dir = Some(build_out);

        let mut mismatched = demo_bundle_for(&parsed, c_metadata);
        mismatched.manifest.config.native = Some(native_directives(&[
            "cargo:rustc-env=SYS_VERSION=ci-1.0",
            "cargo:rustc-link-lib=dylib=localfoo",
        ]));

        let req = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata,
        };
        let source = super::UnitSource::CratesIo {
            package: "demo".to_owned(),
            version: "1.0.0".to_owned(),
        };
        let inv_env = crate::daemon::wrapper::InvocationEnv::default();
        let mut tally = super::LookupTally::default();
        assert!(
            !store_and_try_serve_cached_public(
                &parsed,
                &source,
                &req,
                &mismatched,
                &inv_env,
                &mut tally,
            )
            .await
        );

        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;
        let env_cache = serve_cache(target, rustc_version).await;
        let mut env = serve_env(&config, &env_cache, target, rustc_version, c_metadata).await;
        env.source = source.clone();
        let slice = single_row_slice(
            target,
            rustc_version,
            "demo",
            semver::Version::new(1, 0, 0),
            c_metadata,
            2_000,
        );
        let downloaded = super::try_serve_downloaded_bundle(
            &env,
            &parsed,
            &req,
            &mismatched,
            &slice,
            &inv_env,
            &mut tally,
        )
        .await;
        assert!(downloaded.is_none());
        assert!(
            tally.failures.is_empty(),
            "mismatched native directives must reject before signature verification: {:?}",
            tally.failures
        );

        let mut matching = mismatched;
        matching.manifest.config.native = Some(native_directives(&[
            "cargo:rustc-env=SYS_VERSION=local-2.0",
            "cargo:rustc-link-lib=dylib=localfoo",
        ]));
        assert!(
            store_and_try_serve_cached_public(
                &parsed, &source, &req, &matching, &inv_env, &mut tally,
            )
            .await
        );
    }

    #[tokio::test]
    async fn exact_public_serve_checks_generated_files_without_directives() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("debug/build/demo-0123456789abcdef/out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.parent().unwrap().join("output"), "").unwrap();
        let (target, rustc_version, c_metadata) =
            ("aarch64-apple-darwin", "1.91.1", "0123456789abcdef");
        let mut parsed = demo_registry_parsed(
            &dir.path().join("debug/deps"),
            "demo",
            "1.0.0",
            c_metadata,
            &[],
        );
        parsed.build_script_out_dir = Some(out.clone());
        let mut matching = demo_bundle_for(&parsed, c_metadata);
        let req = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata,
        };
        let source = super::UnitSource::CratesIo {
            package: "demo".to_owned(),
            version: "1.0.0".to_owned(),
        };
        let inv_env = crate::daemon::wrapper::InvocationEnv::default();
        let mut tally = super::LookupTally::default();
        let config = env_base_test_config(&dir);
        let cache = serve_cache(target, rustc_version).await;
        let env = serve_env(&config, &cache, target, rustc_version, c_metadata).await;
        let slice = single_row_slice(
            target,
            rustc_version,
            "demo",
            semver::Version::new(1, 0, 0),
            c_metadata,
            2000,
        );
        let generated = out.join("embedded_locales.rs");
        std::fs::write(&generated, b"en").unwrap();
        assert!(
            !store_and_try_serve_cached_public(
                &parsed, &source, &req, &matching, &inv_env, &mut tally
            )
            .await
        );
        matching.manifest.config.native =
            stow_types::native_capture::compiler_inputs("demo", Some(&out), &[], None).unwrap();
        assert!(
            store_and_try_serve_cached_public(
                &parsed, &source, &req, &matching, &inv_env, &mut tally
            )
            .await
        );
        std::fs::write(&generated, b"fr").unwrap();
        assert!(
            !store_and_try_serve_cached_public(
                &parsed, &source, &req, &matching, &inv_env, &mut tally
            )
            .await
        );
        assert!(
            super::try_serve_downloaded_bundle(
                &env, &parsed, &req, &matching, &slice, &inv_env, &mut tally
            )
            .await
            .is_none()
        );
        assert!(
            tally.failures.is_empty(),
            "input mismatch must not trip the circuit: {:?}",
            tally.failures
        );
    }

    async fn store_prefetched_test_bundle(
        config: &crate::StowConfig,
        req: &crate::fetch::FetchRequest<'_>,
        bundle: crate::fetch::ArtifactBundle,
    ) {
        let (ver, policy) = crate::verify::trust_marker_for(config);
        let staged =
            crate::artifact_cache::stage_prefetched_bundle_files(config, req, bundle, ver, policy)
                .await
                .expect("stage prefetched bundle");
        let outcomes =
            crate::artifact_cache::commit_staged_prefetched_bundles(config, vec![staged]).await;
        assert!(outcomes.len() == 1 && outcomes[0].1.is_ok());
    }

    #[tokio::test]
    async fn coalesced_inflight_remote_serve_enforces_real_invocation_env() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_dir = dir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps");
        let stub = crate::test_edge::serve(Vec::new());
        let mut config = env_base_test_config(&dir);
        stub.configure(&mut config);
        config.artifact_cache_max_bytes = u64::MAX;

        let (target, rustc_version, c_metadata) =
            ("aarch64-apple-darwin", "1.91.1", "0123456789abcdef");
        let parsed = demo_registry_parsed(&out_dir, "demo", "1.0.0", c_metadata, &[]);
        let mut bundle = demo_bundle_for(&parsed, c_metadata);
        bundle.manifest.config.env_deps = vec![stow_types::rustc::EnvDep {
            name: "BUILD_MODE".to_owned(),
            value: Some("expected".to_owned()),
        }];

        let slice = single_row_slice(
            target,
            rustc_version,
            "demo",
            semver::Version::new(1, 0, 0),
            c_metadata,
            2_000,
        );
        let env_cache = serve_cache(target, rustc_version).await;
        let mut env = serve_env(&config, &env_cache, target, rustc_version, c_metadata).await;
        env.source = super::UnitSource::CratesIo {
            package: "demo".to_owned(),
            version: "1.0.0".to_owned(),
        };

        let inflight_key = crate::prefetch::InflightPrefetchKey::new(
            target,
            rustc_version,
            c_metadata,
            &slice.slice.index.rows[0].bundle_digest,
        );
        let crate::prefetch::InflightSlot::Owner(guard) =
            config.inflight_prefetches.try_begin(inflight_key)
        else {
            panic!("test owns the initial inflight slot");
        };
        let store_config = config.clone();
        let store_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            let req = crate::fetch::FetchRequest {
                target,
                rustc_version,
                c_metadata,
            };
            store_prefetched_test_bundle(&store_config, &req, bundle).await;
            guard.mark_stored();
        });

        let req = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata,
        };
        let wrong_env =
            crate::daemon::wrapper::InvocationEnv::default().with_var("BUILD_MODE", "different");
        let mut tally = super::LookupTally::default();
        let outcome = super::try_remote_exact_serve(
            &env, &parsed, &req, &slice, false, &wrong_env, &mut tally,
        )
        .await;
        store_task.await.expect("store task joins");
        assert!(
            matches!(outcome, super::RemoteServe::Bypass),
            "got {outcome:?}"
        );

        let right_env =
            crate::daemon::wrapper::InvocationEnv::default().with_var("BUILD_MODE", "expected");
        let loaded = crate::artifact_cache::load_cached_bundle_in_tiers(
            &config,
            &req,
            &[crate::state_db::CacheTier::CratesIo],
        )
        .await
        .expect("load stored")
        .expect("stored entry present");
        let served = super::try_serve_loaded_local_cached_bundle_with_memo(
            &config,
            &parsed,
            &env.source,
            &req,
            None,
            None,
            &right_env,
            super::EntryOrigin::ExactKey,
            loaded,
            super::ClosureMemo::default(),
            &mut tally,
        )
        .await;
        assert!(served.is_some());
    }

    #[test]
    fn unused_externs_remote_silent_respects_lint_flags() {
        let source = super::UnitSource::CratesIo {
            package: "demo".to_owned(),
            version: "1.0.0".to_owned(),
        };
        for extra in [
            ["-D", "unused_crate_dependencies"],
            ["-D", "rustc::unused_crate_dependencies"],
            ["-D", "warnings"],
            ["-W", "unused_crate_dependencies"],
            ["--cap-lints", "deny"],
            ["--cap-lints", "forbid"],
        ] {
            let parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "demo",
                "--json=artifacts,unused-externs-silent",
                extra[0],
                extra[1],
            ]))
            .expect("parse");
            assert!(
                !super::remote_bundle_diagnostics_compatible(&parsed, &source, "k"),
                "remote silent bypass must refuse {extra:?}"
            );
        }

        for cap_lints in ["allow", "warn"] {
            let canonical = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "demo",
                "--json=artifacts,unused-externs-silent",
                "--cap-lints",
                cap_lints,
                "--force-warn=unused_crate_dependencies",
            ]))
            .expect("parse canonical");
            assert!(
                super::remote_bundle_diagnostics_compatible(&canonical, &source, "k"),
                "--cap-lints {cap_lints} must be allowed on remote silent crates.io bundles"
            );
        }
    }

    #[tokio::test]
    async fn unused_externs_rejection_precedes_closure_alias_materialization() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_dir = dir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps");
        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;

        let (target, rustc_version) = ("aarch64-apple-darwin", "1.91.1");
        let dep_meta = "1111222233334444";
        let dep_compile_key = format!("{dep_meta}{dep_meta}{dep_meta}{dep_meta}");
        let dep_bundle_file = format!("libdep_leaf-{dep_meta}.rmeta");
        let mut dep_bundle =
            crate::artifact_cache::tests::sample_bundle(dep_meta, &dep_bundle_file);
        dep_bundle.manifest.config.crate_name =
            stow_types::identity::CrateName::parse("dep_leaf").expect("crate");
        dep_bundle.manifest.config.compile_key = dep_compile_key.clone();
        crate::verify::store_downloaded_bundle_with_trust_marker(
            &config,
            &crate::fetch::FetchRequest {
                target,
                rustc_version,
                c_metadata: dep_meta,
            },
            &dep_bundle,
        )
        .await
        .expect("store dep bundle");

        let main_meta = "5555666677778888";
        let parsed = demo_registry_parsed(
            &out_dir,
            "demo",
            "1.0.0",
            main_meta,
            &[
                "--json=artifacts,unused-externs-silent",
                "-D",
                "rustc::unused_crate_dependencies",
            ],
        );
        let mut main_bundle = demo_bundle_for(&parsed, main_meta);
        main_bundle.manifest.config.dependency_compile_keys_json =
            serde_json::to_string(&[stow_types::bundle::PublishedDependency {
                key: stow_types::identity::DependencyCompileKeyIdentity {
                    crate_name: stow_types::identity::CrateName::parse("dep_leaf").expect("crate"),
                    compile_key: dep_compile_key,
                },
                target: dep_bundle.manifest.config.target.clone(),
                instance: Some(dep_bundle.manifest.config.output_instance()),
            }])
            .expect("serialize deps");

        let env_cache = serve_cache(target, rustc_version).await;
        let mut env = serve_env(&config, &env_cache, target, rustc_version, main_meta).await;
        env.source = super::UnitSource::CratesIo {
            package: "demo".to_owned(),
            version: "1.0.0".to_owned(),
        };
        let slice = single_row_slice(
            target,
            rustc_version,
            "demo",
            semver::Version::new(1, 0, 0),
            main_meta,
            2_000,
        );
        let req = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata: main_meta,
        };
        let inv_env = crate::daemon::wrapper::InvocationEnv::default();
        let mut tally = super::LookupTally::default();
        assert!(
            super::try_serve_verified_downloaded_bundle(
                &env,
                &parsed,
                &req,
                &main_bundle,
                &slice,
                &inv_env,
                &mut tally,
            )
            .await
            .is_none()
        );
        assert!(
            !out_dir.join(&dep_bundle_file).exists(),
            "rejected downloaded bundle must not materialize dependency closure aliases into out_dir"
        );
    }

    #[tokio::test]
    async fn read_tracked_env_deps_and_store_local_build_refuse_units_without_dep_info() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_dir = dir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps");
        let config = env_base_test_config(&dir);

        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "rlib",
            "--emit",
            "metadata",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            out_dir.to_str().expect("out_dir"),
            "-C",
            "metadata=cargo1234567890",
            "-C",
            "extra-filename=-cargo1234567890",
        ]))
        .expect("parse");
        let rmeta = parsed.output_rmeta_path().expect("rmeta");
        std::fs::write(&rmeta, b"demo-rmeta").expect("write rmeta");

        assert!(
            super::read_tracked_env_deps(&parsed, &[], None)
                .await
                .expect("read_tracked_env_deps")
                .is_none(),
            "without --emit=dep-info, read_tracked_env_deps must return None"
        );

        let stable_meta = "0123456789abcdef";
        let identity = stow_types::public_cache::StableUnitIdentity {
            compile_key: format!("{stable_meta}{stable_meta}"),
            c_metadata: stable_meta.to_owned(),
            extra_filename: format!("-{stable_meta}"),
            crate_name: "demo".to_owned(),
            version: "1.0.0".to_owned(),
            source: super::UnitSource::CratesIo {
                package: "demo".to_owned(),
                version: "1.0.0".to_owned(),
            },
            reach: stow_types::public_cache::Reach::LocalOnly,
        };
        let stable_parsed = crate::inject::parsed_with_stable_identity(
            &parsed,
            stable_meta,
            &identity.extra_filename,
        );
        let mut outputs = crate::artifact_cache::local_build_output_specs(
            &parsed,
            &stable_parsed,
            "aarch64-apple-darwin",
        )
        .expect("specs");
        crate::artifact_cache::hash_local_build_outputs_sync(&mut outputs).expect("hash");
        let mut build = crate::artifact_cache::LocalBuildArtifact {
            target: "aarch64-apple-darwin".to_owned(),
            rustc_version: "1.91.1".to_owned(),
            rustc_vv: "rustc 1.91.1 (test)\n".to_owned(),
            min_glibc: None,
            identity,
            reach: stow_types::public_cache::Reach::LocalOnly,
            features_json: "[]".to_owned(),
            dependencies: crate::artifact_cache::ResolvedDependencies {
                c_metadata_json: "[]".to_owned(),
                externs: Vec::new(),
                reach: stow_types::public_cache::Reach::LocalOnly,
            },
            outputs,
            env_deps: Vec::new(),
            local_fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
            diagnostics: crate::daemon::wrapper::RustcDiagnostics::default(),
            bucket_eligible: true,
            replace_existing: false,
            compile_millis: 10,
            resolved_entry_key: None,
            dep_info_snapshot: None,
        };

        super::store_local_build(&config, &parsed, &mut build, "aarch64-apple-darwin")
            .await
            .expect("store_local_build skips cleanly without dep-info");
        let loaded = crate::artifact_cache::load_cached_bundle_in_tiers(
            &config,
            &crate::fetch::FetchRequest {
                target: "aarch64-apple-darwin",
                rustc_version: "1.91.1",
                c_metadata: stable_meta,
            },
            &[crate::state_db::CacheTier::Local],
        )
        .await
        .expect("check local tier");
        assert!(
            loaded.is_none(),
            "unit without dep-info must not be stored into the local cache"
        );
    }

    /// Fixture holding two synthetic `OUT_DIR` trees and a host rustc toolchain
    /// for exercising tracked `OUT_DIR` env-dep extraction.
    struct TrackedEnvDepsHarness {
        _dir: tempfile::TempDir,
        root: PathBuf,
        out_a: PathBuf,
        out_b: PathBuf,
        toolchain: std::sync::Arc<crate::toolchain::BuildToolchain>,
        host: String,
        remap_flag: String,
    }

    impl TrackedEnvDepsHarness {
        /// Creates two distinct `OUT_DIR` directories with a generated `gen.rs`
        /// file and resolves the host test toolchain.
        async fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let root = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
            let out_a = root.join("target-a/debug/build/demo-0123456789abcdef/out");
            let out_b = root.join("target-b/debug/build/demo-0123456789abcdef/out");
            std::fs::create_dir_all(&out_a).expect("create out_a");
            std::fs::create_dir_all(&out_b).expect("create out_b");
            std::fs::write(out_a.join("gen.rs"), "pub fn answer() -> u32 { 42 }\n")
                .expect("write gen.rs");

            let toolchain = crate::toolchain::BuildToolchain::for_tests().await;
            let host = toolchain.host_target().to_owned();
            let remap_flag = format!(
                "--remap-path-prefix={}={}",
                root.display(),
                stow_types::rustc::STOW_VIRTUAL_TARGET
            );
            Self {
                _dir: dir,
                root,
                out_a,
                out_b,
                toolchain,
                host,
                remap_flag,
            }
        }

        /// Compiles a single test crate with `--remap-path-prefix` and returns
        /// the tracked environment dependencies parsed from its outputs.
        async fn compile_env_deps(
            &self,
            name: &str,
            src_body: &str,
            extra_env: &[(&str, String)],
            has_build_script_out_dir: bool,
        ) -> Vec<stow_types::rustc::EnvDep> {
            let deps_dir = self.root.join(format!("deps-{name}"));
            std::fs::create_dir_all(&deps_dir).expect("create deps dir");
            let src_path = self.root.join(format!("{name}.rs"));
            std::fs::write(&src_path, src_body).expect("write source");
            let argv = args(&[
                "--crate-name",
                name,
                "--crate-type",
                "rlib",
                "--edition=2021",
                "--emit=dep-info,metadata,link",
                "-C",
                "metadata=0123456789abcdef",
                "-C",
                "extra-filename=-0123456789abcdef",
                &self.remap_flag,
                "--out-dir",
                deps_dir.to_str().expect("deps_dir"),
                src_path.to_str().expect("src_path"),
            ]);
            let mut cmd = std::process::Command::new(self.toolchain.rustc());
            cmd.args(&argv);
            cmd.env_remove("OUT_DIR");
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            let status = cmd.status().expect("run rustc");
            assert!(status.success(), "rustc failed for case {name}");

            let mut parsed = ParsedRustcArgs::parse(&argv).expect("parse rustc args");
            if has_build_script_out_dir {
                parsed.build_script_out_dir = Some(self.out_a.clone());
            }
            let stable_parsed = crate::inject::parsed_with_stable_identity(
                &parsed,
                "0123456789abcdef",
                "-0123456789abcdef",
            );
            let mut outputs = crate::artifact_cache::local_build_output_specs(
                &parsed,
                &stable_parsed,
                &self.host,
            )
            .expect("output specs");
            crate::artifact_cache::hash_local_build_outputs_sync(&mut outputs).expect("hash");
            super::read_tracked_env_deps(&parsed, &outputs, None)
                .await
                .unwrap_or_else(|err| panic!("read {name} env deps: {err:?}"))
                .expect("dep-info present")
        }
    }

    #[tokio::test]
    async fn read_tracked_env_deps_pins_a_path_without_an_env_dep() {
        let harness = TrackedEnvDepsHarness::new().await;
        let path = harness.out_a.to_str().unwrap();
        // Source emitted by a macro may contain a literal and no env! call.
        let source = format!("pub fn value() -> &'static str {{ {path:?} }}");
        let deps = harness
            .compile_env_deps(
                "literal_output",
                &source,
                &[("OUT_DIR", path.to_owned())],
                true,
            )
            .await;
        let matches = |dir: &std::path::Path| {
            crate::daemon::wrapper::InvocationEnv::for_tests()
                .with_var("OUT_DIR", dir.to_str().unwrap().to_owned())
                .matches_env_deps(&deps)
        };
        assert!(matches(&harness.out_a));
        assert!(!matches(&harness.out_b));
        assert!(!stow_types::rustc::env_deps_are_bucket_portable(&deps));
    }

    #[tokio::test]
    async fn read_tracked_env_deps_distinguishes_runtime_names_in_generated_modules() {
        let harness = TrackedEnvDepsHarness::new().await;
        std::fs::write(
            harness.out_a.join("gen.rs"),
            r#"pub fn runtime() -> String { std::env::var("OUT_DIR").unwrap_or_else(|e| format!("{e}")) }"#,
        ).unwrap();
        let deps = harness
            .compile_env_deps(
                "runtime_name",
                r#"pub mod generated { include!(concat!(env!("OUT_DIR"), "/gen.rs")); }"#,
                &[("OUT_DIR", harness.out_a.to_str().unwrap().to_owned())],
                true,
            )
            .await;
        assert!(!deps.iter().any(|d| d.name == "OUT_DIR"), "{deps:?}");
    }

    #[tokio::test]
    async fn read_tracked_env_deps_disjoint_macro_prefix_keeps_include_relocatable() {
        let harness = TrackedEnvDepsHarness::new().await;
        let deps = harness
            .compile_env_deps(
                "disjoint",
                r#"pub const GENERATED: &str = include_str!(concat!(env!("OUT_DIR"), "/gen.rs"));
               #[macro_export]
               macro_rules! binary {
                   ($name:expr) => { env!(concat!("CARGO_BIN_EXE_", $name)) };
               }"#,
                &[("OUT_DIR", harness.out_a.to_str().unwrap().to_owned())],
                true,
            )
            .await;
        assert!(!deps.iter().any(|dep| dep.name == "OUT_DIR"), "{deps:?}");
    }

    #[tokio::test]
    async fn read_tracked_env_deps_preserves_generated_filename_inputs() {
        let harness = TrackedEnvDepsHarness::new().await;
        let deps = harness.compile_env_deps(
            "filename",
            r#"include!(concat!(env!("OUT_DIR"), env!("FILE_NAME")));
               macro_rules! table {
                   ($name:literal) => { include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".rs")) };
               }
               pub const TABLE: &[u8] = table!("gen");"#,
            &[("OUT_DIR", harness.out_a.to_str().unwrap().to_owned()), ("FILE_NAME", "/gen.rs".to_owned())],
            true,
        ).await;
        assert!(!deps.iter().any(|dep| dep.name == "OUT_DIR"), "{deps:?}");
        assert!(
            deps.iter()
                .any(|dep| dep.name == "FILE_NAME" && dep.value.as_deref() == Some("/gen.rs"))
        );
    }

    #[tokio::test]
    async fn read_tracked_env_deps_pins_computed_and_mixed_output_paths() {
        let harness = TrackedEnvDepsHarness::new().await;
        let first_out_dir = harness.out_a.to_str().unwrap().to_owned();
        let env_a = crate::daemon::wrapper::InvocationEnv::for_tests()
            .with_var("OUT_DIR", first_out_dir.clone());
        let env_b = crate::daemon::wrapper::InvocationEnv::for_tests()
            .with_var("OUT_DIR", harness.out_b.to_str().unwrap().to_owned());
        for (name, source) in [
            (
                "nested",
                r#"include!(concat!(env!("OUT_DIR"), "/gen.rs")); pub const N: Option<&str> = option_env!(concat!("BIN_", env!("OUT_DIR")));"#,
            ),
            (
                "computed",
                r#"pub static LEN: usize = env!("OUT_DIR").len();"#,
            ),
            (
                "mixed_raw",
                r#"include!(concat!(env!("OUT_DIR"), "/gen.rs")); pub static LEN: usize = env!(r"OUT_DIR").len();"#,
            ),
            (
                "mixed_escape",
                r#"include!(concat!(env!("OUT_DIR"), "/gen.rs")); pub static LEN: usize = env!("OUT\x5fDIR").len();"#,
            ),
            (
                "mixed_concat",
                r#"include!(concat!(env!("OUT_DIR"), "/gen.rs")); pub static LEN: usize = env!(concat!("OUT", "_DIR")).len();"#,
            ),
            (
                "forwarded_call",
                r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));
                   macro_rules! forward {
                       ($func:ident($name:literal)) => { env!($name).len() };
                   }
                   pub static LEN: usize = forward!(var("OUT_DIR"));"#,
            ),
            (
                "mixed",
                r#"include!(concat!(env!("OUT_DIR"), "/gen.rs")); pub static LEN: usize = env!("OUT_DIR").len();"#,
            ),
        ] {
            let deps = harness
                .compile_env_deps(name, source, &[("OUT_DIR", first_out_dir.clone())], true)
                .await;
            assert!(env_a.matches_env_deps(&deps));
            assert!(!env_b.matches_env_deps(&deps));
        }
    }

    #[tokio::test]
    async fn read_tracked_env_deps_pins_embedded_out_dir_and_keeps_remapped_include_portable() {
        let harness = TrackedEnvDepsHarness::new().await;
        let first_out_dir = harness.out_a.to_str().expect("out_a utf8").to_owned();
        let second_out_dir = harness.out_b.to_str().expect("out_b utf8").to_owned();

        // 1. Direct env!("OUT_DIR") embeds raw OUT_DIR bytes even under --remap-path-prefix:
        //    must stay pinned to OUT_DIR and refuse remote bucket portability.
        let embed_deps = harness
            .compile_env_deps(
                "embed_out_dir",
                "pub fn p() -> &'static str { env!(\"OUT_DIR\") }\n",
                &[("OUT_DIR", first_out_dir.clone())],
                true,
            )
            .await;
        assert!(
            embed_deps.iter().any(|dep| {
                dep.name == "OUT_DIR" && dep.value.as_deref() == Some(first_out_dir.as_str())
            }),
            "direct env!(\"OUT_DIR\") must preserve raw OUT_DIR env-dep: {embed_deps:?}"
        );
        assert!(
            !stow_types::rustc::env_deps_are_bucket_portable(&embed_deps),
            "artifact embedding raw OUT_DIR must not be bucket-portable"
        );
        let env_a = crate::daemon::wrapper::InvocationEnv::for_tests()
            .with_var("OUT_DIR", first_out_dir.clone());
        let env_b = crate::daemon::wrapper::InvocationEnv::for_tests()
            .with_var("OUT_DIR", second_out_dir.clone());
        assert!(
            env_a.matches_env_deps(&embed_deps),
            "identical OUT_DIR must still match"
        );
        assert!(
            !env_b.matches_env_deps(&embed_deps),
            "relocated OUT_DIR must not match artifact embedding previous OUT_DIR"
        );

        // 2. Remapped include!(concat!(env!("OUT_DIR"), "/gen.rs")) leaves no raw OUT_DIR bytes:
        //    ephemeral OUT_DIR is stripped so the entry stays relocatable and bucket-portable.
        let inc_deps = harness
            .compile_env_deps(
                "include_out_dir",
                "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
                &[("OUT_DIR", first_out_dir.clone())],
                true,
            )
            .await;
        assert!(
            !inc_deps.iter().any(|dep| dep.name == "OUT_DIR"),
            "remapped include!() with no raw OUT_DIR bytes must stay relocatable: {inc_deps:?}"
        );
        assert!(stow_types::rustc::env_deps_are_bucket_portable(&inc_deps));
        assert!(env_b.matches_env_deps(&inc_deps));

        // 3. Build-script env var pointing under OUT_DIR and embedded directly via env!():
        //    must stay raw (not normalized to $OUT_DIR/...) and refuse relocated OUT_DIR.
        let custom_a = harness
            .out_a
            .join("runtime.dat")
            .to_str()
            .expect("utf8")
            .to_owned();
        let custom_b = harness
            .out_b
            .join("runtime.dat")
            .to_str()
            .expect("utf8")
            .to_owned();
        let custom_deps = harness
            .compile_env_deps(
                "embed_custom_out_path",
                "pub fn p() -> &'static str { env!(\"CUSTOM_OUT_PATH\") }\n",
                &[
                    ("OUT_DIR", first_out_dir),
                    ("CUSTOM_OUT_PATH", custom_a.clone()),
                ],
                true,
            )
            .await;
        assert!(
            custom_deps.iter().any(|dep| {
                dep.name == "CUSTOM_OUT_PATH" && dep.value.as_deref() == Some(custom_a.as_str())
            }),
            "embedded OUT_DIR-prefixed env var must not normalize to $OUT_DIR: {custom_deps:?}"
        );
        let custom_env_b = crate::daemon::wrapper::InvocationEnv::for_tests()
            .with_var("OUT_DIR", second_out_dir)
            .with_var("CUSTOM_OUT_PATH", custom_b);
        assert!(
            !custom_env_b.matches_env_deps(&custom_deps),
            "relocated CUSTOM_OUT_PATH must not match embedded old path"
        );
    }

    #[tokio::test]
    async fn read_tracked_env_deps_preserves_option_env_out_dir_without_build_script() {
        let harness = TrackedEnvDepsHarness::new().await;
        let first_out_dir = harness.out_a.to_str().expect("out_a utf8").to_owned();
        let env_a = crate::daemon::wrapper::InvocationEnv::for_tests()
            .with_var("OUT_DIR", first_out_dir.clone());

        // Crate without a build script reading option_env!("OUT_DIR") preserves both
        // unset and set OUT_DIR records.
        let unset_deps = harness
            .compile_env_deps(
                "unset_out_dir",
                "pub const HAS: bool = option_env!(\"OUT_DIR\").is_some();\n",
                &[],
                false,
            )
            .await;
        assert!(
            unset_deps
                .iter()
                .any(|dep| dep.name == "OUT_DIR" && dep.value.is_none()),
            "unset option_env!(\"OUT_DIR\") must be preserved: {unset_deps:?}"
        );
        assert!(!env_a.matches_env_deps(&unset_deps));

        let no_bs_deps = harness
            .compile_env_deps(
                "no_build_script_out_dir",
                "pub const HAS: bool = option_env!(\"OUT_DIR\").is_some();\n",
                &[("OUT_DIR", first_out_dir.clone())],
                false,
            )
            .await;
        assert!(
            no_bs_deps.iter().any(|dep| {
                dep.name == "OUT_DIR" && dep.value.as_deref() == Some(first_out_dir.as_str())
            }),
            "set OUT_DIR on a unit without a build script must never be stripped: {no_bs_deps:?}"
        );
    }

    #[test]
    fn classify_cc_executable_keeps_clang_cl_explicit_and_resolves_cl() {
        assert_eq!(
            super::classify_cc_executable(
                &OsString::from(crate::wrapper_shim::RESOLVE_CC),
                Some("x86_64-pc-windows-msvc"),
            ),
            super::CcResolution::Resolve(crate::cc::CcKind::C)
        );
        assert_eq!(
            super::classify_cc_executable(
                &OsString::from(crate::wrapper_shim::RESOLVE_CXX),
                Some("x86_64-pc-windows-msvc"),
            ),
            super::CcResolution::Resolve(crate::cc::CcKind::Cxx)
        );
        for cl_name in ["cl", "cl.exe", "CL.EXE", r"C:\VS\bin\cl.exe"] {
            assert_eq!(
                super::classify_cc_executable(
                    &OsString::from(cl_name),
                    Some("x86_64-pc-windows-msvc"),
                ),
                super::CcResolution::Resolve(crate::cc::CcKind::C),
                "{cl_name} on msvc target should resolve via MSVC toolchain lookup"
            );
        }
        for clang_cl in [
            "clang-cl",
            "clang-cl.exe",
            r"C:\LLVM\bin\clang-cl.exe",
            "/usr/bin/clang-cl",
        ] {
            let exe = OsString::from(clang_cl);
            assert_eq!(
                super::classify_cc_executable(&exe, Some("x86_64-pc-windows-msvc")),
                super::CcResolution::Explicit(exe.clone()),
                "{clang_cl} must NOT be rewritten to cl.exe"
            );
        }
        let cl = OsString::from("cl");
        assert_eq!(
            super::classify_cc_executable(&cl, Some("x86_64-unknown-linux-gnu")),
            super::CcResolution::Explicit(cl)
        );
    }

    #[test]
    fn pipe_and_capture_stream_forwards_all_bytes_and_flags_truncation() {
        let mut out = Vec::new();
        let (captured, truncated) =
            super::pipe_and_capture_stream(&b"warning: unused\n"[..], &mut out, 64)
                .expect("capture");
        assert!(!truncated);
        assert_eq!(out, b"warning: unused\n");
        assert_eq!(captured, b"warning: unused\n");

        let mut out_large = Vec::new();
        let payload = b"0123456789abcdef0123456789abcdef";
        let (captured_large, truncated_large) =
            super::pipe_and_capture_stream(&payload[..], &mut out_large, 16)
                .expect("capture over limit");
        assert!(truncated_large);
        assert_eq!(captured_large, [] as [u8; 0]);
        assert_eq!(
            out_large, payload,
            "live forwarding must still deliver every byte even when capture truncates"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_cc_capturing_output_captures_both_stdout_and_stderr() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("emit-diag.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf 'stdout-line\\n'\nprintf 'stderr-warning\\n' >&2\nexit 0\n",
        )
        .expect("write script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("chmod script");

        let (status, diagnostics, truncated) =
            super::run_cc_capturing_output(&script.into_os_string(), &[], &[])
                .expect("run capturing output");
        assert!(status.success());
        assert!(!truncated);
        assert_eq!(diagnostics.stdout, b"stdout-line\n");
        assert_eq!(diagnostics.stderr, b"stderr-warning\n");
    }

    fn make_nightly_test_parsed(
        out_dir: &std::path::Path,
        meta: &str,
        src_file: &std::path::Path,
    ) -> ParsedRustcArgs {
        ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "--emit=dep-info,metadata,link",
            "-C",
            &format!("metadata={meta}"),
            "-C",
            &format!("extra-filename=-{meta}"),
            "--out-dir",
            out_dir.to_str().expect("out_dir"),
            src_file.to_str().expect("src_file"),
        ]))
        .expect("parse")
    }

    async fn decide_with_test_toolchain(
        config: crate::StowConfig,
        toolchain: std::sync::Arc<crate::toolchain::BuildToolchain>,
        parsed: ParsedRustcArgs,
        ctx: &super::BuildContext,
        inv_env: &crate::daemon::wrapper::InvocationEnv,
    ) -> super::Outcome {
        let env_cache = super::WrapperEnvCache::for_session(
            Some(config),
            toolchain,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        Box::pin(super::decide_rustc_invocation(
            parsed,
            crate::toolchain::InvocationDriver::Rustc,
            &env_cache,
            ctx,
            inv_env,
            &mut super::RustcLookup::default(),
        ))
        .await
    }

    async fn seed_nightly_day1_cache(
        dir: &std::path::Path,
        src_file: &std::path::Path,
        config: &crate::StowConfig,
        tc_day1: std::sync::Arc<crate::toolchain::BuildToolchain>,
        ctx: &super::BuildContext,
        inv_env: &crate::daemon::wrapper::InvocationEnv,
    ) -> (
        super::WrapperEnvCache,
        crate::artifact_cache::LocalBuildArtifact,
    ) {
        let out1 = dir.join("target-1/debug/deps");
        std::fs::create_dir_all(&out1).expect("out1");
        let parsed1 = make_nightly_test_parsed(&out1, "1111111111111111", src_file);
        let cache_day1 = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            tc_day1,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let outcome1 = Box::pin(super::decide_rustc_invocation(
            parsed1.clone(),
            crate::toolchain::InvocationDriver::Rustc,
            &cache_day1,
            ctx,
            inv_env,
            &mut super::RustcLookup::default(),
        ))
        .await;
        let super::Outcome::Compile(mut post1) = outcome1 else {
            panic!("day1 cold build must miss");
        };
        assert!(post1.capture_diagnostics);
        std::fs::write(parsed1.output_rmeta_path().expect("rmeta"), b"day1-rmeta")
            .expect("write rmeta");
        std::fs::write(parsed1.output_rlib_path().expect("rlib"), b"day1-rlib")
            .expect("write rlib");
        std::fs::write(
            parsed1.output_dep_info_path().expect("dep-info"),
            format!(
                "{}: src/lib.rs\n",
                parsed1.output_rlib_path().unwrap().display()
            ),
        )
        .expect("write dep-info");
        post1.diagnostics = crate::daemon::wrapper::RustcDiagnostics {
            stdout: Vec::new(),
            stderr: b"warning: nightly-day1-diag\n".to_vec(),
        };
        let base1 = cache_day1.base().await.expect("base1");
        let built1 = super::finish_rustc_compile(&post1, true, Some(&base1), &cache_day1, ctx)
            .await
            .expect("finish day1")
            .expect("stored day1");
        (cache_day1, built1)
    }

    /// Issue #1879: cross-nightly collision prevention (same `release: 1.88.0-nightly`,
    /// different `rustc -vV` commit hash) AND custom/rebuilt sysroot shared library
    /// collision prevention (identical `rustc -vV`, different sysroot digest).
    #[tokio::test]
    async fn local_cache_isolates_cross_nightly_commits_and_sysroot_shlib_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pkg_dir = dir.path().join("pkg");
        std::fs::create_dir_all(pkg_dir.join("src")).expect("create src");
        let src_file = pkg_dir.join("src/lib.rs");
        std::fs::write(&src_file, "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");
        std::fs::write(
            pkg_dir.join("Cargo.toml"),
            "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");

        let target = "aarch64-apple-darwin";
        let release = "1.88.0-nightly";
        let vv_day1 = format!(
            "rustc {release} (111111111 2025-03-01)\nbinary: rustc\ncommit-hash: 111111111\ncommit-date: 2025-03-01\nhost: {target}\nrelease: {release}\nLLVM version: 20.1.0\n"
        );
        let vv_day2 = format!(
            "rustc {release} (222222222 2025-03-02)\nbinary: rustc\ncommit-hash: 222222222\ncommit-date: 2025-03-02\nhost: {target}\nrelease: {release}\nLLVM version: 20.1.0\n"
        );

        let tc_day1 = crate::toolchain::BuildToolchain::for_tests_with_vv_and_sysroot_digest(
            &vv_day1,
            "sysroot-digest-aaa",
        )
        .await;
        let tc_day2 = crate::toolchain::BuildToolchain::for_tests_with_vv_and_sysroot_digest(
            &vv_day2,
            "sysroot-digest-aaa",
        )
        .await;
        let tc_rebuilt_shlib =
            crate::toolchain::BuildToolchain::for_tests_with_vv_and_sysroot_digest(
                &vv_day1,
                "sysroot-digest-bbb",
            )
            .await;

        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;
        config.cache.remote = false;
        let inv_env = crate::daemon::wrapper::InvocationEnv {
            manifest_dir: Some(crate::daemon::session::os_bytes::encode(
                pkg_dir.as_os_str(),
            )),
            ..crate::daemon::wrapper::InvocationEnv::in_dir(&pkg_dir)
        };
        let settled = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());
        let ctx = serve_ctx(&settled);
        let (cache_day1, built1) =
            seed_nightly_day1_cache(dir.path(), &src_file, &config, tc_day1, &ctx, &inv_env).await;

        // Same nightly day1 + same sysroot in a fresh target dir hits & replays stderr.
        let out_hit = dir.path().join("target-hit/debug/deps");
        std::fs::create_dir_all(&out_hit).expect("out_hit");
        let parsed_hit = make_nightly_test_parsed(&out_hit, "2222222222222222", &src_file);
        let outcome_hit = Box::pin(super::decide_rustc_invocation(
            parsed_hit,
            crate::toolchain::InvocationDriver::Rustc,
            &cache_day1,
            &ctx,
            &inv_env,
            &mut super::RustcLookup::default(),
        ))
        .await;
        let super::Outcome::Served(served) = outcome_hit else {
            panic!("matching nightly + sysroot must hit local cache");
        };
        assert_eq!(served.stderr, b"warning: nightly-day1-diag\n");

        // Nightly day2 (same `release: 1.88.0-nightly`, different `rustc -vV` commit) MUST miss.
        let out_day2 = dir.path().join("target-day2/debug/deps");
        std::fs::create_dir_all(&out_day2).expect("out_day2");
        let parsed_day2 = make_nightly_test_parsed(&out_day2, "3333333333333333", &src_file);
        let outcome_day2 =
            decide_with_test_toolchain(config.clone(), tc_day2, parsed_day2, &ctx, &inv_env).await;
        assert!(
            matches!(outcome_day2, super::Outcome::Compile(_)),
            "different nightly commit sharing release 1.88.0-nightly must miss"
        );

        // Identical `rustc -vV` but rebuilt sysroot shared library MUST miss.
        let out_shlib = dir.path().join("target-shlib/debug/deps");
        std::fs::create_dir_all(&out_shlib).expect("out_shlib");
        let parsed_shlib = make_nightly_test_parsed(&out_shlib, "4444444444444444", &src_file);
        let outcome_shlib =
            decide_with_test_toolchain(config, tc_rebuilt_shlib, parsed_shlib, &ctx, &inv_env)
                .await;
        assert!(
            matches!(outcome_shlib, super::Outcome::Compile(_)),
            "rebuilt sysroot shared library with identical rustc -vV must miss"
        );
        assert_ne!(built1.local_fingerprint, "");
    }

    async fn demo_local_fingerprint(
        tc: &crate::toolchain::BuildToolchain,
        hashes: &crate::toolchain::ToolchainFileHashCache,
        extra_args: &[&str],
        env: &crate::daemon::wrapper::InvocationEnv,
    ) -> String {
        let mut argv = vec![
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "--edition=2024",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=cargo111",
            "-C",
            "extra-filename=-cargo111",
            "--out-dir",
            "/work/a/target/debug/deps",
            "/work/a/src/lib.rs",
        ];
        argv.extend_from_slice(extra_args);
        let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
        super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            tc,
            hashes,
            &parsed,
            env,
            None,
        )
        .await
        .expect("compute_local_fingerprint")
    }

    async fn assert_distinct_demo_flag_cases(
        tc: &crate::toolchain::BuildToolchain,
        hashes: &crate::toolchain::ToolchainFileHashCache,
        base_env: &crate::daemon::wrapper::InvocationEnv,
        cases: &[&[&str]],
        context: &str,
    ) {
        let mut seen = std::collections::BTreeSet::new();
        for case in cases {
            let fp = demo_local_fingerprint(tc, hashes, case, base_env).await;
            assert!(
                seen.insert(fp),
                "{context} {case:?} collided with another case"
            );
        }
    }

    /// Issue #1879: raw `-C debuginfo` spellings, diagnostic formatting flags,
    /// extra `-C metadata=` values, and all 5 platform env vars (unset / empty /
    /// UTF-8 / non-UTF-8) produce distinct `local_fingerprint` values, while
    /// ephemeral workspace/target paths and primary `-C metadata=` remain
    /// cross-worktree invariant.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn local_fingerprint_distinguishes_raw_debuginfo_flags_and_platform_env() {
        let tc = crate::toolchain::BuildToolchain::for_tests_with_facts(
            "aarch64-apple-darwin",
            "1.91.1",
        )
        .await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let driver = crate::toolchain::InvocationDriver::Rustc;
        let base_env = crate::daemon::wrapper::InvocationEnv::default();

        // Cross-worktree ephemeral path flags + primary `-C metadata=` + `stow-ci://` remaps
        // MUST yield the exact same `local_fingerprint`.
        let fp_worktree_a = demo_local_fingerprint(
            &tc,
            &hashes,
            &["--remap-path-prefix=/work/a=stow-ci://workspace"],
            &base_env,
        )
        .await;
        let parsed_worktree_b = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "--edition=2024",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=cargo999",
            "-C",
            "extra-filename=-cargo999",
            "--out-dir",
            "/work/b/target/debug/deps",
            "-L",
            "dependency=/work/b/target/debug/deps",
            "--extern",
            "dep=/work/b/target/debug/deps/libdep-999.rmeta",
            "--remap-path-prefix=/work/b=stow-ci://workspace",
            "/work/b/src/lib.rs",
        ]))
        .expect("parse worktree b");
        let fp_worktree_b = super::compute_local_fingerprint(
            &driver,
            &tc,
            &hashes,
            &parsed_worktree_b,
            &base_env,
            None,
        )
        .await
        .expect("fp b");
        assert_eq!(
            fp_worktree_a, fp_worktree_b,
            "ephemeral paths and primary -C metadata must not perturb local_fingerprint"
        );

        // Extra `-C metadata=` value beyond Cargo's primary hash MUST distinguish local_fingerprint.
        let fp_extra_meta =
            demo_local_fingerprint(&tc, &hashes, &["-C", "metadata=extra-tag"], &base_env).await;
        assert_ne!(fp_worktree_a, fp_extra_meta);

        // All 7 raw `-C debuginfo` spellings MUST be pairwise distinct.
        assert_distinct_demo_flag_cases(
            &tc,
            &hashes,
            &base_env,
            &[
                &[],
                &["-C", "debuginfo=0"],
                &["-C", "debuginfo=1"],
                &["-C", "debuginfo=2"],
                &["-C", "debuginfo=limited"],
                &["-C", "debuginfo=line-tables-only"],
                &["-C", "debuginfo=line-directives-only"],
            ],
            "raw debuginfo spelling",
        )
        .await;

        // Diagnostic formatting & verbosity flags MUST distinguish local_fingerprint.
        assert_distinct_demo_flag_cases(
            &tc,
            &hashes,
            &base_env,
            &[
                &[],
                &["--error-format=json"],
                &["--error-format=short"],
                &["--color=always"],
                &["--color=never"],
                &["--diagnostic-width=80"],
                &["--diagnostic-width=120"],
                &["-v"],
                &["-D", "warnings"],
                &["--json=future-incompat"],
                &["--json=unused-externs"],
            ],
            "diagnostic/lint flag",
        )
        .await;

        // Platform inputs must distinguish unset, empty, text and non-UTF-8 values.
        for var in crate::daemon::wrapper::RUSTC_PLATFORM_ENV_VARS
            .into_iter()
            .chain(stow_types::node_profile::DeploymentTargets::NAMES)
        {
            let mut states = std::collections::BTreeSet::new();
            for env in [
                base_env.clone(),
                base_env.clone().with_var(var, ""),
                base_env.clone().with_var(var, "14.0"),
                base_env.clone().with_var(var, "15.0"),
                base_env.clone().with_non_utf8_var(var),
            ] {
                let fp = demo_local_fingerprint(&tc, &hashes, &[], &env).await;
                assert!(
                    states.insert(fp),
                    "platform env var {var} states must all produce distinct fingerprints"
                );
            }
        }
    }

    async fn compute_clippy_fp(
        clippy_bin: &std::path::Path,
        tc: &crate::toolchain::BuildToolchain,
        hashes: &crate::toolchain::ToolchainFileHashCache,
        parsed: &ParsedRustcArgs,
        env: &crate::daemon::wrapper::InvocationEnv,
    ) -> Result<String, String> {
        super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::ClippyDriver(clippy_bin.to_path_buf()),
            tc,
            hashes,
            parsed,
            env,
            None,
        )
        .await
    }

    async fn assert_clippy_conf_and_env_checks(
        dir: &std::path::Path,
        clippy_bin_a: &std::path::Path,
        tc: &crate::toolchain::BuildToolchain,
        hashes: &crate::toolchain::ToolchainFileHashCache,
        parsed: &ParsedRustcArgs,
        env_a: &crate::daemon::wrapper::InvocationEnv,
        env_b: &crate::daemon::wrapper::InvocationEnv,
    ) -> String {
        // Ancestor `clippy.toml` is discovered, worktree-relocatable, and content-sensitive.
        std::fs::write(
            dir.join("ws-a/clippy.toml"),
            "too-many-arguments-threshold = 3\n",
        )
        .expect("write ws-a clippy.toml");
        std::fs::write(
            dir.join("ws-b/clippy.toml"),
            "too-many-arguments-threshold = 3\n",
        )
        .expect("write ws-b clippy.toml");
        let with_cfg_a = compute_clippy_fp(clippy_bin_a, tc, hashes, parsed, env_a)
            .await
            .expect("with cfg a");
        let with_cfg_b = compute_clippy_fp(clippy_bin_a, tc, hashes, parsed, env_b)
            .await
            .expect("with cfg b");
        assert_eq!(
            with_cfg_a, with_cfg_b,
            "identical ancestor clippy.toml across worktrees must produce same fingerprint"
        );

        std::fs::write(
            dir.join("ws-a/clippy.toml"),
            "too-many-arguments-threshold = 7\n",
        )
        .expect("modify clippy.toml");
        let modified_cfg_a = compute_clippy_fp(clippy_bin_a, tc, hashes, parsed, env_a)
            .await
            .expect("modified cfg a");
        assert_ne!(with_cfg_a, modified_cfg_a);

        // `CLIPPY_*` env vars (including `CLIPPY_ARGS`) change fingerprint.
        let with_clippy_args = compute_clippy_fp(
            clippy_bin_a,
            tc,
            hashes,
            parsed,
            &env_a.clone().with_var("CLIPPY_ARGS", "-D\x1fwarnings"),
        )
        .await
        .expect("with CLIPPY_ARGS");
        assert_ne!(modified_cfg_a, with_clippy_args);

        // `CLIPPY_CONF_DIR` overrides ancestor search.
        let conf_dir = dir.join("override-conf");
        std::fs::create_dir_all(&conf_dir).expect("conf dir");
        std::fs::write(
            conf_dir.join(".clippy.toml"),
            "cognitive-complexity-threshold = 5\n",
        )
        .expect("write .clippy.toml");
        let with_conf_dir = compute_clippy_fp(
            clippy_bin_a,
            tc,
            hashes,
            parsed,
            &env_a
                .clone()
                .with_var("CLIPPY_CONF_DIR", conf_dir.to_str().expect("conf_dir")),
        )
        .await
        .expect("with CLIPPY_CONF_DIR");
        assert_ne!(modified_cfg_a, with_conf_dir);

        // Unreadable `clippy.toml` (e.g. a directory at that path, portable across Unix & Windows)
        // fails closed so the invocation bypasses caching cleanly.
        let bad_conf_dir = dir.join("bad-conf");
        std::fs::create_dir_all(bad_conf_dir.join("clippy.toml")).expect("dir as clippy.toml");
        let bad_res = compute_clippy_fp(
            clippy_bin_a,
            tc,
            hashes,
            parsed,
            &env_a
                .clone()
                .with_var("CLIPPY_CONF_DIR", bad_conf_dir.to_str().expect("bad_conf")),
        )
        .await;
        assert!(
            bad_res.is_err(),
            "unreadable clippy.toml must fail closed and bypass cache"
        );
        with_cfg_a
    }

    /// Issue #1879: `clippy-driver` fingerprint isolation from `rustc`,
    /// `clippy.toml` / `.clippy.toml` ancestor walk & `CLIPPY_CONF_DIR`
    /// override, worktree relocatability, `CLIPPY_*` env sensitivity, and
    /// fail-closed behavior on unreadable config.
    #[tokio::test]
    async fn clippy_fingerprint_tracks_binary_config_and_clippy_env_and_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let clippy_bin_a = dir.path().join("clippy-driver-a");
        let clippy_bin_b = dir.path().join("clippy-driver-b");
        std::fs::write(&clippy_bin_a, b"clippy-binary-v1").expect("write bin a");
        std::fs::write(&clippy_bin_b, b"clippy-binary-v2").expect("write bin b");

        let ws_a = dir.path().join("ws-a/crates/member");
        let ws_b = dir.path().join("ws-b/crates/member");
        std::fs::create_dir_all(&ws_a).expect("ws a");
        std::fs::create_dir_all(&ws_b).expect("ws b");

        let tc = crate::toolchain::BuildToolchain::for_tests_with_facts(
            "aarch64-apple-darwin",
            "1.91.1",
        )
        .await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "member",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata",
            "-C",
            "metadata=aaa",
            "--out-dir",
            "/tmp/out",
        ]))
        .expect("parse");

        let env_a = crate::daemon::wrapper::InvocationEnv {
            manifest_dir: Some(crate::daemon::session::os_bytes::encode(ws_a.as_os_str())),
            ..crate::daemon::wrapper::InvocationEnv::in_dir(&ws_a)
        };
        let env_b = crate::daemon::wrapper::InvocationEnv {
            manifest_dir: Some(crate::daemon::session::os_bytes::encode(ws_b.as_os_str())),
            ..crate::daemon::wrapper::InvocationEnv::in_dir(&ws_b)
        };

        let rustc_fp = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed,
            &env_a,
            None,
        )
        .await
        .expect("rustc fp");
        let clippy_no_cfg_a = compute_clippy_fp(&clippy_bin_a, &tc, &hashes, &parsed, &env_a)
            .await
            .expect("clippy fp a");
        let clippy_no_cfg_b = compute_clippy_fp(&clippy_bin_a, &tc, &hashes, &parsed, &env_b)
            .await
            .expect("clippy fp b");
        assert_ne!(
            rustc_fp, clippy_no_cfg_a,
            "clippy must never collide with rustc"
        );
        assert_eq!(
            clippy_no_cfg_a, clippy_no_cfg_b,
            "identical worktrees without clippy.toml must share fingerprint"
        );

        // Changing clippy-driver binary contents changes fingerprint.
        let clippy_bin_changed = compute_clippy_fp(&clippy_bin_b, &tc, &hashes, &parsed, &env_a)
            .await
            .expect("clippy fp bin b");
        assert_ne!(clippy_no_cfg_a, clippy_bin_changed);

        let with_cfg_a = assert_clippy_conf_and_env_checks(
            dir.path(),
            &clippy_bin_a,
            &tc,
            &hashes,
            &parsed,
            &env_a,
            &env_b,
        )
        .await;
        assert_ne!(with_cfg_a, clippy_no_cfg_a);
    }

    /// Issue #1879: when captured diagnostics exceed the stream limit
    /// (`diagnostics_truncated == true`), `finish_rustc_compile` fails closed
    /// and skips storing the entry in the local cache.
    #[tokio::test]
    async fn finish_rustc_compile_skips_local_store_when_diagnostics_truncated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pkg_dir = dir.path().join("pkg");
        std::fs::create_dir_all(pkg_dir.join("src")).expect("create src");
        let src_file = pkg_dir.join("src/lib.rs");
        std::fs::write(&src_file, "pub fn ok() {}\n").expect("write lib.rs");
        std::fs::write(
            pkg_dir.join("Cargo.toml"),
            "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");

        let out_dir = dir.path().join("target/debug/deps");
        std::fs::create_dir_all(&out_dir).expect("out_dir");
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pkg",
            "--crate-type",
            "lib",
            "--edition=2021",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=trunc123",
            "-C",
            "extra-filename=-trunc123",
            "--out-dir",
            out_dir.to_str().expect("out_dir"),
            src_file.to_str().expect("src_file"),
        ]))
        .expect("parse");
        std::fs::write(parsed.output_rmeta_path().expect("rmeta"), b"rmeta").expect("rmeta");
        std::fs::write(parsed.output_rlib_path().expect("rlib"), b"rlib").expect("rlib");
        std::fs::write(
            parsed.output_dep_info_path().expect("dep-info"),
            format!(
                "{}: src/lib.rs\n",
                parsed.output_rlib_path().unwrap().display()
            ),
        )
        .expect("dep-info");

        let mut config = env_base_test_config(&dir);
        config.artifact_cache_max_bytes = u64::MAX;
        config.cache.remote = false;
        let tc = crate::toolchain::BuildToolchain::for_tests_with_facts(
            "aarch64-apple-darwin",
            "1.91.1",
        )
        .await;
        let env_cache = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            tc,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let settled = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());
        let ctx = serve_ctx(&settled);
        let inv_env = crate::daemon::wrapper::InvocationEnv {
            manifest_dir: Some(crate::daemon::session::os_bytes::encode(
                pkg_dir.as_os_str(),
            )),
            ..crate::daemon::wrapper::InvocationEnv::in_dir(&pkg_dir)
        };
        let post = super::PostCompile {
            parsed: Some(parsed),
            driver: crate::toolchain::InvocationDriver::Rustc,
            env: inv_env,
            compile_time: std::time::Duration::from_millis(5),
            diagnostics: crate::daemon::wrapper::RustcDiagnostics::default(),
            diagnostics_truncated: true,
            capture_diagnostics: true,
            owes_miss: false,
            local_store_mode: super::LocalStoreMode::KeepExisting,
            discovered: None,
            fresh_archives: Vec::new(),
        };
        let base = env_cache.base().await.expect("base");
        let built = super::finish_rustc_compile(&post, true, Some(&base), &env_cache, &ctx)
            .await
            .expect("finish_rustc_compile")
            .expect("unit identity still resolves");
        let entry_key = crate::artifact_cache::LocalEntryKey::fingerprinted(
            &built.identity.c_metadata,
            &built.local_fingerprint,
        );
        let loaded = crate::artifact_cache::load_cached_bundle_in_tiers(
            &config,
            &crate::fetch::FetchRequest {
                target: "aarch64-apple-darwin",
                rustc_version: "1.91.1",
                c_metadata: entry_key.as_str(),
            },
            &[crate::state_db::CacheTier::Local],
        )
        .await
        .expect("load local");
        assert!(
            loaded.is_none(),
            "truncated diagnostics must fail closed and refuse storing into local cache"
        );
    }

    /// Issue #1881: portable Cargo package-metadata env vars (`CARGO_PKG_*` and
    /// `CARGO_CRATE_NAME`) fold into `local_fingerprint` so workspace-inherited
    /// metadata edits (e.g. `version.workspace = true`) isolate entries before
    /// compile and lookup.
    #[tokio::test]
    async fn local_fingerprint_distinguishes_workspace_inherited_cargo_pkg_metadata() {
        let tc = crate::toolchain::BuildToolchain::for_tests_with_facts(
            "aarch64-apple-darwin",
            "1.91.1",
        )
        .await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let base_env = crate::daemon::wrapper::InvocationEnv::default();
        let base_fp = demo_local_fingerprint(&tc, &hashes, &[], &base_env).await;

        for name in stow_types::rustc::FINGERPRINTED_PORTABLE_ENV_VARS {
            let env_v1 = crate::daemon::wrapper::InvocationEnv {
                vars: Some(vec![(name.to_owned(), Some("value-one".to_owned()))]),
                ..crate::daemon::wrapper::InvocationEnv::default()
            };
            let env_v2 = crate::daemon::wrapper::InvocationEnv {
                vars: Some(vec![(name.to_owned(), Some("value-two".to_owned()))]),
                ..crate::daemon::wrapper::InvocationEnv::default()
            };
            let fp_v1 = demo_local_fingerprint(&tc, &hashes, &[], &env_v1).await;
            let fp_v2 = demo_local_fingerprint(&tc, &hashes, &[], &env_v2).await;
            assert_ne!(
                fp_v1, base_fp,
                "setting {name} must perturb local_fingerprint"
            );
            assert_ne!(
                fp_v1, fp_v2,
                "changing {name} must produce distinct local_fingerprint"
            );
        }
    }

    /// Issue #1880: a crates.io unit with `OUT_DIR` keeps its public GHCR
    /// `compile_key` unchanged while hashing compiler-discovered `OUT_DIR`
    /// codegen inputs into `local_fingerprint`, so editing generated files in
    /// `OUT_DIR` invalidates `local-crates-io/` and never serves a stale `.rlib`.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn crates_io_out_dir_codegen_changes_invalidate_local_cache_preserving_public_compile_key()
     {
        let temp = tempfile::tempdir().expect("tempdir");
        let registry_src = temp
            .path()
            .join("cargo_home/registry/src/index.crates.io-1949cf8c6b5b557f");
        let pkg_dir = registry_src.join("demo-0.1.0");
        let src_dir = pkg_dir.join("src");
        std::fs::create_dir_all(&src_dir).expect("create src");
        let src_file = src_dir.join("lib.rs");
        std::fs::write(
            &src_file,
            "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\n",
        )
        .expect("write lib.rs");

        let build_out = temp
            .path()
            .join("target/debug/build/demo-0123456789abcdef/out");
        std::fs::create_dir_all(&build_out).expect("create out_dir");
        std::fs::write(
            build_out.join("generated.rs"),
            "pub fn code() -> u32 { 1 }\n",
        )
        .expect("write generated v1");

        let rustc_path = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
        let env = crate::session_env::SessionEnv::of_this_process().expect("env");
        let vv = crate::rustc_args::rustc_vv(&rustc_path, &env)
            .await
            .expect("rustc -vV");
        let host_target = crate::rustc_args::vv_host(&vv).expect("host target");
        let toolchain = std::sync::Arc::new(
            crate::toolchain::BuildToolchain::for_opener(&rustc_path, None, &vv, &env)
                .await
                .expect("toolchain"),
        );

        let mut config = env_base_test_config(&temp);
        config.artifact_cache_max_bytes = u64::MAX;
        config.cache.remote = false;
        config.cache.local_crates_io = true;

        let make_inv_env = || crate::daemon::wrapper::InvocationEnv {
            manifest_dir: Some(crate::daemon::session::os_bytes::encode(
                pkg_dir.as_os_str(),
            )),
            out_dir: Some(crate::daemon::session::os_bytes::encode(
                build_out.as_os_str(),
            )),
            ..crate::daemon::wrapper::InvocationEnv::in_dir(&pkg_dir)
        };
        let make_args = |out_dir: &std::path::Path, cargo_meta: &str| {
            args(&[
                "--crate-name",
                "demo",
                "--crate-type",
                "lib",
                "--edition=2021",
                "--emit=dep-info,metadata,link",
                "-C",
                &format!("metadata={cargo_meta}"),
                "-C",
                &format!("extra-filename=-{cargo_meta}"),
                "--out-dir",
                out_dir.to_str().expect("out_dir"),
                src_file.to_str().expect("src_file"),
            ])
        };

        let settled = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());
        let mut ctx = serve_ctx(&settled);
        ctx.cache = config.cache;
        ctx.public_cache_disabled = true;

        // Cold build with generated.rs v1.
        let cold_out = temp.path().join("target-1/debug/deps");
        std::fs::create_dir_all(&cold_out).expect("cold_out");
        let cold_args = make_args(&cold_out, "aaaa1111bbbb2222");
        let cold_parsed = ParsedRustcArgs::parse(&cold_args).expect("parse cold");
        let env_cache1 = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            std::sync::Arc::clone(&toolchain),
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let outcome1 = super::decide_rustc_invocation(
            cold_parsed,
            crate::toolchain::InvocationDriver::Rustc,
            &env_cache1,
            &ctx,
            &make_inv_env(),
            &mut super::RustcLookup::default(),
        )
        .await;
        let super::Outcome::Compile(post1) = outcome1 else {
            panic!("cold build must compile");
        };
        let status = std::process::Command::new(&rustc_path)
            .args(&cold_args)
            .env("OUT_DIR", &build_out)
            .status()
            .expect("run rustc");
        assert!(status.success(), "cold rustc v1 must succeed");
        let base1 = env_cache1.base().await.expect("base1");
        let built1 = super::finish_rustc_compile(&post1, true, Some(&base1), &env_cache1, &ctx)
            .await
            .expect("finish v1")
            .expect("stored v1");

        // Warm build with identical generated.rs v1 must HIT local-crates-io.
        let warm_out = temp.path().join("target-2/debug/deps");
        std::fs::create_dir_all(&warm_out).expect("warm_out");
        let warm_args = make_args(&warm_out, "cccc3333dddd4444");
        let warm_parsed = ParsedRustcArgs::parse(&warm_args).expect("parse warm");
        let env_cache2 = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            std::sync::Arc::clone(&toolchain),
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let outcome2 = super::decide_rustc_invocation(
            warm_parsed,
            crate::toolchain::InvocationDriver::Rustc,
            &env_cache2,
            &ctx,
            &make_inv_env(),
            &mut super::RustcLookup::default(),
        )
        .await;
        assert!(
            matches!(outcome2, super::Outcome::Served(_)),
            "identical OUT_DIR codegen must hit local-crates-io"
        );

        // Edit OUT_DIR/generated.rs -> MUST MISS local-crates-io while keeping public compile_key identical.
        std::fs::write(
            build_out.join("generated.rs"),
            "pub fn code() -> u32 { 2 }\n",
        )
        .expect("write generated v2");
        let v2_out = temp.path().join("target-3/debug/deps");
        std::fs::create_dir_all(&v2_out).expect("v2_out");
        let v2_args = make_args(&v2_out, "eeee5555ffff6666");
        let v2_parsed = ParsedRustcArgs::parse(&v2_args).expect("parse v2");
        let env_cache3 = super::WrapperEnvCache::for_session(
            Some(config.clone()),
            toolchain,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let outcome3 = super::decide_rustc_invocation(
            v2_parsed,
            crate::toolchain::InvocationDriver::Rustc,
            &env_cache3,
            &ctx,
            &make_inv_env(),
            &mut super::RustcLookup::default(),
        )
        .await;
        let super::Outcome::Compile(post3) = outcome3 else {
            panic!("changed OUT_DIR codegen must miss local-crates-io and recompile");
        };
        let status3 = std::process::Command::new(&rustc_path)
            .args(&v2_args)
            .env("OUT_DIR", &build_out)
            .status()
            .expect("run rustc v2");
        assert!(status3.success(), "rustc v2 must succeed");
        let base3 = env_cache3.base().await.expect("base3");
        let built3 = super::finish_rustc_compile(&post3, true, Some(&base3), &env_cache3, &ctx)
            .await
            .expect("finish v2")
            .expect("stored v2");

        assert_eq!(
            built1.identity.compile_key, built3.identity.compile_key,
            "public GHCR compile_key must remain unchanged for crates.io OUT_DIR changes"
        );
        assert_ne!(
            built1.local_fingerprint, built3.local_fingerprint,
            "local_fingerprint must change when OUT_DIR generated code changes"
        );
        assert_eq!(built1.target, host_target);
    }

    /// Test harness for compiling and deciding a crate that embeds
    /// `env!("OUT_DIR")` across two distinct `OUT_DIR` directories.
    struct EmbeddedOutDirHarness {
        temp: tempfile::TempDir,
        pkg_dir: PathBuf,
        src_file: PathBuf,
        out_a: PathBuf,
        out_b: PathBuf,
        rustc_path: OsString,
        toolchain: std::sync::Arc<crate::toolchain::BuildToolchain>,
        config: crate::config::StowConfig,
        _settled: std::sync::Arc<crate::facade::ServeMapSignal>,
        ctx: super::BuildContext,
    }

    impl EmbeddedOutDirHarness {
        /// Initializes the synthetic `embed_out_dir` crate, two `OUT_DIR`s,
        /// toolchain, and local-only build context.
        async fn new() -> Self {
            let temp = tempfile::tempdir().expect("tempdir");
            let pkg_dir = temp.path().join("embed_out_dir");
            let src_dir = pkg_dir.join("src");
            std::fs::create_dir_all(&src_dir).expect("create src");
            let src_file = src_dir.join("lib.rs");
            std::fs::write(
                &src_file,
                "pub fn dir() -> &'static str { env!(\"OUT_DIR\") }\n",
            )
            .expect("write lib.rs");

            let out_a = temp.path().join("target-a/debug/build/embed-aaa/out");
            let out_b = temp.path().join("target-b/debug/build/embed-bbb/out");
            std::fs::create_dir_all(&out_a).expect("create out_a");
            std::fs::create_dir_all(&out_b).expect("create out_b");

            let rustc_path = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
            let env = crate::session_env::SessionEnv::of_this_process().expect("env");
            let vv = crate::rustc_args::rustc_vv(&rustc_path, &env)
                .await
                .expect("rustc -vV");
            let toolchain = std::sync::Arc::new(
                crate::toolchain::BuildToolchain::for_opener(&rustc_path, None, &vv, &env)
                    .await
                    .expect("toolchain"),
            );

            let mut config = env_base_test_config(&temp);
            config.artifact_cache_max_bytes = u64::MAX;
            config.cache.remote = false;

            let settled = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());
            let mut ctx = serve_ctx(&settled);
            ctx.cache = config.cache;
            ctx.public_cache_disabled = true;

            Self {
                temp,
                pkg_dir,
                src_file,
                out_a,
                out_b,
                rustc_path,
                toolchain,
                config,
                _settled: settled,
                ctx,
            }
        }

        /// Runs `decide_rustc_invocation` for `embed_out_dir` under `out_dir`
        /// with a fresh `--out-dir` and `WrapperEnvCache`.
        async fn decide(
            &self,
            deps_name: &str,
            out_dir: &std::path::Path,
            meta: &str,
        ) -> (Vec<OsString>, super::WrapperEnvCache, super::Outcome) {
            let deps_dir = self.temp.path().join(deps_name);
            std::fs::create_dir_all(&deps_dir).expect("create deps dir");
            let argv = args(&[
                "--crate-name",
                "embed_out_dir",
                "--crate-type",
                "lib",
                "--edition=2021",
                "--emit=dep-info,metadata,link",
                "-C",
                &format!("metadata={meta}"),
                "-C",
                &format!("extra-filename=-{meta}"),
                &format!("--remap-path-prefix={}=stow-out", out_dir.display()),
                "--out-dir",
                deps_dir.to_str().expect("deps_dir"),
                self.src_file.to_str().expect("src_file"),
            ]);
            let parsed = ParsedRustcArgs::parse(&argv).expect("parse rustc args");
            let env_cache = super::WrapperEnvCache::for_session(
                Some(self.config.clone()),
                std::sync::Arc::clone(&self.toolchain),
                crate::index::HeldSlices::default(),
                crate::toolchain::ToolchainFileHashCache::default(),
            );
            let inv_env = crate::daemon::wrapper::InvocationEnv {
                manifest_dir: Some(crate::daemon::session::os_bytes::encode(
                    self.pkg_dir.as_os_str(),
                )),
                out_dir: Some(crate::daemon::session::os_bytes::encode(
                    out_dir.as_os_str(),
                )),
                ..crate::daemon::wrapper::InvocationEnv::in_dir(&self.pkg_dir)
                    .with_var("OUT_DIR", out_dir.to_string_lossy().into_owned())
            };
            let outcome = super::decide_rustc_invocation(
                parsed,
                crate::toolchain::InvocationDriver::Rustc,
                &env_cache,
                &self.ctx,
                &inv_env,
                &mut super::RustcLookup::default(),
            )
            .await;
            (argv, env_cache, outcome)
        }
    }

    /// Issue #1922: a crate that embeds `env!("OUT_DIR")` directly hits the
    /// local cache under the same `OUT_DIR` (preserving snapshot/fingerprint
    /// parity) and misses when `OUT_DIR` moves to a different directory even
    /// under `--remap-path-prefix`.
    #[tokio::test]
    async fn embedded_out_dir_hits_same_dir_and_misses_moved_out_dir() {
        let harness = EmbeddedOutDirHarness::new().await;

        // Cold build under out_a.
        let (args_1, env_cache_1, super::Outcome::Compile(post_1)) = harness
            .decide("deps-1", &harness.out_a, "aaaa1111bbbb2222")
            .await
        else {
            panic!("cold build under out_a must compile");
        };
        assert!(
            std::process::Command::new(&harness.rustc_path)
                .args(&args_1)
                .env("OUT_DIR", &harness.out_a)
                .status()
                .expect("run rustc")
                .success()
        );
        let base_1 = env_cache_1.base().await.expect("base_1");
        super::finish_rustc_compile(&post_1, true, Some(&base_1), &env_cache_1, &harness.ctx)
            .await
            .expect("finish 1")
            .expect("stored 1");

        // Repeat under the same out_a MUST hit local cache.
        let (_, _, outcome_same) = harness
            .decide("deps-2", &harness.out_a, "cccc3333dddd4444")
            .await;
        assert!(
            matches!(outcome_same, super::Outcome::Served(_)),
            "embedded env!(\"OUT_DIR\") crate must hit local cache when OUT_DIR is unchanged"
        );

        // Build under a moved out_b MUST miss local cache so out_a's path is never served.
        let (_, _, outcome_moved) = harness
            .decide("deps-3", &harness.out_b, "eeee5555ffff6666")
            .await;
        assert!(
            matches!(outcome_moved, super::Outcome::Compile(_)),
            "embedded env!(\"OUT_DIR\") crate must miss when OUT_DIR moves"
        );
    }

    async fn direct_link_digest(
        memo: &crate::toolchain::ToolchainFileHashCache,
        dir: &std::path::Path,
        target: &str,
        option: &str,
    ) -> Result<blake3::Hash, String> {
        let argv = [
            "--crate-name=direct",
            "--crate-type=cdylib",
            "--emit=link",
            option,
        ]
        .map(OsString::from);
        let parsed = ParsedRustcArgs::parse(&argv).unwrap();
        let mut hasher = blake3::Hasher::new();
        super::hash_bundled_static_libs(
            &mut hasher,
            &parsed,
            target,
            memo,
            &crate::daemon::wrapper::InvocationEnv::in_dir(dir),
        )
        .await?;
        Ok(hasher.finalize())
    }

    #[tokio::test]
    async fn direct_link_inputs_validate_contents_regardless_of_name() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let input = dir.join("unit");
        let tc = crate::toolchain::BuildToolchain::for_tests().await;
        let target = tc.host_target();
        let digest = |option| direct_link_digest(&hashes, dir, target, option);
        let compile = |source: &str| {
            std::fs::write(dir.join("unit.rs"), source).unwrap();
            let result = std::process::Command::new(
                std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc")),
            )
            .current_dir(dir)
            .args([
                "--crate-type=rlib",
                "--emit=obj=unit,link=library",
                "unit.rs",
            ])
            .output()
            .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        };
        compile("pub fn value() -> u32 { 1 }");
        let first = digest("-Clink-arg=unit").await.unwrap();
        assert_eq!(first, digest("-Clink-args=-Wl,unit").await.unwrap());
        assert_eq!(
            hashes.hash_link_input(&input).unwrap(),
            hashes.hash_file(&input).unwrap()
        );
        std::fs::copy(&input, dir.join("one,two")).unwrap();
        digest("-Clink-arg=one,two").await.unwrap();
        #[cfg(unix)]
        check_link_aliases(&hashes, dir, &input);
        compile("pub fn value() -> u32 { 2 }");
        assert_ne!(first, digest("-Clink-arg=unit").await.unwrap());
        digest("-Clink-arg=library").await.unwrap();

        // Keep the real archive's member table but select thin archive semantics.
        let mut archive = std::fs::read(dir.join("library")).unwrap();
        let magic = &mut archive[..object::archive::MAGIC.len()];
        assert_eq!(magic, object::archive::MAGIC);
        magic.copy_from_slice(&object::archive::THIN_MAGIC);
        for name in ["unit", "input.LIB", "input.a", "other.o"] {
            let path = dir.join(name);
            std::fs::write(&path, &archive).unwrap();
            let error = direct_link_digest(&hashes, dir, target, &format!("-Clink-arg={name}"))
                .await
                .unwrap_err();
            assert!(error.contains("thin archive"), "{error}");
        }
        std::fs::write(&input, "INPUT ( some-external-object.o )").unwrap();
        assert!(digest("-Clink-arg=unit").await.is_err());
        assert!(digest("-Clink-arg=-Wl,unit").await.is_err());
    }

    #[cfg(unix)]
    fn check_link_aliases(
        hashes: &crate::toolchain::ToolchainFileHashCache,
        dir: &std::path::Path,
        object: &std::path::Path,
    ) {
        use std::os::unix::fs::symlink;
        let inside = dir.join("inside");
        std::fs::create_dir(&inside).unwrap();
        let input = inside.join("input");
        let file = inside.join("native");
        std::fs::copy(object, &file).unwrap();
        symlink("native", &input).unwrap();
        let lookup = || hashes.hash_link_input(&input);
        assert_eq!(lookup().unwrap(), hashes.hash_file(object).unwrap());
        std::fs::remove_file(&file).unwrap();
        symlink(object, &file).unwrap();
        assert!(lookup().unwrap_err().to_string().contains("escapes"));
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "GROUP ( indirect.o )").unwrap();
        assert!(lookup().is_err());
    }

    /// Issue #1880: `-l static=foo` / `-l static:+bundle=foo` / `+verbatim` /
    /// `logical:realname` hashes the archive resolved in `-L` argv order into
    /// `local_fingerprint` and fails closed when an archive cannot be found.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn bundled_static_lib_hashing_tracks_contents_search_order_and_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first_dir = dir.path().join("lib-first");
        let second_dir = dir.path().join("lib-second");
        std::fs::create_dir_all(&first_dir).expect("first_dir");
        std::fs::create_dir_all(&second_dir).expect("second_dir");

        let archive_name = if cfg!(windows) { "foo.lib" } else { "libfoo.a" };
        std::fs::write(first_dir.join(archive_name), b"archive-v1").expect("write v1");
        std::fs::write(second_dir.join(archive_name), b"archive-shadowed").expect("write shadowed");
        std::fs::write(first_dir.join("custom.ar"), b"verbatim-v1").expect("write verbatim");
        let renamed_name = if cfg!(windows) {
            "real.lib"
        } else {
            "libreal.a"
        };
        std::fs::write(first_dir.join(renamed_name), b"renamed-v1").expect("write renamed");

        let tc = crate::toolchain::BuildToolchain::for_tests().await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let inv_env = crate::daemon::wrapper::InvocationEnv::in_dir(dir.path());

        let parse_with = |link_args: &[&str]| {
            let mut argv = vec![
                "--crate-name".to_owned(),
                "demo".to_owned(),
                "--crate-type".to_owned(),
                "lib".to_owned(),
                "--emit=dep-info,metadata,link".to_owned(),
                "-C".to_owned(),
                "metadata=stat1234".to_owned(),
                "--out-dir".to_owned(),
                dir.path().join("out").to_string_lossy().into_owned(),
                "-L".to_owned(),
                format!("native={}", first_dir.display()),
                "-L".to_owned(),
                second_dir.display().to_string(),
            ];
            argv.extend(link_args.iter().map(|s| (*s).to_owned()));
            let os_argv: Vec<OsString> = argv.into_iter().map(OsString::from).collect();
            ParsedRustcArgs::parse(&os_argv).expect("parse")
        };

        let implicit = parse_with(&[]);
        let implicit_fp = || {
            super::compute_local_fingerprint(
                &crate::toolchain::InvocationDriver::Rustc,
                &tc,
                &hashes,
                &implicit,
                &inv_env,
                None,
            )
        };
        let before = implicit_fp().await.expect("implicit link attribute");
        std::fs::write(first_dir.join(archive_name), b"changed archive").unwrap();
        assert_ne!(before, implicit_fp().await.unwrap());
        std::fs::write(first_dir.join(archive_name), b"!<thin>\n").unwrap();
        assert!(implicit_fp().await.is_err());
        std::fs::write(first_dir.join(archive_name), b"archive-v1").unwrap();
        let parsed = parse_with(&["-l", "static:+bundle=foo"]);
        let fp1 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed,
            &inv_env,
            None,
        )
        .await
        .expect("fp v1");

        // Changing shadowed second_dir archive must NOT perturb fingerprint.
        std::fs::write(second_dir.join(archive_name), b"archive-shadowed-v2").unwrap();
        let fp_same = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed,
            &inv_env,
            None,
        )
        .await
        .expect("fp same");
        assert_eq!(fp1, fp_same);

        // Changing first_dir archive MUST change fingerprint.
        std::fs::write(first_dir.join(archive_name), b"archive-v2").unwrap();
        let fp2 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed,
            &inv_env,
            None,
        )
        .await
        .expect("fp v2");
        assert_ne!(fp1, fp2);

        #[cfg(unix)]
        {
            let alias = first_dir.join(archive_name);
            std::fs::rename(&alias, first_dir.join("versioned")).unwrap();
            std::os::unix::fs::symlink("versioned", &alias).unwrap();
            let through_alias = || {
                super::compute_local_fingerprint(
                    &crate::toolchain::InvocationDriver::Rustc,
                    &tc,
                    &hashes,
                    &parsed,
                    &inv_env,
                    None,
                )
            };
            assert_eq!(through_alias().await.unwrap(), fp2);
            std::fs::write(first_dir.join("versioned"), b"archive-v3").unwrap();
            assert_ne!(through_alias().await.unwrap(), fp2);
        }

        // `+verbatim` and `logical:realname` both resolve and track changes.
        let parsed_verbatim = parse_with(&["-l", "static:+bundle,+verbatim=custom.ar"]);
        let fp_v1 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed_verbatim,
            &inv_env,
            None,
        )
        .await
        .expect("verbatim v1");
        std::fs::write(first_dir.join("custom.ar"), b"verbatim-v2").unwrap();
        let fp_v2 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed_verbatim,
            &inv_env,
            None,
        )
        .await
        .expect("verbatim v2");
        assert_ne!(fp_v1, fp_v2);

        let parsed_rename = parse_with(&["-l", "static:+bundle=logical:real"]);
        let renamed_v1 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed_rename,
            &inv_env,
            None,
        )
        .await
        .expect("rename v1");
        std::fs::write(first_dir.join(renamed_name), b"renamed-v2").unwrap();
        let renamed_v2 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed_rename,
            &inv_env,
            None,
        )
        .await
        .expect("rename v2");
        assert_ne!(renamed_v1, renamed_v2);

        // Missing bundled archive MUST fail closed.
        let parsed_missing = parse_with(&["-l", "static:+bundle=does_not_exist"]);
        assert!(
            super::compute_local_fingerprint(
                &crate::toolchain::InvocationDriver::Rustc,
                &tc,
                &hashes,
                &parsed_missing,
                &inv_env,
                None,
            )
            .await
            .is_err(),
            "missing bundled staticlib must fail closed"
        );
    }

    /// Issue #1880: custom `--target *.json` specs resolve via cwd or
    /// `RUST_TARGET_PATH`, sanitize to a single-component `custom-<blake3_16>`
    /// cache target slug with zero path traversal, invalidate when edited, and
    /// fail closed when missing.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn custom_target_json_spec_sanitizes_cache_slug_and_invalidates_on_edit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("specs/sub");
        std::fs::create_dir_all(&nested).expect("create nested");
        let spec_file = dir.path().join("specs/my-custom.json");
        std::fs::write(
            &spec_file,
            r#"{"llvm-target":"aarch64-unknown-none","arch":"aarch64"}"#,
        )
        .expect("write spec v1");

        let tc = crate::toolchain::BuildToolchain::for_tests().await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let inv_env = crate::daemon::wrapper::InvocationEnv::in_dir(&nested);

        // Relative path containing `..` and `/` MUST sanitize to `custom-<16hex>`.
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "--target",
            "../my-custom.json",
            "-C",
            "metadata=cust1234",
            "--out-dir",
            dir.path().join("out").to_str().expect("out"),
        ]))
        .expect("parse");

        let resolved1 = super::resolve_cache_target(&parsed, &tc, &hashes, &inv_env)
            .await
            .expect("resolve v1");
        assert!(
            resolved1.cache_target.starts_with("custom-")
                && resolved1.cache_target.len() == "custom-".len() + 16,
            "unexpected custom target slug: {}",
            resolved1.cache_target
        );
        assert!(!resolved1.cache_target.contains('/'));
        assert!(!resolved1.cache_target.contains('\\'));
        assert!(!resolved1.cache_target.contains(".."));
        assert!(resolved1.custom_spec_digest.is_some());

        let fp1 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed,
            &inv_env,
            None,
        )
        .await
        .expect("fp v1");

        // Bare filename resolved via `RUST_TARGET_PATH` produces the exact same slug & digest.
        let bare_parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "--target",
            "my-custom.json",
            "-C",
            "metadata=cust1234",
            "--out-dir",
            dir.path().join("out").to_str().expect("out"),
        ]))
        .expect("parse bare");
        let target_path_env = inv_env.clone().with_var(
            "RUST_TARGET_PATH",
            dir.path().join("specs").to_str().unwrap(),
        );
        let resolved_bare =
            super::resolve_cache_target(&bare_parsed, &tc, &hashes, &target_path_env)
                .await
                .expect("resolve via RUST_TARGET_PATH");
        assert_eq!(resolved1.cache_target, resolved_bare.cache_target);
        assert_eq!(
            resolved1.custom_spec_digest,
            resolved_bare.custom_spec_digest
        );

        // Editing the `.json` spec changes BOTH the sanitized target slug AND `local_fingerprint`.
        std::fs::write(
            &spec_file,
            r#"{"llvm-target":"aarch64-unknown-none","arch":"aarch64","features":"+neon"}"#,
        )
        .expect("write spec v2");
        let resolved2 = super::resolve_cache_target(&parsed, &tc, &hashes, &inv_env)
            .await
            .expect("resolve v2");
        assert_ne!(resolved1.cache_target, resolved2.cache_target);
        let fp2 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &parsed,
            &inv_env,
            None,
        )
        .await
        .expect("fp v2");
        assert_ne!(fp1, fp2);

        // Missing `.json` spec fails closed.
        let missing_parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "rlib",
            "--target",
            "../nonexistent.json",
            "-C",
            "metadata=cust1234",
            "--out-dir",
            dir.path().join("out").to_str().expect("out"),
        ]))
        .expect("parse missing");
        assert!(
            super::resolve_cache_target(&missing_parsed, &tc, &hashes, &inv_env)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn custom_target_search_uses_rustc_precedence_and_tracks_edits() {
        let root = tempfile::tempdir().expect("root");
        let first = root.path().join("first");
        let second = root.path().join("second");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        let tc = crate::toolchain::BuildToolchain::for_tests().await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let spec = first.join("helios.v1.json");
        std::fs::write(&spec, r#"{"arch":"x86_64"}"#).unwrap();
        std::fs::write(second.join("helios.v1.json"), r#"{"arch":"arm"}"#).unwrap();
        std::fs::write(first.join(format!("{}.json", tc.host_target())), "{}").unwrap();
        let paths = std::env::join_paths(["first", "second"]).unwrap();
        let env = crate::daemon::wrapper::InvocationEnv::in_dir(root.path())
            .with_var("RUST_TARGET_PATH", paths.to_str().unwrap());
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "rlib",
            "--target=helios.v1",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=abc123",
            "--out-dir",
            "target/release/deps",
        ]))
        .expect("parse");
        let resolve = async |name: &str| {
            let mut args = parsed.clone();
            args.target = Some(name.to_owned());
            super::resolve_cache_target(&args, &tc, &hashes, &env).await
        };
        let bare = resolve("helios.v1").await.unwrap();
        assert_eq!(bare, resolve(spec.to_str().unwrap()).await.unwrap());
        assert_eq!(bare, resolve("first/helios.v1.json").await.unwrap());
        assert_ne!(
            bare.cache_target,
            resolve("second/helios.v1.json").await.unwrap().cache_target
        );
        assert_eq!(
            resolve(tc.host_target()).await.unwrap().custom_spec_digest,
            None
        );
        for name in ["..", "../helios", "missing.json", "first/../missing.json"] {
            assert!(resolve(name).await.is_err(), "{name}");
        }
        let mut planned = env.clone();
        planned.custom_target = Some(std::sync::Arc::new(bare.clone()));
        let fingerprint = async || {
            super::compute_local_fingerprint(
                &crate::toolchain::InvocationDriver::Rustc,
                &tc,
                &hashes,
                &parsed,
                &env,
                None,
            )
            .await
            .unwrap()
        };
        let before = fingerprint().await;
        std::fs::write(&spec, r#"{"arch":"mips64"}"#).unwrap();
        assert_ne!(before, fingerprint().await);
        assert_ne!(
            bare.cache_target,
            resolve("helios.v1").await.unwrap().cache_target
        );
        assert_eq!(
            bare,
            super::resolve_cache_target(&parsed, &tc, &hashes, &planned)
                .await
                .unwrap()
        );
    }

    /// Issue #1880: units invoking or compiling a proc-macro hash non-ephemeral
    /// `CARGO_*` env vars into `local_fingerprint` while remaining invariant to
    /// host-ephemeral path/job vars and leaving non-proc-macro crates unaffected.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn proc_macro_cargo_env_vars_invalidate_local_fingerprint_without_ephemeral_noise() {
        let tc = crate::toolchain::BuildToolchain::for_tests().await;
        let hashes = crate::toolchain::ToolchainFileHashCache::default();
        let ext = if cfg!(windows) {
            "dll"
        } else if cfg!(target_os = "macos") {
            "dylib"
        } else {
            "so"
        };
        let pm_extern = format!("my_macro=/work/deps/libmy_macro-1234.{ext}");
        let pm_consumer = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "consumer",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=pm1234",
            "--out-dir",
            "/work/deps",
            "--extern",
            &pm_extern,
        ]))
        .expect("parse pm consumer");

        let plain_lib = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "plain",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=pl1234",
            "--out-dir",
            "/work/deps",
            "--extern",
            "dep=/work/deps/libdep-1234.rmeta",
        ]))
        .expect("parse plain");
        assert!(!plain_lib.extern_proc_macro);

        let env_v1 = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_PKG_DESCRIPTION", "desc-v1")
            .with_var("CARGO_CUSTOM_PROC_MACRO_FLAG", "custom-v1")
            .with_var("CARGO_MANIFEST_DIR", "/worktree-a/pkg")
            .with_var("CARGO_TARGET_DIR", "/worktree-a/target");
        let env_ephemeral_only = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_PKG_DESCRIPTION", "desc-v1")
            .with_var("CARGO_CUSTOM_PROC_MACRO_FLAG", "custom-v1")
            .with_var("CARGO_MANIFEST_DIR", "/worktree-b/pkg")
            .with_var("CARGO_TARGET_DIR", "/worktree-b/target")
            .with_var("CARGO_HOME", "/other/cargo-home")
            .with_var("CARGO_MAKEFLAGS", "-j8");
        let env_pkg_desc_changed = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_PKG_DESCRIPTION", "desc-v2")
            .with_var("CARGO_CUSTOM_PROC_MACRO_FLAG", "custom-v1")
            .with_var("CARGO_MANIFEST_DIR", "/worktree-a/pkg")
            .with_var("CARGO_TARGET_DIR", "/worktree-a/target");
        let env_custom_cargo_changed = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_PKG_DESCRIPTION", "desc-v1")
            .with_var("CARGO_CUSTOM_PROC_MACRO_FLAG", "custom-v2")
            .with_var("CARGO_MANIFEST_DIR", "/worktree-a/pkg")
            .with_var("CARGO_TARGET_DIR", "/worktree-a/target");

        let fp_v1 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &pm_consumer,
            &env_v1,
            None,
        )
        .await
        .expect("fp v1");
        let fp_ephemeral = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &pm_consumer,
            &env_ephemeral_only,
            None,
        )
        .await
        .expect("fp ephemeral");
        let fp_pkg_desc = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &pm_consumer,
            &env_pkg_desc_changed,
            None,
        )
        .await
        .expect("fp pkg desc");
        let fp_custom = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &pm_consumer,
            &env_custom_cargo_changed,
            None,
        )
        .await
        .expect("fp custom");

        assert_eq!(
            fp_v1, fp_ephemeral,
            "ephemeral CARGO_* path/job vars must not break cross-worktree proc-macro hits"
        );
        assert_ne!(
            fp_v1, fp_pkg_desc,
            "portable CARGO_PKG_* change must invalidate proc-macro consumer fingerprint"
        );
        assert_ne!(
            fp_v1, fp_custom,
            "non-ephemeral custom CARGO_* change must invalidate proc-macro consumer fingerprint"
        );

        let plain_v1 = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &plain_lib,
            &env_v1,
            None,
        )
        .await
        .expect("plain v1");
        let plain_ephemeral = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &plain_lib,
            &env_ephemeral_only,
            None,
        )
        .await
        .expect("plain ephemeral");
        let plain_pkg_desc = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &plain_lib,
            &env_pkg_desc_changed,
            None,
        )
        .await
        .expect("plain pkg desc");
        let plain_custom = super::compute_local_fingerprint(
            &crate::toolchain::InvocationDriver::Rustc,
            &tc,
            &hashes,
            &plain_lib,
            &env_custom_cargo_changed,
            None,
        )
        .await
        .expect("plain custom");
        assert_eq!(
            plain_v1, plain_ephemeral,
            "ephemeral CARGO_* path/job vars must not perturb plain library fingerprint"
        );
        assert_ne!(
            plain_v1, plain_pkg_desc,
            "portable CARGO_PKG_DESCRIPTION metadata must invalidate all crates (stow#1881)"
        );
        assert_eq!(
            plain_v1, plain_custom,
            "non-proc-macro crate must not hash unrelated custom CARGO_* env vars"
        );
    }

    /// Issue #1880: dirty git checkouts (modified tracked file, untracked file,
    /// staged change, dirty or uninitialized submodule) must NEVER be classified
    /// as immutable `UnitSource::Git`, whereas clean checkouts (including Cargo's
    /// root `.cargo-ok` marker and clean initialized submodules) classify as
    /// `UnitSource::Git`.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dirty_git_checkout_and_submodules_fall_back_from_immutable_git_source() {
        let run_git = |dir: &std::path::Path, git_args: &[&str]| {
            let output = std::process::Command::new("git")
                .args(git_args)
                .current_dir(dir)
                .env("GIT_CONFIG_GLOBAL", "")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .expect("run git");
            assert!(
                output.status.success(),
                "git {git_args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).expect("utf8")
        };

        let signal = std::sync::Arc::new(crate::facade::ServeMapSignal::settled());
        let ctx = serve_ctx(&signal);
        let parse_slot = |slot: &std::path::Path| {
            ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "demo",
                "--crate-type",
                "lib",
                "--emit=dep-info,metadata,link",
                "-C",
                "metadata=git1234",
                "--out-dir",
                slot.parent().unwrap().to_str().expect("out"),
                slot.join("src/lib.rs").to_str().expect("lib.rs"),
            ]))
            .expect("parse")
        };

        // 1. Clean checkout with `.cargo-ok` present still classifies as `UnitSource::Git`.
        let clean_root = tempfile::tempdir().expect("clean_root");
        let (clean_slot, clean_commit) = git_checkout_slot(clean_root.path(), None);
        std::fs::write(clean_slot.join(".cargo-ok"), r#"{"v":1}"#).expect("write .cargo-ok");
        let clean_env = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_HOME", clean_root.path().to_str().unwrap());
        let cache1 = test_cache().await;
        let super::PreCompileSource::Resolved(src_clean, _) = super::detect_unit_source(
            &parse_slot(&clean_slot),
            Some(&clean_slot),
            None,
            &cache1,
            &ctx,
            &clean_env,
            &mut None,
        )
        .await
        .expect("detect clean") else {
            panic!("expected resolved clean git checkout source");
        };
        assert_eq!(
            src_clean,
            Ok(stow_types::public_cache::UnitSource::Git {
                commit: clean_commit,
                manifest_path_in_repo: String::new(),
            })
        );

        // 2. Modified tracked file -> NOT `UnitSource::Git` (falls back to `UnitSource::Path`
        // via wrapper-delegated dep-info probe when a cache base with bucket L2 is active).
        let mod_root = tempfile::tempdir().expect("mod_root");
        let (mod_slot, _) = git_checkout_slot(mod_root.path(), None);
        std::fs::write(mod_slot.join("src/lib.rs"), "pub fn modified() {}\n")
            .expect("modify tracked file");
        let mod_env = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_HOME", mod_root.path().to_str().unwrap());
        let mod_cache_dir = tempfile::tempdir().expect("mod_cache_dir");
        let mut mod_config = env_base_test_config(&mod_cache_dir);
        mod_config.cache.remote = false;
        mod_config.bucket = Some(Box::new(crate::config::BucketCacheConfig::for_bucket(
            "test-bucket",
        )));
        let cache2 = super::WrapperEnvCache::for_session(
            Some(mod_config),
            crate::toolchain::BuildToolchain::for_tests().await,
            crate::index::HeldSlices::default(),
            crate::toolchain::ToolchainFileHashCache::default(),
        );
        let mod_parsed = parse_slot(&mod_slot);
        let super::PreCompileSource::NeedProbe(probe) = super::detect_unit_source(
            &mod_parsed,
            Some(&mod_slot),
            None,
            &cache2,
            &ctx,
            &mod_env,
            &mut None,
        )
        .await
        .expect("detect modified first pass") else {
            panic!("expected modified git checkout to request wrapper dep-info probe");
        };
        let probed_content = crate::dep_info::run_dep_info_probe_in_wrapper(
            &probe.executable,
            &probe.args,
            &probe.temp_dir,
        )
        .expect("run wrapper dep-info probe");
        let mut probed = Some(super::ProbedDepInfo::Content(
            probed_content.0,
            probed_content.1,
        ));
        let super::PreCompileSource::Resolved(src_mod, _) = super::detect_unit_source(
            &mod_parsed,
            Some(&mod_slot),
            None,
            &cache2,
            &ctx,
            &mod_env,
            &mut probed,
        )
        .await
        .expect("detect modified second pass") else {
            panic!("expected resolved modified checkout source");
        };
        assert!(
            matches!(
                src_mod,
                Ok(stow_types::public_cache::UnitSource::Path { .. })
            ),
            "modified tracked file must fall back to UnitSource::Path: {src_mod:?}"
        );

        // 3. Untracked file -> NOT `UnitSource::Git`.
        let untracked_root = tempfile::tempdir().expect("untracked_root");
        let (untracked_slot, _) = git_checkout_slot(untracked_root.path(), None);
        std::fs::write(untracked_slot.join("extra.txt"), "untracked").expect("write untracked");
        let untracked_env = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_HOME", untracked_root.path().to_str().unwrap());
        let cache3 = test_cache().await;
        let super::PreCompileSource::Resolved(src_untracked, _) = super::detect_unit_source(
            &parse_slot(&untracked_slot),
            Some(&untracked_slot),
            None,
            &cache3,
            &ctx,
            &untracked_env,
            &mut None,
        )
        .await
        .expect("detect untracked") else {
            panic!("expected resolved untracked checkout source");
        };
        assert!(
            !matches!(
                src_untracked,
                Ok(stow_types::public_cache::UnitSource::Git { .. })
            ),
            "untracked file in checkout must not classify as UnitSource::Git: {src_untracked:?}"
        );

        // 4. Clean vs dirty submodule.
        let sub_origin = tempfile::tempdir().expect("sub_origin");
        run_git(sub_origin.path(), &["init", "--quiet"]);
        std::fs::write(sub_origin.path().join("data.txt"), "sub-v1").expect("write sub data");
        run_git(sub_origin.path(), &["add", "--all"]);
        run_git(
            sub_origin.path(),
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "--message=sub",
            ],
        );

        let sub_cargo = tempfile::tempdir().expect("sub_cargo");
        let work = sub_cargo.path().join("work");
        std::fs::create_dir_all(work.join("src")).expect("work src");
        std::fs::write(work.join("src/lib.rs"), "pub fn sub_test() {}\n").expect("write lib");
        run_git(&work, &["init", "--quiet"]);
        run_git(
            &work,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "--quiet",
                sub_origin.path().to_str().unwrap(),
                "vendor",
            ],
        );
        run_git(&work, &["add", "--all"]);
        run_git(
            &work,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "--message=with-sub",
            ],
        );
        let commit = run_git(&work, &["rev-parse", "HEAD"]).trim().to_owned();
        let sub_slot = sub_cargo
            .path()
            .join("git/checkouts/subdemo-1234")
            .join(&commit[..7]);
        std::fs::create_dir_all(sub_slot.parent().unwrap()).expect("parent");
        std::fs::rename(&work, &sub_slot).expect("move into slot");
        let sub_env = crate::daemon::wrapper::InvocationEnv::default()
            .with_var("CARGO_HOME", sub_cargo.path().to_str().unwrap());

        // Clean initialized submodule -> `UnitSource::Git`.
        let cache4 = test_cache().await;
        let super::PreCompileSource::Resolved(src_sub_clean, _) = super::detect_unit_source(
            &parse_slot(&sub_slot),
            Some(&sub_slot),
            None,
            &cache4,
            &ctx,
            &sub_env,
            &mut None,
        )
        .await
        .expect("detect clean sub") else {
            panic!("expected resolved clean submodule source");
        };
        assert!(
            matches!(
                src_sub_clean,
                Ok(stow_types::public_cache::UnitSource::Git { commit: ref c, .. }) if c == &commit
            ),
            "clean submodule must classify as UnitSource::Git: {src_sub_clean:?}"
        );

        // Dirty file inside submodule -> NOT `UnitSource::Git`.
        std::fs::write(sub_slot.join("vendor/data.txt"), "sub-dirty").expect("dirty sub");
        let cache5 = test_cache().await;
        let super::PreCompileSource::Resolved(src_sub_dirty, _) = super::detect_unit_source(
            &parse_slot(&sub_slot),
            Some(&sub_slot),
            None,
            &cache5,
            &ctx,
            &sub_env,
            &mut None,
        )
        .await
        .expect("detect dirty sub") else {
            panic!("expected resolved dirty submodule source");
        };
        assert!(
            !matches!(
                src_sub_dirty,
                Ok(stow_types::public_cache::UnitSource::Git { .. })
            ),
            "dirty submodule must not classify as UnitSource::Git: {src_sub_dirty:?}"
        );

        // Uninitialized submodule (empty directory where gitlink points) -> NOT `UnitSource::Git`.
        std::fs::remove_dir_all(sub_slot.join("vendor")).expect("clear submodule");
        std::fs::create_dir_all(sub_slot.join("vendor")).expect("empty submodule dir");
        let cache6 = test_cache().await;
        let super::PreCompileSource::Resolved(src_sub_uninit, _) = super::detect_unit_source(
            &parse_slot(&sub_slot),
            Some(&sub_slot),
            None,
            &cache6,
            &ctx,
            &sub_env,
            &mut None,
        )
        .await
        .expect("detect uninitialized sub") else {
            panic!("expected resolved uninitialized submodule source");
        };
        assert!(
            !matches!(
                src_sub_uninit,
                Ok(stow_types::public_cache::UnitSource::Git { .. })
            ),
            "uninitialized submodule must not classify as UnitSource::Git: {src_sub_uninit:?}"
        );
    }
}
