mod macro_debug;

use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_process::Command;
use sha2::{Digest, Sha256};
use stow_types::capture::{
    CapturedDependencyIdentity, CapturedRustcArtifact, CapturedRustcOutput, CapturedRustcOutputKind,
};
use stow_types::error::Context;
use stow_types::public_cache::{StableUnitIdentity, stable_unit_identity_for_package};
use stow_types::rustc::ParsedRustcArgs;

pub use stow_shim::CAPTURE_DIR_ENV as STOW_BUILD_CAPTURE_DIR_ENV;
pub const STOW_BUILD_CAPTURE_IPC_ENV: &str = "STOW_BUILD_CAPTURE_IPC";
pub const STOW_BUILD_WRAPPER_CRATE_NAME_ENV: &str = "STOW_BUILD_WRAPPER_CRATE_NAME";
/// Virtual target root shared across phases and host/target invocations.
pub const STOW_BUILD_TARGET_DIR_REMAP_ENV: &str = "STOW_BUILD_TARGET_DIR_REMAP";
/// Directory holding the verified bundles the host prefetch staged for this
/// build — compile-key-addressed, mounted read-only into the phase sandbox.
/// Absent means consumption is disabled and every unit compiles as before.
pub const STOW_BUILD_CONSUME_STORE_ENV: &str = "STOW_BUILD_CONSUME_STORE";
pub const STOW_BUILD_OWN_HOST_LIBRARY_ENV: &str = "STOW_BUILD_OWN_HOST_LIBRARY";
const STOW_CAPTURE_COMMAND: &str = "stow-capture";
const OUTPUT_IDENTITY_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const OUTPUT_IDENTITY_WAIT_INTERVAL: Duration = Duration::from_millis(10);

pub fn is_rustc_wrapper_invocation(args: &[std::ffi::OsString]) -> bool {
    args.get(1)
        .and_then(|arg| arg.to_str())
        .is_some_and(|command| command == "rustc")
}

// Cargo retries long commands with @files. Identity rewriting and
// parsing must operate on the same snapshot of the compiler arguments.
fn capture_arguments(
    args: &[std::ffi::OsString],
    cwd: &std::path::Path,
) -> stow_types::error::Result<Vec<std::ffi::OsString>> {
    let args = stow_types::rustc::expand_response_files(args, Some(cwd))
        .map_err(stow_types::error::Error::msg)?;
    if args
        .iter()
        .any(|arg| arg.as_encoded_bytes().starts_with(b"@"))
    {
        // Passing this literal back on argv would expand it a second time.
        return Err(stow_types::stow_error!(
            "nested rustc response argument cannot be captured"
        ));
    }
    Ok(args)
}

async fn capture_toolchain(
    rustc: &std::ffi::OsString,
    parsed: &ParsedRustcArgs,
) -> stow_types::error::Result<Option<RustcToolchain>> {
    if !parsed.is_restorable_artifact()
        || is_generated_wrapper_unit(
            parsed,
            std::env::var_os(STOW_BUILD_WRAPPER_CRATE_NAME_ENV).as_deref(),
            std::env::var_os("CARGO_PRIMARY_PACKAGE").is_some(),
        )
    {
        return Ok(None);
    }
    let toolchain = detect_rustc_toolchain(rustc).await?;
    // Native invocations can omit --target. Apply the same sidecar check
    // as for explicit targets before rewriting a mixed library.
    if parsed.target.is_none()
        && (parsed.produces_cdylib() || parsed.produces_staticlib())
        && parsed
            .uncacheable_sidecar_reason(&toolchain.host_target)
            .is_some()
    {
        return Ok(None);
    }
    Ok(Some(toolchain))
}

pub async fn run_rustc_capture_wrapper(
    args: &[std::ffi::OsString],
) -> stow_types::error::Result<()> {
    let rustc = args.get(2).ok_or_else(|| {
        stow_types::stow_error!("rustc capture mode requires rustc path as argv[2]")
    })?;
    let cwd = std::env::current_dir()?;
    let mut args = capture_arguments(&args[3..], &cwd)?;
    #[cfg(feature = "mock-compile")]
    if let Some(code) = answer_mock_probe(rustc, &args).await? {
        std::process::exit(code);
    }
    let capture_dir = capture_dir()?;
    remap_phase_paths(&mut args, &capture_dir)?;
    let original_parsed = match ParsedRustcArgs::parse_in(&args, Some(&cwd)) {
        Ok(mut parsed) => {
            // Cargo exports OUT_DIR on the rustc invocation of a links crate's
            // unit; a served bundle's native artifacts must restore into it,
            // never into a `-L native=` path (stow#431).
            parsed.build_script_out_dir = std::env::var_os("OUT_DIR").map(PathBuf::from);
            parsed.cargo_bin_name = std::env::var_os("CARGO_BIN_NAME").is_some();
            parsed.deployment = stow_types::node_profile::DeploymentTargets::read(|name| {
                std::env::var_os(name).map(|v| v.into_string().ok())
            })?;
            parsed
        }
        Err(error) if error.contains("missing --crate-name") => {
            let prepared = stow_cli::PreparedRustcArgs::for_spawn(rustc, &args)?;
            let status = Command::new(rustc).args(prepared.args()).status().await?;
            std::process::exit(status.code().unwrap_or(1));
        }
        Err(error) => {
            return Err(stow_types::stow_error!(
                "parse rustc wrapper arguments: {error}"
            ));
        }
    };
    let Some(toolchain) = capture_toolchain(rustc, &original_parsed).await? else {
        let started = Instant::now();
        let status = rustc_status(rustc, &args).await?;
        // Cargo units that produce nothing restorable — and the generated
        // wrapper package's own units — are still reported, so a record
        // forged inside the sandbox collides with this genuine one instead
        // of slipping in unobserved. An invocation without `-C metadata` is
        // not a cargo unit at all — a build script or cargo itself probing
        // rustc — and has no identity anything could be forged under, so it
        // is run and never recorded: a build script may probe as often as
        // it likes under one crate name.
        if status.success()
            && let Some(c_metadata) = original_parsed.c_metadata.as_deref()
        {
            let record =
                observed_capture_record(&original_parsed, c_metadata, elapsed_millis(started))?;
            send_capture_record(record).await?;
        }
        std::process::exit(status.code().unwrap_or(1));
    };

    let (mut effective_args, mut effective_parsed, stable_identity, effective_target) =
        prepare_stable_rustc_invocation(&toolchain, &args, &original_parsed, &capture_dir).await?;

    if let Some(record) = serve_consumed_artifact(
        &original_parsed,
        &effective_parsed,
        &stable_identity,
        &effective_target,
        &capture_dir,
    )
    .await?
    {
        send_capture_record(record).await?;
        // This process is the rustc cargo spawned: a served unit owes it
        // the artifact notifications the invocation asked for, the same
        // lines a compile would have printed (stow#633).
        stow_cli::build_consume::write_artifact_notifications(
            &stow_cli::build_consume::artifact_notifications(&original_parsed, &effective_target)?,
        )?;
        std::process::exit(0);
    }

    let before = native_inputs(&original_parsed).await?;
    if let Some(root) = program_link_root(&effective_parsed, &effective_target)? {
        prepare_program_link(
            &mut effective_args,
            &mut effective_parsed,
            &effective_target,
            &root,
            &stable_identity.compile_key,
        )
        .await?;
    }
    prepare_output_args(&mut effective_args, &effective_parsed, &effective_target)?;
    let started = Instant::now();
    let output = rustc_output(rustc, &effective_args).await?;
    if !output.status.success() {
        replay_rustc_output(&output).await?;
        std::process::exit(output.status.code().unwrap_or(1));
    }

    record_compiled_capture(
        &original_parsed,
        before,
        &effective_parsed,
        &stable_identity,
        &effective_target,
        &capture_dir,
        started,
    )
    .await?;
    replay_rustc_output(&output).await?;
    std::process::exit(0);
}

/// Let rustc answer the planner's probes before capture setup.
#[cfg(feature = "mock-compile")]
async fn answer_mock_probe(
    rustc: &std::ffi::OsStr,
    args: &[std::ffi::OsString],
) -> stow_types::error::Result<Option<i32>> {
    use crate::mock_compile::{RustcProbe, emulated_host, rewrite_version_host, rustc_probe};
    if !crate::mock_compile::enabled() {
        return Ok(None);
    }
    let host = emulated_host()?;
    match rustc_probe(args, &host) {
        None => Ok(None),
        Some(RustcProbe::Print(probe)) => Ok(Some(
            Command::new(rustc)
                .args(&probe)
                .status()
                .await?
                .code()
                .unwrap_or(1),
        )),
        Some(RustcProbe::Version) => {
            let output = Command::new(rustc).args(args).output().await?;
            let mut stderr = std::io::stderr().lock();
            stderr
                .write_all(&output.stderr)
                .wrap_err("replay rustc -vV stderr")?;
            if !output.status.success() {
                return Ok(Some(output.status.code().unwrap_or(1)));
            }
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(&rewrite_version_host(&output.stdout, &host)?)
                .wrap_err("write emulated rustc -vV")?;
            stdout.flush().wrap_err("flush emulated rustc -vV")?;
            Ok(Some(0))
        }
    }
}

/// Run the rustc cargo asked for and wait on its exit, its output
/// streaming straight through. A `mock-compile` build lets the mock write
/// the unit's outputs instead when the switch is on.
async fn rustc_status(
    rustc: &std::ffi::OsStr,
    args: &[std::ffi::OsString],
) -> stow_types::error::Result<std::process::ExitStatus> {
    #[cfg(feature = "mock-compile")]
    if let Some(stderr) = crate::mock_compile::compile(rustc, args).await? {
        let mut handle = std::io::stderr().lock();
        handle
            .write_all(&stderr)
            .wrap_err("write mock artifact notifications")?;
        handle
            .flush()
            .wrap_err("flush mock artifact notifications")?;
        return Ok(std::process::ExitStatus::default());
    }
    let prepared = stow_cli::PreparedRustcArgs::for_spawn(rustc, args)?;
    Ok(Command::new(rustc).args(prepared.args()).status().await?)
}

/// Run the rustc cargo asked for and capture its output for replay — or,
/// in a `mock-compile` build with the switch on, the mock's outputs and
/// the notifications they owe cargo.
async fn rustc_output(
    rustc: &std::ffi::OsStr,
    args: &[std::ffi::OsString],
) -> stow_types::error::Result<async_process::Output> {
    #[cfg(feature = "mock-compile")]
    if let Some(stderr) = crate::mock_compile::compile(rustc, args).await? {
        return Ok(async_process::Output {
            status: std::process::ExitStatus::default(),
            stdout: Vec::new(),
            stderr,
        });
    }
    let prepared = stow_cli::PreparedRustcArgs::for_spawn(rustc, args)?;
    Ok(Command::new(rustc).args(prepared.args()).output().await?)
}

/// Record a compiled restorable unit: the materialized output identities
/// dependents' `--extern` sidecars resolve against, then the unit's own
/// capture record.
async fn record_compiled_capture(
    original_parsed: &ParsedRustcArgs,
    native: stow_types::native_capture::CompilerInputs,
    parsed: &ParsedRustcArgs,
    identity: &StableUnitIdentity,
    host: &str,
    capture_dir: &std::path::Path,
    started: Instant,
) -> stow_types::error::Result<()> {
    if native != native_inputs(original_parsed).await? {
        return Err(stow_types::stow_error!(
            "unshareable node {}: native inputs changed during compilation",
            original_parsed.crate_name
        ));
    }
    materialize_original_output_aliases(original_parsed, parsed, identity, host, capture_dir)
        .await?;
    let original_alias_source = (original_parsed != parsed).then_some(original_parsed);
    record_capture_output_identities(
        parsed,
        original_alias_source,
        &identity.compile_key,
        &identity.c_metadata,
        host,
        capture_dir,
    )
    .await?;
    let mut record = build_capture_record(
        parsed,
        original_alias_source,
        identity.compile_key.clone(),
        host,
        capture_dir,
        elapsed_millis(started),
    )
    .await?;
    record.native = native.inputs;
    record.native_archives = native.archives;
    send_capture_record(record).await
}

fn program_link_root(
    parsed: &ParsedRustcArgs,
    target: &str,
) -> stow_types::error::Result<Option<PathBuf>> {
    let darwin_program =
        target.ends_with("-apple-darwin") && (parsed.is_proc_macro() || parsed.is_build_script());
    if !darwin_program && parsed.proc_macro_debug(target).is_none() {
        return Ok(None);
    }
    let root = std::env::var_os("CARGO_TARGET_DIR")
        .ok_or_else(|| stow_types::stow_error!("missing host program phase target directory"))?;
    Ok(Some(root.into()))
}

// Keep Cargo's unit path out of debug maps and program databases. The
// normal alias pass restores the image and dep-info at Cargo's paths.
fn program_output(
    args: &mut [std::ffi::OsString],
    parsed: &mut ParsedRustcArgs,
    dir: PathBuf,
) -> stow_types::error::Result<()> {
    let mut iter = args.iter_mut();
    while let Some(arg) = iter.next() {
        if arg == "--out-dir" {
            let value = iter
                .next()
                .ok_or_else(|| stow_types::stow_error!("missing --out-dir value"))?;
            dir.as_os_str().clone_into(value);
        } else if arg.as_encoded_bytes().starts_with(b"--out-dir=") {
            *arg = "--out-dir=".into();
            arg.push(&dir);
        } else {
            continue;
        }
        parsed.out_dir = Some(dir);
        return Ok(());
    }
    Err(stow_types::stow_error!("missing host program --out-dir"))
}

// Rust's path remaps do not reach ld's install name or its debug map.
// Pass the prefix separately to preserve spaces and commas in phase paths.
async fn prepare_program_link(
    args: &mut Vec<std::ffi::OsString>,
    parsed: &mut ParsedRustcArgs,
    target: &str,
    root: &std::path::Path,
    compile_key: &str,
) -> stow_types::error::Result<()> {
    if parsed.proc_macro_debug(target).is_some() {
        // Macro object names already carry the stable crate suffix. The
        // linker sees no Cargo build-unit directory and the consumer can
        // restore each object by its bare name beside the image.
        program_output(args, parsed, root.to_owned())?;
    }
    if !target.ends_with("-apple-darwin") {
        return Ok(());
    }
    if parsed.is_build_script() {
        let dir = root.join(format!("stow-script-{compile_key}"));
        async_fs::create_dir(&dir).await?;
        program_output(args, parsed, dir)?;
    }
    if let Some(dylib) = parsed
        .output_dynamic_library_path(target)
        .map_err(stow_types::error::Error::msg)?
    {
        let name = dylib
            .file_name()
            .ok_or_else(|| stow_types::stow_error!("missing host library filename"))?;
        let mut flag = std::ffi::OsString::from("-Clink-arg=-Wl,-install_name,@rpath/");
        flag.push(name);
        args.push(flag);
    }
    args.push("-Clink-arg=-Wl,-reproducible,-oso_prefix".into());
    args.push("-Clink-arg=-Xlinker".into());
    let mut prefix = std::ffi::OsString::from("-Clink-arg=");
    prefix.push(root.join(""));
    args.push(prefix);
    Ok(())
}

async fn native_inputs(
    parsed: &ParsedRustcArgs,
) -> stow_types::error::Result<stow_types::native_capture::CompilerInputs> {
    if parsed.build_script_out_dir.is_none() && parsed.native_link_search_dirs.is_empty() {
        return Ok(stow_types::native_capture::CompilerInputs::default());
    }
    let name = parsed.crate_name.clone();
    let out = parsed.build_script_out_dir.clone();
    let dirs = parsed.native_link_search_dirs.clone();
    smol::unblock(move || {
        let cwd = std::env::current_dir()?;
        stow_types::native_capture::capture_inputs(&name, out.as_deref(), &dirs, Some(&cwd))
    })
    .await
}

/// Add broad mappings before the generated-source and compiler output paths.
fn remap_phase_paths(
    args: &mut Vec<std::ffi::OsString>,
    capture_dir: &std::path::Path,
) -> stow_types::error::Result<()> {
    let workspace = capture_dir
        .parent()
        .ok_or_else(|| stow_types::stow_error!("capture directory has no workspace parent"))?;
    append_remap(
        args,
        workspace.as_os_str(),
        stow_types::rustc::STOW_VIRTUAL_WORKSPACE,
    );
    if let Some(mapped) = std::env::var_os(STOW_BUILD_TARGET_DIR_REMAP_ENV) {
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .ok_or_else(|| stow_types::stow_error!("missing CARGO_TARGET_DIR for phase remap"))?;
        append_remap(args, &target_dir, &mapped);
    }
    stow_types::rustc::remap_build_output(args, std::env::var_os("OUT_DIR").as_deref());
    Ok(())
}

fn prepare_output_args(
    args: &mut Vec<std::ffi::OsString>,
    parsed: &ParsedRustcArgs,
    target: &str,
) -> stow_types::error::Result<()> {
    // Cargo gives native scripts the build override and explicit-target
    // scripts the target's debug settings. Both publish under one key.
    // Give rustc the same final options that the key and capture report.
    if parsed.is_build_script() {
        let profile = stow_types::public_cache::normalized_cache_profile(parsed)?;
        args.push(format!("-Cdebuginfo={}", profile.debuginfo).into());
        args.push(format!("-Cstrip={}", profile.strip).into());
        if !parsed
            .extra_codegen
            .iter()
            .any(|option| option.starts_with("-C split-debuginfo="))
        {
            let split = stow_types::rustc::cargo_default_split_debuginfo(target);
            args.push(format!("-Csplit-debuginfo={split}").into());
        }
    }
    if let Some(dir) = parsed.out_dir.as_deref() {
        args.push(stow_types::rustc::compiler_output_remap(dir));
    }
    // A linked host program's PE timestamp and CodeView GUID otherwise
    // differ between captures of one compile key. MSVC derives them from
    // the link inputs with /Brepro. Keep hashing the entire linked file.
    if target.ends_with("-windows-msvc") && (parsed.is_proc_macro() || parsed.is_build_script()) {
        args.push("-Clink-arg=/Brepro".into());
    }
    Ok(())
}

/// A single argv element preserves spaces in runner paths. Apply the
/// same mappings even to host units under an explicit target.
fn append_remap(
    args: &mut Vec<std::ffi::OsString>,
    from: &std::ffi::OsStr,
    to: impl AsRef<std::ffi::OsStr>,
) {
    let mut flag = std::ffi::OsString::from("--remap-path-prefix=");
    flag.push(from);
    flag.push("=");
    flag.push(to);
    if !args.contains(&flag) {
        args.push(flag);
    }
}

/// Wall-clock milliseconds an `Instant` spans, saturated at `u64::MAX`.
fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

// The phase identifies the linked host compilation. In a native check
// the metadata-only target still has no --target and must remain served.
fn owns_host_library(
    parsed: &ParsedRustcArgs,
    package: &str,
    version: &str,
    owner: Option<&std::ffi::OsStr>,
) -> stow_types::error::Result<bool> {
    let Some(owner) = owner else { return Ok(false) };
    let (name, release): (String, String) = serde_json::from_slice(owner.as_encoded_bytes())?;
    Ok(parsed.target.is_none()
        && parsed.emit.contains("link")
        && !parsed.is_build_script()
        && name == package
        && release == version)
}

/// Serve a restorable unit from the verified bundles the host prefetch
/// staged for this build — the same artifact a user's CLI would inject for
/// this rustc invocation (stow#299).
///
/// The store is keyed by the unit's stable compile key, mounted read-only
/// into the sandbox, and populated only by bundles that already passed the
/// index's `bundle_digest` check and the pinned-identity cosign
/// verification on the host — the wrapper never trusts a byte it finds
/// anywhere else. A hit writes the bundle's outputs at exactly the paths
/// this invocation expects — identical to compiling — then records the
/// unit as `consumed`: no compile work happened and nothing is planned
/// from it, but dependents must still resolve their `--extern` sidecars
/// against real output identities, and the publish stage must see which
/// crates the plan legitimately skips.
///
/// A miss compiles the unit as before. An entry that exists but fails to
/// load was staged and verified by the host moments earlier, so the
/// failure is the build's, not a cold cache, and compiling past it would
/// compile a unit the task was promised it would be served (stow#817).
/// An entry whose recorded identity disagrees with the key it was stored
/// under is an inconsistency in the only side that could write it, so the
/// build fails rather than serve bytes whose identity was never matched.
async fn serve_consumed_artifact(
    original_parsed: &ParsedRustcArgs,
    rewritten_parsed: &ParsedRustcArgs,
    stable_identity: &StableUnitIdentity,
    effective_target: &str,
    capture_dir: &std::path::Path,
) -> stow_types::error::Result<Option<CapturedRustcArtifact>> {
    let Some(store_dir) = std::env::var_os(STOW_BUILD_CONSUME_STORE_ENV).map(PathBuf::from) else {
        return Ok(None);
    };
    let owner = std::env::var_os(STOW_BUILD_OWN_HOST_LIBRARY_ENV);
    if owns_host_library(
        original_parsed,
        &stable_identity.crate_name,
        &stable_identity.version,
        owner.as_deref(),
    )? {
        return Ok(None);
    }
    // The prefetch stages every bundle under the target of the slice the
    // index vouches for it in; the unit's own effective target is the only
    // namespace a serve may draw from — a hit anywhere else would be a
    // compile key the claim's slice never published.
    let target_store = store_dir.join(effective_target);
    let Some(bundle) = stow_cli::build_consume::load_served_bundle(
        &target_store,
        capture_dir,
        &stable_identity.compile_key,
    )
    .map_err(|error| {
        error.wrap_err(format!(
            "load consume-store entry {}",
            stable_identity.compile_key
        ))
    })?
    else {
        crate::consume::check_staged_key(&target_store, &stable_identity.compile_key)?;
        return Ok(None);
    };
    if bundle.compile_key != stable_identity.compile_key {
        return Err(stow_types::stow_error!(
            "consume-store entry carries compile_key {} — the host staged a bundle under the wrong identity",
            bundle.compile_key
        ));
    }
    // The bundle's `crate_name` is the package name — compare against the
    // stable identity's, which was derived from the registry source path.
    // `original_parsed.crate_name` is the lib name `[lib] name` may have
    // renamed (stow#578).
    if stow_types::public_cache::canonical_crate_name(&bundle.crate_name)
        != stow_types::public_cache::canonical_crate_name(&stable_identity.crate_name)
    {
        return Err(stow_types::stow_error!(
            "consume-store entry carries crate `{}` but the invocation is compiling `{}` — a staged bundle must match the unit it is served for",
            bundle.crate_name,
            stable_identity.crate_name
        ));
    }

    if let Err(difference) =
        stow_cli::build_consume::serve_bundle_outputs(original_parsed, &bundle, effective_target)
            .await?
    {
        let conflict = crate::dependency::Capture::freeze(
            original_parsed,
            rewritten_parsed,
            stable_identity,
            effective_target,
            difference,
            capture_dir,
        )
        .await?;
        send_message(Message::Conflict(Box::new(conflict))).await?;
        return Err(stow_types::stow_error!(
            "unshareable dependency {}: build-script file differs",
            original_parsed.crate_name
        ));
    }
    #[cfg(feature = "mock-compile")]
    if crate::mock_compile::enabled() {
        crate::mock_compile::materialize_build_script_run_alias(original_parsed, effective_target)?;
    }
    let original_alias_source =
        Some(original_parsed).filter(|original| *original != rewritten_parsed);
    record_capture_output_identities(
        rewritten_parsed,
        original_alias_source,
        &stable_identity.compile_key,
        &stable_identity.c_metadata,
        effective_target,
        capture_dir,
    )
    .await?;
    consumed_capture_record(
        original_parsed,
        rewritten_parsed,
        original_alias_source,
        stable_identity,
        effective_target,
        capture_dir,
    )
    .await
    .map(Some)
}

/// The record a served unit reports: everything a compiled capture
/// carries, minus compile work — `restorable: false, consumed: true` — so
/// the plan gains nothing from it while dependents' `--extern` edges still
/// resolve against its outputs and the publish stage can check the claim
/// against the signed index.
async fn consumed_capture_record(
    original_parsed: &ParsedRustcArgs,
    rewritten_parsed: &ParsedRustcArgs,
    original_alias_source: Option<&ParsedRustcArgs>,
    stable_identity: &StableUnitIdentity,
    effective_target: &str,
    capture_dir: &std::path::Path,
) -> stow_types::error::Result<CapturedRustcArtifact> {
    let out_dir = rewritten_parsed.out_dir.clone().ok_or_else(|| {
        stow_types::stow_error!("restorable rustc invocation is missing --out-dir")
    })?;
    let outputs = collect_outputs(rewritten_parsed, original_alias_source, effective_target)?;
    if outputs.is_empty() {
        return Err(stow_types::stow_error!(
            "consume-store entry for {} produced no outputs after injection",
            original_parsed.crate_name
        ));
    }
    let dependencies = load_recorded_dependencies(capture_dir, rewritten_parsed).await?;

    let registry_identity =
        stow_types::public_cache::detect_registry_crate_version(original_parsed)?;
    Ok(CapturedRustcArtifact {
        crate_name: original_parsed.crate_name.clone(),
        crate_version: registry_identity.clone().map(|(_, version)| version),
        crate_types: original_parsed.crate_types.clone(),
        emit: rewritten_parsed.emit.iter().cloned().collect(),
        features: original_parsed.features.clone(),
        // The resolved triple, not the argv's: the publish stage checks
        // this claim against the index slice the bundle came from, and a
        // host unit's argv carries no `--target` to name it with.
        target: Some(effective_target.to_owned()),
        compile_key: stable_identity.compile_key.clone(),
        c_metadata: stable_identity.c_metadata.clone(),
        extra_filename: rewritten_parsed.extra_filename.clone(),
        dependencies,
        profile: stow_types::public_cache::normalized_cache_profile(rewritten_parsed)?,
        out_dir,
        target_dir: std::env::var_os("CARGO_TARGET_DIR").map_or_else(PathBuf::new, PathBuf::from),
        build_script_out_dir: std::env::var_os("OUT_DIR").map(PathBuf::from),
        outputs,
        consumer: None,
        restorable: false,
        consumed: true,
        invocation: None,
        compile_millis: 0,
        package: registry_identity.map(|(package, _)| package),
        nonrelocatable_program: false,
        native: None,
        native_archives: std::collections::BTreeMap::new(),
        env_deps: Vec::new(),
        cargo_bin_name: cargo_bin_name_env(),
    })
}

fn capture_dir() -> stow_types::error::Result<PathBuf> {
    std::env::var_os(STOW_BUILD_CAPTURE_DIR_ENV)
        .map(PathBuf::from)
        .ok_or_else(|| {
            stow_types::stow_error!("missing {STOW_BUILD_CAPTURE_DIR_ENV} for rustc capture")
        })
}

/// Whether this unit compiles the generated wrapper package: the empty lib
/// whose only job is to pull the task crate in as a registry dependency.
/// Cargo sets `CARGO_PRIMARY_PACKAGE` on the root package's units only, so
/// the name match can never attach to a same-named registry dependency. The
/// wrapper is scaffolding, not a publishable artifact — it is recorded as
/// observed so anything forging a record under its identity collides.
fn is_generated_wrapper_unit(
    parsed: &ParsedRustcArgs,
    wrapper_name: Option<&std::ffi::OsStr>,
    primary_package: bool,
) -> bool {
    let Some(wrapper_name) = wrapper_name else {
        return false;
    };
    if !primary_package {
        return false;
    }
    // The wrapper's own build script is a unit of the wrapper package too,
    // though its `--crate-name` is `build_script_<stem>`, not the package's.
    if parsed.is_build_script() {
        return true;
    }
    wrapper_name.to_str().is_some_and(|wrapper_name| {
        stow_types::public_cache::canonical_crate_name(&parsed.crate_name)
            == stow_types::public_cache::canonical_crate_name(wrapper_name)
    })
}

/// Hand the record to the host collector over the sandbox IPC channel.
///
/// The record never touches the sandbox filesystem: it crosses straight to
/// the host, so nothing inside the sandbox can edit or forge it after rustc
/// exits. `heel::IpcClient` is blocking by design (it serves short-lived shim
/// processes), so the call runs on the blocking pool.
async fn send_capture_record(record: CapturedRustcArtifact) -> stow_types::error::Result<()> {
    send_message(record.into()).await
}

#[derive(serde::Serialize, serde::Deserialize)]
pub enum Message {
    Artifact(Box<CapturedRustcArtifact>),
    Conflict(Box<crate::dependency::Capture>),
}

impl From<CapturedRustcArtifact> for Message {
    fn from(record: CapturedRustcArtifact) -> Self {
        Self::Artifact(Box::new(record))
    }
}

async fn send_message(record: Message) -> stow_types::error::Result<()> {
    let endpoint = std::env::var_os(STOW_BUILD_CAPTURE_IPC_ENV)
        .map(PathBuf::from)
        .ok_or_else(|| {
            stow_types::stow_error!("missing {STOW_BUILD_CAPTURE_IPC_ENV} for rustc capture")
        })?;
    smol::unblock(move || {
        let mut client = heel::IpcClient::connect(&endpoint).map_err(|error| {
            stow_types::stow_error!(
                "connect capture IPC endpoint {}: {error}",
                endpoint.display()
            )
        })?;
        client
            .call::<_, ()>(STOW_CAPTURE_COMMAND, &record)
            .map_err(|error| stow_types::stow_error!("send capture record over IPC: {error}"))
    })
    .await
}

/// The record for a cargo unit that produces nothing restorable: a
/// build-script compile, a binary, a test. Its identity still lands in the
/// capture set so that anything forged under that identity collides with it.
fn observed_capture_record(
    parsed: &ParsedRustcArgs,
    c_metadata: &str,
    compile_millis: u64,
) -> stow_types::error::Result<CapturedRustcArtifact> {
    Ok(CapturedRustcArtifact {
        crate_name: parsed.crate_name.clone(),
        crate_version: stow_types::public_cache::detect_registry_crate_version(parsed)?
            .map(|(_, version)| version),
        crate_types: parsed.crate_types.clone(),
        emit: parsed.emit.iter().cloned().collect(),
        features: parsed.features.clone(),
        target: parsed.target.clone(),
        // Observed units carry no stable identity; cargo's ephemeral
        // `-C metadata` is the only key they ever had.
        compile_key: c_metadata.to_owned(),
        c_metadata: c_metadata.to_owned(),
        extra_filename: parsed.extra_filename.clone(),
        dependencies: Vec::new(),
        profile: parsed.profile().map_err(stow_types::error::Error::msg)?,
        out_dir: parsed.out_dir.clone().unwrap_or_default(),
        target_dir: std::env::var_os("CARGO_TARGET_DIR").map_or_else(PathBuf::new, PathBuf::from),
        build_script_out_dir: std::env::var_os("OUT_DIR").map(PathBuf::from),
        outputs: Vec::new(),
        consumer: None,
        restorable: false,
        consumed: false,
        // The collector stamps this at drain — the sandbox payload never
        // claims its own invocation spelling.
        invocation: None,
        compile_millis,
        package: None,
        nonrelocatable_program: false,
        native: None,
        native_archives: std::collections::BTreeMap::new(),
        env_deps: Vec::new(),
        cargo_bin_name: cargo_bin_name_env(),
    })
}

fn cargo_bin_name_env() -> Option<String> {
    std::env::var_os("CARGO_BIN_NAME").map(|name| name.to_string_lossy().into_owned())
}

async fn replay_rustc_output(output: &async_process::Output) -> stow_types::error::Result<()> {
    let stdout = output.stdout.clone();
    smol::unblock(move || {
        let mut handle = std::io::stdout().lock();
        handle
            .write_all(&stdout)
            .wrap_err("replay captured rustc stdout")?;
        handle.flush().wrap_err("flush captured rustc stdout")
    })
    .await?;

    let stderr = output.stderr.clone();
    smol::unblock(move || {
        let mut handle = std::io::stderr().lock();
        handle
            .write_all(&stderr)
            .wrap_err("replay captured rustc stderr")?;
        handle.flush().wrap_err("flush captured rustc stderr")
    })
    .await
}

/// Separate Cargo and project arguments from the owning script's
/// directives. The scanner checks them against the task that owns this
/// capture, and the publisher reconstructs the key independently.
fn consumer_inputs(
    parsed: &ParsedRustcArgs,
    target: &str,
) -> stow_types::error::Result<stow_types::upload_plan::ConsumerInputs> {
    let build_script = match parsed.build_script_out_dir.as_deref() {
        Some(dir) => stow_types::upload_plan::BuildScriptInputs::from_directives(
            &stow_types::native_capture::read_build_script_directives(&parsed.crate_name, dir)?,
        ),
        None => stow_types::upload_plan::BuildScriptInputs::default(),
    };
    Ok(stow_types::upload_plan::ConsumerInputs::of(
        parsed,
        &build_script,
        target,
    ))
}

async fn prepare_stable_rustc_invocation(
    toolchain: &RustcToolchain,
    original_args: &[std::ffi::OsString],
    original_parsed: &ParsedRustcArgs,
    capture_dir: &std::path::Path,
) -> stow_types::error::Result<(
    Vec<std::ffi::OsString>,
    ParsedRustcArgs,
    StableUnitIdentity,
    String,
)> {
    // The triple this unit is keyed on. A host unit — a build script, a
    // proc macro — carries no `--target` of its own, because cargo passes
    // one only for a cross-compile, so the argv alone cannot say what the
    // unit was compiled for and callers must not guess it from the task.
    let effective_target = original_parsed
        .target
        .clone()
        .unwrap_or_else(|| toolchain.host_target.clone());
    let dependency_c_metadata_json = match resolve_dependency_c_metadata_json(
        capture_dir,
        original_parsed,
    )
    .await?
    {
        Some(value) => value,
        None if original_parsed.extern_crates.is_empty() => "[]".to_owned(),
        // Registry crates only ever depend on registry crates, and cargo
        // finishes building a dependency before any dependent rustc
        // invocation starts, so every `--extern` must already have a
        // materialized identity. A miss is a capture-pipeline bug; caching
        // this artifact under an ephemeral identity would poison the
        // registry with rows no CLI lookup can ever hit.
        None => {
            return Err(stow_types::stow_error!(
                "missing materialized dependency identity for `{}`: cannot derive a stable public-cache identity",
                original_parsed.crate_name
            ));
        }
    };
    let features_json =
        serde_json::to_string(&original_parsed.features.iter().cloned().collect::<Vec<_>>())?;
    // A restorable unit always needs a stable identity. Cargo's ephemeral
    // metadata cannot identify a public-cache entry.
    let Some((package_name, package_version)) =
        stow_types::public_cache::detect_registry_crate_version(original_parsed)?
    else {
        return Err(stow_types::stow_error!(
            "restorable rustc invocation for `{}` has no stable identity (input path {:?})",
            original_parsed.crate_name,
            original_parsed.input_path,
        ));
    };
    let identity = stable_unit_identity_for_package(
        original_parsed,
        &package_name,
        &package_version,
        &effective_target,
        &toolchain.version,
        &features_json,
        &dependency_c_metadata_json,
    )?;
    let Some(original_c_metadata) = original_parsed.c_metadata.as_deref() else {
        return Err(stow_types::stow_error!(
            "restorable rustc invocation for `{}` is missing -C metadata",
            original_parsed.crate_name
        ));
    };
    if original_c_metadata == identity.c_metadata
        && original_parsed.extra_filename == identity.extra_filename
    {
        return Ok((
            original_args.to_vec(),
            original_parsed.clone(),
            identity,
            effective_target,
        ));
    }
    let rewritten_args = rewrite_codegen_identity_args(
        original_args,
        &identity.c_metadata,
        &identity.extra_filename,
        original_parsed.extra_filename.is_empty(),
    )?;
    let cwd = std::env::current_dir().ok();
    let mut rewritten_parsed =
        ParsedRustcArgs::parse_in(&rewritten_args, cwd.as_deref()).map_err(|error| {
            stow_types::stow_error!("parse rewritten rustc wrapper arguments: {error}")
        })?;
    rewritten_parsed
        .build_script_out_dir
        .clone_from(&original_parsed.build_script_out_dir);
    rewritten_parsed.cargo_bin_name = original_parsed.cargo_bin_name;
    rewritten_parsed
        .deployment
        .clone_from(&original_parsed.deployment);
    Ok((rewritten_args, rewritten_parsed, identity, effective_target))
}

async fn resolve_dependency_c_metadata_json(
    capture_dir: &std::path::Path,
    parsed: &ParsedRustcArgs,
) -> stow_types::error::Result<Option<String>> {
    let mut identities = parsed
        .extern_crates
        .iter()
        .map(|extern_crate| {
            Ok((
                extern_crate.crate_name.clone(),
                extern_crate.path.clone(),
                output_identity_path(capture_dir, &extern_crate.path)?,
            ))
        })
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    identities.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));

    let mut resolved = Vec::with_capacity(identities.len());
    for (crate_name, output_path, identity_path) in identities {
        if !wait_for_output_identity_path(&identity_path, &output_path).await? {
            return Ok(None);
        }
        let record = serde_json::from_slice::<MaterializedOutputIdentity>(
            &async_fs::read(&identity_path).await?,
        )?;
        resolved.push(DependencyIdentityRecord {
            crate_name,
            c_metadata: record.stable_c_metadata,
        });
    }
    Ok(Some(serde_json::to_string(&resolved)?))
}

/// `args` with the stable identity's `-C metadata` and `-C extra-filename`
/// in place of cargo's.
///
/// Cargo's build-unit layout passes no `-C extra-filename` for a build
/// script, a dylib, a cdylib or an executable: the unit directory keeps
/// them apart (`use_extra_filename` in cargo's `compilation_files.rs`).
/// When `cargo_omits_extra_filename`, the stable one is added, so a
/// published node's file names are the same whichever layout built it;
/// the outputs are aliased back to the names cargo expects.
fn rewrite_codegen_identity_args(
    args: &[std::ffi::OsString],
    c_metadata: &str,
    extra_filename: &str,
    cargo_omits_extra_filename: bool,
) -> stow_types::error::Result<Vec<std::ffi::OsString>> {
    let mut rewritten = Vec::with_capacity(args.len());
    let mut iter = args.iter();
    let mut replaced_metadata = false;
    let mut replaced_extra_filename = false;

    while let Some(arg) = iter.next() {
        let Some(arg_str) = arg.to_str() else {
            rewritten.push(arg.clone());
            continue;
        };
        if arg_str == "-C" {
            let value = iter.next().ok_or_else(|| {
                stow_types::stow_error!("missing value after -C while rewriting rustc args")
            })?;
            let Some(value_str) = value.to_str() else {
                rewritten.push(arg.clone());
                rewritten.push(value.clone());
                continue;
            };
            if value_str.starts_with("metadata=") {
                rewritten.push(arg.clone());
                rewritten.push(std::ffi::OsString::from(format!("metadata={c_metadata}")));
                replaced_metadata = true;
                continue;
            }
            if value_str.starts_with("extra-filename=") {
                rewritten.push(arg.clone());
                rewritten.push(std::ffi::OsString::from(format!(
                    "extra-filename={extra_filename}"
                )));
                replaced_extra_filename = true;
                continue;
            }
            rewritten.push(arg.clone());
            rewritten.push(value.clone());
            continue;
        }
        if arg_str.starts_with("-Cmetadata=") {
            rewritten.push(std::ffi::OsString::from(format!("-Cmetadata={c_metadata}")));
            replaced_metadata = true;
            continue;
        }
        if arg_str.starts_with("-Cextra-filename=") {
            rewritten.push(std::ffi::OsString::from(format!(
                "-Cextra-filename={extra_filename}"
            )));
            replaced_extra_filename = true;
            continue;
        }
        rewritten.push(arg.clone());
    }
    if cargo_omits_extra_filename && !replaced_extra_filename {
        rewritten.push(std::ffi::OsString::from("-C"));
        rewritten.push(std::ffi::OsString::from(format!(
            "extra-filename={extra_filename}"
        )));
        replaced_extra_filename = true;
    }

    if !replaced_metadata || !replaced_extra_filename {
        return Err(stow_types::stow_error!(
            "failed to rewrite rustc metadata arguments: metadata_replaced={}, extra_filename_replaced={}",
            replaced_metadata,
            replaced_extra_filename
        ));
    }
    Ok(rewritten)
}

async fn materialize_original_output_aliases(
    original_parsed: &ParsedRustcArgs,
    rewritten_parsed: &ParsedRustcArgs,
    identity: &StableUnitIdentity,
    host: &str,
    capture_dir: &std::path::Path,
) -> stow_types::error::Result<()> {
    if rewritten_parsed.emit.contains("metadata") {
        materialize_optional_alias(
            rewritten_parsed.output_rmeta_path(),
            original_parsed.output_rmeta_path(),
            &identity.compile_key,
            &identity.c_metadata,
            capture_dir,
        )
        .await?;
    }
    if rewritten_parsed.emits_link() {
        materialize_optional_alias(
            rewritten_parsed.output_rlib_path(),
            original_parsed.output_rlib_path(),
            &identity.compile_key,
            &identity.c_metadata,
            capture_dir,
        )
        .await?;
        materialize_optional_alias(
            rewritten_parsed
                .output_linked_image_path(host)
                .map_err(stow_types::error::Error::msg)?,
            original_parsed
                .output_linked_image_path(host)
                .map_err(stow_types::error::Error::msg)?,
            &identity.compile_key,
            &identity.c_metadata,
            capture_dir,
        )
        .await?;

        for (_, path) in c_library_paths() {
            materialize_optional_alias(
                path(rewritten_parsed, host).map_err(stow_types::error::Error::msg)?,
                path(original_parsed, host).map_err(stow_types::error::Error::msg)?,
                &identity.compile_key,
                &identity.c_metadata,
                capture_dir,
            )
            .await?;
        }
    }
    materialize_optional_alias(
        rewritten_parsed.output_dep_info_path(),
        original_parsed.output_dep_info_path(),
        &identity.compile_key,
        &identity.c_metadata,
        capture_dir,
    )
    .await?;
    Ok(())
}

async fn materialize_optional_alias(
    source_path: Option<PathBuf>,
    alias_path: Option<PathBuf>,
    compile_key: &str,
    c_metadata: &str,
    capture_dir: &std::path::Path,
) -> stow_types::error::Result<()> {
    let (Some(source_path), Some(alias_path)) = (source_path, alias_path) else {
        return Ok(());
    };
    if !source_path.exists() {
        return Ok(());
    }
    record_materialized_output_identity(capture_dir, &source_path, compile_key, c_metadata).await?;
    if source_path == alias_path {
        return Ok(());
    }
    if let Some(parent) = alias_path.parent() {
        async_fs::create_dir_all(parent).await?;
    }
    let source_for_copy = source_path.clone();
    let alias_for_copy = alias_path.clone();
    smol::unblock(move || {
        if alias_for_copy.exists() {
            std::fs::remove_file(&alias_for_copy).wrap_err_with(|| {
                format!(
                    "remove original cargo output alias {}",
                    alias_for_copy.display()
                )
            })?;
        }
        let mut source = stow_types::native_capture::open_regular_nofollow(&source_for_copy)?;
        crate::handle_copy::copy_from_handle(&mut source, &alias_for_copy).wrap_err_with(|| {
            format!(
                "materialize original cargo output alias {} from {}",
                alias_for_copy.display(),
                source_for_copy.display()
            )
        })
    })
    .await?;
    record_materialized_output_identity(capture_dir, &alias_path, compile_key, c_metadata).await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RustcToolchain {
    pub version: String,
    pub host_target: String,
}

pub async fn detect_rustc_toolchain(
    rustc: &std::ffi::OsString,
) -> stow_types::error::Result<RustcToolchain> {
    let output = Command::new(rustc)
        .arg("-vV")
        .output()
        .await
        .wrap_err("spawn rustc -vV for stable capture identity")?;
    if !output.status.success() {
        return Err(stow_types::stow_error!(
            "rustc -vV failed while preparing stable capture identity: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|error| stow_types::stow_error!("rustc -vV output is not UTF-8: {error}"))?;
    let version = stdout
        .lines()
        .find_map(|line| line.strip_prefix("release: ").map(str::to_owned))
        .ok_or_else(|| stow_types::stow_error!("rustc -vV output missing release line"))?;
    let host_target = stdout
        .lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::to_owned))
        .ok_or_else(|| stow_types::stow_error!("rustc -vV output missing host line"))?;
    // A mock-compile wrapper answers as the task's runner host, exactly
    // as its `rustc -vV` answer to cargo does.
    #[cfg(feature = "mock-compile")]
    let host_target = if crate::mock_compile::enabled() {
        crate::mock_compile::emulated_host()?
    } else {
        host_target
    };
    Ok(RustcToolchain {
        version,
        host_target,
    })
}

async fn record_materialized_output_identity(
    capture_dir: &std::path::Path,
    output_path: &std::path::Path,
    compile_key: &str,
    c_metadata: &str,
) -> stow_types::error::Result<()> {
    let record = MaterializedOutputIdentity {
        output_path: output_path_string(output_path)?,
        compile_key: compile_key.to_owned(),
        stable_c_metadata: c_metadata.to_owned(),
    };
    let identity_path = output_identity_path(capture_dir, output_path)?;
    let parent = identity_path.parent().ok_or_else(|| {
        stow_types::stow_error!(
            "output identity path {} has no parent",
            identity_path.display()
        )
    })?;
    async_fs::create_dir_all(parent).await?;
    async_fs::write(identity_path, serde_json::to_vec(&record)?).await?;
    Ok(())
}

async fn record_capture_output_identities(
    parsed: &ParsedRustcArgs,
    original_alias_source: Option<&ParsedRustcArgs>,
    compile_key: &str,
    c_metadata: &str,
    host: &str,
    capture_dir: &std::path::Path,
) -> stow_types::error::Result<()> {
    for output in collect_outputs(parsed, original_alias_source, host)? {
        record_materialized_output_identity(capture_dir, &output.path, compile_key, c_metadata)
            .await?;
    }
    Ok(())
}

fn output_identity_path(
    capture_dir: &std::path::Path,
    output_path: &std::path::Path,
) -> stow_types::error::Result<PathBuf> {
    let output_path = output_path_string(output_path)?;
    Ok(capture_dir.join("output-identities").join(format!(
        "{}.json",
        hex::encode(Sha256::digest(output_path.as_bytes()))
    )))
}

fn output_path_string(path: &std::path::Path) -> stow_types::error::Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| stow_types::stow_error!("path {} is not valid UTF-8", path.display()))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct MaterializedOutputIdentity {
    output_path: String,
    compile_key: String,
    stable_c_metadata: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedOutputIdentity {
    pub(crate) compile_key: String,
    pub(crate) stable_c_metadata: String,
}

pub async fn load_output_identity(
    capture_dir: &std::path::Path,
    output_path: &std::path::Path,
) -> stow_types::error::Result<Option<LoadedOutputIdentity>> {
    let identity_path = output_identity_path(capture_dir, output_path)?;
    if !wait_for_output_identity_path(&identity_path, output_path).await? {
        return Ok(None);
    }
    let bytes = async_fs::read(&identity_path).await?;
    let record = serde_json::from_slice::<MaterializedOutputIdentity>(&bytes)?;
    Ok(Some(LoadedOutputIdentity {
        compile_key: record.compile_key,
        stable_c_metadata: record.stable_c_metadata,
    }))
}

async fn wait_for_output_identity_path(
    identity_path: &std::path::Path,
    output_path: &std::path::Path,
) -> stow_types::error::Result<bool> {
    if identity_path.exists() {
        return Ok(true);
    }

    let deadline = Instant::now() + OUTPUT_IDENTITY_WAIT_TIMEOUT;
    loop {
        smol::Timer::after(OUTPUT_IDENTITY_WAIT_INTERVAL).await;
        if identity_path.exists() {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Err(stow_types::stow_error!(
                "timed out waiting for output identity sidecar {} for rustc output {}; cargo may have exposed the dependency through pipelining before stow finished recording its identity",
                identity_path.display(),
                output_path.display()
            ));
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DependencyIdentityRecord {
    crate_name: String,
    c_metadata: String,
}

async fn build_capture_record(
    parsed: &ParsedRustcArgs,
    original_alias_source: Option<&ParsedRustcArgs>,
    compile_key: String,
    host: &str,
    capture_dir: &std::path::Path,
    compile_millis: u64,
) -> stow_types::error::Result<CapturedRustcArtifact> {
    let c_metadata = parsed.c_metadata.clone().ok_or_else(|| {
        stow_types::stow_error!("cacheable rustc invocation is missing -C metadata")
    })?;
    let out_dir = parsed.out_dir.clone().ok_or_else(|| {
        stow_types::stow_error!("cacheable rustc invocation is missing --out-dir")
    })?;
    let products = collect_outputs(parsed, original_alias_source, host)?;
    let outputs = macro_debug::collect(parsed, host, products).await?;
    let registry_identity = stow_types::public_cache::detect_registry_crate_version(parsed)?;
    let CapturedEnvironment {
        env_deps,
        nonrelocatable_program,
        evidence,
    } = captured_environment(parsed).await?;
    let required = evidence
        .as_ref()
        .map(|directory| {
            registry_identity
                .as_ref()
                .map(|(package, _)| (package.as_str(), directory))
                .ok_or_else(unshareable_directory)
        })
        .transpose()?;
    let outputs = snapshot_outputs(capture_dir, parsed, outputs, required).await?;
    let dependencies = load_recorded_dependencies(capture_dir, parsed).await?;

    Ok(CapturedRustcArtifact {
        crate_name: parsed.crate_name.clone(),
        crate_version: registry_identity.clone().map(|(_, version)| version),
        crate_types: parsed.crate_types.clone(),
        emit: parsed.emit.iter().cloned().collect(),
        features: parsed.features.clone(),
        target: parsed.target.clone(),
        compile_key,
        c_metadata,
        extra_filename: parsed.extra_filename.clone(),
        dependencies,
        // The same normalization the CLI applies when it looks an artifact up
        // (`stow_types::public_cache::normalized_cache_profile`), not the raw
        // `-C` flags. `parsed.profile()` reports debuginfo 0 when rustc was
        // given no `-C debuginfo`, while the lookup side reports 1 for that
        // case and for every metadata-only invocation. Storing the raw profile
        // made those two disagree by construction, so every pipelined
        // `--emit=metadata` unit missed, was evicted, and counted toward the
        // circuit breaker — which then bypassed the cache for the rest of the
        // build.
        profile: stow_types::public_cache::normalized_cache_profile(parsed)?,
        out_dir,
        target_dir: std::env::var_os("CARGO_TARGET_DIR").map_or_else(PathBuf::new, PathBuf::from),
        build_script_out_dir: std::env::var_os("OUT_DIR").map(PathBuf::from),
        outputs,
        consumer: Some(consumer_inputs(
            parsed,
            parsed.target.as_deref().unwrap_or(host),
        )?),
        restorable: true,
        consumed: false,
        // The collector stamps this at drain — the sandbox payload never
        // claims its own invocation spelling.
        invocation: None,
        compile_millis,
        package: registry_identity.map(|(package, _)| package),
        // A host program with uncaptured debug files has the same
        // consumer contract as a manifest-relative one. Only its
        // local-program evidence may leave the build.
        nonrelocatable_program: nonrelocatable_program
            || ((parsed.is_proc_macro() || parsed.is_build_script())
                && parsed.uncacheable_sidecar_reason(host).is_some()),
        native: None,
        native_archives: std::collections::BTreeMap::new(),
        env_deps,
        cargo_bin_name: cargo_bin_name_env(),
    })
}

#[derive(Debug)]
struct CapturedEnvironment {
    env_deps: Vec<stow_types::rustc::EnvDep>,
    nonrelocatable_program: bool,
    evidence: Option<stow_cli::build_consume::OutputDirectory>,
}

fn unshareable_directory() -> stow_types::error::Error {
    stow_types::stow_error!(
        "unshareable rustc input: OUT_DIR used outside a relocatable include without verifiable output evidence"
    )
}

async fn captured_environment(
    parsed: &ParsedRustcArgs,
) -> stow_types::error::Result<CapturedEnvironment> {
    if !parsed.emit.iter().any(|entry| entry == "dep-info") {
        return Err(stow_types::stow_error!(
            "cacheable rustc invocation for `{}` did not emit dep-info",
            parsed.crate_name
        ));
    }
    let dep_info_path = parsed.output_dep_info_path().ok_or_else(|| {
        stow_types::stow_error!(
            "cacheable rustc invocation for `{}` has no dep-info path",
            parsed.crate_name
        )
    })?;
    let dep_info = async_fs::read_to_string(&dep_info_path)
        .await
        .wrap_err_with(|| format!("read dep-info {}", dep_info_path.display()))?;
    let cwd = std::env::current_dir().wrap_err("capture rustc working directory")?;
    let out_dir = parsed.build_script_out_dir.clone();
    let proc_macro = parsed.is_proc_macro();
    let program = proc_macro || parsed.is_build_script();
    smol::unblock(move || {
        let mut nonrelocatable_program = false;
        let mut evidence = None;
        if let Some(dir) = out_dir.as_deref() {
            if !stow_cli::build_consume::relocatable_env_paths(&dep_info, dir, Some(&cwd)) {
                if proc_macro {
                    // The scanner excludes the program from the upload plan.
                    nonrelocatable_program = true;
                } else if program {
                    return Err(unshareable_directory());
                } else {
                    // A hash, length or other transformed path cannot prove
                    // nonrelocatability to the publisher. Require the path
                    // itself in a stable output before retaining this unit.
                    evidence = Some(stow_cli::build_consume::OutputDirectory::new(dir));
                }
            }
        } else if stow_types::rustc::parse_dep_info_env_deps(&dep_info)
            .iter()
            .any(|dep| {
                stow_types::rustc::is_ephemeral_out_dir_env(&dep.name) && dep.value.is_some()
            })
        {
            return Err(stow_types::stow_error!(
                "rustc recorded OUT_DIR without a build script directory"
            ));
        }
        let env_deps =
            stow_types::rustc::parse_tracked_env_deps_with_out_dir(&dep_info, out_dir.as_deref());
        nonrelocatable_program |= program
            && env_deps
                .iter()
                .any(|dep| dep.name == stow_types::rustc::MANIFEST_DIR_ENV);
        Ok(CapturedEnvironment {
            env_deps,
            nonrelocatable_program,
            evidence,
        })
    })
    .await
}

async fn load_recorded_dependencies(
    capture_dir: &std::path::Path,
    parsed: &ParsedRustcArgs,
) -> stow_types::error::Result<Vec<CapturedDependencyIdentity>> {
    let mut dependencies = Vec::with_capacity(parsed.extern_crates.len());
    for extern_crate in &parsed.extern_crates {
        let identity = load_output_identity(capture_dir, &extern_crate.path)
            .await?
            .ok_or_else(|| {
                stow_types::stow_error!(
                    "missing output identity sidecar for extern crate {} at {} while building capture record",
                    extern_crate.crate_name,
                    extern_crate.path.display()
                )
            })?;
        dependencies.push(CapturedDependencyIdentity {
            crate_name: extern_crate.crate_name.clone(),
            path: extern_crate.path.clone(),
            compile_key: identity.compile_key,
            stable_c_metadata: identity.stable_c_metadata,
        });
    }
    dependencies.sort_by(|left, right| {
        left.crate_name
            .cmp(&right.crate_name)
            .then(left.path.cmp(&right.path))
    });
    dependencies
        .dedup_by(|left, right| left.crate_name == right.crate_name && left.path == right.path);
    Ok(dependencies)
}

type LibraryPath = fn(&ParsedRustcArgs, &str) -> Result<Option<PathBuf>, String>;

fn c_library_paths() -> [(CapturedRustcOutputKind, LibraryPath); 2] {
    [
        (
            CapturedRustcOutputKind::Cdylib,
            ParsedRustcArgs::output_cdylib_path,
        ),
        (
            CapturedRustcOutputKind::Staticlib,
            ParsedRustcArgs::output_staticlib_path,
        ),
    ]
}

fn collect_outputs(
    parsed: &ParsedRustcArgs,
    original_alias_source: Option<&ParsedRustcArgs>,
    host: &str,
) -> stow_types::error::Result<Vec<CapturedRustcOutput>> {
    let mut outputs = Vec::new();
    let mut seen_paths = std::collections::BTreeSet::new();
    let link = parsed.emits_link();
    let metadata = parsed.emit.contains("metadata");
    let stable_rlib_path = parsed.output_rlib_path().filter(|_| link);
    let stable_rlib_exists = stable_rlib_path.as_ref().is_some_and(|path| path.exists());
    let stable_rmeta_path = parsed.output_rmeta_path().filter(|_| metadata);
    let stable_rmeta_exists = stable_rmeta_path.as_ref().is_some_and(|path| path.exists());
    let linked_image_kind = if parsed.is_build_script() {
        CapturedRustcOutputKind::Executable
    } else {
        CapturedRustcOutputKind::DynamicLibrary
    };
    let stable_dynamic_library_path = parsed
        .output_linked_image_path(host)
        .map_err(stow_types::error::Error::msg)?
        .filter(|_| link);
    let stable_dynamic_library_exists = stable_dynamic_library_path
        .as_ref()
        .is_some_and(|path| path.exists());

    collect_output_path(
        &mut outputs,
        &mut seen_paths,
        stable_rlib_path,
        CapturedRustcOutputKind::Rlib,
        false,
    )?;
    collect_output_path(
        &mut outputs,
        &mut seen_paths,
        stable_rmeta_path,
        CapturedRustcOutputKind::Rmeta,
        false,
    )?;
    collect_output_path(
        &mut outputs,
        &mut seen_paths,
        stable_dynamic_library_path,
        linked_image_kind,
        link,
    )?;

    if let Some(original_alias_source) = original_alias_source {
        collect_output_path(
            &mut outputs,
            &mut seen_paths,
            original_alias_source.output_rlib_path().filter(|_| link),
            CapturedRustcOutputKind::Rlib,
            stable_rlib_exists,
        )?;
        collect_output_path(
            &mut outputs,
            &mut seen_paths,
            original_alias_source
                .output_rmeta_path()
                .filter(|_| metadata),
            CapturedRustcOutputKind::Rmeta,
            stable_rmeta_exists,
        )?;
        collect_output_path(
            &mut outputs,
            &mut seen_paths,
            original_alias_source
                .output_linked_image_path(host)
                .map_err(stow_types::error::Error::msg)?
                .filter(|_| link),
            linked_image_kind,
            link && stable_dynamic_library_exists,
        )?;
    }

    if link {
        for (kind, path) in c_library_paths() {
            for unit in std::iter::once(parsed).chain(original_alias_source) {
                collect_output_path(
                    &mut outputs,
                    &mut seen_paths,
                    path(unit, host).map_err(stow_types::error::Error::msg)?,
                    kind,
                    true,
                )?;
            }
        }
    }
    validate_duplicate_output_kinds(&outputs)?;
    Ok(outputs)
}

fn collect_output_path(
    outputs: &mut Vec<CapturedRustcOutput>,
    seen_paths: &mut std::collections::BTreeSet<PathBuf>,
    path: Option<PathBuf>,
    kind: CapturedRustcOutputKind,
    require_exists: bool,
) -> stow_types::error::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    if !path.exists() {
        if require_exists {
            return Err(stow_types::stow_error!(
                "expected captured rustc output alias {} for {:?} is missing",
                path.display(),
                kind
            ));
        }
        return Ok(());
    }
    if !seen_paths.insert(path.clone()) {
        return Ok(());
    }
    outputs.push(capture_output(path, kind)?);
    Ok(())
}

fn capture_output(
    path: PathBuf,
    kind: CapturedRustcOutputKind,
) -> stow_types::error::Result<CapturedRustcOutput> {
    // Hash the bytes rustc just wrote, before anything else in the build can
    // touch them. The scan re-hashes the file it plans against this digest.
    let mut file = stow_types::native_capture::open_regular_nofollow(&path)?;
    let sha256 = stow_types::native_capture::hash_file(&mut file)
        .wrap_err_with(|| format!("read captured rustc output {}", path.display()))?;
    Ok(CapturedRustcOutput {
        kind,
        path,
        snapshot_path: None,
        sha256,
    })
}

async fn snapshot_outputs(
    capture_dir: &std::path::Path,
    parsed: &ParsedRustcArgs,
    outputs: Vec<CapturedRustcOutput>,
    mut required: Option<(&str, &stow_cli::build_consume::OutputDirectory)>,
) -> stow_types::error::Result<Vec<CapturedRustcOutput>> {
    if outputs.is_empty() {
        return Err(stow_types::stow_error!(
            "cacheable rustc invocation produced no restorable outputs for {}",
            parsed.crate_name
        ));
    }
    let c_metadata = parsed.c_metadata.as_deref().unwrap_or("no-metadata");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| stow_types::stow_error!("system clock before UNIX_EPOCH: {error}"))?
        .as_nanos();
    let snapshot_dir = capture_dir.join("output-snapshots").join(format!(
        "{}-{}-{}-{}",
        parsed.crate_name.replace('-', "_"),
        c_metadata,
        std::process::id(),
        stamp
    ));
    async_fs::create_dir_all(&snapshot_dir).await?;

    let mut snapshot_outputs = Vec::with_capacity(outputs.len());
    for mut output in outputs {
        let file_name = output
            .path
            .file_name()
            .ok_or_else(|| {
                stow_types::stow_error!(
                    "captured rustc output {} has no file name",
                    output.path.display()
                )
            })?
            .to_owned();
        let snapshot_path = snapshot_dir.join(file_name);
        let source_path = output.path.clone();
        let snapshot_for_copy = snapshot_path.clone();
        let expected_sha256 = output.sha256.clone();
        smol::unblock(move || {
            // The copy reads the handle that was just verified against the
            // rustc-exit digest, never the path a build could have re-pointed.
            let mut source =
                stow_types::native_capture::open_verified_nofollow(&source_path, &expected_sha256)?;
            crate::handle_copy::copy_from_handle(&mut source, &snapshot_for_copy).wrap_err_with(
                || {
                    format!(
                        "snapshot rustc output {} into {}",
                        source_path.display(),
                        snapshot_for_copy.display()
                    )
                },
            )
        })
        .await?;
        // The recorded digest describes the output at rustc exit; the snapshot
        // has to carry exactly those bytes, so a rewrite that landed between
        // hashing and copying fails here instead of reaching the scan.
        let snapshot_bytes = async_fs::read(&snapshot_path).await.wrap_err_with(|| {
            format!("read snapshot of rustc output {}", snapshot_path.display())
        })?;
        if hex::encode(Sha256::digest(&snapshot_bytes)) != output.sha256 {
            return Err(stow_types::stow_error!(
                "snapshot {} does not match the rustc-exit digest {} of {}",
                snapshot_path.display(),
                output.sha256,
                output.path.display()
            ));
        }
        if let Some((package, directory)) = required
            && crate::dep_scan::bundled_name(&parsed.extra_filename, &output).is_some()
            && directory.embedded_in(&snapshot_bytes)
            && crate::embedded::directory_digest(package, &snapshot_bytes).is_some()
        {
            required = None;
        }
        output.snapshot_path = Some(snapshot_path);
        snapshot_outputs.push(output);
    }
    if required.is_some() {
        return Err(unshareable_directory());
    }
    Ok(snapshot_outputs)
}

fn validate_duplicate_output_kinds(
    outputs: &[CapturedRustcOutput],
) -> stow_types::error::Result<()> {
    let mut digests_by_kind = std::collections::BTreeMap::new();
    for output in outputs {
        if let Some(existing_digest) = digests_by_kind.get(&output.kind) {
            if existing_digest != &output.sha256 {
                return Err(stow_types::stow_error!(
                    "captured rustc outputs for {:?} disagree: {} != {}",
                    output.kind,
                    existing_digest,
                    output.sha256
                ));
            }
            continue;
        }
        digests_by_kind.insert(output.kind, output.sha256.clone());
    }
    Ok(())
}

/// What makes one rustc invocation a distinct unit for collision purposes.
///
/// Keyed on the spec tuple — crate name, version, `-C metadata`, the kinds of
/// output produced and the emit set — plus `target`, `out_dir` and
/// `target_dir`, which are what tell apart a legitimately repeated unit: the
/// same crate compiled once per cargo phase (the phases build into separate
/// target dirs). Every record has a `-C metadata`; invocations without one
/// (rustc probes) never reach the collector.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CaptureIdentity {
    crate_name: String,
    crate_version: Option<String>,
    c_metadata: String,
    output_kinds: Vec<CapturedRustcOutputKind>,
    emit: Vec<String>,
    target: Option<String>,
    out_dir: PathBuf,
    target_dir: PathBuf,
}

impl CaptureIdentity {
    fn of(record: &CapturedRustcArtifact) -> Self {
        let mut output_kinds = record
            .outputs
            .iter()
            .map(|output| output.kind)
            .collect::<Vec<_>>();
        output_kinds.sort();
        output_kinds.dedup();
        let mut emit = record.emit.clone();
        emit.sort();
        emit.dedup();
        Self {
            crate_name: record.crate_name.clone(),
            crate_version: record.crate_version.clone(),
            c_metadata: record.c_metadata.clone(),
            output_kinds,
            emit,
            target: record.target.clone(),
            out_dir: record.out_dir.clone(),
            target_dir: record.target_dir.clone(),
        }
    }
}

/// Host-side collector behind the `stow-capture` IPC command.
///
/// The sandboxed wrapper sends one record per rustc invocation it wraps; a
/// second record for an identity means a sandboxed process other than the
/// wrapper spoke on the channel, which is fatal to the whole build stage —
/// never silently ignored.
pub struct CaptureCollector {
    receiver: smol::channel::Receiver<Message>,
    conflicts: Vec<crate::dependency::Capture>,
    records: std::collections::BTreeMap<CaptureIdentity, CapturedRustcArtifact>,
}

impl CaptureCollector {
    /// The command registered on the sandbox's IPC router, plus the collector
    /// the records land in.
    pub fn channel() -> (Self, StowCaptureCommand) {
        let (sender, receiver) = smol::channel::unbounded();
        (
            Self {
                receiver,
                conflicts: Vec::new(),
                records: std::collections::BTreeMap::new(),
            },
            StowCaptureCommand { sender },
        )
    }

    /// Absorb every record the phase has delivered so far, failing on a
    /// duplicate identity. Runs after the phase's cargo exits; the error names
    /// the phase and carries both records.
    ///
    /// `invocation` is the cargo spelling this drain's run executed —
    /// native or `--target`. The collector stamps it on every record the
    /// run produced: the payload the sandbox sends is untrusted, so the
    /// spelling the record claims can only come from the invocation the
    /// builder itself ran.
    pub fn drain(
        &mut self,
        phase: &str,
        invocation: stow_types::public_cache::UnitInvocation,
    ) -> stow_types::error::Result<()> {
        while let Ok(record) = self.receiver.try_recv() {
            let mut record = match record {
                Message::Artifact(record) => *record,
                Message::Conflict(capture) => {
                    self.conflicts.push(*capture);
                    continue;
                }
            };
            record.invocation = Some(invocation);
            let identity = CaptureIdentity::of(&record);
            if let Some(existing) = self.records.insert(identity, record.clone()) {
                return Err(stow_types::stow_error!(
                    "cargo {phase} yielded two capture records for one rustc unit {} {} (c_metadata {}):\n{}\n{}",
                    record.crate_name,
                    record.crate_version.as_deref().unwrap_or("<unknown>"),
                    record.c_metadata,
                    serde_json::to_string(&existing)?,
                    serde_json::to_string(&record)?
                ));
            }
        }
        Ok(())
    }

    pub fn take_conflicts(&mut self) -> Vec<crate::dependency::Capture> {
        std::mem::take(&mut self.conflicts)
    }

    /// All collected records, in the deterministic order the file-based
    /// capture used to produce.
    ///
    /// Drains the channel once more first: a record still in flight at this
    /// point arrived after the last phase's drain — an IPC delivery outside
    /// the window the collector accounts for — so it is fatal, never dropped.
    pub fn into_records(self) -> stow_types::error::Result<Vec<CapturedRustcArtifact>> {
        if !self.conflicts.is_empty() || self.receiver.try_recv().is_ok() {
            return Err(stow_types::stow_error!(
                "capture collector received an unhandled record after the final phase drained"
            ));
        }
        let mut records = self.records.into_values().collect::<Vec<_>>();
        records.sort_by(|left, right| {
            left.crate_name
                .cmp(&right.crate_name)
                .then(left.c_metadata.cmp(&right.c_metadata))
                .then(left.extra_filename.cmp(&right.extra_filename))
        });
        Ok(records)
    }
}

/// The `stow-capture` host command: park each record until the collector
/// drains. A closed channel fails the call — a duplicate is not reported
/// to the caller, it aborts the phase at drain. Cloned once per phase;
/// every clone feeds the same collector channel.
#[derive(Clone)]
pub struct StowCaptureCommand {
    sender: smol::channel::Sender<Message>,
}

impl heel::IpcCommand for StowCaptureCommand {
    fn name(&self) -> std::borrow::Cow<'static, str> {
        STOW_CAPTURE_COMMAND.into()
    }

    type Args = Message;
    type Response = ();

    fn handle(
        &self,
        record: Message,
        // A record names its own paths; the caller's working directory
        // plays no part in it.
        _context: heel::IpcContext,
    ) -> impl std::future::Future<Output = Result<(), heel::IpcError>> + Send {
        std::future::ready(
            self.sender
                .try_send(record)
                .map_err(|_| heel::IpcError::remote("capture collector is closed".to_owned())),
        )
    }
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::{
        CapturedRustcOutputKind, build_capture_record, collect_outputs, load_output_identity,
        record_capture_output_identities,
    };
    use stow_types::rustc::ParsedRustcArgs;

    /// stow#579: the record carries the invocation's own feature set —
    /// the `--cfg feature="…"` args rustc compiled, build-script
    /// `cargo:rustc-cfg=feature` output included — which is the compile
    /// key's feature input. The published row's label is the unit-graph
    /// feature set instead (stow#611).
    #[test]
    fn the_record_stamps_the_invocations_feature_set() {
        // The record carries the invocation's own feature set — the state
        // `ParsedRustcArgs` holds after `--cfg feature="…"` argv — and a
        // non-feature cfg like `unix` never enters it.
        let mut parsed = parsed_lib(
            "itoa",
            PathBuf::from("/tmp/target-check/debug/deps"),
            "-abc123",
        );
        parsed.features = BTreeSet::from(["a".to_owned(), "b".to_owned()]);
        parsed.cfgs = BTreeSet::from(["unix".to_owned()]);

        let record = super::observed_capture_record(&parsed, "abc123", 0).expect("record");
        assert_eq!(
            record.features,
            BTreeSet::from(["a".to_owned(), "b".to_owned()]),
            "`unix` is a cfg, not a feature"
        );
    }

    #[test]
    fn explicit_host_library_keeps_ownership_with_a_staged_target_twin() {
        let mut parsed = parsed_lib("renamed", PathBuf::from("out"), "-1234");
        parsed.target = None;
        let owner = Some(std::ffi::OsStr::new(r#"["libc","0.2.192"]"#));
        let owns = |parsed: &ParsedRustcArgs| {
            super::owns_host_library(parsed, "libc", "0.2.192", owner).unwrap()
        };
        assert!(owns(&parsed));
        parsed.emit.remove("link");
        assert!(!owns(&parsed));
        parsed.emit.insert("link".to_owned());
        assert!(!super::owns_host_library(&parsed, "libc", "0.2.191", owner).unwrap());
        assert!(!super::owns_host_library(&parsed, "other", "0.2.192", owner).unwrap());
        assert!(!super::owns_host_library(&parsed, "libc", "0.2.192", None).unwrap());
        assert!(
            super::owns_host_library(
                &parsed,
                "libc",
                "0.2.192",
                Some(std::ffi::OsStr::new("invalid"))
            )
            .is_err()
        );
        parsed.target = Some("aarch64-apple-darwin".to_owned());
        assert!(!owns(&parsed));
        parsed.target = None;
        parsed.crate_types = vec!["bin".to_owned()];
        parsed.crate_name = "build_script_build".to_owned();
        assert!(parsed.is_build_script());
        assert!(!owns(&parsed));
    }

    fn parsed_lib(crate_name: &str, out_dir: PathBuf, extra_filename: &str) -> ParsedRustcArgs {
        ParsedRustcArgs {
            crate_name: crate_name.to_owned(),
            crate_types: vec!["lib".to_owned()],
            edition: None,
            features: BTreeSet::new(),
            cfgs: BTreeSet::default(),
            cfg_args: Vec::new(),
            check_cfgs: Vec::new(),
            emit: BTreeSet::from([
                "dep-info".to_owned(),
                "link".to_owned(),
                "metadata".to_owned(),
            ]),
            json: BTreeSet::new(),
            error_format: None,
            color: None,
            diagnostic_width: None,
            verbose: false,
            unused_externs_lint_flags: Vec::new(),
            cap_lints: Vec::new(),
            lint_flags: Vec::new(),
            input_path: None,
            target: Some("aarch64-apple-darwin".to_owned()),
            c_metadata: Some(extra_filename.trim_start_matches('-').to_owned()),
            c_metadata_values: vec![extra_filename.trim_start_matches('-').to_owned()],
            out_dir: Some(out_dir),
            extra_filename: extra_filename.to_owned(),
            opt_level: Some("0".to_owned()),
            debuginfo: Some("1".to_owned()),
            panic_strategy: None,
            debug_assertions: Some(true),
            overflow_checks: Some(true),
            strip: None,
            native_search_paths: Vec::new(),
            native_link_search_dirs: Vec::new(),
            library_search_paths: Vec::new(),
            link_libs: Vec::new(),
            bundled_static_libs: Vec::new(),
            build_script_out_dir: None,
            cargo_bin_name: false,
            extern_crates: Vec::new(),
            extern_proc_macro: false,
            bare_externs: Vec::new(),
            uncacheable_flags: Vec::new(),
            unrecognized_flags: Vec::new(),
            embed_metadata: None,
            embed_bitcode: false,
            deployment: stow_types::node_profile::DeploymentTargets::EMPTY,
            extra_codegen: Vec::new(),
            link_options: Vec::new(),
            virtual_path_remaps: Vec::new(),
        }
    }

    /// stow#1063: a build script that planted a symlink at an artifact's
    /// name must not have the link's target hashed as rustc's output.
    #[cfg(unix)]
    #[test]
    fn collect_outputs_refuses_a_symlink_planted_at_an_output_name() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");
        let stable = parsed_lib("chrono", out_dir, "-47d1962f861b84d6");
        let secret = tempdir.path().join("secret");
        std::fs::write(&secret, b"host secret").expect("write secret");
        let rlib = stable.output_rlib_path().expect("rlib");
        std::os::unix::fs::symlink(&secret, &rlib).expect("plant symlink");

        let error = collect_outputs(&stable, None, "aarch64-apple-darwin")
            .expect_err("a symlinked output must be refused");
        assert!(
            error.to_string().contains("without following symlinks"),
            "{error}"
        );
    }

    /// stow#1063: a path swapped for a link between hashing and the
    /// snapshot copy must not be followed by the copy.
    #[cfg(unix)]
    #[test]
    fn snapshot_refuses_an_output_swapped_for_a_symlink_after_hashing() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");
        let stable = parsed_lib("chrono", out_dir, "-47d1962f861b84d6");
        let rlib = stable.output_rlib_path().expect("rlib");
        std::fs::write(&rlib, b"rustc bytes").expect("write rlib");
        let outputs =
            collect_outputs(&stable, None, "aarch64-apple-darwin").expect("collect outputs");

        // The link's target carries the very bytes that were hashed, so only
        // refusing to follow it tells the copy apart from a clean one.
        let target = tempdir.path().join("target-bytes");
        std::fs::write(&target, b"rustc bytes").expect("write target");
        std::fs::remove_file(&rlib).expect("remove rlib");
        std::os::unix::fs::symlink(&target, &rlib).expect("swap in symlink");

        let capture_dir = tempdir.path().join("capture");
        let error = smol::block_on(super::snapshot_outputs(
            &capture_dir,
            &stable,
            outputs,
            None,
        ))
        .expect_err("a swapped-in symlink must be refused");
        assert!(
            error.to_string().contains("without following symlinks"),
            "{error}"
        );
    }

    #[test]
    fn mixed_library_capture_requires_every_linked_file_and_alias() {
        let dir = tempdir().unwrap();
        let host = "x86_64-unknown-linux-gnu";
        let mut stable = parsed_lib("ffi", dir.path().to_owned(), "-47d1962f861b84d6");
        stable
            .crate_types
            .extend(["cdylib".into(), "staticlib".into()]);
        stable.target = Some(host.into());
        let mut original = stable.clone();
        original.extra_filename = "-9168d4b8524764cc".into();
        for unit in [&stable, &original] {
            for path in [
                unit.output_rlib_path(),
                unit.output_rmeta_path(),
                unit.output_cdylib_path(host).unwrap(),
                unit.output_staticlib_path(host).unwrap(),
            ] {
                std::fs::write(path.unwrap(), b"captured").unwrap();
            }
        }
        let outputs = collect_outputs(&stable, Some(&original), host).unwrap();
        assert_eq!(outputs.len(), 8);
        stable.emit.clear();
        let linked = collect_outputs(&stable, Some(&original), host).unwrap();
        assert_eq!(linked.len(), 6);
        assert!(
            linked
                .iter()
                .all(|o| o.kind != CapturedRustcOutputKind::Rmeta)
        );
        stable.emit.insert("metadata".into());
        stable.emit.insert("link".into());
        std::fs::remove_file(original.output_staticlib_path(host).unwrap().unwrap()).unwrap();
        assert!(collect_outputs(&stable, Some(&original), host).is_err());
        stable.emit.remove("link");
        let outputs = collect_outputs(&stable, None, host).unwrap();
        assert!(
            outputs
                .iter()
                .all(|o| o.kind == CapturedRustcOutputKind::Rmeta)
        );
    }

    #[test]
    fn collect_outputs_includes_original_aliases_when_present() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");

        let stable = parsed_lib("chrono", out_dir.clone(), "-47d1962f861b84d6");
        let original = parsed_lib("chrono", out_dir, "-9168d4b8524764cc");

        let stable_rlib = stable.output_rlib_path().expect("stable rlib");
        let stable_rmeta = stable.output_rmeta_path().expect("stable rmeta");
        let original_rlib = original.output_rlib_path().expect("original rlib");
        let original_rmeta = original.output_rmeta_path().expect("original rmeta");

        std::fs::write(&stable_rlib, b"chrono-rlib").expect("write stable rlib");
        std::fs::write(&stable_rmeta, b"chrono-rmeta").expect("write stable rmeta");
        std::fs::copy(&stable_rlib, &original_rlib).expect("copy original rlib");
        std::fs::copy(&stable_rmeta, &original_rmeta).expect("copy original rmeta");

        let outputs = collect_outputs(&stable, Some(&original), "aarch64-apple-darwin")
            .expect("collect outputs");
        assert_eq!(outputs.len(), 4);
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::Rlib)
                .count(),
            2
        );
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::Rmeta)
                .count(),
            2
        );

        std::fs::write(
            stable.output_dep_info_path().expect("stable dep-info"),
            b"libchrono.rlib: src/lib.rs\n",
        )
        .expect("write stable dep-info");

        smol::block_on(async {
            let capture_dir = tempdir.path().join("capture");
            let record = build_capture_record(
                &stable,
                Some(&original),
                "test-compile-key".to_owned(),
                "aarch64-apple-darwin",
                &capture_dir,
                0,
            )
            .await
            .expect("capture record");
            assert_eq!(record.outputs.len(), 4);
            assert!(
                record
                    .outputs
                    .iter()
                    .all(|output| output.sha256.len() == 64),
                "every recorded output carries its rustc-exit sha256"
            );
        });
    }

    #[test]
    fn collect_outputs_rejects_mismatched_duplicate_output_kind_bytes() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");

        let stable = parsed_lib("chrono", out_dir.clone(), "-47d1962f861b84d6");
        let original = parsed_lib("chrono", out_dir, "-9168d4b8524764cc");

        std::fs::write(
            stable.output_rlib_path().expect("stable rlib"),
            b"stable-rlib",
        )
        .expect("write stable rlib");
        std::fs::write(
            stable.output_rmeta_path().expect("stable rmeta"),
            b"stable-rmeta",
        )
        .expect("write stable rmeta");
        std::fs::write(
            original.output_rlib_path().expect("original rlib"),
            b"original-rlib",
        )
        .expect("write original rlib");
        std::fs::write(
            original.output_rmeta_path().expect("original rmeta"),
            b"original-rmeta",
        )
        .expect("write original rmeta");

        let error = collect_outputs(&stable, Some(&original), "aarch64-apple-darwin")
            .expect_err("mismatch should fail");
        assert!(
            error
                .to_string()
                .contains("captured rustc outputs for Rlib disagree")
        );
    }

    #[test]
    fn record_capture_output_identities_writes_stable_outputs_without_aliases() {
        smol::block_on(async {
            let tempdir = tempdir().expect("tempdir");
            let out_dir = tempdir.path().join("deps");
            let capture_dir = tempdir.path().join("capture");
            std::fs::create_dir_all(&out_dir).expect("create out dir");

            let parsed = parsed_lib("tokei", out_dir.clone(), "-fedf2529b3e2aa76");
            let rlib_path = parsed.output_rlib_path().expect("rlib");
            let rmeta_path = parsed.output_rmeta_path().expect("rmeta");
            std::fs::write(&rlib_path, b"tokei-rlib").expect("write rlib");
            std::fs::write(&rmeta_path, b"tokei-rmeta").expect("write rmeta");

            record_capture_output_identities(
                &parsed,
                None,
                "fedf2529b3e2aa76deadbeef",
                "fedf2529b3e2aa76",
                "aarch64-apple-darwin",
                &capture_dir,
            )
            .await
            .expect("record capture identities");

            let rlib_compile_key = load_output_identity(&capture_dir, &rlib_path)
                .await
                .expect("load rlib compile key")
                .expect("rlib compile key")
                .compile_key;
            let rmeta_compile_key = load_output_identity(&capture_dir, &rmeta_path)
                .await
                .expect("load rmeta compile key")
                .expect("rmeta compile key")
                .compile_key;
            assert_eq!(rlib_compile_key, "fedf2529b3e2aa76deadbeef");
            assert_eq!(rmeta_compile_key, "fedf2529b3e2aa76deadbeef");
        });
    }

    #[test]
    fn collect_outputs_allows_missing_original_rlib_alias_for_metadata_only_units() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");

        let mut stable = parsed_lib("memchr", out_dir.clone(), "-5f9bd34fd597ff84");
        stable.emit = BTreeSet::from(["dep-info".to_owned(), "metadata".to_owned()]);
        let mut original = parsed_lib("memchr", out_dir, "-74ba23c4585fed0d");
        original.emit = stable.emit.clone();

        std::fs::write(
            stable.output_rmeta_path().expect("stable rmeta"),
            b"memchr-rmeta",
        )
        .expect("write stable rmeta");
        std::fs::write(
            original.output_rmeta_path().expect("original rmeta"),
            b"memchr-rmeta",
        )
        .expect("write original rmeta");

        let outputs = collect_outputs(&stable, Some(&original), "aarch64-apple-darwin")
            .expect("collect outputs");
        assert_eq!(outputs.len(), 2);
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::Rmeta)
                .count(),
            2
        );
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::Rlib)
                .count(),
            0
        );
    }

    fn parsed_proc_macro(
        crate_name: &str,
        out_dir: PathBuf,
        extra_filename: &str,
    ) -> ParsedRustcArgs {
        ParsedRustcArgs {
            crate_name: crate_name.to_owned(),
            crate_types: vec!["proc-macro".to_owned()],
            edition: None,
            features: BTreeSet::new(),
            cfgs: BTreeSet::default(),
            cfg_args: Vec::new(),
            check_cfgs: Vec::new(),
            emit: BTreeSet::from(["dep-info".to_owned(), "metadata".to_owned()]),
            json: BTreeSet::new(),
            error_format: None,
            color: None,
            diagnostic_width: None,
            verbose: false,
            unused_externs_lint_flags: Vec::new(),
            cap_lints: Vec::new(),
            lint_flags: Vec::new(),
            input_path: None,
            target: Some("aarch64-apple-darwin".to_owned()),
            c_metadata: Some(extra_filename.trim_start_matches('-').to_owned()),
            c_metadata_values: vec![extra_filename.trim_start_matches('-').to_owned()],
            out_dir: Some(out_dir),
            extra_filename: extra_filename.to_owned(),
            opt_level: Some("0".to_owned()),
            debuginfo: Some("1".to_owned()),
            panic_strategy: None,
            debug_assertions: Some(true),
            overflow_checks: Some(true),
            strip: None,
            native_search_paths: Vec::new(),
            native_link_search_dirs: Vec::new(),
            library_search_paths: Vec::new(),
            link_libs: Vec::new(),
            bundled_static_libs: Vec::new(),
            build_script_out_dir: None,
            cargo_bin_name: false,
            extern_crates: Vec::new(),
            extern_proc_macro: false,
            bare_externs: Vec::new(),
            uncacheable_flags: Vec::new(),
            unrecognized_flags: Vec::new(),
            embed_metadata: None,
            embed_bitcode: false,
            deployment: stow_types::node_profile::DeploymentTargets::EMPTY,
            extra_codegen: Vec::new(),
            link_options: Vec::new(),
            virtual_path_remaps: Vec::new(),
        }
    }

    #[test]
    fn only_script_compilation_uses_the_shared_script_profile() {
        let target = "aarch64-apple-darwin";
        let mut script = parsed_lib("build_script_build", "out".into(), "-1234");
        script.crate_types = vec!["bin".into()];
        script.target = None;
        script.emit.remove("metadata");
        script.debuginfo = Some("2".into());
        script.strip = Some("symbols".into());
        for unit in [
            script,
            parsed_lib("library", "out".into(), "-1234"),
            parsed_proc_macro("derive", "out".into(), "-1234"),
        ] {
            let mut args = Vec::new();
            super::prepare_output_args(&mut args, &unit, target).unwrap();
            args.retain(|arg| arg.as_encoded_bytes().starts_with(b"-C"));
            if unit.is_build_script() {
                assert_eq!(
                    args,
                    [
                        "-Cdebuginfo=1",
                        "-Cstrip=none",
                        "-Csplit-debuginfo=unpacked"
                    ]
                );
            } else {
                assert_eq!(args, [] as [std::ffi::OsString; 0]);
            }
        }
    }

    #[test]
    fn reproducible_link_is_scoped_to_msvc_host_programs() {
        let mut unit = parsed_proc_macro("derive", PathBuf::from("deps"), "-1234");
        unit.target = None;
        let requests_repro = |parsed: &ParsedRustcArgs, target| {
            let mut args = Vec::new();
            super::prepare_output_args(&mut args, parsed, target).unwrap();
            args.iter().any(|arg| arg == "-Clink-arg=/Brepro")
        };
        assert!(requests_repro(&unit, "x86_64-pc-windows-msvc"));
        assert!(!requests_repro(&unit, "x86_64-unknown-linux-gnu"));
        unit.crate_types = vec!["rlib".into()];
        assert!(!requests_repro(&unit, "x86_64-pc-windows-msvc"));
        unit.crate_types = vec!["bin".into()];
        unit.crate_name = "build_script_build".into();
        assert!(requests_repro(&unit, "aarch64-pc-windows-msvc"));
    }

    #[cfg(any(
        target_os = "macos",
        all(windows, target_env = "msvc"),
        feature = "mock-compile"
    ))]
    fn macro_pair(
        unit: &ParsedRustcArgs,
        host: &str,
    ) -> (stow_types::rustc::macro_files::MacroFiles, Vec<u8>, Vec<u8>) {
        use stow_types::bundle::{ArtifactBundleFile, STOW_PROC_MACRO_MEDIA_TYPE};
        use stow_types::rustc::macro_files::MacroFiles;
        let initial = collect_outputs(unit, None, host).unwrap();
        let outputs = smol::block_on(super::macro_debug::collect(unit, host, initial)).unwrap();
        let files: Vec<_> = outputs
            .iter()
            .map(|o| ArtifactBundleFile {
                file_name: o.path.file_name().unwrap().to_str().unwrap().into(),
                sha256: o.sha256.clone(),
                media_type: match o.kind {
                    CapturedRustcOutputKind::DynamicLibrary => STOW_PROC_MACRO_MEDIA_TYPE,
                    CapturedRustcOutputKind::ProcMacroDebug(debug) => debug.media_type(),
                    other => panic!("unexpected {other:?}"),
                }
                .into(),
            })
            .collect();
        let pair = MacroFiles::required(unit.proc_macro_debug(host), &files)
            .unwrap()
            .unwrap();
        let dir = unit.out_dir.as_ref().unwrap();
        let image = std::fs::read(dir.join(&pair.image.file_name)).unwrap();
        let debug = std::fs::read(dir.join(&pair.debug.file_name)).unwrap();
        let restored = pair.verify(host, &image, &debug).unwrap();
        assert!(!restored.is_empty());
        for (name, data) in restored {
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), data);
        }
        assert!(
            pair.verify(host, &image, &debug[..debug.len() / 2])
                .is_err()
        );
        (pair, image, debug)
    }

    #[cfg(feature = "mock-compile")]
    mod mock_compile {
        use super::{BTreeSet, macro_pair, parsed_proc_macro, tempdir};

        fn round_trip(host: &str) {
            let root = tempdir().unwrap();
            let link = |phase: &str| {
                let mut unit =
                    parsed_proc_macro("derive", root.path().join(phase), "-0123456789abcdef");
                unit.target = None;
                unit.emit = BTreeSet::from(["link".into()]);
                unit.extra_codegen.push(format!(
                    "-C split-debuginfo={}",
                    stow_types::rustc::cargo_default_split_debuginfo(host)
                ));
                crate::mock_compile::emit("rustc".as_ref(), &unit, host).unwrap();
                let (pair, image, _) = macro_pair(&unit, host);
                if host.ends_with("-apple-darwin") {
                    use crate::object_arch::{gnu_archive, macho_object_with_platform};
                    let names = stow_types::rustc::macro_files::apple_objects(
                        &pair.image.file_name,
                        &image,
                    )
                    .unwrap();
                    let name = names.first().unwrap();
                    for tag in [
                        object::macho::PLATFORM_IOS,
                        object::macho::PLATFORM_IOSSIMULATOR,
                    ] {
                        let foreign =
                            macho_object_with_platform(object::Architecture::Aarch64, tag);
                        let archive = gnu_archive(&[(name, &foreign)]);
                        let err = pair.verify(host, &image, &archive).unwrap_err();
                        assert!(err.to_string().contains("iOS"), "{err}");
                    }
                }
                (pair.image, pair.debug)
            };
            assert_eq!(link("native"), link("target"));
        }

        #[test]
        fn mock_macro_debug_objects_round_trip() {
            round_trip("aarch64-apple-darwin");
        }

        #[cfg(any(target_os = "linux", windows))]
        #[test]
        fn mock_macro_debug_database_round_trips() {
            round_trip("x86_64-pc-windows-msvc");
        }
    }

    #[cfg(all(windows, target_env = "msvc"))]
    pub(crate) fn link_msvc_macro(
        out: &std::path::Path,
        source: &std::path::Path,
        host: &str,
        debug: u8,
    ) -> (stow_types::rustc::macro_files::MacroFiles, Vec<u8>, Vec<u8>) {
        std::fs::create_dir(out).unwrap();
        let cargo_dir = out.join("debug/build/derive/0123456789abcdef/out");
        std::fs::create_dir_all(&cargo_dir).unwrap();
        let mut unit = parsed_proc_macro("derive", cargo_dir.clone(), "-0123456789abcdef");
        unit.target = None;
        unit.debuginfo = Some(debug.to_string());
        unit.emit.insert("link".to_owned());
        let mut args = vec!["--out-dir".into(), cargo_dir.into_os_string()];
        smol::block_on(super::prepare_program_link(
            &mut args,
            &mut unit,
            host,
            out,
            "0123456789abcdef",
        ))
        .unwrap();
        super::prepare_output_args(&mut args, &unit, host).unwrap();
        let status = std::process::Command::new("rustc")
            .args([
                "--crate-type=proc-macro",
                "-Cmetadata=0123456789abcdef",
                "-Cextra-filename=-0123456789abcdef",
            ])
            .arg(format!("-Cdebuginfo={debug}"))
            .args(args)
            .arg(source)
            .status()
            .unwrap();
        assert!(status.success());
        let result = macro_pair(&unit, host);
        for file in [&result.1, &result.2] {
            assert!(crate::embedded::directory_digest("derive", file).is_none());
        }
        result
    }

    #[test]
    fn collect_outputs_allows_proc_macro_metadata_without_dynamic_library_alias() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");

        let stable = parsed_proc_macro("pest_derive", out_dir.clone(), "-098f75b919e2b10c");
        let original = parsed_proc_macro("pest_derive", out_dir, "-2f0c1ba89e51fd44");

        std::fs::write(
            stable.output_rmeta_path().expect("stable rmeta"),
            b"pest-derive-rmeta",
        )
        .expect("write stable rmeta");
        std::fs::write(
            original.output_rmeta_path().expect("original rmeta"),
            b"pest-derive-rmeta",
        )
        .expect("write original rmeta");

        let outputs = collect_outputs(&stable, Some(&original), "aarch64-apple-darwin")
            .expect("collect outputs");
        assert_eq!(outputs.len(), 2);
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::Rmeta)
                .count(),
            2
        );
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::DynamicLibrary)
                .count(),
            0
        );
    }

    #[test]
    fn collect_outputs_allows_linked_static_libs_without_dynamic_library_alias() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");

        let mut stable = parsed_lib("unicode_ident", out_dir.clone(), "-0e63365407e7f07c");
        stable.emit = BTreeSet::from([
            "dep-info".to_owned(),
            "metadata".to_owned(),
            "link".to_owned(),
        ]);
        let mut original = parsed_lib("unicode_ident", out_dir, "-3aeafff9a4e30afb");
        original.emit = stable.emit.clone();

        std::fs::write(
            stable.output_rlib_path().expect("stable rlib"),
            b"unicode-ident-rlib",
        )
        .expect("write stable rlib");
        std::fs::write(
            stable.output_rmeta_path().expect("stable rmeta"),
            b"unicode-ident-rmeta",
        )
        .expect("write stable rmeta");
        std::fs::write(
            original.output_rlib_path().expect("original rlib"),
            b"unicode-ident-rlib",
        )
        .expect("write original rlib");
        std::fs::write(
            original.output_rmeta_path().expect("original rmeta"),
            b"unicode-ident-rmeta",
        )
        .expect("write original rmeta");

        let outputs = collect_outputs(&stable, Some(&original), "aarch64-apple-darwin")
            .expect("collect outputs");
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::Rlib)
                .count(),
            2
        );
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::Rmeta)
                .count(),
            2
        );
        assert_eq!(
            outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::DynamicLibrary)
                .count(),
            0
        );
    }

    #[cfg(target_os = "macos")]
    fn compile_darwin_fixture(input: &std::path::Path, kind: &str, flags: &[std::ffi::OsString]) {
        let mut command = std::process::Command::new("rustc");
        command.arg(input).args(["--crate-type", kind]);
        if kind != "bin" {
            command.args(["-Cdebuginfo=1", "-Csplit-debuginfo=unpacked"]);
        }
        let result = command.args(flags).output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[cfg(target_os = "macos")]
    fn check_script_aliases(
        build: &ParsedRustcArgs,
        original: &ParsedRustcArgs,
        target: &str,
        key: &str,
        dir: &std::path::Path,
    ) {
        for (source, alias) in [
            (
                build.output_build_script_path(target).unwrap().unwrap(),
                original.output_build_script_path(target).unwrap().unwrap(),
            ),
            (
                build.output_dep_info_path().unwrap(),
                original.output_dep_info_path().unwrap(),
            ),
        ] {
            smol::block_on(super::materialize_optional_alias(
                Some(source.clone()),
                Some(alias.clone()),
                key,
                "1234",
                dir,
            ))
            .unwrap();
            assert_eq!(
                std::fs::read(source).unwrap(),
                std::fs::read(alias).unwrap()
            );
        }
    }

    #[cfg(target_os = "macos")]
    fn link_darwin_macro(
        dir: &std::path::Path,
        source: &std::path::Path,
        target: &str,
        mut flags: Vec<std::ffi::OsString>,
        cargo_dir: PathBuf,
    ) -> [PathBuf; 2] {
        flags.push("--out-dir".into());
        flags.push(cargo_dir.as_os_str().to_owned());
        let mut unit = parsed_proc_macro("plugin", cargo_dir, "-0123456789abcdef");
        unit.emit = BTreeSet::from(["link".into()]);
        unit.extra_codegen = vec![
            "-C split-debuginfo=unpacked".into(),
            "-C codegen-units=16".into(),
        ];
        unit.target = None;
        flags[0] = "-Cextra-filename=-0123456789abcdef".into();
        flags.extend([
            "-Cmetadata=0123456789abcdef".into(),
            "-Ccodegen-units=16".into(),
        ]);

        let macro_key = stow_types::registry::sha256_digest(b"macro");
        smol::block_on(super::prepare_program_link(
            &mut flags, &mut unit, target, dir, &macro_key,
        ))
        .unwrap();
        super::prepare_output_args(&mut flags, &unit, target).unwrap();
        compile_darwin_fixture(source, "proc-macro", &flags);
        let (pair, dylib, archive) = macro_pair(&unit, target);
        assert!(crate::embedded::directory_digest("plugin", &dylib).is_none());
        assert_eq!(unit.out_dir.as_deref(), Some(dir));
        let mut objects: Vec<_> = pair
            .verify(target, &dylib, &archive)
            .unwrap()
            .into_iter()
            .collect();
        assert!(objects.len() > 1);
        let pack = |members: &[(String, &[u8])]| {
            let members: Vec<_> = members
                .iter()
                .map(|(name, data)| (name.as_str(), *data))
                .collect();
            crate::object_arch::gnu_archive(&members)
        };
        assert!(pair.verify(target, &dylib, &pack(&objects[1..])).is_err());
        objects.push(objects[0].clone());
        assert!(pair.verify(target, &dylib, &pack(&objects)).is_err());
        objects.remove(0);
        objects[0].0.insert_str(0, "../");
        assert!(pair.verify(target, &dylib, &pack(&objects)).is_err());
        [
            dir.join(pair.image.file_name),
            dir.join(pair.debug.file_name),
        ]
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_link_does_not_record_the_phase_root() {
        let temp = tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let dep = root.join("dep.rs");
        let source = root.join("plugin.rs");
        std::fs::write(
            &dep,
            "#[inline(never)] pub fn count(x: usize) -> usize { x + 1 }",
        )
        .unwrap();
        std::fs::write(&source, "extern crate dep; extern crate proc_macro; #[proc_macro] pub fn id(x: proc_macro::TokenStream) -> proc_macro::TokenStream { assert!(dep::count(x.clone().into_iter().count()) > 0); x }").unwrap();
        let script = root.join("build_script_build.rs");
        std::fs::write(
            &script,
            "extern crate dep; fn main() { assert_eq!(dep::count(1), 2); }",
        )
        .unwrap();
        let link = |phase: &str, hash: &str, joined: bool| {
            let dir = root.join(phase);
            std::fs::create_dir(&dir).unwrap();
            let target = "aarch64-apple-darwin";
            let output = |path: &std::path::Path| {
                vec![
                    std::ffi::OsString::from("--out-dir"),
                    path.as_os_str().to_owned(),
                ]
            };
            let mut dep_args = output(&dir);
            dep_args.push(stow_types::rustc::compiler_output_remap(&dir));
            compile_darwin_fixture(&dep, "rlib", &dep_args);
            let flags = vec![
                "-Cextra-filename=-1234".into(),
                "--extern".into(),
                format!("dep={}", dir.join("libdep.rlib").display()).into(),
            ];
            let mut script_args = flags.clone();
            let macro_dir = if joined {
                dir.join("debug/build/plugin").join(hash).join("out")
            } else {
                dir.join("debug/deps")
            };
            std::fs::create_dir_all(&macro_dir).unwrap();
            let [dylib, debug] = link_darwin_macro(&dir, &source, target, flags, macro_dir);
            let cargo_dir = dir.join("debug/build/unit").join(hash).join("out");
            std::fs::create_dir_all(&cargo_dir).unwrap();
            let mut build = parsed_lib("build_script_build", cargo_dir.clone(), "-1234");
            build.crate_types = vec!["bin".into()];
            build.target = None;
            build.emit.remove("metadata");
            build.debuginfo = joined.then(|| "2".to_owned());
            let original = build.clone();
            if joined {
                script_args.extend([
                    "-C".into(),
                    "debuginfo=2".into(),
                    "-Csplit-debuginfo=unpacked".into(),
                ]);
                script_args.push(format!("--out-dir={}", cargo_dir.display()).into());
            } else {
                script_args.extend(output(&cargo_dir));
            }
            let key = stow_types::registry::sha256_digest(b"build script");
            smol::block_on(super::prepare_program_link(
                &mut script_args,
                &mut build,
                target,
                &dir,
                &key,
            ))
            .unwrap();
            script_args.push("--emit=dep-info,link".into());
            super::prepare_output_args(&mut script_args, &build, target).unwrap();
            compile_darwin_fixture(&script, "bin", &script_args);
            let image = |parsed: &ParsedRustcArgs| {
                parsed.output_linked_image_path(target).unwrap().unwrap()
            };
            check_script_aliases(&build, &original, target, &key, &dir);
            [dylib, image(&original), debug].map(|file| {
                let bytes = std::fs::read(file).unwrap();
                for prefix in [dir.as_os_str().as_encoded_bytes(), hash.as_bytes()] {
                    assert!(!bytes.windows(prefix.len()).any(|w| w == prefix));
                }
                stow_types::registry::sha256_digest(&bytes)
            })
        };
        assert_eq!(
            link("first, native", "abcd0123456789ab", false),
            link("second explicit", "23456789abcdef01", true)
        );
    }

    /// A proc-macro host unit spells no `--target`: under mock-compile the
    /// wrapper answers as the task's runner host, so the captured link
    /// output must be named for *that* host — `lib<x>.so` on an emulated
    /// Linux runner, `<x>.dll` on an emulated Windows one — not for the
    /// machine the wrapper runs on (stow#773).
    #[test]
    fn collect_outputs_captures_a_proc_macro_built_for_an_emulated_host() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");

        for host in [
            "x86_64-unknown-linux-gnu",
            "x86_64-pc-windows-msvc",
            "aarch64-apple-darwin",
        ] {
            let mut parsed = parsed_proc_macro("clap_derive", out_dir.clone(), "-6918c2ed04d0730a");
            parsed.target = None;
            parsed
                .emit
                .extend(["dep-info".to_owned(), "link".to_owned()]);

            let path = parsed
                .output_dynamic_library_path(host)
                .expect("dylib path")
                .expect("dynamic library output");
            std::fs::write(&path, b"clap-derive-dylib").expect("write dylib");

            let outputs = collect_outputs(&parsed, None, host).expect("collect outputs");
            let dynamic: Vec<_> = outputs
                .iter()
                .filter(|output| output.kind == CapturedRustcOutputKind::DynamicLibrary)
                .collect();
            assert_eq!(dynamic.len(), 1, "{host}");
            assert_eq!(dynamic[0].path, path, "{host}");
        }
    }

    fn sample_record(c_metadata: &str, target_dir: PathBuf) -> super::CapturedRustcArtifact {
        super::CapturedRustcArtifact {
            crate_name: "itoa".to_owned(),
            crate_version: Some("1.0.15".to_owned()),
            crate_types: vec!["lib".to_owned()],
            emit: vec![
                "dep-info".to_owned(),
                "link".to_owned(),
                "metadata".to_owned(),
            ],
            features: BTreeSet::new(),
            target: Some("aarch64-apple-darwin".to_owned()),
            compile_key: format!("{c_metadata}deadbeef"),
            c_metadata: c_metadata.to_owned(),
            extra_filename: format!("-{c_metadata}"),
            dependencies: Vec::new(),
            profile: stow_types::platform::Profile {
                opt_level: "0".to_owned(),
                debuginfo: 1,
                debug_assertions: true,
                overflow_checks: true,
                panic: stow_types::platform::PanicStrategy::Unwind,
                strip: stow_types::platform::StripLevel::None,
            },
            out_dir: target_dir.join("debug/deps"),
            target_dir,
            build_script_out_dir: None,
            outputs: Vec::new(),
            consumer: Some(stow_types::upload_plan::ConsumerInputs::stock()),
            restorable: true,
            consumed: false,
            invocation: None,
            compile_millis: 0,
            package: None,
            nonrelocatable_program: false,
            native: None,
            native_archives: std::collections::BTreeMap::new(),
            env_deps: Vec::new(),
            cargo_bin_name: None,
        }
    }

    /// The caller context heel hands a handler; the capture command ignores it.
    fn context() -> heel::IpcContext {
        heel::IpcContext::new(std::env::temp_dir())
    }

    #[test]
    fn collector_rejects_a_duplicate_identity() {
        let (mut collector, command) = super::CaptureCollector::channel();
        let record = sample_record("47d1962f861b84d6", PathBuf::from("/tmp/target-build"));

        smol::block_on(async {
            use heel::IpcCommand;
            command
                .handle(record.clone().into(), context())
                .await
                .expect("first record");
            // A forged second record under the same identity: accepted into
            // the channel like any caller, then fatal at drain.
            command
                .handle(record.into(), context())
                .await
                .expect("second record");
        });

        let error = collector
            .drain("build", stow_types::public_cache::UnitInvocation::Target)
            .expect_err("duplicate is fatal");
        assert!(
            error.to_string().contains("two capture records"),
            "error names the collision: {error}"
        );
    }

    #[test]
    fn collector_distinguishes_phases_by_target_dir() {
        let (mut collector, command) = super::CaptureCollector::channel();
        let check = sample_record("47d1962f861b84d6", PathBuf::from("/tmp/target-check"));
        let build = sample_record("47d1962f861b84d6", PathBuf::from("/tmp/target-build"));

        smol::block_on(async {
            use heel::IpcCommand;
            command
                .handle(check.into(), context())
                .await
                .expect("check record");
            command
                .handle(build.into(), context())
                .await
                .expect("build record");
        });

        collector
            .drain("build", stow_types::public_cache::UnitInvocation::Target)
            .expect("the same unit in a second phase is not a duplicate");
        assert_eq!(collector.into_records().expect("records").len(), 2);
    }

    #[test]
    fn a_record_arriving_after_the_final_drain_is_fatal() {
        let (collector, command) = super::CaptureCollector::channel();
        smol::block_on(async {
            use heel::IpcCommand;
            command
                .handle(
                    sample_record("0e63365407e7f07c", PathBuf::from("/tmp/target-check")).into(),
                    context(),
                )
                .await
                .expect("check record");
        });
        // No drain between the send and into_records: the record is still in
        // flight, which is exactly the lost-record case the invariant rejects.
        let error = collector
            .into_records()
            .expect_err("an undrained record must be fatal");
        assert!(
            error.to_string().contains("after the final phase drained"),
            "{error}"
        );
    }

    #[test]
    fn capture_record_round_trips_through_the_ipc_channel() {
        smol::block_on(async {
            let working = tempdir().expect("working dir");
            let (mut collector, command) = super::CaptureCollector::channel();
            let mut sandbox = heel::Sandbox::with_config(
                heel::SandboxConfigBuilder::default()
                    .process_isolation(heel::ProcessIsolation::Subreaper)
                    .broker_sync_wake_up(false)
                    .network(heel::DenyAll)
                    // heel takes the working directory resolved: the
                    // temp dir sits behind a link on macOS.
                    .working_dir(working.path().canonicalize().expect("resolve working dir"))
                    .direct_ipc(heel::IpcRouter::new().register(command))
                    .build(),
            )
            .await
            .expect("ipc sandbox");
            sandbox.keep_working_dir();
            let endpoint = sandbox.ipc_endpoint().expect("ipc endpoint").to_path_buf();

            let mut record = sample_record("0e63365407e7f07c", PathBuf::from("/tmp/target-build"));
            record
                .native_archives
                .insert("libinput.a".into(), working.path().join("libinput.a"));
            let sent = super::Message::from(record.clone());
            let conflict = crate::dependency::tests::capture();
            let refused = super::Message::Conflict(Box::new(conflict.clone()));
            smol::unblock(move || {
                let mut client = heel::IpcClient::connect(&endpoint).expect("connect");
                client
                    .call::<_, ()>(super::STOW_CAPTURE_COMMAND, &sent)
                    .expect("call");
                client
                    .call::<_, ()>(super::STOW_CAPTURE_COMMAND, &refused)
                    .expect("refused dependency");
            })
            .await;

            collector
                .drain("check", stow_types::public_cache::UnitInvocation::Native)
                .expect("drain");
            assert_eq!(collector.take_conflicts(), vec![conflict]);
            // The collector stamps each drained record with the
            // invocation spelling it drained under — the sandbox payload
            // never claims its own.
            let mut stamped = record;
            stamped.invocation = Some(stow_types::public_cache::UnitInvocation::Native);
            assert_eq!(collector.into_records().expect("records"), vec![stamped]);
        });
    }

    /// stow#1066: the mock answers as the task's runner, so a target-less
    /// host unit of an Apple task is keyed under `aarch64-apple-darwin`
    /// whatever machine the wrapper runs on; the cargo-default
    /// `-C split-debuginfo=unpacked` it carries is then no extra codegen
    /// and the unit publishes. Under a Linux host the same flag stays.
    #[test]
    fn a_target_less_apple_host_unit_with_the_cargo_default_split_debuginfo_publishes() {
        let argv = [
            "--crate-name",
            "unicode_ident",
            "--crate-type",
            "lib",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=fd828ed38da2eccd",
            "-C",
            "extra-filename=-d1c4311f6644f7fa",
            "-C",
            "split-debuginfo=unpacked",
        ]
        .map(std::ffi::OsString::from);
        let parsed = ParsedRustcArgs::parse(&argv).expect("parse");
        assert_eq!(parsed.target, None);

        let under = |target| {
            super::consumer_inputs(&parsed, target)
                .unwrap()
                .matches_node(
                    &stow_types::node_profile::NodeProfile::Dev,
                    parsed.emits_link(),
                    parsed.is_build_script(),
                )
        };
        assert!(under("aarch64-apple-darwin"));
        assert!(!under("x86_64-unknown-linux-gnu"));
    }

    /// A build script cargo's build-unit layout compiles without
    /// `-C extra-filename` gets the stable one, so it publishes under the
    /// same file names as one the shared layout compiled.
    #[test]
    fn the_stable_extra_filename_is_added_where_cargo_leaves_it_off() {
        let argv = |extra_filename: Option<&str>| {
            let mut argv = [
                "--crate-name",
                "build_script_build",
                "--crate-type",
                "bin",
                "--out-dir",
                "/t/debug/build/zstd-sys/0123456789abcdef/out",
                "-C",
                "metadata=fd828ed38da2eccd",
            ]
            .map(std::ffi::OsString::from)
            .to_vec();
            if let Some(extra_filename) = extra_filename {
                argv.extend(["-C", extra_filename].map(std::ffi::OsString::from));
            }
            argv
        };
        for (original, cargo_omits) in [
            (argv(None), true),
            (argv(Some("extra-filename=-d1c4311f6644f7fa")), false),
        ] {
            let rewritten = super::rewrite_codegen_identity_args(
                &original,
                "aaaaaaaaaaaaaaaa",
                "-aaaaaaaaaaaaaaaa",
                cargo_omits,
            )
            .expect("rewrite");
            let parsed = ParsedRustcArgs::parse(&rewritten).expect("parse");
            assert_eq!(parsed.c_metadata.as_deref(), Some("aaaaaaaaaaaaaaaa"));
            assert_eq!(parsed.extra_filename, "-aaaaaaaaaaaaaaaa");
        }
        // An extra-filename the parse saw but the rewrite cannot place is
        // still refused.
        super::rewrite_codegen_identity_args(
            &argv(None),
            "aaaaaaaaaaaaaaaa",
            "-aaaaaaaaaaaaaaaa",
            false,
        )
        .expect_err("nothing to replace");
    }

    #[test]
    fn restorable_unit_without_stable_identity_is_fatal() {
        smol::block_on(async {
            // The task env is only ever set inside the build sandbox, so a
            // relative input path leaves no identity to compute here.
            let capture_dir = tempdir().expect("capture dir");
            let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let args = vec![std::ffi::OsString::from("src/lib.rs")];
            let mut parsed = parsed_lib(
                "itoa",
                PathBuf::from("/tmp/target-check/debug/deps"),
                "-c89425c946911fe2",
            );
            parsed.input_path = Some(PathBuf::from("src/lib.rs"));

            let error = super::prepare_stable_rustc_invocation(
                &super::detect_rustc_toolchain(&rustc).await.unwrap(),
                &args,
                &parsed,
                capture_dir.path(),
            )
            .await
            .expect_err("a restorable unit without a stable identity must be fatal");
            assert!(error.to_string().contains("no stable identity"), "{error}");
        });
    }

    #[test]
    fn task_crate_capture_identity_comes_from_the_registry_path() {
        // The task crate compiles out of the registry source dir like every
        // other dependency of the generated wrapper package, so its
        // captured identity is the path-derived registry one — cargo's
        // ephemeral `-C metadata` never enters it.
        let mut parsed = parsed_lib(
            "itoa",
            PathBuf::from("/tmp/target-check/debug/deps"),
            "-c89425c946911fe2",
        );
        parsed.input_path = Some(PathBuf::from(
            "/Users/lexoliu/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/itoa-1.0.15/src/lib.rs",
        ));

        assert_eq!(
            stow_types::public_cache::detect_registry_crate_version(&parsed).expect("identity"),
            Some(("itoa".to_owned(), "1.0.15".to_owned())),
            "the registry source path alone supplies the package identity"
        );

        // The identity a record registers under is the dependency-side one
        // every real dependent computes — the value a client lookup keys
        // on — not cargo's ephemeral `-C metadata` for the unit.
        let via_path = stow_types::public_cache::stable_unit_identity(
            &parsed,
            &stow_types::public_cache::UnitSource::CratesIo {
                package: "itoa".to_owned(),
                version: "1.0.15".to_owned(),
            },
            stow_types::public_cache::Reach::Public,
            "aarch64-apple-darwin",
            "1.91.1",
            "[]",
            "[]",
        )
        .expect("stable identity");
        let via_package = stow_types::public_cache::stable_unit_identity_for_package(
            &parsed,
            "itoa",
            "1.0.15",
            "aarch64-apple-darwin",
            "1.91.1",
            "[]",
            "[]",
        )
        .expect("package identity");
        assert_eq!(via_path.compile_key, via_package.compile_key);
        assert_eq!(via_path.c_metadata, via_package.c_metadata);
        assert_ne!(
            via_path.c_metadata, "c89425c946911fe2",
            "the registered identity must be the stable dependency-side one, not cargo's ephemeral -C metadata"
        );
    }

    #[test]
    fn generated_wrapper_unit_is_classified_by_primary_package_env() {
        let parsed = parsed_lib(
            "stow_ci_wrapper",
            PathBuf::from("/tmp/target-build/debug/deps"),
            "-0000000000000000",
        );
        let other = parsed_lib(
            "itoa",
            PathBuf::from("/tmp/target-build/debug/deps"),
            "-c89425c946911fe2",
        );
        let wrapper_name = std::ffi::OsStr::new("stow-ci-wrapper");

        // Without the env the unit is ordinary: classification is off
        // wherever the variable is not set.
        assert!(!super::is_generated_wrapper_unit(&parsed, None, true));

        // The name alone is not enough: without CARGO_PRIMARY_PACKAGE a
        // registry dependency could share the package name and must not
        // classify.
        assert!(!super::is_generated_wrapper_unit(
            &parsed,
            Some(wrapper_name),
            false
        ));

        // Root package + name match: the generated wrapper's own unit.
        assert!(super::is_generated_wrapper_unit(
            &parsed,
            Some(wrapper_name),
            true
        ));
        assert!(!super::is_generated_wrapper_unit(
            &other,
            Some(wrapper_name),
            true
        ));
    }

    #[test]
    fn cargo_argfile_identity_is_rewritten_before_spawning_rustc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cargo-argfile");
        std::fs::write(
            &path,
            "-C\nmetadata=original\n-Cextra-filename=-original\n--out-dir\npath with spaces\n",
        )
        .unwrap();
        let args = super::capture_arguments(&["@cargo-argfile".into()], dir.path()).unwrap();
        let rewritten =
            super::rewrite_codegen_identity_args(&args, "stable", "-stable", false).unwrap();
        assert_eq!(rewritten[1], "metadata=stable");
        assert_eq!(rewritten[2], "-Cextra-filename=-stable");
        assert_eq!(rewritten[4], "path with spaces");
        std::fs::write(&path, "@nested\n").unwrap();
        assert!(super::capture_arguments(&["@cargo-argfile".into()], dir.path()).is_err());
    }

    #[test]
    fn phase_remaps_reach_host_units_once_even_with_spaces() {
        let mut args = vec!["--crate-name".into(), "unicode_ident".into()];
        let path = std::ffi::OsStr::new("/run/target check");
        for _ in 0..2 {
            super::append_remap(&mut args, path, stow_types::rustc::STOW_VIRTUAL_TARGET);
        }
        assert_eq!(args.len(), 3);
        assert_eq!(
            args[2],
            "--remap-path-prefix=/run/target check=stow-ci://target"
        );
        assert_eq!(
            ParsedRustcArgs::parse(&args).unwrap().crate_name,
            "unicode_ident"
        );
    }

    /// The materialized alias is a clone-or-copy of the rewritten
    /// output, never a view of it: the bytes under the original hash
    /// name must not move when the rewritten output changes — a
    /// hardlink would carry the rewrite straight through.
    #[test]
    fn materialized_alias_keeps_its_bytes_when_the_source_changes() {
        smol::block_on(async {
            let tempdir = tempdir().expect("tempdir");
            let capture_dir = tempdir.path().join("capture");
            let source = tempdir.path().join("deps/libchrono-rewritten.rlib");
            let alias = tempdir.path().join("deps/libchrono-original.rlib");
            std::fs::create_dir_all(source.parent().unwrap()).expect("create deps dir");
            std::fs::write(&source, b"rustc-output-bytes").expect("write source");

            super::materialize_optional_alias(
                Some(source.clone()),
                Some(alias.clone()),
                "test-compile-key",
                "0123456789abcdef",
                &capture_dir,
            )
            .await
            .expect("materialize alias");
            assert_eq!(
                std::fs::read(&alias).expect("read alias"),
                b"rustc-output-bytes"
            );

            std::fs::write(&source, b"recompiled").expect("rewrite source");
            assert_eq!(
                std::fs::read(&alias).expect("read alias"),
                b"rustc-output-bytes",
                "a rewrite of the source reached the materialized alias"
            );
        });
    }

    #[test]
    fn directory_evidence_must_survive_bundling() {
        let tempdir = tempdir().unwrap();
        let dir = tempdir.path();
        let generated = dir.join("build/demo/47d1962f861b84d6/out");
        std::fs::create_dir_all(&generated).unwrap();
        let directory = stow_cli::build_consume::OutputDirectory::new(&generated);
        let stable = parsed_lib("demo", dir.to_owned(), "-47d1962f861b84d6");
        let alias = parsed_lib("demo", dir.to_owned(), "-9168d4b8524764cc");
        let capture = dir.join("capture");
        let evidence = |parsed| {
            smol::block_on(super::snapshot_outputs(
                &capture,
                &stable,
                collect_outputs(parsed, None, "aarch64-apple-darwin").unwrap(),
                Some(("demo", &directory)),
            ))
        };
        let path = generated.as_os_str().as_encoded_bytes();
        std::fs::write(alias.output_rlib_path().unwrap(), path).unwrap();
        assert!(
            evidence(&alias)
                .unwrap_err()
                .to_string()
                .contains("without verifiable output evidence")
        );
        let library = stable.output_rlib_path().unwrap();
        std::fs::write(
            &library,
            dir.join("build/demo/9168d4b8524764cc/out")
                .as_os_str()
                .as_encoded_bytes(),
        )
        .unwrap();
        assert!(evidence(&stable).is_err());
        std::fs::write(&library, path).unwrap();
        evidence(&stable).unwrap();
    }

    async fn check_quoted_arguments(stable: &ParsedRustcArgs, input: &std::path::Path) {
        // Macros and attributes can reinterpret ordinary call syntax.
        for source in [
            r#"forward!(std::env::var("OUT_DIR"));"#,
            r#"#[forward(var("OUT_DIR"))] fn f() {}"#,
            r#"macro_rules! forward { () => { var("OUT_DIR") } }"#,
        ] {
            std::fs::write(input, source).unwrap();
            let capture = super::captured_environment(stable).await.unwrap();
            assert!(capture.evidence.is_some(), "{source}");
        }
        std::fs::write(input, "").unwrap();
    }

    #[test]
    fn build_capture_record_captures_all_tracked_env_deps_on_rlib_excluding_out_dir() {
        let tempdir = tempdir().expect("tempdir");
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create out dir");

        let mut stable = parsed_lib("demo", out_dir, "-47d1962f861b84d6");
        let script = tempdir.path().join("build/demo/47d1962f861b84d6");
        let generated = script.join("out");
        std::fs::create_dir_all(&generated).unwrap();
        std::fs::create_dir(script.join("run")).unwrap();
        std::fs::write(
            script.join("run/stdout"),
            b"cargo::rerun-if-changed=build.rs\n",
        )
        .unwrap();
        stable.build_script_out_dir = Some(generated.clone());
        let source = tempdir.path().join("lib.rs");
        std::fs::write(&source, r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));"#).unwrap();
        let input = generated.join("gen.rs");
        std::fs::write(&input, r#"fn runtime() -> String { std::env::var("OUT_DIR",).unwrap_or_else(|e| format!("{e}")) }"#).unwrap();
        std::fs::write(stable.output_rlib_path().expect("rlib"), b"demo-rlib").expect("write rlib");
        std::fs::write(stable.output_rmeta_path().expect("rmeta"), b"demo-rmeta")
            .expect("write rmeta");
        std::fs::write(
            stable.output_dep_info_path().expect("dep-info"),
            format!(
                "libdemo.rlib: {} {}\n\
             # env-dep:CARGO_PKG_VERSION=1.2.3\n\
             # env-dep:CUSTOM_FLAG\n\
             # env-dep:OUT_DIR={}\n\
             # env-dep:CARGO_MANIFEST_DIR=/home/runner/demo-1.2.3\n",
                source.display(),
                input.display(),
                generated.display()
            ),
        )
        .expect("write dep-info");

        smol::block_on(async {
            let capture_dir = tempdir.path().join("capture");
            let record = build_capture_record(
                &stable,
                None,
                "test-compile-key".to_owned(),
                "aarch64-apple-darwin",
                &capture_dir,
                0,
            )
            .await
            .expect("capture record");
            assert_eq!(
                record.env_deps,
                vec![
                    stow_types::rustc::EnvDep {
                        name: "CARGO_MANIFEST_DIR".to_owned(),
                        value: Some("/home/runner/demo-1.2.3".to_owned()),
                    },
                    stow_types::rustc::EnvDep {
                        name: "CARGO_PKG_VERSION".to_owned(),
                        value: Some("1.2.3".to_owned()),
                    },
                    stow_types::rustc::EnvDep {
                        name: "CUSTOM_FLAG".to_owned(),
                        value: None,
                    },
                ],
                "all tracked env-deps except ephemeral OUT_DIR must be captured on every unit"
            );
            assert!(
                !record.nonrelocatable_program,
                "nonrelocatable_program remains scoped to build-scripts and proc-macros"
            );
            check_quoted_arguments(&stable, &input).await;
            std::fs::write(&source, r#"const PATH: &str = env!("OUT_DIR");"#).unwrap();
            let env = super::captured_environment(&stable).await.unwrap();
            let directory = env.evidence.as_ref().unwrap();
            let freeze = |package| {
                super::snapshot_outputs(
                    &capture_dir,
                    &stable,
                    collect_outputs(&stable, None, "aarch64-apple-darwin").unwrap(),
                    Some((package, directory)),
                )
            };
            let err = freeze("demo").await.unwrap_err();
            assert!(
                err.to_string()
                    .contains("OUT_DIR used outside a relocatable include")
            );
            std::fs::write(
                stable.output_rlib_path().unwrap(),
                generated.as_os_str().as_encoded_bytes(),
            )
            .unwrap();
            assert!(freeze("unrelated").await.is_err());
            freeze("demo").await.unwrap();
        });
    }
}
