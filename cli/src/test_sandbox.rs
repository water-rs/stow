//! Two-tier `heel` test sandboxing for `cargo test` and `cargo nextest` (stow#1795).
//!
//! `stow setup` wires `target.<host_triple>.runner = <shims_dir>/stow-test-runner`
//! into `$CARGO_HOME/config.toml` (leaving any user-configured runner alone).
//! Test sandboxing is **off by default** (`[test_sandbox] mode = "off"`):
//!
//! - Non-test commands (`cargo run`, `cargo bench`), invocations already
//!   inside a stow sandbox (`STOW_IN_SANDBOX=1`), and the default `off` mode
//!   pass through directly without spinning up a sandbox.
//! - When opted in via `[test_sandbox] mode` or `STOW_TEST_SANDBOX`, test
//!   binaries run inside `heel` at the resolved [`TestSandboxMode`]:
//!   - [`TestSandboxMode::Protect`] (opt-in on macOS/Linux): credential stores
//!     unreadable, persistence locations unwritable, credential env vars
//!     stripped, audited network + direct loopback outbound allowed — prevents
//!     credential theft with near-zero false positives.
//!   - [`TestSandboxMode::Pure`] (opt-in on all platforms): host filesystem
//!     read-only with credentials denied (allowlist on Windows), writable
//!     **only** inside the sandbox's `TMPDIR`, `CARGO_TARGET_TMPDIR` (when set),
//!     and explicit `[test_sandbox] write` grants — prevents tests from
//!     polluting global user state such as `~/.cargo/config.toml`.
//!   - [`TestSandboxMode::Off`] (default): runs test binaries directly without
//!     a sandbox.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use clap::ValueEnum;
#[cfg(windows)]
use heel::SecurityConfig;
use heel::{
    Access, AllowAll, Audited, NetworkAuditLog, NetworkPolicy, PathRequest, ReadDenylist, Sandbox,
    SandboxConfigBuilder, SecurityConfigBuilder, WriteDenylist,
};
use serde::{Deserialize, Serialize};
use stow_shim::{REAL_CC_ENV, REAL_CXX_ENV, WrapperRole};
use stow_types::env_name;
use stow_types::error::Context;

use crate::cli_args::WrapperCommandArgs;
use crate::session_env::SessionEnv;

/// Environment variable overriding `[test_sandbox] mode` for one invocation
/// (`protect`, `pure`, or `off`).
pub const STOW_TEST_SANDBOX_ENV: &str = "STOW_TEST_SANDBOX";

/// Internal marker exported inside stow build and test sandboxes so nested
/// `stow-test-runner` invocations pass through instead of attempting illegal
/// double sandbox nesting (macOS Seatbelt / Windows `AppContainer`).
pub const STOW_IN_SANDBOX_ENV: &str = "STOW_IN_SANDBOX";

/// How `stow-test-runner` (and `stow test` / `stow nextest`) confines test binaries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum TestSandboxMode {
    /// Credential stores unreadable, persistence locations unwritable,
    /// credential env vars stripped; ordinary writes remain open (~0 false
    /// positives). Opt-in on macOS and Linux.
    Protect,
    /// Host filesystem read-only (with credentials denied; allowlist on
    /// Windows) and writable only in the sandbox's `TMPDIR`,
    /// `CARGO_TARGET_TMPDIR`, and explicit `[test_sandbox] write` grants.
    /// Opt-in on all platforms.
    Pure,
    /// No test sandboxing; binaries run directly. Default on all platforms.
    #[default]
    Off,
}

impl TestSandboxMode {
    /// Lowercase spelling used in `config.toml` and `STOW_TEST_SANDBOX`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protect => "protect",
            Self::Pure => "pure",
            Self::Off => "off",
        }
    }

    /// Parse `STOW_TEST_SANDBOX` (`protect`, `pure`, or `off`).
    ///
    /// # Errors
    ///
    /// Returns an actionable error for any other value.
    pub fn parse_env(raw: &str) -> stow_types::error::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "protect" => Ok(Self::Protect),
            "pure" => Ok(Self::Pure),
            "off" => Ok(Self::Off),
            other => Err(stow_types::stow_error!(
                "parse {STOW_TEST_SANDBOX_ENV}: expected `protect`, `pure`, or `off`, got `{other}`"
            )),
        }
    }
}

/// The `[test_sandbox]` table of stow's global `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TestSandboxConfig {
    /// Confinement mode for test binaries (`protect`, `pure`, or `off`).
    pub mode: TestSandboxMode,
    /// Deny external outbound network inside the test sandbox (`false` by
    /// default: audited network + direct loopback allowed). On macOS and Linux,
    /// direct loopback connections (`127.0.0.1` / `::1`) remain allowed when
    /// `offline = true` so local mock servers continue to work.
    pub offline: bool,
    /// Extra absolute paths granted read+write+exec in `pure` mode.
    pub write: Vec<PathBuf>,
    /// Extra absolute paths granted read access in Windows allowlist mode.
    pub read: Vec<PathBuf>,
    /// Extra absolute paths granted read+exec access.
    pub exec: Vec<PathBuf>,
    /// Extra environment variables passed through (cannot re-open credential
    /// variable filtering unless explicitly named here).
    pub env: Vec<String>,
    /// Daily audit log files retained before the oldest is removed.
    pub audit_files: usize,
}

impl Default for TestSandboxConfig {
    fn default() -> Self {
        Self {
            mode: TestSandboxMode::default(),
            offline: false,
            write: Vec::new(),
            read: Vec::new(),
            exec: Vec::new(),
            env: Vec::new(),
            audit_files: 30,
        }
    }
}

impl TestSandboxConfig {
    /// Validate configured paths and environment variable names.
    ///
    /// # Errors
    ///
    /// Returns the first invalid path or variable name, or an unsupported
    /// platform/mode combination.
    pub fn validate(&self) -> stow_types::error::Result<()> {
        for path in self.write.iter().chain(&self.read).chain(&self.exec) {
            if !path.is_absolute() {
                return Err(stow_types::stow_error!(
                    "[test_sandbox] path {} must be absolute",
                    path.display()
                ));
            }
        }
        for name in &self.env {
            if name.is_empty() || name.contains('=') || name.contains('\0') {
                return Err(stow_types::stow_error!(
                    "[test_sandbox] invalid environment variable name `{name}`"
                ));
            }
        }
        if self.mode != TestSandboxMode::Off
            && !cfg!(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "windows"
            ))
        {
            return Err(stow_types::stow_error!(
                "test sandbox mode `{}` is not supported on {}: use `STOW_TEST_SANDBOX=off`",
                self.mode.as_str(),
                std::env::consts::OS
            ));
        }
        Ok(())
    }
}

/// Whether the process is already running inside a stow build or test sandbox.
#[must_use]
pub fn already_in_sandbox(env: &SessionEnv) -> bool {
    env.var_os(STOW_IN_SANDBOX_ENV)
        .is_some_and(|value| !value.is_empty() && value != "0")
}

/// Whether `exe` and `args` invoked through `target.<triple>.runner` represent
/// a test execution (`cargo test`, `cargo test --doc`, or `cargo nextest`)
/// rather than `cargo run` or `cargo bench`.
///
/// Intentionally does not key on ambient `NEXTEST` / `CARGO_TARGET_TMPDIR`
/// environment variables: an integration test spawning `cargo run` inherits
/// those variables even though the child invocation is `cargo run`, not a test.
#[must_use]
pub fn is_test_invocation(exe: &Path, args: &[OsString], parent_image: Option<&Path>) -> bool {
    if args.iter().any(|arg| arg == "--bench") {
        return false;
    }
    if let Some(stem) = parent_image
        .and_then(Path::file_stem)
        .and_then(OsStr::to_str)
        && (stem.eq_ignore_ascii_case("cargo-nextest") || stem.eq_ignore_ascii_case("rustdoc"))
    {
        return true;
    }
    looks_like_cargo_test_binary(exe)
}

/// Whether `exe` matches Cargo's compiled test binary path conventions:
/// - classic layout: `.../deps/<name>-<16 lowercase hex>[.exe]`
/// - fine-grained build-dir layout: `.../build/<pkg>/<16 lowercase hex>/out/<name>-<16 lowercase hex>[.exe]`
/// - doctest layout: `.../rustdoctest.../rust_out[.exe]`
fn looks_like_cargo_test_binary(exe: &Path) -> bool {
    let Some(stem) = exe.file_stem().and_then(OsStr::to_str) else {
        return false;
    };
    let Some(parent) = exe.parent() else {
        return false;
    };
    let Some(parent_name) = parent.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if is_hashed_cargo_artifact_stem(stem) {
        if parent_name.eq_ignore_ascii_case("deps") {
            return true;
        }
        if parent_name.eq_ignore_ascii_case("out")
            && parent
                .parent()
                .and_then(Path::file_name)
                .and_then(OsStr::to_str)
                .is_some_and(is_16_lower_hex)
            && parent
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.eq_ignore_ascii_case("build"))
        {
            return true;
        }
    }
    stem.eq_ignore_ascii_case("rust_out") && parent_name.starts_with("rustdoctest")
}

fn is_hashed_cargo_artifact_stem(stem: &str) -> bool {
    stem.rsplit_once('-')
        .is_some_and(|(_, hash)| is_16_lower_hex(hash))
}

fn is_16_lower_hex(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Execute `stow test-runner <executable> [args...]` (invoked via
/// `stow-test-runner` as Cargo's `target.<triple>.runner`).
///
/// Runs without an additional sandbox when already inside a
/// stow sandbox, when invoked by a non-test command (`cargo run` / `cargo
/// bench`), or when `[test_sandbox] mode = "off"` / `STOW_TEST_SANDBOX=off`.
///
/// # Errors
///
/// Invalid test sandbox configuration, or failure to construct or run the
/// `heel` sandbox.
pub fn run_test_runner(args: &WrapperCommandArgs) -> stow_types::error::Result<ExitStatus> {
    let env = SessionEnv::of_this_process()?;
    let exe_path = PathBuf::from(&args.executable);
    if already_in_sandbox(&env) {
        return run_passthrough(args, &env);
    }
    let parent_image = parent_process_image();
    if !is_test_invocation(&exe_path, &args.wrapped_args, parent_image.as_deref()) {
        return run_passthrough(args, &env);
    }
    let config = crate::config::load_test_sandbox_config(&env)?;
    if config.mode == TestSandboxMode::Off {
        return run_passthrough(args, &env);
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .wrap_err("build runtime for test sandbox")?;
    runtime.block_on(run_sandboxed_test(
        &exe_path,
        &args.wrapped_args,
        &config,
        &env,
    ))
}

/// Cargo passes its build environment to targets too. A target can outlive
/// Cargo, and `CMake` persists its launchers even beyond the target's lifetime.
fn build_only(name: &OsStr, value: &OsStr) -> bool {
    if env_name::eq_any(name, &[crate::STOW_SESSION_ENV, REAL_CC_ENV, REAL_CXX_ENV]) {
        return true;
    }
    if env_name::eq(name, "COMPILER_PATH") {
        // mold::write_linker_selection sets one directory. A search list
        // belongs to the user even if it includes that directory.
        return Path::new(value).ends_with("stow/tools/mold/bin")
            && std::env::split_paths(value).count() == 1;
    }
    let role = if env_name::eq_any(
        name,
        &["CMAKE_C_COMPILER_LAUNCHER", "CMAKE_CXX_COMPILER_LAUNCHER"],
    ) {
        WrapperRole::CcLauncher
    } else if env_name::eq(name, "CC") || env_name::starts_with(name, "CC_") {
        WrapperRole::Cc
    } else if env_name::eq(name, "CXX") || env_name::starts_with(name, "CXX_") {
        WrapperRole::Cxx
    } else if env_name::eq(name, "RUSTC_WRAPPER") {
        WrapperRole::Rustc
    } else {
        return false;
    };
    WrapperRole::from_program(Path::new(value)) == Some(role)
}

fn run_passthrough(
    args: &WrapperCommandArgs,
    env: &SessionEnv,
) -> stow_types::error::Result<ExitStatus> {
    let mut command = std::process::Command::new(&args.executable);
    for (name, value) in env.environ() {
        if build_only(name, value) {
            command.env_remove(name);
        }
    }
    command
        .args(&args.wrapped_args)
        .status()
        .wrap_err_with(|| format!("spawn {}", Path::new(&args.executable).display()))
}

fn parent_process_image() -> Option<PathBuf> {
    use crate::daemon::owner::{OsProcessTable, ProcessTable as _};
    let table = OsProcessTable;
    let ppid = table.parent(std::process::id()).ok()?;
    table.image(ppid).ok()
}

async fn run_sandboxed_test(
    exe: &Path,
    wrapped_args: &[OsString],
    config: &TestSandboxConfig,
    env: &SessionEnv,
) -> stow_types::error::Result<ExitStatus> {
    let cwd = env.cwd();
    let exe_str = exe
        .to_str()
        .ok_or_else(|| {
            stow_types::stow_error!(
                "test binary path {} is not UTF-8 under test sandbox",
                exe.display()
            )
        })?
        .to_owned();
    let args_str: Vec<String> = wrapped_args
        .iter()
        .map(|arg| {
            arg.to_str().map(str::to_owned).ok_or_else(|| {
                stow_types::stow_error!("test argument {arg:?} is not UTF-8 under test sandbox")
            })
        })
        .collect::<stow_types::error::Result<_>>()?;

    let audit_dir = crate::config::audit_dir()?;
    std::fs::create_dir_all(&audit_dir).map_err(|error| {
        stow_types::stow_error!(
            "create the audit directory {}: {error}",
            audit_dir.display()
        )
    })?;

    #[cfg(target_os = "macos")]
    let ((builder, _dir), roots) =
        futures_util::future::try_join(crate::sandbox::test_builder(), async {
            if config.offline {
                Ok(None)
            } else {
                // Cargo applied its environment before starting the runner.
                crate::sandbox::trust::export(None).await
            }
        })
        .await?;
    #[cfg(all(unix, not(target_os = "macos")))]
    let (builder, _dir) = crate::sandbox::test_builder().await?;
    #[cfg(not(unix))]
    let builder = SandboxConfigBuilder::default().executable_working_dir(true);
    if config.offline {
        let builder = configure_builder(builder, exe, env, config, None)?;
        let sandbox = create_sandbox(builder.build(), config.mode).await?;
        run_in_sandbox(&sandbox, &exe_str, &args_str, cwd, &audit_dir, config, None).await
    } else {
        let log = NetworkAuditLog::rolling_daily(&audit_dir, config.audit_files)
            .map_err(|error| stow_types::stow_error!("open the network audit log: {error}"))?;
        #[cfg(not(target_os = "macos"))]
        let roots: Option<PathBuf> = None;
        let builder = configure_builder(
            builder.network(Audited::new(AllowAll, log)),
            exe,
            env,
            config,
            roots.as_deref(),
        )?;
        #[cfg(target_os = "macos")]
        let (builder, tls_roots) = crate::sandbox::trust::grant(builder, roots)?;
        #[cfg(not(target_os = "macos"))]
        let tls_roots = None;
        let sandbox = create_sandbox(builder.build(), config.mode).await?;
        run_in_sandbox(
            &sandbox, &exe_str, &args_str, cwd, &audit_dir, config, tls_roots,
        )
        .await
    }
}

fn configure_builder<N: NetworkPolicy>(
    mut builder: SandboxConfigBuilder<N, heel::IpcUnconfigured>,
    exe: &Path,
    env: &SessionEnv,
    config: &TestSandboxConfig,
    trust_file: Option<&Path>,
) -> stow_types::error::Result<SandboxConfigBuilder<N, heel::IpcUnconfigured>> {
    builder = builder
        .process_isolation(heel::ProcessIsolation::Subreaper)
        .broker_sync_wake_up(false)
        .allow_loopback_outbound(!cfg!(windows) || !config.offline);

    let mut grants: Vec<(PathBuf, Access)> = Vec::new();
    collect_common_test_grants(exe, env.cwd(), config, &mut grants);

    let mut deny_writes = None;
    match config.mode {
        TestSandboxMode::Protect => {
            deny_writes = Some(WriteDenylist::persistence());
            builder = builder
                .filesystem_strict(false)
                .writable_file_system(true)
                .security(
                    SecurityConfigBuilder::from_permissive()
                        .allow_tcc_prompts(false)
                        .allow_hardware(false)
                        .build(),
                )
                .read_denylist(ReadDenylist::credentials());
        }
        TestSandboxMode::Pure => {
            #[cfg(not(windows))]
            {
                let mut security = SecurityConfigBuilder::from_permissive()
                    .allow_tcc_prompts(false)
                    .allow_hardware(false);
                if cfg!(target_os = "linux") {
                    // On Linux, `protect_user_home(false)` causes heel's
                    // Landlock ruleset to grant `$HOME` and `/home` full
                    // read+write+exec access even when
                    // `writable_file_system(false)` is set. Keep
                    // `protect_user_home(true)` and grant `/` read-only so
                    // heel carves `ReadDenylist::credentials()` out of `/`
                    // while leaving the entire host filesystem non-writable
                    // outside explicit grants and `TMPDIR`.
                    security = security.protect_user_home(true);
                    grants.push((PathBuf::from("/"), Access::READ));
                }
                builder = builder
                    .filesystem_strict(false)
                    .writable_file_system(false)
                    .security(security.build())
                    .read_denylist(ReadDenylist::credentials());
            }
            #[cfg(windows)]
            {
                builder = builder
                    .filesystem_strict(true)
                    .writable_file_system(false)
                    .security(SecurityConfig::strict())
                    .identity(crate::sandbox::stow_identity()?);
                collect_windows_read_grants(env.cwd(), config, &mut grants);
            }
            collect_pure_write_grants(config, &mut grants)?;
        }
        TestSandboxMode::Off => {
            unreachable!("TestSandboxMode::Off returns before constructing a sandbox");
        }
    }

    builder = builder.env_passthroughs(test_env_names(env, &config.env));

    let requests = grants.into_iter().map(|(path, access)| {
        let req = if access.can_write() {
            PathRequest::writable(path)
        } else {
            PathRequest::readable(path)
        };
        (req, access)
    });
    for (resolved, access) in heel::resolve_paths(requests)
        .map_err(|error| stow_types::stow_error!("resolve test sandbox grants: {error}"))?
    {
        // Even an explicit write grant on the file or an ancestor must
        // leave the trust bundle read-only.
        if access.can_write() && trust_file.is_some_and(|file| file.starts_with(resolved.as_path()))
        {
            deny_writes.get_or_insert_with(WriteDenylist::persistence);
        }
        builder = builder.grant(resolved, access);
    }
    if let Some(mut denied) = deny_writes {
        if let Some(dir) = trust_file.and_then(Path::parent) {
            denied = denied.deny(dir);
        }
        builder = builder.write_denylist(denied);
    }

    Ok(builder)
}

fn collect_common_test_grants(
    exe: &Path,
    cwd: &Path,
    config: &TestSandboxConfig,
    grants: &mut Vec<(PathBuf, Access)>,
) {
    // Allow executing the test binary itself and any sibling binaries/dylibs in
    // its profile output directory (e.g. `<build-dir>/debug/deps` and `<build-dir>/debug`).
    if let Some(parent) = exe.parent()
        && parent.is_dir()
    {
        grants.push((parent.to_path_buf(), Access::READ | Access::EXEC));
        if let Some(grandparent) = parent.parent()
            && grandparent.is_dir()
            && parent
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.eq_ignore_ascii_case("deps"))
        {
            grants.push((grandparent.to_path_buf(), Access::READ | Access::EXEC));
        }
    }

    // Integration tests invoke crate binaries via `CARGO_BIN_EXE_*`; when
    // `build.build-dir` places `deps/` elsewhere, those binaries live in `target/<profile>/`.
    for (key, value) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|name| name.starts_with("CARGO_BIN_EXE_"))
        {
            let bin_path = PathBuf::from(value);
            if let Some(dir) = bin_path.parent()
                && dir.is_dir()
            {
                grants.push((dir.to_path_buf(), Access::READ | Access::EXEC));
            }
        }
    }

    // Toolchain roots so tests spawning `cargo`/`rustc` can execute them on Linux
    // where heel only permits execution under system trees and `$HOME`.
    if let Ok(cargo_home) = crate::config::require_cargo_home() {
        let bin = cargo_home.join("bin");
        if bin.is_dir() {
            grants.push((bin, Access::READ | Access::EXEC));
        }
    }
    if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|home| home.join(".rustup")))
        .filter(|path| path.is_dir())
    {
        grants.push((rustup_home, Access::READ | Access::EXEC));
    }

    // On Linux, Landlock only grants `Execute` under heel's built-in system
    // roots (`/usr`, `/lib*`, `/bin`, `/sbin`) and, in `protect` mode, `$HOME`.
    // Grant `READ | EXEC` to existing non-temp/non-workspace `PATH` directories
    // and immutable `/nix/store` so tools installed via Nix, `/opt`, `/snap`,
    // or Linuxbrew remain executable inside sandboxed tests.
    if cfg!(target_os = "linux") {
        let mut excluded = vec![cwd.to_path_buf()];
        if let Some(target_tmpdir) = std::env::var_os("CARGO_TARGET_TMPDIR").map(PathBuf::from) {
            excluded.push(target_tmpdir);
        }
        for dir in linux_path_exec_dirs(
            std::env::var_os("PATH").as_deref(),
            &excluded,
            Path::new("/nix/store"),
        ) {
            grants.push((dir, Access::READ | Access::EXEC));
        }
    }

    for path in &config.exec {
        if path.exists() {
            grants.push((path.clone(), Access::READ | Access::EXEC));
        }
    }
}

/// Resolve extra Linux Landlock `READ | EXEC` directories for tools on `PATH`
/// and immutable `/nix/store` packages outside `heel`'s built-in system exec
/// roots (`/usr`, `/lib`, `/lib64`, `/lib32`, `/bin`, `/sbin`), while never
/// granting execute to temporary or workspace directories.
pub fn linux_path_exec_dirs(
    path_var: Option<&OsStr>,
    excluded: &[PathBuf],
    nix_store: &Path,
) -> Vec<PathBuf> {
    const BUILTIN_EXEC_ROOTS: &[&str] = &["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"];

    let mut excluded_canonical: Vec<PathBuf> = excluded
        .iter()
        .map(|path| std::fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
        .collect();
    for temp_root in [
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/dev/shm"),
        std::env::temp_dir(),
    ] {
        let canonical = std::fs::canonicalize(&temp_root).unwrap_or(temp_root);
        if !excluded_canonical.contains(&canonical) {
            excluded_canonical.push(canonical);
        }
    }

    let mut dirs = Vec::new();
    let nix_store_canonical = nix_store
        .is_dir()
        .then(|| std::fs::canonicalize(nix_store).unwrap_or_else(|_| nix_store.to_path_buf()));
    if let Some(ref store) = nix_store_canonical {
        // On NixOS / Determinate Nix hosts, binaries under `/nix/store/*/bin`
        // also load their `PT_INTERP` dynamic linker and shared libraries from
        // sibling `/nix/store/*/lib` entries, all of which need Landlock EXEC.
        dirs.push(store.clone());
    }

    if let Some(path_var) = path_var {
        for entry in std::env::split_paths(path_var) {
            if !entry.is_absolute() || !entry.is_dir() {
                continue;
            }
            let Ok(canonical) = std::fs::canonicalize(&entry) else {
                continue;
            };
            if excluded_canonical
                .iter()
                .any(|prefix| canonical.starts_with(prefix))
            {
                continue;
            }
            if BUILTIN_EXEC_ROOTS
                .iter()
                .any(|root| canonical.starts_with(root))
            {
                continue;
            }
            if nix_store_canonical
                .as_ref()
                .is_some_and(|store| canonical.starts_with(store))
            {
                continue;
            }
            if !dirs.contains(&canonical) {
                dirs.push(canonical);
            }
        }
    }
    dirs
}

fn collect_pure_write_grants(
    config: &TestSandboxConfig,
    grants: &mut Vec<(PathBuf, Access)>,
) -> stow_types::error::Result<()> {
    if let Some(target_tmpdir) = std::env::var_os("CARGO_TARGET_TMPDIR").map(PathBuf::from) {
        std::fs::create_dir_all(&target_tmpdir).map_err(|error| {
            stow_types::stow_error!(
                "create CARGO_TARGET_TMPDIR {}: {error}",
                target_tmpdir.display()
            )
        })?;
        grants.push((target_tmpdir, Access::WRITE | Access::EXEC));
    }
    for path in &config.write {
        if !path.exists() {
            return Err(stow_types::stow_error!(
                "[test_sandbox] write grant {} does not exist",
                path.display()
            ));
        }
        grants.push((path.clone(), Access::WRITE | Access::EXEC));
    }
    Ok(())
}

#[cfg(windows)]
fn collect_windows_read_grants(
    cwd: &Path,
    config: &TestSandboxConfig,
    grants: &mut Vec<(PathBuf, Access)>,
) {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| cwd.to_path_buf());
    // Walk up to the outermost Cargo.toml so workspace fixtures are readable.
    let mut workspace_root = manifest_dir.clone();
    for ancestor in manifest_dir.ancestors() {
        if ancestor.join("Cargo.toml").is_file() {
            workspace_root = ancestor.to_path_buf();
        }
    }
    if workspace_root.exists() {
        grants.push((workspace_root, Access::READ));
    }
    if cwd.exists() {
        grants.push((cwd.to_path_buf(), Access::READ));
    }
    for path in &config.read {
        if path.exists() {
            grants.push((path.clone(), Access::READ));
        }
    }
}

/// Explicit passthroughs can extend the sandbox defaults, but must not
/// reintroduce the outer build's session or compiler shims.
fn test_env_names(env: &SessionEnv, extra: &[String]) -> Vec<String> {
    env.environ()
        .iter()
        .filter(|(name, value)| !build_only(name, value))
        .filter_map(|(name, _)| name.to_str())
        .filter(|name| {
            extra.iter().any(|key| env_name::eq(name, key))
                || (!crate::isolation::is_credential_variable(name)
                    && !["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
                        .iter()
                        .any(|proxy| name.eq_ignore_ascii_case(proxy))
                    && !env_name::eq_any(name, &["TMPDIR", "TEMP", "TMP"]))
        })
        .map(str::to_owned)
        .collect()
}

async fn create_sandbox<N: NetworkPolicy>(
    config: heel::SandboxConfig<N>,
    mode: TestSandboxMode,
) -> stow_types::error::Result<Sandbox<N>> {
    Sandbox::with_config(config).await.map_err(|error| {
        stow_types::stow_error!(
            "test sandbox mode `{}` could not be enforced (set `{STOW_TEST_SANDBOX_ENV}=off` or `[test_sandbox] mode = \"off\"` to disable): {error}",
            mode.as_str()
        )
    })
}

async fn run_in_sandbox<N: NetworkPolicy>(
    sandbox: &Sandbox<N>,
    exe: &str,
    args: &[String],
    cwd: &Path,
    audit_dir: &Path,
    config: &TestSandboxConfig,
    tls_roots: Option<String>,
) -> stow_types::error::Result<ExitStatus> {
    let recorder = match sandbox.record_denials().await {
        Ok(recorder) => Some(recorder),
        Err(heel::Error::UnsupportedSetting { .. }) => None,
        Err(error) => {
            return Err(stow_types::stow_error!(
                "record test sandbox denials: {error}"
            ));
        }
    };
    let status = sandbox
        .command(exe)
        .args(args.iter().cloned())
        .env(STOW_IN_SANDBOX_ENV, "1")
        .envs(
            tls_roots
                .into_iter()
                .map(|file| ("SSL_CERT_FILE".to_owned(), file)),
        )
        .current_dir(cwd)
        .status()
        .await
        .map_err(|error| stow_types::stow_error!("run sandboxed test {exe}: {error}"));
    if let Some(recorder) = recorder
        && let Ok(denials) = recorder.finish().await
        && !denials.is_empty()
    {
        let _ = crate::sandbox::record_denied_accesses(
            audit_dir,
            config.audit_files,
            config.mode.as_str(),
            &denials,
        );
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parses_env_values_case_insensitively_and_rejects_unknown() {
        assert_eq!(
            TestSandboxMode::parse_env("protect").unwrap(),
            TestSandboxMode::Protect
        );
        assert_eq!(
            TestSandboxMode::parse_env("PURE").unwrap(),
            TestSandboxMode::Pure
        );
        assert_eq!(
            TestSandboxMode::parse_env(" off ").unwrap(),
            TestSandboxMode::Off
        );
        assert!(TestSandboxMode::parse_env("strict").is_err());
    }

    #[test]
    fn config_validation_rejects_relative_paths_and_invalid_env_names() {
        let mut cfg = TestSandboxConfig::default();
        cfg.write.push(PathBuf::from("relative/path"));
        assert!(cfg.validate().is_err());

        let mut cfg = TestSandboxConfig::default();
        cfg.env.push("BAD=NAME".to_owned());
        assert!(cfg.validate().is_err());

        let ok = TestSandboxConfig::default();
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn test_invocation_detects_cargo_test_nextest_doctest_and_skips_run_and_bench() {
        // Plain `cargo run` binary passes through.
        assert!(!is_test_invocation(
            Path::new("/work/target/debug/my-app"),
            &[],
            Some(Path::new("/usr/bin/cargo")),
        ));

        // `cargo run --example demo` passes through.
        assert!(!is_test_invocation(
            Path::new("/work/target/debug/examples/demo"),
            &[],
            Some(Path::new("/usr/bin/cargo")),
        ));

        // `cargo bench` binary in deps/ passes through when `--bench` is passed.
        assert!(!is_test_invocation(
            Path::new("/work/target/release/deps/my_bench-0123456789abcdef"),
            &[OsString::from("--bench")],
            Some(Path::new("/usr/bin/cargo")),
        ));

        // `cargo test` unit/integration test binary in deps/ or fine-grained
        // `build/<pkg>/<hash>/out/` is sandboxed.
        assert!(is_test_invocation(
            Path::new("/work/target/debug/deps/my_crate-0123456789abcdef"),
            &[OsString::from("--nocapture")],
            Some(Path::new("/usr/bin/cargo")),
        ));
        assert!(is_test_invocation(
            Path::new(
                "/work/target/debug/build/my-crate/0123456789abcdef/out/my_crate-0123456789abcdef"
            ),
            &[],
            Some(Path::new("/usr/bin/cargo")),
        ));

        // `cargo nextest` runs with parent `cargo-nextest` (even for archived binaries).
        assert!(is_test_invocation(
            Path::new("/tmp/extracted-archive/my_test"),
            &[],
            Some(Path::new("/Users/u/.cargo/bin/cargo-nextest")),
        ));
        assert!(is_test_invocation(
            Path::new("/work/target/debug/deps/my_crate-0123456789abcdef"),
            &[
                OsString::from("--list"),
                OsString::from("--format"),
                OsString::from("terse"),
            ],
            Some(Path::new("/Users/u/.cargo/bin/cargo-nextest")),
        ));

        // `cargo test --doc` runs under `rustdoc`.
        assert!(is_test_invocation(
            Path::new("/tmp/rustdoctestABC123/rust_out"),
            &[],
            Some(Path::new("/Users/u/.rustup/toolchains/stable/bin/rustdoc")),
        ));
        assert!(is_test_invocation(
            Path::new("/tmp/rustdoctestABC123/rust_out"),
            &[],
            None,
        ));
    }

    #[test]
    fn only_stow_build_wiring_is_removed_from_targets() {
        let managed = "local/stow/tools/mold/bin";
        let mixed = std::env::join_paths(["custom/bin", managed]).unwrap();
        assert!(!build_only(OsStr::new("COMPILER_PATH"), &mixed));
        for (name, value) in [
            ("CC_aarch64_apple_darwin", "shims/stow-cc"),
            ("CXX_x86_64_pc_windows_msvc", "shims/stow-cxx.exe"),
            ("CMAKE_C_COMPILER_LAUNCHER", "shims/stow-cc-launcher"),
            ("CMAKE_CXX_COMPILER_LAUNCHER", "shims/stow-cc-launcher.exe"),
            ("COMPILER_PATH", managed),
            ("RUSTC_WRAPPER", "shims/stow-rustc-wrapper"),
            (REAL_CC_ENV, "clang"),
            (REAL_CXX_ENV, "clang++"),
            (crate::STOW_SESSION_ENV, "session"),
        ] {
            assert!(build_only(name.as_ref(), value.as_ref()), "{name}");
        }
        for (name, value) in [
            ("CC_aarch64_apple_darwin", "clang"),
            ("CXX", "clang++"),
            ("CMAKE_C_COMPILER_LAUNCHER", "ccache"),
            ("CMAKE_CXX_COMPILER_LAUNCHER", "sccache"),
            ("COMPILER_PATH", "custom/bin"),
            ("RUSTC_WRAPPER", "sccache"),
            ("CARGO", "cargo"),
            ("STOW_CACHE_DIR", "cache"),
            ("OTHER", "shims/stow-cc"),
        ] {
            assert!(!build_only(name.as_ref(), value.as_ref()), "{name}");
        }
    }

    #[test]
    fn test_env_names_strips_credentials_proxies_and_temp_vars_while_keeping_cargo_vars() {
        let env = SessionEnv::new(
            [
                "HOME",
                "PATH",
                "CARGO_MANIFEST_DIR",
                "CARGO_BIN_EXE_stow",
                "NEXTEST",
                "GITHUB_TOKEN",
                "AWS_SECRET_ACCESS_KEY",
                "HTTP_PROXY",
                "https_proxy",
                "TMPDIR",
                "STOW_SESSION",
            ]
            .into_iter()
            .map(|name| (name.into(), OsString::new()))
            .collect(),
            PathBuf::new(),
        );
        let kept = test_env_names(&env, &["STOW_SESSION".to_owned()]);
        assert!(!kept.contains(&"STOW_SESSION".to_owned()));
        assert!(kept.contains(&"HOME".to_owned()));
        assert!(kept.contains(&"CARGO_MANIFEST_DIR".to_owned()));
        assert!(kept.contains(&"CARGO_BIN_EXE_stow".to_owned()));
        assert!(kept.contains(&"NEXTEST".to_owned()));
        assert!(!kept.contains(&"GITHUB_TOKEN".to_owned()));
        assert!(!kept.contains(&"AWS_SECRET_ACCESS_KEY".to_owned()));
        assert!(!kept.contains(&"HTTP_PROXY".to_owned()));
        assert!(!kept.contains(&"https_proxy".to_owned()));
        assert!(!kept.contains(&"TMPDIR".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn linux_path_exec_dirs_grants_external_path_and_nix_store_while_excluding_temp_and_cwd() {
        // Place the fixture outside `std::env::temp_dir()`? On Unix, temp_dir
        // itself is excluded by `linux_path_exec_dirs`, so create a fake root
        // under `$HOME` or test with an explicit custom non-temp path; instead
        // verify nix_store collapsing, builtin skipping, relative skipping,
        // and temp/cwd exclusion directly.
        let root = tempfile::tempdir().expect("tempdir");
        let nix_store = root.path().join("nix-store");
        let nix_coreutils = nix_store.join("abc-coreutils/bin");
        let workspace = root.path().join("workspace");
        let workspace_bin = workspace.join("bin");
        let missing = root.path().join("does-not-exist");
        std::fs::create_dir_all(&nix_coreutils).expect("create nix coreutils");
        std::fs::create_dir_all(&workspace_bin).expect("create workspace bin");

        // `/var` (or `/etc`) is an existing non-temp, non-builtin absolute dir
        // outside `/usr`, `/lib*`, `/bin`, `/sbin`.
        let external_dir = Path::new("/etc");
        let joined = std::env::join_paths([
            Path::new("relative/bin"),
            missing.as_path(),
            Path::new("/usr/bin"),
            nix_coreutils.as_path(),
            workspace_bin.as_path(),
            external_dir,
            external_dir,
        ])
        .expect("join PATH");

        let resolved = linux_path_exec_dirs(Some(joined.as_os_str()), &[workspace], &nix_store);
        let canonical_nix = std::fs::canonicalize(&nix_store).expect("canonical nix");
        let canonical_ext = std::fs::canonicalize(external_dir).expect("canonical external");
        assert_eq!(
            resolved,
            vec![canonical_nix, canonical_ext],
            "nix_store collapses subdirs, external PATH dir is kept once, and builtin/temp/cwd/relative/missing entries are skipped"
        );
    }
}
