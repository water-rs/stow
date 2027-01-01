use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use async_process::Command;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use tracing::Instrument as _;

use crate::session_env::SessionEnv;

pub use stow_types::rustc::ParsedRustcArgs;

pub fn is_16_lower_hex(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub const STOW_PUBLIC_CACHE_RUSTC_VERSION_ENV: &str = "STOW_PUBLIC_CACHE_RUSTC_VERSION";
pub const STOW_PUBLIC_CACHE_TARGET_ENV: &str = "STOW_PUBLIC_CACHE_TARGET";

#[tracing::instrument(name = "stow.rustc.probe.version", skip_all, fields(env_cache_hit))]
pub async fn detect_rustc_version(
    rustc: &std::ffi::OsStr,
    env: &SessionEnv,
) -> Result<String, String> {
    if let Some(version) = configured_public_cache_rustc_version(env) {
        tracing::Span::current().record("env_cache_hit", true);
        return Ok(version);
    }
    tracing::Span::current().record("env_cache_hit", false);

    let mut cmd = probe_command(rustc, env)?;
    cmd.arg("--version");
    let output = env
        .output_command(&mut cmd)
        .await
        .map_err(|error| format!("spawn rustc --version: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "rustc --version failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|error| format!("rustc --version output is not UTF-8: {error}"))?;
    stdout
        .split_whitespace()
        .nth(1)
        .map(str::to_owned)
        .ok_or_else(|| "rustc --version output missing semantic version".to_owned())
}

#[tracing::instrument(name = "stow.rustc.probe.host", skip_all, fields(env_cache_hit))]
pub async fn detect_rustc_host_target(
    rustc: &std::ffi::OsStr,
    env: &SessionEnv,
) -> Result<String, String> {
    if let Some(target) = configured_public_cache_target(env) {
        tracing::Span::current().record("env_cache_hit", true);
        return Ok(target);
    }
    tracing::Span::current().record("env_cache_hit", false);

    rustc_host_target(rustc, env).await
}

/// A command running the rustc `rustc` names in `env`: resolved through
/// its `PATH`, started with exactly its variables, in its working
/// directory. Probes of a build's rustc run in the build's environment —
/// under rustup `RUSTUP_TOOLCHAIN` and `PATH` pick the toolchain — never
/// in the probing process's own.
fn probe_command(rustc: &OsStr, env: &SessionEnv) -> Result<Command, String> {
    env.command(rustc)
        .map_err(|error| format!("{}: {error}", Path::new(rustc).display()))
}

/// The compiling rustc's own `host:` triple — a real `-vV` probe, never
/// the `STOW_PUBLIC_CACHE_TARGET` shortcut. The env carries the build's
/// *consumer* target, which is a different platform than the host a
/// unit without `--target` links for under a `--target` build (stow#317).
pub async fn rustc_host_target(
    rustc: &std::ffi::OsStr,
    env: &SessionEnv,
) -> Result<String, String> {
    vv_host(&rustc_vv(rustc, env).await?)
}

/// Identical for daemon, script and on-disk queries. A rustup launcher
/// alone says nothing about the compiler it selects for this directory.
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct RustcProbeKey([u8; 32]);

impl RustcProbeKey {
    pub(crate) async fn resolve(rustc: &OsStr, env: &SessionEnv) -> Option<Self> {
        let rustc = rustc.to_owned();
        let env = env.clone();
        smol::unblock(move || {
            let resolved = env.resolve_program(&rustc, env.cwd()).ok()?;
            Self::from_executable(&resolved, &env)
        })
        .await
    }

    pub(crate) fn from_executable(resolved: &Path, env: &SessionEnv) -> Option<Self> {
        let mut hasher = blake3::Hasher::new_derive_key("stow.rustc-probe.v3");
        // Preserve the invoked and canonical names for multi-call drivers.
        // Timestamps control memoization only. Aging alone cannot change a key.
        let mut executable = |path: &Path| {
            let real = std::fs::canonicalize(path).ok()?;
            for name in [path, &real] {
                hasher.update(name.as_os_str().as_encoded_bytes());
                hasher.update(&[0]);
            }
            hasher.update(&env.compilers.hashes.hash_file(&real).ok()?);
            Some(real)
        };
        let real = executable(resolved)?;
        let rustup = real.with_file_name(format!("rustup{}", std::env::consts::EXE_SUFFIX));
        let proxy = match same_file::is_same_file(&rustup, &real) {
            Ok(same) => same,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return None,
        };
        if proxy {
            // Ask the selector itself, including directory overrides and
            // custom toolchains. Never execute an unrelated sibling.
            let mut command = std::process::Command::new(&rustup);
            command
                .args(["which", "rustc"])
                .env_clear()
                .envs(env.environ().iter().cloned())
                .current_dir(env.cwd());
            let output = env.exec_write_gate().output_command(&mut command).ok()?;
            if !output.status.success() {
                return None;
            }
            let selected = Path::new(std::str::from_utf8(&output.stdout).ok()?.trim_end());
            if !selected.is_absolute() || same_file::is_same_file(selected, resolved).ok()? {
                return None;
            }
            executable(selected)?;
        } else if env.cargo_home().is_some_and(|home| {
            let bin = home.join("bin");
            resolved.starts_with(&bin) || real.starts_with(bin)
        }) {
            // No verified mapping from this launcher to its compiler.
            return None;
        }
        for key in ["RUSTUP_TOOLCHAIN", "RUSTUP_HOME"] {
            hasher.update(key.as_bytes());
            if let Some(value) = env.var_os(key) {
                hasher.update(&[1]);
                hasher.update(value.as_encoded_bytes());
            }
            hasher.update(&[0]);
        }
        Some(Self(*hasher.finalize().as_bytes()))
    }

    fn cache_file(self, kind: &str, env: &SessionEnv) -> Option<PathBuf> {
        let dir = env
            .var_os("STOW_CACHE_DIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| env.home_dir().map(|home| home.join(".stow")))?;
        let digest = blake3::Hash::from_bytes(self.0).to_hex();
        Some(dir.join("probes").join(format!("{kind}-{digest}.txt")))
    }
}

fn read_probe_cache(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().filter(|s| !s.is_empty())
}

fn write_probe_cache(path: &Path, value: &str) {
    let Some(parent) = path.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let Ok(mut temp) = tempfile::NamedTempFile::new_in(parent) else {
        return;
    };
    if std::io::Write::write_all(&mut temp, value.as_bytes()).is_ok() {
        let _ = temp.persist(path);
    }
}

/// The raw stdout of one `rustc -vV` — the one probe every rustc-facts
/// consumer shares (stow#608): the host probe, the version probe and the
/// session base's facts all come out of this output, so pre-cargo
/// rustc spawns about rustc itself are exactly `-vV` and `--print
/// sysroot`, run concurrently. Results are cached on disk by
/// the launcher and selected compiler (stow#705).
pub async fn rustc_vv(rustc: &std::ffi::OsStr, env: &SessionEnv) -> Result<String, String> {
    rustc_vv_for_key(rustc, env, RustcProbeKey::resolve(rustc, env).await).await
}

pub async fn rustc_vv_for_key(
    rustc: &OsStr,
    env: &SessionEnv,
    key: Option<RustcProbeKey>,
) -> Result<String, String> {
    let cache_path = key.and_then(|key| key.cache_file("vv", env));
    if let Some(path) = cache_path.as_deref()
        && let Some(cached) = read_probe_cache(path)
    {
        return Ok(cached);
    }
    let mut cmd = probe_command(rustc, env)?;
    cmd.arg("-vV");
    let output = env
        .output_command(&mut cmd)
        .await
        .map_err(|error| format!("spawn rustc -vV: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "rustc -vV failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|error| format!("rustc -vV output is not UTF-8: {error}"))?;
    if let Some(path) = cache_path.as_deref() {
        write_probe_cache(path, &stdout);
    }
    Ok(stdout)
}

/// The `host:` triple out of `rustc -vV` output.
pub fn vv_host(vv: &str) -> Result<String, String> {
    vv.lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::to_owned))
        .ok_or_else(|| "rustc -vV output missing host target".to_owned())
}

/// The `release:` version out of `rustc -vV` output — the same string
/// `rustc --version` reports as its second word, so sharing `-vV`
/// retires the separate `--version` spawn (stow#608).
pub fn vv_release(vv: &str) -> Result<String, String> {
    vv.lines()
        .find_map(|line| line.strip_prefix("release: ").map(str::to_owned))
        .ok_or_else(|| "rustc -vV output missing release".to_owned())
}

/// The full first line of `rustc -vV` output (e.g.
/// `"rustc 1.99.0 (a1b2c3d4e 2026-08-17)"`), matching `rustc --version` and
/// `ArtifactIndexHeader.rustc_full_version` (`stow#1878`).
pub fn vv_full_version(vv: &str) -> Result<String, String> {
    vv.lines()
        .next()
        .map(str::trim)
        .filter(|line| line.starts_with("rustc "))
        .map(str::to_owned)
        .ok_or_else(|| "rustc -vV output missing version header".to_owned())
}

/// The rustc a build compiles with, as cargo resolves it: the
/// configured `RUSTC`/`build.rustc` when one is set — cargo hands its
/// rustc wrapper that spelling verbatim — else the toolchain's own
/// `rustc` (stow#608).
#[derive(Debug, Clone)]
pub enum BuildRustc {
    /// No `RUSTC`/`build.rustc` configured: the toolchain's own `rustc`
    /// — the bare name cargo resolves, through the rustup shim when one
    /// proxies it.
    ToolchainDefault,
    /// `RUSTC`/`build.rustc` set: the spelling cargo hands its rustc
    /// wrapper and the toolchain probes verbatim.
    Configured(OsString),
}

impl BuildRustc {
    /// The build's rustc as a loaded cargo config chain resolves it —
    /// `build.rustc` covers the `RUSTC`/`CARGO_BUILD_RUSTC` environment
    /// and the config files alike.
    pub fn from_cargo_config(config: &cargo_config2::Config) -> Self {
        config
            .build
            .rustc
            .clone()
            .map_or(Self::ToolchainDefault, |rustc| {
                Self::Configured(rustc.into_os_string())
            })
    }

    /// The executable to spawn when this rustc is asked anything — a
    /// `-vV`, a `--print` query: the configured spelling, or the bare
    /// name the toolchain resolves.
    pub fn executable(&self) -> &OsStr {
        match self {
            Self::ToolchainDefault => OsStr::new("rustc"),
            Self::Configured(rustc) => rustc,
        }
    }

    /// The spelling the build's facades report for this rustc: the
    /// configured one verbatim, or the toolchain's
    /// `<sysroot>/bin/rustc` — the path cargo hands its wrapper when it
    /// asks the rustup shim for the real rustc.
    pub async fn facade_spelling(&self, env: &SessionEnv) -> Result<OsString, String> {
        match self {
            Self::Configured(rustc) => Ok(rustc.clone()),
            Self::ToolchainDefault => sysroot_rustc_executable(self.executable(), env).await,
        }
    }
}

pub async fn rustc_print(rustc: &OsStr, env: &SessionEnv, kind: &str) -> Result<String, String> {
    let cache_path = RustcProbeKey::resolve(rustc, env)
        .await
        .and_then(|key| key.cache_file(kind, env));
    let stdout = if let Some(path) = cache_path.as_deref()
        && let Some(cached) = read_probe_cache(path)
    {
        cached
    } else {
        let mut cmd = probe_command(rustc, env)?;
        cmd.arg("--print").arg(kind);
        let output = env
            .output_command(&mut cmd)
            .await
            .map_err(|error| format!("spawn rustc --print {kind}: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "rustc --print {kind} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|error| format!("rustc --print {kind} output is not UTF-8: {error}"))?;
        if let Some(path) = cache_path.as_deref() {
            write_probe_cache(path, &stdout);
        }
        stdout
    };
    Ok(stdout)
}

/// The toolchain's sysroot directory reported by `rustc --print sysroot`
/// under `env`, cached on disk by executable digest and rustup selection.
pub async fn rustc_sysroot(rustc: &OsStr, env: &SessionEnv) -> Result<PathBuf, String> {
    let sysroot = rustc_print(rustc, env, "sysroot").await?;
    let trimmed = sysroot.trim();
    if trimmed.is_empty() {
        return Err("rustc --print sysroot returned empty path".to_owned());
    }
    Ok(PathBuf::from(trimmed))
}

/// The toolchain's own `rustc`, `<sysroot>/bin/rustc` — the string cargo
/// hands the build's rustc wrapper when neither `RUSTC` nor `build.rustc`
/// is set: cargo asks the rustup shim for its real rustc rather than
/// passing the bare name, and `rustc --print sysroot` answers the same
/// directory. `rustc` is the executable the probe runs — the build
/// rustc's [`BuildRustc::executable`].
async fn sysroot_rustc_executable(rustc: &OsStr, env: &SessionEnv) -> Result<OsString, String> {
    let sysroot = rustc_sysroot(rustc, env).await?;
    Ok(sysroot
        .join("bin")
        .join(format!("rustc{}", std::env::consts::EXE_SUFFIX))
        .into_os_string())
}

/// One `rustc -vV` shared by every consumer — the project context's
/// target and version facts, the session base's facts, and the link
/// resolution's key — so the probe spawns once.
pub type SharedRustcVv = Shared<BoxFuture<'static, Result<std::sync::Arc<String>, String>>>;

/// The one constructor every `SharedRustcVv` comes from: spawn the
/// `-vV` probe now, share the pending result. `rustc` is the build's
/// rustc — the configured one when `RUSTC` / `build.rustc` names one,
/// else the toolchain default (stow#608). The probe runs in `env`, the
/// build's environment.
pub fn shared_rustc_vv(rustc: std::ffi::OsString, env: SessionEnv) -> SharedRustcVv {
    let probe = tokio::spawn(
        async move { rustc_vv(&rustc, &env).await }
            .instrument(tracing::debug_span!("stow.precargo.rustc_vv_probe")),
    );
    async move {
        match probe.await {
            Ok(result) => result.map(std::sync::Arc::new),
            Err(error) => Err(format!("join rustc -vV probe task: {error}")),
        }
    }
    .boxed()
    .shared()
}

pub fn configured_public_cache_rustc_version(env: &SessionEnv) -> Option<String> {
    configured_text(env, STOW_PUBLIC_CACHE_RUSTC_VERSION_ENV)
}

pub fn configured_public_cache_target(env: &SessionEnv) -> Option<String> {
    configured_text(env, STOW_PUBLIC_CACHE_TARGET_ENV)
}

/// The non-blank Unicode value of `key` in `env`.
fn configured_text(env: &SessionEnv, key: &str) -> Option<String> {
    env.var_os(key)
        .and_then(OsStr::to_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
}

/// Strip Windows verbatim prefix (`\\?\`) when comparing/formatting canonical
/// paths for `--remap-path-prefix`.
fn strip_windows_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(text) = path.to_str()
            && let Some(stripped) = text.strip_prefix(r"\\?\")
        {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

/// Build the complete deterministic `--remap-path-prefix` argument list shared
/// by both `stow` driver sessions (`cargo_cmd.rs`) and implicit plain `cargo`
/// sessions (`daemon/session/cargo.rs`) (`stow#1881`).
///
/// Broader directories always precede narrower subdirectories (sorted by path
/// component count ascending) because `rustc` applies the last matching
/// `--remap-path-prefix`. Both raw and canonicalized spellings are emitted
/// when a root crosses a symlink (such as macOS `/var` -> `/private/var`).
///
/// # Errors
///
/// Returns an error if any provided root path is not valid UTF-8.
pub fn build_rustc_remap_args(
    workspace_root: Option<&Path>,
    cargo_home: Option<&Path>,
    target_dir: Option<&Path>,
    build_dir: Option<&Path>,
    rustup_home: Option<&Path>,
) -> Result<Vec<String>, String> {
    let distinct_build_dir = build_dir.filter(|dir| {
        target_dir.is_none_or(|target| {
            *dir != target && std::fs::canonicalize(dir).ok() != std::fs::canonicalize(target).ok()
        })
    });
    let raw_roots: &[(u8, Option<&Path>, &str, &str)] = &[
        (
            0,
            rustup_home,
            stow_types::rustc::STOW_VIRTUAL_RUSTUP,
            "rustup home",
        ),
        (
            1,
            cargo_home,
            stow_types::rustc::STOW_VIRTUAL_CARGO_HOME,
            "cargo home",
        ),
        (
            2,
            workspace_root,
            stow_types::rustc::STOW_VIRTUAL_WORKSPACE,
            "workspace root",
        ),
        (
            3,
            target_dir,
            stow_types::rustc::STOW_VIRTUAL_TARGET,
            "target directory",
        ),
        (
            4,
            distinct_build_dir,
            stow_types::rustc::STOW_VIRTUAL_BUILD_DIR,
            "build directory",
        ),
    ];

    let mut mappings: Vec<(usize, u8, String, &str)> = Vec::new();
    for &(priority, maybe_path, virtual_root, label) in raw_roots {
        let Some(path) = maybe_path else {
            continue;
        };
        let raw_str = path
            .to_str()
            .ok_or_else(|| format!("{label} {} is not UTF-8", path.display()))?;
        if !raw_str.is_empty() {
            mappings.push((
                path.components().count(),
                priority,
                raw_str.to_owned(),
                virtual_root,
            ));
        }
        if let Ok(canon) = std::fs::canonicalize(path) {
            let clean = strip_windows_verbatim(&canon);
            if let Some(canon_str) = clean.to_str()
                && !canon_str.is_empty()
                && canon_str != raw_str
            {
                mappings.push((
                    clean.components().count(),
                    priority,
                    canon_str.to_owned(),
                    virtual_root,
                ));
            }
        }
    }

    mappings.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.2.cmp(&right.2))
    });

    let mut args = Vec::with_capacity(mappings.len());
    for (_, _, from, to) in mappings {
        let flag = format!("--remap-path-prefix={from}={to}");
        args.retain(|existing| existing != &flag);
        args.push(flag);
    }
    Ok(args)
}

/// Conservative UTF-16 command-line ceiling before spilling `rustc` /
/// `clippy-driver` arguments into a `@response_file` on Windows.
///
/// Windows `CreateProcessW` rejects `lpCommandLine` above 32,767 UTF-16 code
/// units with `ERROR_FILENAME_EXCED_RANGE` (os error 206). Leaving ~4.7K units
/// of headroom accounts for executable path resolution and quoting overhead
/// (stow#1858).
const WINDOWS_COMMAND_LINE_SAFE_LIMIT: usize = 28_000;

/// Conservative command-line ceiling on Unix (`macOS` `ARG_MAX` is 1,048,576
/// bytes including environment; Linux `MAX_ARG_STRLEN` / `ARG_MAX` is larger).
/// Keeps normal Unix invocations off disk while still preventing `E2BIG` on
/// extreme dependency graphs.
const UNIX_COMMAND_LINE_SAFE_LIMIT: usize = 200_000;

/// Minimum byte/UTF-16 length for spilling a single standalone argument into
/// its own response file when surrounded by non-spillable arguments.
const MIN_SINGLE_ARG_SPILL_LEN: usize = 256;

/// Arguments ready to pass to `rustc` or `clippy-driver`, with any oversized
/// argument runs materialized into temporary `@response_file`s that are
/// deleted automatically when this value drops (stow#1858).
#[derive(Debug)]
pub struct PreparedRustcArgs {
    args: Vec<OsString>,
    _response_files: Vec<tempfile::TempPath>,
}

impl PreparedRustcArgs {
    /// Prepare `args` for spawning `executable` (`rustc` or `clippy-driver`),
    /// spilling eligible arguments into temporary `@response_file`s whenever
    /// the estimated command line exceeds the platform's safe limit.
    ///
    /// # Errors
    ///
    /// Creating or writing a temporary response file failed.
    pub fn for_spawn(executable: &OsStr, args: &[OsString]) -> std::io::Result<Self> {
        let limit = if cfg!(windows) {
            WINDOWS_COMMAND_LINE_SAFE_LIMIT
        } else {
            UNIX_COMMAND_LINE_SAFE_LIMIT
        };
        Self::for_spawn_with_limit(executable, args, limit, &std::env::temp_dir())
    }

    /// Like [`Self::for_spawn`], with an explicit command-line limit and
    /// response-file directory.
    ///
    /// # Errors
    ///
    /// Creating or writing a temporary response file failed.
    pub fn for_spawn_with_limit(
        executable: &OsStr,
        args: &[OsString],
        limit: usize,
        temp_dir: &Path,
    ) -> std::io::Result<Self> {
        if estimated_windows_command_line_utf16_len(executable, args) <= limit {
            return Ok(Self {
                args: args.to_vec(),
                _response_files: Vec::new(),
            });
        }
        spill_args_to_response_files(args, temp_dir)
    }

    /// The final argv to hand to `Command::args`.
    #[must_use]
    pub fn args(&self) -> &[OsString] {
        &self.args
    }
}

/// Conservative upper bound on the UTF-16 code units `CreateProcessW` will see
/// for `executable` followed by `args` after Windows command-line quoting.
#[must_use]
pub fn estimated_windows_command_line_utf16_len(executable: &OsStr, args: &[OsString]) -> usize {
    let mut total = estimated_windows_arg_utf16_len(executable);
    for arg in args {
        total = total
            .saturating_add(1)
            .saturating_add(estimated_windows_arg_utf16_len(arg));
    }
    total
}

fn estimated_windows_arg_utf16_len(arg: &OsStr) -> usize {
    arg.to_str().map_or_else(
        || {
            arg.as_encoded_bytes()
                .len()
                .saturating_mul(2)
                .saturating_add(2)
        },
        |text| {
            let utf16 = text.encode_utf16().count();
            // Account for surrounding quotes (+2) plus worst-case backslash
            // escaping of quotes and backslashes.
            let escape_overhead = text.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
            utf16.saturating_add(2).saturating_add(escape_overhead)
        },
    )
}

/// Whether `arg` names a wrapped `rustc` executable in `argv[1]` (e.g.
/// `clippy-driver.exe C:\...\rustc.exe ...`). `clippy-driver` inspects
/// `orig_args[1]` for a `rustc` file stem *before* calling
/// `rustc_driver::args::arg_expand_all`, so placing `rustc` inside `@rsp`
/// causes `clippy-driver` to treat `rustc` as a second input filename.
fn is_wrapped_rustc_arg(arg: &OsStr) -> bool {
    let Some(text) = arg.to_str() else {
        return false;
    };
    let file_name = text.rsplit(['/', '\\']).next().unwrap_or(text);
    let stem = file_name
        .strip_suffix(".exe")
        .or_else(|| file_name.strip_suffix(".EXE"))
        .unwrap_or(file_name);
    stem.eq_ignore_ascii_case("rustc")
}

/// Whether `arg` can be represented verbatim on one line of a `rustc`
/// `@response_file`.
///
/// `rustc`'s `arg_expand_all` reads `@path` as UTF-8, splitting lines on
/// `\n`/`\r\n` with no escape syntax and without recursively expanding nested
/// `@` entries inside a response file.
fn response_file_line(arg: &OsStr) -> Option<&str> {
    let text = arg.to_str()?;
    if text.starts_with('@') || text.contains(['\n', '\r']) {
        return None;
    }
    Some(text)
}

fn spill_args_to_response_files(
    args: &[OsString],
    temp_dir: &Path,
) -> std::io::Result<PreparedRustcArgs> {
    let mut final_args = Vec::new();
    let mut response_files = Vec::new();

    // Preserve a leading wrapped `rustc` executable directly on argv for
    // `RUSTC_WORKSPACE_WRAPPER` drivers such as `clippy-driver`.
    let rest = if let Some((first, tail)) = args.split_first()
        && is_wrapped_rustc_arg(first)
    {
        final_args.push(first.clone());
        tail
    } else {
        args
    };

    let mut run: Vec<&str> = Vec::new();
    let flush_run = |run: &mut Vec<&str>,
                     final_args: &mut Vec<OsString>,
                     response_files: &mut Vec<tempfile::TempPath>|
     -> std::io::Result<()> {
        if run.is_empty() {
            return Ok(());
        }
        if run.len() == 1 && run[0].len() < MIN_SINGLE_ARG_SPILL_LEN {
            final_args.push(OsString::from(run.pop().expect("single arg")));
            return Ok(());
        }
        let mut file = tempfile::Builder::new()
            .prefix("stow-rustc-")
            .suffix(".rsp")
            .tempfile_in(temp_dir)?;
        for line in run.drain(..) {
            file.write_all(line.as_bytes())?;
            file.write_all(b"\n")?;
        }
        file.flush()?;
        // Close the write handle before spawning the child so Windows never
        // rejects reads with a sharing violation while keeping auto-delete on
        // drop.
        let temp_path = file.into_temp_path();
        let mut at_arg = OsString::from("@");
        at_arg.push(temp_path.as_os_str());
        final_args.push(at_arg);
        response_files.push(temp_path);
        Ok(())
    };

    for arg in rest {
        if let Some(line) = response_file_line(arg) {
            run.push(line);
        } else {
            flush_run(&mut run, &mut final_args, &mut response_files)?;
            final_args.push(arg.clone());
        }
    }
    flush_run(&mut run, &mut final_args, &mut response_files)?;

    Ok(PreparedRustcArgs {
        args: final_args,
        _response_files: response_files,
    })
}

#[cfg(test)]
mod response_file_tests {
    use std::ffi::{OsStr, OsString};
    use std::path::PathBuf;

    use super::{
        PreparedRustcArgs, WINDOWS_COMMAND_LINE_SAFE_LIMIT,
        estimated_windows_command_line_utf16_len,
    };

    #[test]
    fn short_invocations_stay_inline_without_response_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = vec![
            OsString::from("--crate-name"),
            OsString::from("demo"),
            OsString::from("src/lib.rs"),
        ];
        let prepared = PreparedRustcArgs::for_spawn_with_limit(
            OsStr::new("rustc"),
            &args,
            WINDOWS_COMMAND_LINE_SAFE_LIMIT,
            dir.path(),
        )
        .expect("prepare");
        assert_eq!(prepared.args(), args.as_slice());
        assert_eq!(std::fs::read_dir(dir.path()).expect("read dir").count(), 0);
    }

    #[test]
    fn oversized_clippy_invocation_preserves_wrapped_rustc_and_existing_argfiles() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut args = vec![OsString::from(r"C:\toolchain\bin\rustc.exe")];
        for i in 0..300 {
            args.push(OsString::from("-L"));
            args.push(OsString::from(format!(
                r"dependency=D:\a\zenwave\zenwave\target\debug\build\crate_{i:03}\0123456789abcdef\out"
            )));
        }
        args.push(OsString::from(r"@D:\a\existing.rsp"));
        args.push(OsString::from("--crate-name"));
        args.push(OsString::from("zenwave"));
        args.push(OsString::from("--cfg"));
        args.push(OsString::from("line1\nline2"));
        args.push(OsString::from("src/lib.rs"));

        assert!(
            estimated_windows_command_line_utf16_len(
                OsStr::new(r"C:\toolchain\bin\clippy-driver.exe"),
                &args
            ) > WINDOWS_COMMAND_LINE_SAFE_LIMIT
        );

        let prepared = PreparedRustcArgs::for_spawn_with_limit(
            OsStr::new(r"C:\toolchain\bin\clippy-driver.exe"),
            &args,
            WINDOWS_COMMAND_LINE_SAFE_LIMIT,
            dir.path(),
        )
        .expect("spill");

        // Resulting argv stays tiny and preserves wrapped rustc, existing
        // @argfile, and multiline cfg directly on argv in exact order.
        assert!(
            estimated_windows_command_line_utf16_len(
                OsStr::new(r"C:\toolchain\bin\clippy-driver.exe"),
                prepared.args()
            ) < 1024
        );
        assert_eq!(
            prepared.args()[0],
            OsStr::new(r"C:\toolchain\bin\rustc.exe")
        );
        let first_rsp_arg = prepared.args()[1].to_str().expect("utf8 @rsp");
        let first_rsp_path = PathBuf::from(
            first_rsp_arg
                .strip_prefix('@')
                .expect("first spilled run uses @path"),
        );
        let first_contents = std::fs::read_to_string(&first_rsp_path).expect("read rsp 1");
        assert_eq!(first_contents.lines().count(), 600);
        assert_eq!(prepared.args()[2], OsStr::new(r"@D:\a\existing.rsp"));
        assert!(
            prepared.args()[3]
                .to_str()
                .is_some_and(|s| s.starts_with('@')),
            "second run before newline arg must spill cleanly"
        );
        assert_eq!(prepared.args()[4], OsStr::new("line1\nline2"));
        assert_eq!(prepared.args()[5], OsStr::new("src/lib.rs"));

        drop(prepared);
        assert!(
            !first_rsp_path.exists(),
            "temporary response file must be removed on drop"
        );
    }

    #[test]
    fn real_rustc_and_clippy_driver_compile_via_spilled_response_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("lib.rs");
        let out_dir = dir.path().join("out");
        std::fs::create_dir_all(&out_dir).expect("mkdir out");
        std::fs::write(&src, "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

        // Build >32K chars of -L dependency=... flags matching zenwave's failure.
        let mut rustc_args = vec![
            OsString::from("--crate-name"),
            OsString::from("rsp_real_test"),
            OsString::from("--crate-type"),
            OsString::from("lib"),
            OsString::from("--edition=2021"),
            OsString::from("--out-dir"),
            out_dir.as_os_str().to_owned(),
        ];
        for i in 0..320 {
            rustc_args.push(OsString::from("-L"));
            rustc_args.push(OsString::from(format!(
                "dependency={}/fake_build_dir_padding_for_windows_limit_{i:03}/0123456789abcdef/out",
                dir.path().display()
            )));
        }
        rustc_args.push(src.as_os_str().to_owned());

        assert!(
            estimated_windows_command_line_utf16_len(OsStr::new("rustc"), &rustc_args)
                > WINDOWS_COMMAND_LINE_SAFE_LIMIT
        );

        let prepared_rustc = PreparedRustcArgs::for_spawn_with_limit(
            OsStr::new("rustc"),
            &rustc_args,
            WINDOWS_COMMAND_LINE_SAFE_LIMIT,
            dir.path(),
        )
        .expect("prepare rustc");
        assert_eq!(prepared_rustc.args().len(), 1);
        let status = std::process::Command::new("rustc")
            .args(prepared_rustc.args())
            .status()
            .expect("spawn rustc");
        assert!(status.success(), "rustc failed via @rsp: {status}");

        // Also test clippy-driver wrapping rustc if available on PATH.
        if std::process::Command::new("clippy-driver")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            let mut clippy_args = vec![OsString::from("rustc")];
            clippy_args.extend(rustc_args);
            let prepared_clippy = PreparedRustcArgs::for_spawn_with_limit(
                OsStr::new("clippy-driver"),
                &clippy_args,
                WINDOWS_COMMAND_LINE_SAFE_LIMIT,
                dir.path(),
            )
            .expect("prepare clippy-driver");
            assert_eq!(prepared_clippy.args().len(), 2);
            assert_eq!(prepared_clippy.args()[0], OsStr::new("rustc"));
            let status = std::process::Command::new("clippy-driver")
                .args(prepared_clippy.args())
                .status()
                .expect("spawn clippy-driver");
            assert!(status.success(), "clippy-driver failed via @rsp: {status}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::fs::PermissionsExt as _;

    use super::{
        STOW_PUBLIC_CACHE_TARGET_ENV, configured_public_cache_target, detect_rustc_host_target,
    };
    use crate::session_env::SessionEnv;

    /// The probe runs the `rustc` the build's `PATH` names, with the
    /// build's variables: a stub on a `PATH` only the environment holds
    /// answers `-vV`, and records what it saw.
    #[tokio::test]
    async fn the_rustc_probe_runs_in_the_builds_environment() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seen = dir.path().join("seen");
        let stub = dir.path().join("rustc");
        std::fs::write(
            &stub,
            "#!/bin/sh\necho \"$STOW_PROBE_MARK $1\" > \"$STOW_PROBE_SEEN\"\necho 'rustc 9.9.9 (stub)'\necho 'host: stub-host-triple'\necho 'release: 9.9.9'\n",
        )
        .expect("write the stub rustc");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
            .expect("make the stub executable");
        let env = SessionEnv::for_tests([
            ("PATH", dir.path().as_os_str()),
            ("STOW_PROBE_MARK", OsStr::new("the-builds-variable")),
            ("STOW_PROBE_SEEN", seen.as_os_str()),
        ]);

        let vv = super::rustc_vv(OsStr::new("rustc"), &env)
            .await
            .expect("the stub answers -vV");
        assert_eq!(super::vv_host(&vv).as_deref(), Ok("stub-host-triple"));
        assert_eq!(
            std::fs::read_to_string(&seen).expect("the stub recorded its run"),
            "the-builds-variable -vV\n"
        );
        assert_eq!(
            detect_rustc_host_target(OsStr::new("rustc"), &env)
                .await
                .as_deref(),
            Ok("stub-host-triple")
        );
    }

    /// The public-cache target override is the environment's own.
    #[tokio::test]
    async fn the_public_cache_target_is_read_from_the_given_environment() {
        let env = SessionEnv::for_tests([(
            STOW_PUBLIC_CACHE_TARGET_ENV,
            OsStr::new("x86_64-unknown-linux-gnu"),
        )]);
        assert_eq!(
            configured_public_cache_target(&env).as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );
        // The override short-circuits the probe: no rustc is on this
        // environment's (empty) `PATH`.
        assert_eq!(
            detect_rustc_host_target(OsStr::new("rustc"), &env)
                .await
                .as_deref(),
            Ok("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            configured_public_cache_target(&SessionEnv::for_tests([])),
            None
        );
    }

    /// stow#705: `rustc_vv` caches its output on disk by compiler identity
    /// so subsequent builds skip spawning `rustc -vV`, and invalidates when the
    /// binary changes.
    #[tokio::test]
    async fn rustc_vv_caches_on_disk_and_invalidates_when_binary_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_dir = dir.path().join("stow-cache");
        let counter = dir.path().join("count");
        let stub = dir.path().join("rustc");
        std::fs::write(
            &stub,
            "#!/bin/sh\necho x >> \"$STOW_PROBE_COUNT\"\necho 'rustc 1.90.0 (v1)'\necho 'host: stub-host'\necho 'release: 1.90.0'\n",
        )
        .expect("write stub v1");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
            .expect("chmod stub");
        let env = SessionEnv::for_tests([
            ("PATH", dir.path().as_os_str()),
            ("STOW_CACHE_DIR", cache_dir.as_os_str()),
            ("STOW_PROBE_COUNT", counter.as_os_str()),
        ]);

        let first = super::rustc_vv(OsStr::new("rustc"), &env)
            .await
            .expect("first probe");
        assert_eq!(super::vv_release(&first).as_deref(), Ok("1.90.0"));
        assert_eq!(
            std::fs::read_to_string(&counter)
                .expect("count")
                .lines()
                .count(),
            1
        );

        let second = super::rustc_vv(OsStr::new("rustc"), &env)
            .await
            .expect("cached probe");
        assert_eq!(second, first);
        assert_eq!(
            std::fs::read_to_string(&counter)
                .expect("count")
                .lines()
                .count(),
            1,
            "second rustc -vV must hit disk cache without spawning rustc"
        );

        let original = std::fs::metadata(&stub).unwrap();
        let contents = std::fs::read_to_string(&stub)
            .unwrap()
            .replace("1.90.0", "1.89.0");
        std::fs::write(&stub, contents).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&stub)
            .unwrap()
            .set_modified(original.modified().unwrap())
            .unwrap();
        let rewritten = super::rustc_vv(OsStr::new("rustc"), &env).await.unwrap();
        assert_eq!(super::vv_release(&rewritten).as_deref(), Ok("1.89.0"));

        // Rewrite stub with different content & length -> invalidates cache key.
        std::fs::write(
            &stub,
            "#!/bin/sh\necho x >> \"$STOW_PROBE_COUNT\"\necho 'rustc 1.91.0 (v2-updated)'\necho 'host: stub-host'\necho 'release: 1.91.0'\n",
        )
        .expect("write stub v2");
        let third = super::rustc_vv(OsStr::new("rustc"), &env)
            .await
            .expect("refreshed probe");
        assert_eq!(super::vv_release(&third).as_deref(), Ok("1.91.0"));
        assert_eq!(
            std::fs::read_to_string(&counter)
                .expect("count")
                .lines()
                .count(),
            3,
            "changed rustc binary must re-probe"
        );
    }

    #[test]
    fn build_rustc_remap_args_emits_ordered_complete_roots_and_skips_identical_build_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rustup = dir.path().join("rustup");
        let cargo_home = dir.path().join("cargo");
        let workspace = dir.path().join("ws");
        let target_dir = workspace.join("target");
        let distinct_build_dir = dir.path().join("shared-build-dir");
        for path in [
            &rustup,
            &cargo_home,
            &workspace,
            &target_dir,
            &distinct_build_dir,
        ] {
            std::fs::create_dir_all(path).expect("create root dir");
        }

        // Distinct build_dir emits all 5 virtual prefixes, with broader workspace
        // preceding nested target_dir (rustc applies the last matching remap).
        let with_distinct = super::build_rustc_remap_args(
            Some(&workspace),
            Some(&cargo_home),
            Some(&target_dir),
            Some(&distinct_build_dir),
            Some(&rustup),
        )
        .expect("remap args with distinct build dir");
        let ws_idx = with_distinct
            .iter()
            .position(|flag| flag.ends_with(stow_types::rustc::STOW_VIRTUAL_WORKSPACE))
            .expect("workspace remap");
        let target_idx = with_distinct
            .iter()
            .position(|flag| flag.ends_with(stow_types::rustc::STOW_VIRTUAL_TARGET))
            .expect("target remap");
        assert!(
            ws_idx < target_idx,
            "workspace remap must precede nested target remap: {with_distinct:?}"
        );
        assert!(
            with_distinct
                .iter()
                .any(|flag| flag.ends_with(stow_types::rustc::STOW_VIRTUAL_BUILD_DIR)),
            "distinct build_dir must be remapped: {with_distinct:?}"
        );

        let mut argv: Vec<OsString> = vec![
            OsString::from("--crate-name"),
            OsString::from("demo"),
            OsString::from("--crate-type"),
            OsString::from("lib"),
            OsString::from("--emit=metadata,link"),
            OsString::from("-C"),
            OsString::from("metadata=abc123"),
            OsString::from("--out-dir"),
            target_dir.join("debug/deps").into_os_string(),
        ];
        argv.extend(with_distinct.iter().map(OsString::from));
        argv.push(workspace.join("src/lib.rs").into_os_string());
        let parsed = super::ParsedRustcArgs::parse(&argv).expect("parse remapped argv");
        assert!(parsed.has_complete_bucket_remaps(true));

        // Identical build_dir == target_dir omits redundant STOW_VIRTUAL_BUILD_DIR.
        let with_same = super::build_rustc_remap_args(
            Some(&workspace),
            Some(&cargo_home),
            Some(&target_dir),
            Some(&target_dir),
            Some(&rustup),
        )
        .expect("remap args with identical build dir");
        assert!(
            !with_same
                .iter()
                .any(|flag| flag.ends_with(stow_types::rustc::STOW_VIRTUAL_BUILD_DIR)),
            "identical build_dir must not emit redundant build-dir remap: {with_same:?}"
        );

        // Missing workspace or target remap fails completeness check.
        let incomplete = super::build_rustc_remap_args(
            None,
            Some(&cargo_home),
            Some(&target_dir),
            None,
            Some(&rustup),
        )
        .expect("incomplete remap args");
        let mut incomplete_argv: Vec<OsString> = vec![
            OsString::from("--crate-name"),
            OsString::from("demo"),
            OsString::from("--crate-type"),
            OsString::from("lib"),
            OsString::from("--emit=metadata,link"),
            OsString::from("-C"),
            OsString::from("metadata=abc123"),
            OsString::from("--out-dir"),
            target_dir.join("debug/deps").into_os_string(),
        ];
        incomplete_argv.extend(incomplete.iter().map(OsString::from));
        incomplete_argv.push(workspace.join("src/lib.rs").into_os_string());
        let parsed_incomplete =
            super::ParsedRustcArgs::parse(&incomplete_argv).expect("parse incomplete argv");
        assert!(!parsed_incomplete.has_complete_bucket_remaps(true));
    }
}
