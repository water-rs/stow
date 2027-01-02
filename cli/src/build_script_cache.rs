//! Local execution cache for crates.io `build-script-build` runs.
//!
//! Even when 100% of Rust crates and C/C++ objects hit the cache, Cargo still
//! executes every dependency's build script on a clean build — and crates like
//! `jemalloc-sys`, `libgit2-sys`, `onig_sys`, `chrono-tz`, and `num-traits`
//! spend seconds running configure/autoconf/probe scripts.
//!
//! This module implements a daemon-side execution cache under
//! `<cache_dir>/local-crates-io/build-scripts/<key>/`:
//!
//! - Only crates.io registry crates (verified against `RegistrySources`, never
//!   workspace/path/git crates or `CARGO_PRIMARY_PACKAGE`) are cached, and only
//!   when `config.cache.local_crates_io` is enabled.
//! - The cache key covers the real compiled build-script binary's BLAKE3
//!   digest, package identity, `rustc -vV` (using `toolchain.vv()` or probing
//!   strictly under `invocation_env`), all applicable native toolchain
//!   fingerprints (C/C++ compilers, Windows MSVC `cl.exe`, `cmake`,
//!   `pkg-config`, `protoc`, `CLANG_PATH`/`LIBCLANG_PATH`, Apple SDKs via
//!   `xcrun`, and Linux `/usr/include` + system `pkgconfig` metadata) probed
//!   strictly under `invocation_env`, deterministic content
//!   hashes of all existing `DEP_*` files and directories, and all sorted
//!   invocation environment variables excluding only known per-invocation
//!   ephemeral variables (`OUT_DIR`, `NUM_JOBS`, `CARGO_MAKEFLAGS`,
//!   `MAKELEVEL`, `STOW_*` except `STOW_REAL_CC`/`STOW_REAL_CXX`, `HEEL_*`,
//!   `PWD`, `OLDPWD`, `SHLVL`, `_`, `TMPDIR`, `TEMPDIR`, `TEMP`, `TMP`,
//!   `CARGO_TARGET_TMPDIR`, `CARGO_TARGET_DIR`, `CARGO_BUILD_BUILD_DIR`;
//!   `MAKEFLAGS` and `MFLAGS` are intentionally preserved).
//! - On a cache miss of an eligible crates.io build script, the daemon runs
//!   the real binary inside a tightly confined `heel::Sandbox<heel::DenyAll>`
//!   with `DenialRecorder` active (`audit_file_read_denials = true`):
//!   - If the confined execution exits 0 with zero denials, emits no
//!     `cargo:error=` / `cargo::error=` directive, and neither `stdout` nor
//!     `stderr` exceeds the 8 MiB capture cap, the daemon records the result
//!     (`stdout`, `stderr`, `OUT_DIR`, `rerun-if-changed`,
//!     `rerun-if-env-changed`) under a per-slot exclusive file lock and returns
//!     `Hit { stdout, stderr }` directly to the thin-client wrapper.
//!   - If any external access is denied, the confined run fails, emits a
//!     `cargo:error=` / `cargo::error=` directive, output is truncated, or
//!     confinement fails after preparing `OUT_DIR`, the daemon cleans partial
//!     outputs, restores any pre-existing `OUT_DIR` contents from a sibling
//!     backup directory without caching, and returns `Passthrough` so the
//!     wrapper runs the real binary normally.
//!   - On platforms or environments where `heel` denial recording is
//!     unavailable (e.g. Windows), the daemon leaves `OUT_DIR` untouched and
//!     fails closed to `Passthrough`.
//! - `OUT_DIR` relocation safety: occurrences of `OUT_DIR` (raw and canonical)
//!   split stdout and stderr into literal byte segments joined on replay. Every regular file and symlink created in `OUT_DIR` is
//!   scanned for raw, canonical, forward-slash, double-backslash, and UTF-16LE
//!   spellings of `OUT_DIR`, and relative symlinks escaping `OUT_DIR` mark the
//!   entry `out_dir_pinned = true` so only genuinely relocatable outputs land
//!   in `<key>/portable/`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use stow_types::env_name;
use stow_types::error::Context as _;
use stow_types::public_cache::detect_registry_package_slot_of_path;

use crate::RegistrySources;
use crate::artifact_cache::BUILD_SCRIPTS_DIR;
use crate::cc::{CcDaemonCache, CompilerSelection};
use crate::config::StowConfig;
use crate::daemon::session::invocation::OutputRoots;
use crate::file_lock::FileLock;
use crate::probe_memo::ProbeMemo;
use crate::state_db::CacheTier;
use crate::toolchain::{BuildToolchain, FileStatKey};

/// Current on-disk format version for build-script execution cache manifests.
/// Entries carrying any other version are rejected immediately (`stow#1881`).
const BUILD_SCRIPT_CACHE_FORMAT_VERSION: u32 = 4;

/// Earlier executions could omit a compiler whose probe failed.
const CACHE_KEY_DOMAIN: &[u8] = b"stow-build-script-exec-v6\0";

/// Linux `/usr` prefix containing system C headers (`/usr/include`) and
/// `pkgconfig` trees (`/usr/share/pkgconfig`, `/usr/lib/pkgconfig`,
/// `/usr/lib64/pkgconfig`, `/usr/lib/<multiarch>/pkgconfig`) granted read-only
/// inside confined build-script sandboxes and fingerprinted into the cache key
/// (`stow#1924`).
#[cfg(target_os = "linux")]
const LINUX_SYSTEM_USR_DIR: &str = "/usr";

/// Maximum captured bytes per output stream (`stdout` and `stderr` independently).
/// Streams exceeding this cap mark the execution truncated and fail closed without caching.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MAX_CAPTURED_STREAM_BYTES: usize = 8 * 1024 * 1024;

const MANIFEST_FILE_NAME: &str = "manifest.json";
const OUT_SUBDIR_NAME: &str = "out";
const STAGING_SUBDIR_NAME: &str = ".staging";
const LOCKS_SUBDIR_NAME: &str = ".locks";
const PORTABLE_SLOT_NAME: &str = "portable";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AppleSdkProbeKey {
    xcrun_stat: FileStatKey,
    sdkroot: Option<Vec<u8>>,
    developer_dir: Option<Vec<u8>>,
    toolchains: Option<Vec<u8>>,
    sdk_arg: Option<String>,
}

type RustcVerboseMemo = ProbeMemo<crate::rustc_args::RustcProbeKey, Vec<u8>>;
type ToolProbeMemo = ProbeMemo<(String, FileStatKey), Vec<u8>>;
type AppleSdkProbeMemo = ProbeMemo<AppleSdkProbeKey, (Vec<u8>, Vec<u8>)>;
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct LinuxSystemHeadersMemo {
    root: PathBuf,
    events: rustix::fd::OwnedFd,
    digest: Option<[u8; 32]>,
}

#[cfg(target_os = "linux")]
impl LinuxSystemHeadersMemo {
    // Every script keeps the snapshot that supplied its key. An event, including
    // overflow or watch loss, must remain visible to all of them after a rescan.
    fn unchanged(&self) -> std::io::Result<bool> {
        Ok(rustix::io::ioctl_fionread(&self.events)? == 0)
    }

    // Watch the components that select the linked input too. Watching only
    // the final inode misses a rename of an intermediate alias.
    fn watch_link(events: &rustix::fd::OwnedFd, link: &Path) -> std::io::Result<()> {
        use rustix::fs::inotify::{self, WatchFlags as Flags};
        let mut pending = vec![link.to_owned()];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(path) = pending.pop() {
            for part in path.ancestors() {
                if !seen.insert(part.to_owned()) {
                    break;
                }
                inotify::add_watch(
                    events,
                    part,
                    Flags::DONT_FOLLOW | Flags::MASK_ADD | Flags::DELETE_SELF | Flags::MOVE_SELF,
                )?;
                if part.symlink_metadata()?.is_symlink() {
                    pending.push(
                        part.parent()
                            .expect("a symlink has a parent")
                            .join(fs::read_link(part)?),
                    );
                }
            }
        }
        Ok(())
    }

    fn scan(root: &Path) -> Result<Self, String> {
        use rustix::fs::inotify::{self, CreateFlags, WatchFlags as Flags};
        let events = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map_err(|err| format!("create system header watch: {err}"))?;
        let watch = |dir: &Path| {
            inotify::add_watch(
                &events,
                dir,
                Flags::ATTRIB
                    | Flags::CREATE
                    | Flags::DELETE
                    | Flags::DELETE_SELF
                    | Flags::MODIFY
                    | Flags::MOVE
                    | Flags::MOVE_SELF
                    | Flags::MASK_ADD,
            )?;
            if dir.symlink_metadata()?.is_symlink() {
                Self::watch_link(&events, dir)?;
            }
            Ok(())
        };
        let digest = scan_linux_system_headers(root, &watch)?;
        let snapshot = Self {
            root: root.to_owned(),
            events,
            digest,
        };
        if !snapshot.unchanged().map_err(|e| e.to_string())? {
            return Err("system headers changed during fingerprinting".into());
        }
        Ok(snapshot)
    }
}

/// Shared by all cache directories in one daemon. Each concurrent
/// sandbox starts its own runner and holds a worker for the child wait.
#[derive(Debug)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), derive(Default))]
pub struct BuildScriptRuntime {
    pub(crate) compilers: crate::toolchain::CompilerContext,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    slots: Arc<tokio::sync::Semaphore>,
    // A cold probe can scan the entire include tree. Queue excess lookups
    // here so sandbox setup and pipe reads can reach the blocking executor.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    lookups: Arc<tokio::sync::Semaphore>,
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    script_spawned: tokio::sync::Notify,
    // Every cache served by this process sees the same system include tree.
    #[cfg(target_os = "linux")]
    linux_system_headers: Mutex<Option<Arc<LinuxSystemHeadersMemo>>>,
}

impl BuildScriptRuntime {
    async fn lookup<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> T {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let permit = Arc::clone(&self.lookups)
            .acquire_owned()
            .await
            .expect("the daemon never closes lookup admission");
        smol::unblock(move || {
            // A cancelled request can outlive its caller in the worker pool.
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let _permit = permit;
            work()
        })
        .await
    }

    /// Heel waits for each admitted child on the same executor async-fs
    /// uses. Leave one filesystem worker per CPU even when all slots run.
    pub(crate) fn configure_blocking_workers() -> std::io::Result<()> {
        let parallelism = std::thread::available_parallelism()?;
        let workers = if cfg!(any(target_os = "macos", target_os = "linux")) {
            parallelism.saturating_mul(std::num::NonZeroUsize::new(2).unwrap())
        } else {
            parallelism
        };
        blocking::set_max_blocking_threads(workers);
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Default for BuildScriptRuntime {
    fn default() -> Self {
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            compilers: crate::toolchain::CompilerContext::default(),
            #[cfg(target_os = "linux")]
            linux_system_headers: Mutex::default(),
            #[cfg(test)]
            script_spawned: tokio::sync::Notify::new(),
            slots: Arc::new(tokio::sync::Semaphore::new(workers)),
            lookups: Arc::new(tokio::sync::Semaphore::new(workers)),
        }
    }
}

/// Daemon-shared in-memory memo for build-script binary digests, external file
/// digests, `rustc -vV`, native build tools, Apple SDK probes, and Linux
/// system header / `pkgconfig` fingerprints.
/// Held inside `CacheDirHandles` (no global state).
#[derive(Debug, Clone, Default)]
pub struct BuildScriptDaemonCache {
    binary_hashes: Arc<ProbeMemo<FileStatKey, String>>,
    file_hashes: Arc<ProbeMemo<FileStatKey, String>>,
    rustc_verbose: Arc<RustcVerboseMemo>,
    tool_probes: Arc<ToolProbeMemo>,
    apple_sdk_probes: Arc<AppleSdkProbeMemo>,
    runtime: Arc<BuildScriptRuntime>,
}

impl BuildScriptDaemonCache {
    pub fn new(runtime: Arc<BuildScriptRuntime>) -> Self {
        Self {
            runtime,
            binary_hashes: Arc::default(),
            file_hashes: Arc::default(),
            rustc_verbose: Arc::default(),
            tool_probes: Arc::default(),
            apple_sdk_probes: Arc::default(),
        }
    }

    /// Process-wide daemon gate coordinating executable writes with subprocess
    /// spawns on Unix.
    #[must_use]
    pub fn exec_write_gate(&self) -> &crate::wrapper_shim::ExecWriteGate {
        &self.compilers().exec_write_gate
    }

    pub(crate) fn compilers(&self) -> &crate::toolchain::CompilerContext {
        &self.runtime.compilers
    }
    /// Compute or reuse the BLAKE3 hex digest of an immutable build-script
    /// binary at `path` (`.stow-real`, atomically renamed once and never edited
    /// in place).
    fn hash_immutable_binary(&self, path: &Path) -> std::io::Result<String> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        let key = FileStatKey::settled_from_path(path)?;
        self.binary_hashes.probe(key, || blake3_file_uncached(path))
    }

    /// Compute or reuse the SHA-256 hex digest of a regular file at `path`.
    fn sha256_file(&self, path: &Path) -> std::io::Result<String> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        let key = FileStatKey::settled_from_path(path)?;
        self.file_hashes.probe(key, || {
            crate::artifact_cache::sha256_open_file(&fs::File::open(path)?)
                .map(|(digest, _)| digest)
        })
    }

    /// Run `rustc -vV` strictly under `invocation_env` in `cwd`, memoized by
    /// the compiler selected in that environment and directory.
    fn rustc_verbose_under_env(
        &self,
        rustc: &Path,
        invocation_env: &[(OsString, OsString)],
        cwd: &Path,
    ) -> Option<Vec<u8>> {
        let meta = fs::metadata(rustc).ok()?;
        if !meta.is_file() {
            return None;
        }
        let env = crate::session_env::SessionEnv::new(invocation_env.to_vec(), cwd.to_owned())
            .with_compilers(self.compilers().clone());
        let cache_key = crate::rustc_args::RustcProbeKey::from_executable(rustc, &env);
        self.rustc_verbose
            .probe(cache_key, || {
                let mut cmd = std::process::Command::new(rustc);
                cmd.arg("-vV")
                    .env_clear()
                    .envs(invocation_env.iter().cloned())
                    .current_dir(cwd);
                let output = self
                    .exec_write_gate()
                    .output_command(&mut cmd)
                    .map_err(|_| ())?;
                if !output.status.success() {
                    return Err(());
                }
                Ok(output.stdout)
            })
            .ok()
    }

    /// Run `<tool> --version` strictly under `invocation_env` in `cwd`,
    /// memoized by `(tool_label, FileStatKey)`. Never inherits the daemon's env.
    fn probe_tool_version_under_env(
        &self,
        label: &str,
        program: &Path,
        invocation_env: &[(OsString, OsString)],
        cwd: &Path,
    ) -> Option<Vec<u8>> {
        let canonical = fs::canonicalize(program).unwrap_or_else(|_| program.to_path_buf());
        let meta = fs::metadata(&canonical).ok()?;
        if !meta.is_file() {
            return None;
        }
        let cache_key = FileStatKey::settled_from_path(&canonical)
            .ok()
            .flatten()
            .map(|stat| (label.to_owned(), stat));
        self.tool_probes
            .probe(cache_key, || {
                let mut cmd = std::process::Command::new(program);
                cmd.arg("--version")
                    .env_clear()
                    .envs(invocation_env.iter().cloned())
                    .current_dir(cwd);
                let output = self
                    .exec_write_gate()
                    .output_command(&mut cmd)
                    .map_err(|_| ())?;
                if !output.status.success() {
                    return Err(());
                }
                let mut combined = output.stdout;
                if combined.is_empty() {
                    combined = output.stderr;
                }
                Ok(combined)
            })
            .ok()
    }

    /// Run `xcrun [--sdk <name>] --show-sdk-version` and `--show-sdk-path`
    /// strictly under `invocation_env` in `cwd`, memoized by `AppleSdkProbeKey`.
    fn probe_apple_sdk_under_env(
        &self,
        xcrun: &Path,
        sdk_arg: Option<&str>,
        invocation_env: &[(OsString, OsString)],
        cwd: &Path,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let canonical = fs::canonicalize(xcrun).unwrap_or_else(|_| xcrun.to_path_buf());
        let meta = fs::metadata(&canonical).ok()?;
        if !meta.is_file() {
            return None;
        }
        let cache_key = FileStatKey::settled_from_path(&canonical)
            .ok()
            .flatten()
            .map(|xcrun_stat| AppleSdkProbeKey {
                xcrun_stat,
                sdkroot: lookup_env(invocation_env, "SDKROOT").map(os_to_bytes),
                developer_dir: lookup_env(invocation_env, "DEVELOPER_DIR").map(os_to_bytes),
                toolchains: lookup_env(invocation_env, "TOOLCHAINS").map(os_to_bytes),
                sdk_arg: sdk_arg.map(str::to_owned),
            });
        self.apple_sdk_probes
            .probe(cache_key, || {
                let run_xcrun = |flag: &str| -> Result<Vec<u8>, ()> {
                    let mut cmd = std::process::Command::new(xcrun);
                    if let Some(sdk) = sdk_arg {
                        cmd.arg("--sdk").arg(sdk);
                    }
                    cmd.arg(flag)
                        .env_clear()
                        .envs(invocation_env.iter().cloned())
                        .current_dir(cwd);
                    let out = self
                        .exec_write_gate()
                        .output_command(&mut cmd)
                        .map_err(|_| ())?;
                    if !out.status.success() {
                        return Err(());
                    }
                    Ok(trim_ascii_bytes(&out.stdout).to_vec())
                };
                let sdk_version = run_xcrun("--show-sdk-version")?;
                let sdk_path = run_xcrun("--show-sdk-path")?;

                Ok::<_, ()>((sdk_version, sdk_path))
            })
            .ok()
    }

    #[cfg(target_os = "linux")]
    fn probe_linux_system_headers_in(
        &self,
        usr_root: &Path,
    ) -> Result<Arc<LinuxSystemHeadersMemo>, String> {
        let mut guard = self
            .runtime
            .linux_system_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let snapshot = match guard.take() {
            Some(memo)
                if memo.root == usr_root && memo.unchanged().map_err(|e| e.to_string())? =>
            {
                memo
            }
            _ => Arc::new(LinuxSystemHeadersMemo::scan(usr_root)?),
        };
        *guard = Some(snapshot.clone());
        drop(guard);
        Ok(snapshot)
    }
}

/// Decision produced by the daemon for one build-script invocation.
#[derive(Debug)]
pub enum BuildScriptPlanDecision {
    /// Cached (or sandbox-verified) outputs are materialized in `OUT_DIR`; the
    /// wrapper writes `stdout` and `stderr` verbatim and exits 0.
    Hit { stdout: Vec<u8>, stderr: Vec<u8> },
    /// Ineligible invocation, caching disabled, platform unable to record
    /// sandbox denials, or confined execution failed/had denials: run the real
    /// binary directly with inherited stdio and no follow-up report.
    Passthrough,
}

/// Internal lookup outcome before deciding whether to run the real binary
/// inside a confined `heel` sandbox.
#[derive(Debug)]
enum LookupOutcome {
    Hit { stdout: Vec<u8>, stderr: Vec<u8> },
    Miss(Box<PreparedBuildScript>),
    Passthrough,
}

/// All verified metadata and probed paths for an eligible crates.io build
/// script that missed the execution cache.
#[derive(Debug, Clone)]
struct PreparedBuildScript {
    cache_key: String,
    #[cfg(target_os = "linux")]
    headers: Arc<LinuxSystemHeadersMemo>,
    pkg_name: String,
    pkg_version: String,
    real_binary_sha256: String,
    manifest_dir: PathBuf,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    real_exe: PathBuf,
    out_dir: PathBuf,
    cwd: PathBuf,
    invocation_env: Vec<(OsString, OsString)>,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    dep_paths: Vec<PathBuf>,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    resolved_rustc: Option<PathBuf>,
    compilers: Vec<CompilerSelection>,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    apple_sdk_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum RecordedExternalPath {
    Absolute(PathBuf),
    ManifestRelative(PathBuf),
}

impl RecordedExternalPath {
    fn from_raw(raw: &str) -> Self {
        let candidate = Path::new(raw);
        if candidate.is_absolute() {
            Self::Absolute(normalize_lexical(candidate))
        } else {
            Self::ManifestRelative(normalize_lexical(candidate))
        }
    }

    fn resolve(&self, manifest_dir: &Path) -> PathBuf {
        match self {
            Self::Absolute(path) => path.clone(),
            Self::ManifestRelative(rel) => normalize_lexical(&manifest_dir.join(rel)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordedExternalFile {
    path: RecordedExternalPath,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordedEnvVar {
    name: String,
    /// `None` when the variable was unset during the recorded execution.
    value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum RecordedOutDirKind {
    Dir,
    File { executable: bool },
    Symlink { target: PathBuf },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordedOutDirEntry {
    relative_path: PathBuf,
    kind: RecordedOutDirKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BuildScriptCacheManifest {
    format_version: u32,
    pkg_name: String,
    pkg_version: String,
    real_binary_sha256: String,
    stdout_template: StreamTemplate,
    stderr_template: StreamTemplate,
    out_dir_pinned: bool,
    recorded_out_dir: String,
    external_rerun_files: Vec<RecordedExternalFile>,
    rerun_env_vars: Vec<RecordedEnvVar>,
    entries: Vec<RecordedOutDirEntry>,
}

/// Root directory for cached crates.io build-script execution outputs under
/// `<cache_dir>/local-crates-io/build-scripts/`.
#[must_use]
pub fn build_scripts_cache_dir(config: &StowConfig) -> PathBuf {
    config
        .tier_dir(CacheTier::LocalCratesIo)
        .join(BUILD_SCRIPTS_DIR)
}

struct EligibleBuildScript {
    pkg_name: String,
    pkg_version: String,
    slot: stow_types::public_cache::RegistryPackageSlot,
    manifest_dir: PathBuf,
    real_exe: PathBuf,
    out_dir: PathBuf,
}

fn resolve_eligible_inputs(
    config: &StowConfig,
    registry_sources: &RegistrySources,
    output_roots: &OutputRoots,
    real_executable: &Path,
    args: &[OsString],
    invocation_env: &[(OsString, OsString)],
    cwd: &Path,
) -> Option<EligibleBuildScript> {
    if !config.cache.local_crates_io || !args.is_empty() {
        return None;
    }
    if lookup_env(invocation_env, "CARGO_PRIMARY_PACKAGE").is_some() {
        return None;
    }
    let out_dir_os = lookup_env(invocation_env, "OUT_DIR")?;
    let manifest_dir_os = lookup_env(invocation_env, "CARGO_MANIFEST_DIR")?;
    let pkg_name = lookup_env(invocation_env, "CARGO_PKG_NAME")?
        .to_str()?
        .to_owned();
    let pkg_version = lookup_env(invocation_env, "CARGO_PKG_VERSION")?
        .to_str()?
        .to_owned();

    let manifest_dir = resolve_against_cwd(Path::new(manifest_dir_os), cwd);
    let slot = detect_registry_package_slot_of_path(&manifest_dir)?;
    if !registry_sources.is_crates_io(&slot.package, &slot.version, &slot.index_dir) {
        return None;
    }

    let real_exe = resolve_against_cwd(real_executable, cwd);
    let out_dir = resolve_against_cwd(Path::new(out_dir_os), cwd);
    if !path_within_output_roots(&real_exe, output_roots)
        || !path_within_output_roots(&out_dir, output_roots)
    {
        tracing::debug!(
            real_exe = %real_exe.display(),
            out_dir = %out_dir.display(),
            "build-script paths outside build output roots; bypassing build-script cache"
        );
        return None;
    }

    Some(EligibleBuildScript {
        pkg_name,
        pkg_version,
        slot,
        manifest_dir,
        real_exe,
        out_dir,
    })
}

/// Handle one `BuildScriptPlan` request inside the daemon:
/// 1. Check eligibility, probe toolchains strictly under `invocation_env`,
///    hash `DEP_*` paths, and serve a cached entry if present and valid.
/// 2. On cache miss, execute the build script inside a tightly confined
///    `heel::Sandbox<heel::DenyAll>` with `DenialRecorder` enabled:
///    - Exit 0, zero denials, no `cargo:error=` / `cargo::error=` directive,
///      not truncated -> record into cache and return `Hit { stdout, stderr }`
///      directly (no double execution).
///    - Denials non-empty, non-zero exit, `cargo:error=` / `cargo::error=`
///      emitted, or truncated -> clean any partial outputs in `OUT_DIR`,
///      restore any pre-existing `OUT_DIR` contents from the sibling backup,
///      do not cache, and return `Passthrough`.
///    - Platform/environment cannot track denials safely -> preserve any
///      pre-existing `OUT_DIR` contents and fail closed to `Passthrough`.
#[allow(clippy::too_many_arguments)]
pub async fn handle_build_script_plan(
    config: StowConfig,
    bs_cache: BuildScriptDaemonCache,
    cc_cache: CcDaemonCache,
    toolchain: Arc<BuildToolchain>,
    registry_sources: RegistrySources,
    output_roots: OutputRoots,
    real_executable: PathBuf,
    args: Vec<OsString>,
    invocation_env: Vec<(OsString, OsString)>,
    cwd: PathBuf,
) -> stow_types::error::Result<BuildScriptPlanDecision> {
    let config_for_lookup = config.clone();
    let bs_for_lookup = bs_cache.clone();
    let cc_for_lookup = cc_cache.clone();
    let toolchain_for_lookup = Arc::clone(&toolchain);
    let output_roots_for_lookup = output_roots.clone();
    let lookup_span = tracing::Span::current();
    let lookup = bs_cache
        .runtime
        .lookup(move || {
            lookup_span.in_scope(|| {
                lookup_build_script_blocking(
                    &config_for_lookup,
                    &bs_for_lookup,
                    &cc_for_lookup,
                    &toolchain_for_lookup,
                    &registry_sources,
                    &output_roots_for_lookup,
                    &real_executable,
                    &args,
                    invocation_env,
                    &cwd,
                )
            })
        })
        .await;

    let prepared = match lookup? {
        LookupOutcome::Hit { stdout, stderr } => {
            return Ok(BuildScriptPlanDecision::Hit { stdout, stderr });
        }
        LookupOutcome::Passthrough => return Ok(BuildScriptPlanDecision::Passthrough),
        LookupOutcome::Miss(prepared) => *prepared,
    };

    match run_confined_build_script(&prepared, &toolchain, &output_roots, &bs_cache.runtime).await?
    {
        ConfinedRunResult::Executed {
            status,
            stdout,
            stderr,
            truncated,
            denials,
        } if confined_run_succeeded_cleanly(status, &stdout, truncated, &denials) => {
            let stdout_for_record = stdout.clone();
            let stderr_for_record = stderr.clone();
            let prepared_for_record = prepared.clone();
            let record_span = tracing::Span::current();
            smol::unblock(move || {
                record_span.in_scope(|| {
                    record_build_script_blocking(
                        &config,
                        &bs_cache,
                        &prepared_for_record,
                        &stdout_for_record,
                        &stderr_for_record,
                    );
                });
            })
            .await;
            Ok(BuildScriptPlanDecision::Hit { stdout, stderr })
        }
        ConfinedRunResult::Executed {
            status,
            stderr,
            truncated,
            denials,
            ..
        } => {
            tracing::debug!(
                pkg_name = %prepared.pkg_name,
                pkg_version = %prepared.pkg_version,
                status = %status,
                denial_count = denials.len(),
                denials = ?denials,
                stderr = %String::from_utf8_lossy(&stderr),
                truncated,
                "confined crates.io build-script execution fell back to uncached passthrough"
            );
            Ok(BuildScriptPlanDecision::Passthrough)
        }
        ConfinedRunResult::Unavailable { reason } => {
            tracing::debug!(
                pkg_name = %prepared.pkg_name,
                pkg_version = %prepared.pkg_version,
                reason = %reason,
                "build-script confinement unavailable; falling back to uncached passthrough"
            );
            Ok(BuildScriptPlanDecision::Passthrough)
        }
    }
}

fn try_serve_cached_build_script(
    key_dir: &Path,
    locks_dir: &Path,
    bs_cache: &BuildScriptDaemonCache,
    prepared: &PreparedBuildScript,
) -> stow_types::error::Result<Option<LookupOutcome>> {
    if !key_dir.exists() {
        return Ok(None);
    }
    let out_dir_str = prepared.out_dir.to_string_lossy().into_owned();
    let pinned_slot = pinned_slot_name(&out_dir_str);
    let candidate_slots = [
        (PORTABLE_SLOT_NAME, key_dir.join(PORTABLE_SLOT_NAME)),
        (pinned_slot.as_str(), key_dir.join(&pinned_slot)),
    ];

    for (slot_name, slot_dir) in candidate_slots {
        match read_candidate(
            locks_dir,
            &prepared.cache_key,
            slot_name,
            &slot_dir,
            bs_cache,
            &prepared.real_binary_sha256,
            &prepared.manifest_dir,
            &prepared.out_dir,
            &out_dir_str,
            &prepared.invocation_env,
        ) {
            Ok(Some(manifest)) => {
                #[cfg(target_os = "linux")]
                if !prepared.headers.unchanged().unwrap_or(false) {
                    return Ok(Some(LookupOutcome::Passthrough));
                }
                if !materialize_out_dir(
                    &slot_dir.join(OUT_SUBDIR_NAME),
                    &prepared.out_dir,
                    &manifest.entries,
                    bs_cache.exec_write_gate(),
                )? {
                    continue;
                }
                let stdout = manifest.stdout;
                let stderr = manifest.stderr;
                tracing::debug!(
                    pkg_name = %prepared.pkg_name,
                    pkg_version = %prepared.pkg_version,
                    cache_key = %prepared.cache_key,
                    "served cached crates.io build-script execution"
                );
                return Ok(Some(LookupOutcome::Hit { stdout, stderr }));
            }
            Ok(None) => {}
            Err(error) => {
                tracing::debug!(
                    pkg_name = %prepared.pkg_name,
                    pkg_version = %prepared.pkg_version,
                    cache_key = %prepared.cache_key,
                    error = %error,
                    "cached build-script entry unusable; re-running build script"
                );
            }
        }
    }
    Ok(None)
}

/// Probes toolchains under `invocation_env`, hashes `DEP_*` inputs, and
/// constructs the [`PreparedBuildScript`] carrying the computed cache key.
fn prepare_build_script(
    bs_cache: &BuildScriptDaemonCache,
    cc_cache: &CcDaemonCache,
    toolchain: &BuildToolchain,
    output_roots: &OutputRoots,
    eligible: EligibleBuildScript,
    invocation_env: Vec<(OsString, OsString)>,
    cwd: &Path,
) -> Option<PreparedBuildScript> {
    let real_binary_sha256 = match bs_cache.hash_immutable_binary(&eligible.real_exe) {
        Ok(sha) => sha,
        Err(error) => {
            tracing::debug!(
                pkg_name = %eligible.pkg_name,
                pkg_version = %eligible.pkg_version,
                real_exe = %eligible.real_exe.display(),
                error = %error,
                "failed to hash build-script binary; bypassing build-script cache"
            );
            return None;
        }
    };

    let Some((rustc_verbose, resolved_rustc)) =
        probe_rustc_verbose_under_env(bs_cache, toolchain, &invocation_env, cwd)
    else {
        tracing::debug!(
            pkg_name = %eligible.pkg_name,
            pkg_version = %eligible.pkg_version,
            "failed to probe rustc under build-script env; bypassing build-script cache"
        );
        return None;
    };

    let native_probes = match probe_native_toolchains_under_env(
        bs_cache,
        cc_cache,
        &invocation_env,
        cwd,
    ) {
        Ok(probes) => probes,
        Err(error) => {
            tracing::debug!(
                pkg_name = %eligible.pkg_name,
                pkg_version = %eligible.pkg_version,
                error = %error,
                "failed to probe native toolchains under build-script env; bypassing build-script cache"
            );
            return None;
        }
    };

    #[cfg(target_os = "linux")]
    let (native_probes, headers) = {
        let mut probes = native_probes;
        let headers = bs_cache
            .probe_linux_system_headers_in(Path::new(LINUX_SYSTEM_USR_DIR))
            .inspect_err(
                |error| tracing::debug!(%error, "cannot verify system headers for build script"),
            )
            .ok()?;
        probes.linux_system_headers = headers.digest;
        (probes, headers)
    };

    let hashed_deps = match collect_and_hash_dep_paths(bs_cache, &invocation_env, cwd) {
        Ok(deps) => deps,
        Err(error) => {
            tracing::debug!(
                pkg_name = %eligible.pkg_name,
                pkg_version = %eligible.pkg_version,
                error = %error,
                "failed to hash DEP_* paths; bypassing build-script cache"
            );
            return None;
        }
    };

    let cache_key = compute_cache_key(
        &real_binary_sha256,
        &eligible.pkg_name,
        &eligible.pkg_version,
        &eligible.slot.package,
        &eligible.slot.version,
        &eligible.slot.index_dir,
        &rustc_verbose,
        &native_probes,
        &hashed_deps.hashes,
        &invocation_env,
        output_roots,
    );

    Some(PreparedBuildScript {
        cache_key,
        #[cfg(target_os = "linux")]
        headers,
        pkg_name: eligible.pkg_name,
        pkg_version: eligible.pkg_version,
        real_binary_sha256,
        manifest_dir: eligible.manifest_dir,
        real_exe: eligible.real_exe,
        out_dir: eligible.out_dir,
        cwd: cwd.to_path_buf(),
        invocation_env,
        dep_paths: hashed_deps.granted_paths,
        resolved_rustc,
        compilers: native_probes.compilers,
        apple_sdk_path: native_probes.apple_sdk_path,
    })
}

/// Blocking lookup phase: verify eligibility, probe toolchains strictly under
/// `invocation_env`, hash `DEP_*` contents, compute the cache key, and
/// materialize a valid hit (cleaning `OUT_DIR` and stamping fresh `mtime`
/// under a shared per-slot lock).
#[allow(clippy::too_many_arguments)]
fn lookup_build_script_blocking(
    config: &StowConfig,
    bs_cache: &BuildScriptDaemonCache,
    cc_cache: &CcDaemonCache,
    toolchain: &BuildToolchain,
    registry_sources: &RegistrySources,
    output_roots: &OutputRoots,
    real_executable: &Path,
    args: &[OsString],
    invocation_env: Vec<(OsString, OsString)>,
    cwd: &Path,
) -> stow_types::error::Result<LookupOutcome> {
    let Some(eligible) = resolve_eligible_inputs(
        config,
        registry_sources,
        output_roots,
        real_executable,
        args,
        &invocation_env,
        cwd,
    ) else {
        return Ok(LookupOutcome::Passthrough);
    };

    let Some(prepared) = prepare_build_script(
        bs_cache,
        cc_cache,
        toolchain,
        output_roots,
        eligible,
        invocation_env,
        cwd,
    ) else {
        return Ok(LookupOutcome::Passthrough);
    };

    let root = build_scripts_cache_dir(config);
    let key_dir = root.join(&prepared.cache_key);
    let locks_dir = root.join(LOCKS_SUBDIR_NAME);

    if let Some(outcome) = try_serve_cached_build_script(&key_dir, &locks_dir, bs_cache, &prepared)?
    {
        return Ok(outcome);
    }

    Ok(LookupOutcome::Miss(Box::new(prepared)))
}

/// Record a sandbox-proven build-script execution into
/// `<cache_dir>/local-crates-io/build-scripts/<key>/`. Executions with
/// uncacheable external `rerun-if-changed` dependencies or special files are
/// skipped safely.
fn record_build_script_blocking(
    config: &StowConfig,
    bs_cache: &BuildScriptDaemonCache,
    prepared: &PreparedBuildScript,
    stdout: &[u8],
    stderr: &[u8],
) {
    if !config.cache.local_crates_io {
        return;
    }
    if let Err(error) = try_record_build_script(config, bs_cache, prepared, stdout, stderr) {
        tracing::debug!(
            pkg_name = %prepared.pkg_name,
            pkg_version = %prepared.pkg_version,
            cache_key = %prepared.cache_key,
            error = %error,
            "skipped caching build-script execution"
        );
    }
}

fn try_record_build_script(
    config: &StowConfig,
    bs_cache: &BuildScriptDaemonCache,
    prepared: &PreparedBuildScript,
    stdout: &[u8],
    stderr: &[u8],
) -> stow_types::error::Result<()> {
    #[cfg(target_os = "linux")]
    if !prepared.headers.unchanged()? {
        return Err(stow_types::stow_error!(
            "system headers changed while the build script ran"
        ));
    }
    if prepared
        .compilers
        .iter()
        .any(|driver| !driver.matches(&prepared.invocation_env, &prepared.cwd))
    {
        return Err(stow_types::stow_error!(
            "C/C++ compiler changed while the build script ran"
        ));
    }
    if has_cargo_error_directive(stdout) {
        return Err(stow_types::stow_error!(
            "build script emitted a cargo error directive"
        ));
    }
    let directives = parse_rerun_directives(stdout);
    let external_rerun_files = collect_external_rerun_files(
        bs_cache,
        &directives.rerun_if_changed,
        &prepared.manifest_dir,
        &prepared.out_dir,
    )?;
    let rerun_env_vars =
        collect_rerun_env_vars(&directives.rerun_if_env_changed, &prepared.invocation_env);

    let root = build_scripts_cache_dir(config);
    let staging_root = root.join(STAGING_SUBDIR_NAME);
    let locks_dir = root.join(LOCKS_SUBDIR_NAME);
    fs::create_dir_all(&staging_root).wrap_err_with(|| {
        format!(
            "create build-script cache staging dir {}",
            staging_root.display()
        )
    })?;
    let staging = tempfile::Builder::new()
        .prefix(&format!("{}-", prepared.cache_key))
        .tempdir_in(&staging_root)
        .wrap_err("create temp dir for build-script cache entry")?;
    let staged_out = staging.path().join(OUT_SUBDIR_NAME);
    fs::create_dir_all(&staged_out).wrap_err("create staged build-script out dir")?;

    let out_dir_str = prepared.out_dir.to_string_lossy().into_owned();
    let out_dir_spellings = out_dir_stream_spellings(&prepared.out_dir);
    let needles = out_dir_needles(&prepared.out_dir);
    let (entries, out_dir_pinned) = snapshot_out_dir(
        &prepared.out_dir,
        &staged_out,
        &needles,
        bs_cache.exec_write_gate(),
    )?;
    let stdout_template = rewrite_out_dir_in_stream(stdout, &out_dir_spellings);
    let stderr_template = rewrite_out_dir_in_stream(stderr, &out_dir_spellings);

    let manifest = BuildScriptCacheManifest {
        format_version: BUILD_SCRIPT_CACHE_FORMAT_VERSION,
        pkg_name: prepared.pkg_name.clone(),
        pkg_version: prepared.pkg_version.clone(),
        real_binary_sha256: prepared.real_binary_sha256.clone(),
        stdout_template,
        stderr_template,
        out_dir_pinned,
        recorded_out_dir: out_dir_str.clone(),
        external_rerun_files,
        rerun_env_vars,
        entries,
    };
    let manifest_bytes =
        serde_json::to_vec(&manifest).wrap_err("serialize build-script cache manifest")?;
    fs::write(staging.path().join(MANIFEST_FILE_NAME), manifest_bytes)
        .wrap_err("write build-script cache manifest")?;

    let key_dir = root.join(&prepared.cache_key);
    fs::create_dir_all(&key_dir)
        .wrap_err_with(|| format!("create build-script key dir {}", key_dir.display()))?;
    let slot_name = if out_dir_pinned {
        pinned_slot_name(&out_dir_str)
    } else {
        PORTABLE_SLOT_NAME.to_owned()
    };
    let target_dir = key_dir.join(&slot_name);
    let _write_lock = acquire_slot_exclusive_lock(&locks_dir, &prepared.cache_key, &slot_name)?;
    install_staged_entry_dir(staging.path(), &target_dir, &staging_root)
}

fn slot_lock_path(locks_dir: &Path, cache_key: &str, slot_name: &str) -> PathBuf {
    locks_dir.join(format!("{cache_key}-{slot_name}.lock"))
}

fn acquire_slot_shared_lock(
    locks_dir: &Path,
    cache_key: &str,
    slot_name: &str,
) -> stow_types::error::Result<FileLock> {
    fs::create_dir_all(locks_dir)
        .wrap_err_with(|| format!("create build-script lock dir {}", locks_dir.display()))?;
    let lock_path = slot_lock_path(locks_dir, cache_key, slot_name);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .wrap_err_with(|| format!("open build-script read lock {}", lock_path.display()))?;
    FileLock::shared(file)
        .wrap_err_with(|| format!("lock build-script slot reader {}", lock_path.display()))
}

fn acquire_slot_exclusive_lock(
    locks_dir: &Path,
    cache_key: &str,
    slot_name: &str,
) -> stow_types::error::Result<FileLock> {
    fs::create_dir_all(locks_dir)
        .wrap_err_with(|| format!("create build-script lock dir {}", locks_dir.display()))?;
    let lock_path = slot_lock_path(locks_dir, cache_key, slot_name);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .wrap_err_with(|| format!("open build-script write lock {}", lock_path.display()))?;
    FileLock::exclusive(file)
        .wrap_err_with(|| format!("lock build-script slot writer {}", lock_path.display()))
}

fn install_staged_entry_dir(
    staged_path: &Path,
    target_dir: &Path,
    staging_root: &Path,
) -> stow_types::error::Result<()> {
    let previous = if target_dir
        .try_exists()
        .wrap_err("locate build-script slot")?
    {
        let holder = tempfile::Builder::new()
            .prefix("old-")
            .tempdir_in(staging_root)
            .wrap_err("create temp holder for replaced build-script slot")?;
        let old = holder.path().join("old");
        fs::rename(target_dir, &old)
            .wrap_err_with(|| format!("back up build-script slot {}", target_dir.display()))?;
        Some((holder, old))
    } else {
        None
    };
    if let Err(error) = fs::rename(staged_path, target_dir) {
        if let Some((holder, old)) = previous
            && let Err(rollback) = fs::rename(&old, target_dir)
        {
            let retained = holder.keep();
            return Err(rollback).wrap_err_with(|| {
                format!(
                    "restore build-script slot {} from {} after installation failed: {error}",
                    target_dir.display(),
                    retained.join("old").display()
                )
            });
        }
        return Err(error).wrap_err_with(|| {
            format!(
                "install staged build-script entry {} into {}",
                staged_path.display(),
                target_dir.display()
            )
        });
    }
    Ok(())
}

/// Remove every entry inside `dir` without removing `dir` itself, creating
/// `dir` if it does not yet exist.
fn clear_dir_contents(dir: &Path) -> stow_types::error::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(stow_types::stow_error!(
                "OUT_DIR {} was replaced",
                dir.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return fs::create_dir_all(dir)
                .wrap_err_with(|| format!("create build-script OUT_DIR {}", dir.display()));
        }
        Err(error) => {
            return Err(error).wrap_err_with(|| format!("inspect OUT_DIR {}", dir.display()));
        }
    }
    for entry in fs::read_dir(dir)
        .wrap_err_with(|| format!("read build-script OUT_DIR {}", dir.display()))?
    {
        let entry = entry
            .wrap_err_with(|| format!("read entry in build-script OUT_DIR {}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .wrap_err_with(|| format!("stat entry {} in OUT_DIR", path.display()))?;
        if file_type.is_dir() {
            stow_types::fs::remove_dir_all(&path)
                .wrap_err_with(|| format!("remove stale OUT_DIR subdir {}", path.display()))?;
        } else {
            fs::remove_file(&path)
                .wrap_err_with(|| format!("remove stale OUT_DIR entry {}", path.display()))?;
        }
    }
    Ok(())
}

/// Temporarily relocates any pre-existing contents of `OUT_DIR` into a sibling
/// backup directory via atomic `fs::rename` so a failed, denied, truncated, or
/// aborted confined run (or aborted cache materialization) cleans partial
/// outputs and restores Cargo's prior `OUT_DIR` contents intact (`stow#1924`).
#[derive(Debug)]
struct OutDirBackup {
    out_dir: PathBuf,
    backup_dir: Option<PathBuf>,
    active: bool,
}

impl OutDirBackup {
    /// Ensure `out_dir` exists and is empty, moving any pre-existing direct
    /// children into a sibling `.stow-out-dir-backup-<pid>-*` directory via
    /// atomic `fs::rename`. If any move fails, already-moved entries are moved
    /// back before returning the error.
    fn prepare(out_dir: &Path) -> stow_types::error::Result<Self> {
        fs::create_dir_all(out_dir)
            .wrap_err_with(|| format!("create build-script OUT_DIR {}", out_dir.display()))?;
        let backing_dir = fs::canonicalize(out_dir)
            .wrap_err_with(|| format!("resolve OUT_DIR {}", out_dir.display()))?;
        let mut existing_names: Vec<OsString> = Vec::new();
        for entry in fs::read_dir(&backing_dir)
            .wrap_err_with(|| format!("read build-script OUT_DIR {}", out_dir.display()))?
        {
            let entry = entry.wrap_err_with(|| {
                format!("read entry in build-script OUT_DIR {}", out_dir.display())
            })?;
            existing_names.push(entry.file_name());
        }
        if existing_names.is_empty() {
            return Ok(Self {
                out_dir: backing_dir,
                backup_dir: None,
                active: true,
            });
        }

        let Some(parent) = backing_dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Err(stow_types::stow_error!(
                "build-script OUT_DIR {} has no parent directory for backup",
                out_dir.display()
            ));
        };
        let backup_dir = tempfile::Builder::new()
            .prefix(&format!(".stow-out-dir-backup-{}-", std::process::id()))
            .tempdir_in(parent)
            .wrap_err_with(|| format!("create sibling OUT_DIR backup in {}", parent.display()))?
            .keep();

        for name in existing_names {
            let src = backing_dir.join(&name);
            let dst = backup_dir.join(&name);
            if let Err(error) = fs::rename(&src, &dst) {
                // Only the entries already moved belong to us. Never clear
                // the source or discard an original that failed to move back.
                Self::restore_entries(&backup_dir, &backing_dir).wrap_err_with(|| {
                    format!(
                        "roll back OUT_DIR after moving {} failed: {error}",
                        src.display()
                    )
                })?;
                return Err(error).wrap_err_with(|| {
                    format!(
                        "move pre-existing OUT_DIR entry {} into backup {}",
                        src.display(),
                        dst.display()
                    )
                });
            }
        }

        Ok(Self {
            out_dir: backing_dir,
            backup_dir: Some(backup_dir),
            active: true,
        })
    }

    #[cfg(test)]
    fn backup_dir(&self) -> Option<&Path> {
        self.backup_dir.as_deref()
    }

    /// Commit the fresh `OUT_DIR` contents and remove any sibling backup
    /// directory.
    fn commit(mut self) -> stow_types::error::Result<()> {
        self.active = false;
        let Some(backup_dir) = self.backup_dir.take() else {
            return Ok(());
        };
        stow_types::fs::remove_dir_all(&backup_dir)
            .wrap_err_with(|| format!("remove committed OUT_DIR backup {}", backup_dir.display()))
    }

    /// Clear any partial outputs created in `OUT_DIR`, restore any backed-up
    /// entries into `OUT_DIR`, and remove the sibling backup directory.
    fn restore(mut self) -> stow_types::error::Result<()> {
        self.restore_in_place()
    }

    fn restore_in_place(&mut self) -> stow_types::error::Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        clear_dir_contents(&self.out_dir).wrap_err_with(|| {
            format!(
                "restore OUT_DIR {} from {:?}",
                self.out_dir.display(),
                self.backup_dir
            )
        })?;
        let Some(backup_dir) = self.backup_dir.as_deref() else {
            return Ok(());
        };
        Self::restore_entries(backup_dir, &self.out_dir)
    }

    fn restore_entries(backup_dir: &Path, out_dir: &Path) -> stow_types::error::Result<()> {
        let entries = fs::read_dir(backup_dir)
            .wrap_err_with(|| format!("read OUT_DIR backup dir {}", backup_dir.display()))?;
        let mut first_error: Option<stow_types::error::Error> = None;
        for entry in entries {
            match entry {
                Ok(entry) => {
                    let src = entry.path();
                    let dst = out_dir.join(entry.file_name());
                    if let Err(error) = fs::rename(&src, &dst)
                        && first_error.is_none()
                    {
                        first_error =
                            Some(stow_types::error::Error::from(error).wrap_err(format!(
                                "restore OUT_DIR entry {} from {}",
                                dst.display(),
                                src.display()
                            )));
                    }
                }
                Err(error) if first_error.is_none() => {
                    first_error = Some(stow_types::error::Error::from(error).wrap_err(format!(
                        "read entry in OUT_DIR backup {}",
                        backup_dir.display()
                    )));
                }
                Err(_) => {}
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        fs::remove_dir(backup_dir)
            .wrap_err_with(|| format!("remove restored OUT_DIR backup {}", backup_dir.display()))
    }
}

impl Drop for OutDirBackup {
    fn drop(&mut self) {
        if let Err(error) = self.restore_in_place() {
            tracing::error!(%error, out_dir = %self.out_dir.display(), backup = ?self.backup_dir, "failed to restore cancelled build-script outputs");
        }
    }
}

struct Candidate {
    _slot: FileLock,
    entries: Vec<RecordedOutDirEntry>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn read_candidate(
    locks_dir: &Path,
    cache_key: &str,
    slot_name: &str,
    slot_dir: &Path,
    bs_cache: &BuildScriptDaemonCache,
    expected_binary_sha256: &str,
    current_manifest_dir: &Path,
    current_out_dir: &Path,
    current_out_dir_str: &str,
    invocation_env: &[(OsString, OsString)],
) -> stow_types::error::Result<Option<Candidate>> {
    // Acquire the per-slot shared lock BEFORE checking `slot_dir` so a reader
    // never observes the transient gap while a concurrent writer swaps slots.
    let read_lock = acquire_slot_shared_lock(locks_dir, cache_key, slot_name)?;
    let manifest_path = slot_dir.join(MANIFEST_FILE_NAME);
    let manifest_bytes = match fs::read(&manifest_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).wrap_err_with(|| format!("read {}", manifest_path.display()));
        }
    };
    let manifest: BuildScriptCacheManifest =
        serde_json::from_slice(&manifest_bytes).wrap_err("parse build-script cache manifest")?;
    if manifest.format_version != BUILD_SCRIPT_CACHE_FORMAT_VERSION {
        return Err(stow_types::stow_error!(
            "unsupported build-script cache manifest version {}",
            manifest.format_version
        ));
    }
    if manifest.real_binary_sha256 != expected_binary_sha256 {
        return Ok(None);
    }
    if manifest.out_dir_pinned && manifest.recorded_out_dir != current_out_dir_str {
        return Ok(None);
    }
    let stdout = manifest.stdout_template.render(current_out_dir_str);
    if has_cargo_error_directive(&stdout) {
        return Ok(None);
    }
    for recorded in &manifest.rerun_env_vars {
        let current = lookup_env(invocation_env, &recorded.name)
            .map(crate::daemon::session::os_bytes::encode);
        if current != recorded.value {
            return Ok(None);
        }
    }
    if !manifest.external_rerun_files.is_empty() {
        let normalized_manifest = normalize_lexical(current_manifest_dir);
        let normalized_out = normalize_lexical(current_out_dir);
        let canonical_out = resolve_lenient(current_out_dir);
        for recorded in &manifest.external_rerun_files {
            let declared = recorded.path.resolve(&normalized_manifest);
            if declared.starts_with(&normalized_out) || declared.starts_with(&canonical_out) {
                return Ok(None);
            }
            let Ok(canonical) = fs::canonicalize(&declared) else {
                return Ok(None);
            };
            if canonical.starts_with(&normalized_out) || canonical.starts_with(&canonical_out) {
                return Ok(None);
            }
            let Ok(actual) = bs_cache.sha256_file(&canonical) else {
                return Ok(None);
            };
            if actual != recorded.sha256 {
                return Ok(None);
            }
        }
    }

    // Keep the slot pinned until the caller finishes copying its files.
    Ok(Some(Candidate {
        _slot: read_lock,
        entries: manifest.entries,
        stdout,
        stderr: manifest.stderr_template.render(current_out_dir_str),
    }))
}

fn materialize_out_dir(
    cached_out: &Path,
    current_out_dir: &Path,
    entries: &[RecordedOutDirEntry],
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<bool> {
    for entry in entries {
        if !is_safe_relative_path(&entry.relative_path) {
            return Err(stow_types::stow_error!(
                "refusing unsafe build-script output path {}",
                entry.relative_path.display()
            ));
        }
    }
    let backup = OutDirBackup::prepare(current_out_dir)?;
    if let Err(error) = copy_outputs(cached_out, current_out_dir, entries, exec_write_gate) {
        backup
            .restore()
            .wrap_err_with(|| format!("restore OUT_DIR after cache copy failed: {error}"))?;
        tracing::debug!(%error, "restored previous outputs after cache copy failed");
        return Ok(false);
    }
    backup.commit()?;
    Ok(true)
}

fn copy_outputs(
    cached_out: &Path,
    current_out_dir: &Path,
    entries: &[RecordedOutDirEntry],
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<()> {
    let mut files: Vec<(&Path, bool)> = Vec::new();
    let mut symlinks: Vec<(&Path, &Path)> = Vec::new();
    for entry in entries {
        let dest = current_out_dir.join(&entry.relative_path);
        match &entry.kind {
            RecordedOutDirKind::Dir => {
                fs::create_dir_all(&dest)
                    .wrap_err_with(|| format!("create OUT_DIR subdir {}", dest.display()))?;
            }
            RecordedOutDirKind::File { executable } => {
                if let Some(parent) = dest.parent()
                    && !parent.exists()
                {
                    fs::create_dir_all(parent)
                        .wrap_err_with(|| format!("create OUT_DIR parent {}", parent.display()))?;
                }
                files.push((&entry.relative_path, *executable));
            }
            RecordedOutDirKind::Symlink { target } => {
                if let Some(parent) = dest.parent()
                    && !parent.exists()
                {
                    fs::create_dir_all(parent).wrap_err_with(|| {
                        format!("create OUT_DIR symlink parent {}", parent.display())
                    })?;
                }
                symlinks.push((&entry.relative_path, target));
            }
        }
    }
    materialize_regular_files(cached_out, current_out_dir, &files, exec_write_gate)?;
    for (rel, target) in symlinks {
        materialize_symlink(target, &current_out_dir.join(rel))?;
    }
    Ok(())
}

/// Fan out regular-file materialization across `available_parallelism` threads
/// when an `OUT_DIR` holds many files (e.g. `jemalloc-sys` / `libgit2-sys`).
const PARALLEL_MATERIALIZE_THRESHOLD: usize = 16;

fn materialize_regular_files(
    cached_out: &Path,
    current_out_dir: &Path,
    files: &[(&Path, bool)],
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<()> {
    if files.len() < PARALLEL_MATERIALIZE_THRESHOLD {
        for &(rel, executable) in files {
            materialize_single_file(
                &cached_out.join(rel),
                &current_out_dir.join(rel),
                executable,
                exec_write_gate,
            )?;
        }
        return Ok(());
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(files.len());
    if workers <= 1 {
        for &(rel, executable) in files {
            materialize_single_file(
                &cached_out.join(rel),
                &current_out_dir.join(rel),
                executable,
                exec_write_gate,
            )?;
        }
        return Ok(());
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let first_err: Mutex<Option<stow_types::error::Error>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if first_err
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_some()
                    {
                        break;
                    }
                    let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&(rel, executable)) = files.get(idx) else {
                        break;
                    };
                    if let Err(err) = materialize_single_file(
                        &cached_out.join(rel),
                        &current_out_dir.join(rel),
                        executable,
                        exec_write_gate,
                    ) {
                        {
                            let mut guard = first_err
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if guard.is_none() {
                                *guard = Some(err);
                            }
                        }
                        break;
                    }
                }
            });
        }
    });
    if let Some(err) = first_err
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(err);
    }
    Ok(())
}

fn materialize_single_file(
    src: &Path,
    dest: &Path,
    executable: bool,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<()> {
    let staged = crate::inject::stage_clone_gated(src, dest, executable.then_some(exec_write_gate))
        .wrap_err_with(|| {
            format!(
                "stage cached build-script output {} into {}",
                src.display(),
                dest.display()
            )
        })?;
    let stamped = crate::inject::open_to_read_and_stamp(staged.path())
        .wrap_err_with(|| format!("open staged build-script output for {}", dest.display()))?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = stamped
            .metadata()
            .wrap_err_with(|| format!("stat {}", dest.display()))?
            .permissions();
        if (perms.mode() & 0o111) == 0 {
            perms.set_mode(perms.mode() | 0o111);
            stamped
                .set_permissions(perms)
                .wrap_err_with(|| format!("chmod +x {}", dest.display()))?;
        }
    }
    // Stamp fresh mtime so reflinked files never carry stale cached timestamps
    // that confuse Cargo or downstream build steps (`stow#1881`).
    crate::inject::stamp_materialized_mtime(&stamped, staged.path())?;
    drop(stamped);
    crate::inject::place_staged(staged, dest)
        .wrap_err_with(|| format!("place cached build-script output {}", dest.display()))
}

#[cfg(unix)]
fn materialize_symlink(target: &Path, dest: &Path) -> stow_types::error::Result<()> {
    if fs::symlink_metadata(dest).is_ok() {
        let _ = fs::remove_file(dest);
    }
    std::os::unix::fs::symlink(target, dest).wrap_err_with(|| {
        format!(
            "create cached build-script symlink {} -> {}",
            dest.display(),
            target.display()
        )
    })
}

#[cfg(not(unix))]
fn materialize_symlink(target: &Path, dest: &Path) -> stow_types::error::Result<()> {
    let _ = (target, dest);
    Err(stow_types::stow_error!(
        "build-script symlink outputs are not supported on this platform"
    ))
}

fn snapshot_out_dir(
    out_dir: &Path,
    staged_out: &Path,
    out_dir_needles: &[Vec<u8>],
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<(Vec<RecordedOutDirEntry>, bool)> {
    if !out_dir.is_dir() {
        return Ok((Vec::new(), false));
    }
    let mut entries = Vec::new();
    let mut out_dir_pinned = false;
    for entry in walkdir::WalkDir::new(out_dir).follow_links(false) {
        let entry = entry.wrap_err_with(|| format!("walk OUT_DIR {}", out_dir.display()))?;
        let path = entry.path();
        if path == out_dir {
            continue;
        }
        let rel = path
            .strip_prefix(out_dir)
            .wrap_err("strip OUT_DIR prefix")?
            .to_path_buf();
        let file_type = entry.file_type();
        if file_type.is_dir() {
            fs::create_dir_all(staged_out.join(&rel))
                .wrap_err_with(|| format!("create staged dir {}", rel.display()))?;
            entries.push(RecordedOutDirEntry {
                relative_path: rel,
                kind: RecordedOutDirKind::Dir,
            });
        } else if file_type.is_symlink() {
            let target =
                fs::read_link(path).wrap_err_with(|| format!("read symlink {}", path.display()))?;
            let target_bytes = target.as_os_str().as_encoded_bytes();
            if target.is_absolute()
                || relative_symlink_escapes_out_dir(&rel, &target)
                || contains_any_bytes(target_bytes, out_dir_needles)
            {
                out_dir_pinned = true;
            }
            #[cfg(not(unix))]
            {
                return Err(stow_types::stow_error!(
                    "skipping build-script entry with symlink {} on non-Unix platform",
                    rel.display()
                ));
            }
            #[cfg(unix)]
            entries.push(RecordedOutDirEntry {
                relative_path: rel,
                kind: RecordedOutDirKind::Symlink { target },
            });
        } else if file_type.is_file() {
            if !out_dir_pinned && file_contains_any_bytes(path, out_dir_needles)? {
                out_dir_pinned = true;
            }
            let dest = staged_out.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .wrap_err_with(|| format!("create staged parent {}", parent.display()))?;
            }
            let executable = is_executable_file(path)?;
            let staged = crate::inject::stage_clone_gated(
                path,
                &dest,
                executable.then_some(exec_write_gate),
            )
            .wrap_err_with(|| {
                format!(
                    "stage build-script output {} into {}",
                    path.display(),
                    dest.display()
                )
            })?;
            let (_, staged_path) = staged.into_parts();
            fs::rename(&staged_path, &dest)
                .wrap_err_with(|| format!("place staged build-script output {}", dest.display()))?;
            entries.push(RecordedOutDirEntry {
                relative_path: rel,
                kind: RecordedOutDirKind::File { executable },
            });
        } else {
            return Err(stow_types::stow_error!(
                "build-script output {} is a special filesystem entry",
                path.display()
            ));
        }
    }
    Ok((entries, out_dir_pinned))
}

/// Whether resolving a symlink at `rel_link` (relative to `OUT_DIR`) pointing
/// at `target` ever traverses above `OUT_DIR` (`stow#1881`).
fn relative_symlink_escapes_out_dir(rel_link: &Path, target: &Path) -> bool {
    if target.is_absolute() {
        return true;
    }
    let parent = rel_link.parent().unwrap_or_else(|| Path::new(""));
    let joined = parent.join(target);
    let mut depth: isize = 0;
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

/// Distinct UTF-8 spellings of `out_dir` (raw and canonical, plus verbatim
/// prefix stripped) ordered longest-first for rewriting `stdout` / `stderr`.
fn out_dir_stream_spellings(out_dir: &Path) -> Vec<String> {
    let raw = out_dir.to_string_lossy().into_owned();
    let canonical = resolve_lenient(out_dir).to_string_lossy().into_owned();
    let mut spellings = Vec::new();
    for candidate in [raw, canonical] {
        push_unique_nonempty(&mut spellings, candidate.clone());
        if let Some(stripped) = candidate.strip_prefix(r"\\?\") {
            push_unique_nonempty(&mut spellings, stripped.to_owned());
        }
    }
    spellings.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    spellings
}

fn push_unique_nonempty(list: &mut Vec<String>, value: String) {
    if !value.is_empty() && !list.contains(&value) {
        list.push(value);
    }
}

/// All byte-level encodings of `out_dir` scanned inside `OUT_DIR` files and
/// symlinks: raw, canonicalized, verbatim-stripped, forward-slash,
/// double-backslash escaped, and UTF-16LE (`stow#1881`).
pub fn out_dir_needles(out_dir: &Path) -> Vec<Vec<u8>> {
    let raw = out_dir.to_string_lossy().into_owned();
    let canonical = resolve_lenient(out_dir).to_string_lossy().into_owned();
    out_dir_needles_for_strings(&[raw, canonical])
}

pub fn out_dir_needles_for_strings(candidates: &[String]) -> Vec<Vec<u8>> {
    let mut variants = Vec::new();
    for candidate in candidates {
        push_unique_nonempty(&mut variants, candidate.clone());
        let trimmed = candidate.trim_end_matches(['/', '\\']);
        if trimmed != candidate {
            push_unique_nonempty(&mut variants, trimmed.to_owned());
        }
        if let Some(stripped) = candidate.strip_prefix(r"\\?\") {
            push_unique_nonempty(&mut variants, stripped.to_owned());
            let stripped_trimmed = stripped.trim_end_matches(['/', '\\']);
            if stripped_trimmed != stripped {
                push_unique_nonempty(&mut variants, stripped_trimmed.to_owned());
            }
        }
    }
    let mut all_strings = Vec::new();
    for variant in variants {
        push_unique_nonempty(&mut all_strings, variant.clone());
        if variant.contains('\\') {
            push_unique_nonempty(&mut all_strings, variant.replace('\\', "/"));
            push_unique_nonempty(&mut all_strings, variant.replace('\\', r"\\"));
        }
    }
    let mut needles = Vec::with_capacity(all_strings.len() * 2);
    for text in all_strings {
        let utf8 = text.as_bytes().to_vec();
        if !needles.contains(&utf8) {
            needles.push(utf8);
        }
        let utf16le: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        if !utf16le.is_empty() && !needles.contains(&utf16le) {
            needles.push(utf16le);
        }
    }
    needles
}

/// Literal byte runs separated by an occurrence of the original `OUT_DIR`.
/// No byte sequence in a script's output is reserved.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StreamTemplate(Vec<Vec<u8>>);

impl StreamTemplate {
    fn render(&self, out_dir: &str) -> Vec<u8> {
        self.0.join(out_dir.as_bytes())
    }
}

fn rewrite_out_dir_in_stream(bytes: &[u8], spellings: &[String]) -> StreamTemplate {
    let mut segments = Vec::new();
    let mut remaining = bytes;
    let mut pos = 0;
    while pos < remaining.len() {
        if let Some(path) = spellings
            .iter()
            .find(|s| remaining[pos..].starts_with(s.as_bytes()))
        {
            segments.push(remaining[..pos].to_vec());
            remaining = &remaining[pos + path.len()..];
            pos = 0;
        } else {
            pos += 1;
        }
    }
    segments.push(remaining.to_vec());
    StreamTemplate(segments)
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> stow_types::error::Result<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(path)
        .wrap_err_with(|| format!("stat {}", path.display()))?
        .permissions()
        .mode();
    Ok((mode & 0o111) != 0)
}

#[cfg(not(unix))]
fn is_executable_file(_path: &Path) -> stow_types::error::Result<bool> {
    Ok(false)
}

struct RerunDirectives {
    rerun_if_changed: Vec<String>,
    rerun_if_env_changed: Vec<String>,
}

/// Whether `stdout` contains a Cargo build-script error directive
/// (`cargo::error=...` or `cargo:error=...`).
///
/// Cargo treats any such directive as a build failure even when the build
/// script exits with status `0` (for example `ort-sys` when a download fails
/// inside the network-denied confinement sandbox).
fn has_cargo_error_directive(stdout: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stdout);
    text.lines().any(|raw_line| {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some(rest) = line
            .strip_prefix("cargo::")
            .or_else(|| line.strip_prefix("cargo:"))
        else {
            return false;
        };
        matches!(rest.split_once('='), Some(("error", _)))
    })
}

/// Whether a confined build-script execution succeeded cleanly and may be
/// committed to `OUT_DIR` and cached.
fn confined_run_succeeded_cleanly(
    status: std::process::ExitStatus,
    stdout: &[u8],
    truncated: bool,
    denials: &[String],
) -> bool {
    status.success() && !truncated && denials.is_empty() && !has_cargo_error_directive(stdout)
}

fn parse_rerun_directives(stdout: &[u8]) -> RerunDirectives {
    let mut rerun_if_changed = Vec::new();
    let mut rerun_if_env_changed = Vec::new();
    let text = String::from_utf8_lossy(stdout);
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some(rest) = line
            .strip_prefix("cargo::")
            .or_else(|| line.strip_prefix("cargo:"))
        else {
            continue;
        };
        let Some((key, value)) = rest.split_once('=') else {
            continue;
        };
        match key {
            "rerun-if-changed" => rerun_if_changed.push(value.to_owned()),
            "rerun-if-env-changed" => rerun_if_env_changed.push(value.to_owned()),
            _ => {}
        }
    }
    RerunDirectives {
        rerun_if_changed,
        rerun_if_env_changed,
    }
}

fn collect_external_rerun_files(
    bs_cache: &BuildScriptDaemonCache,
    raw_paths: &[String],
    manifest_dir: &Path,
    out_dir: &Path,
) -> stow_types::error::Result<Vec<RecordedExternalFile>> {
    let normalized_manifest = normalize_lexical(manifest_dir);
    let normalized_out = normalize_lexical(out_dir);
    let canonical_manifest = resolve_lenient(manifest_dir);
    let canonical_out = resolve_lenient(out_dir);
    let mut seen = BTreeMap::new();

    for raw in raw_paths {
        if raw.is_empty() {
            continue;
        }
        let recorded_path = RecordedExternalPath::from_raw(raw);
        let declared = recorded_path.resolve(&normalized_manifest);
        if declared.starts_with(&normalized_out) || declared.starts_with(&canonical_out) {
            continue;
        }
        let manifest_base = if declared.starts_with(&normalized_manifest) {
            Some(normalized_manifest.as_path())
        } else if declared.starts_with(&canonical_manifest) {
            Some(canonical_manifest.as_path())
        } else {
            None
        };
        let canonical = match fs::canonicalize(&declared) {
            Ok(path) => path,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && manifest_base.is_some_and(|base| !has_symlink_under(base, &declared))
                    && resolve_lenient(&declared).starts_with(&canonical_manifest) =>
            {
                continue;
            }
            Err(error) => {
                return Err(stow_types::stow_error!(
                    "external rerun-if-changed path {} is unreadable or missing: {error}",
                    declared.display()
                ));
            }
        };
        if (manifest_base.is_some() && canonical.starts_with(&canonical_manifest))
            || canonical.starts_with(&canonical_out)
        {
            continue;
        }
        let meta = fs::metadata(&canonical).wrap_err_with(|| {
            format!(
                "stat external rerun-if-changed path {}",
                canonical.display()
            )
        })?;
        if !meta.is_file() {
            return Err(stow_types::stow_error!(
                "external rerun-if-changed path {} is not a regular file",
                canonical.display()
            ));
        }
        let digest = bs_cache.sha256_file(&canonical).wrap_err_with(|| {
            format!(
                "hash external rerun-if-changed path {}",
                canonical.display()
            )
        })?;
        seen.insert(recorded_path, digest);
    }

    Ok(seen
        .into_iter()
        .map(|(path, sha256)| RecordedExternalFile { path, sha256 })
        .collect())
}

fn has_symlink_under(base: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(base) else {
        return false;
    };
    let mut cursor = base.to_path_buf();
    for comp in rel.components() {
        cursor.push(comp);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    false
}

fn collect_rerun_env_vars(
    names: &[String],
    invocation_env: &[(OsString, OsString)],
) -> Vec<RecordedEnvVar> {
    let mut recorded = BTreeMap::new();
    for name in names {
        let value = lookup_env(invocation_env, name).map(crate::daemon::session::os_bytes::encode);
        recorded.insert(name.clone(), value);
    }
    recorded
        .into_iter()
        .map(|(name, value)| RecordedEnvVar { name, value })
        .collect()
}

/// Probed native compiler, build-tool, Apple SDK, and Linux system-header
/// fingerprints collected strictly under `invocation_env`.
#[derive(Debug, Default)]
struct NativeToolchainProbes {
    compiler_fingerprints: Vec<(String, Vec<u8>)>,
    tool_fingerprints: Vec<(String, Vec<u8>)>,
    apple_sdk: Option<(Vec<u8>, Vec<u8>)>,
    linux_system_headers: Option<[u8; 32]>,
    compilers: Vec<CompilerSelection>,
    apple_sdk_path: Option<PathBuf>,
}

/// A script may select a different rustc even through the session's
/// launcher. Reuse a probe only after resolving the script's own compiler.
fn probe_rustc_verbose_under_env(
    bs_cache: &BuildScriptDaemonCache,
    toolchain: &BuildToolchain,
    invocation_env: &[(OsString, OsString)],
    cwd: &Path,
) -> Option<(Vec<u8>, Option<PathBuf>)> {
    let path = lookup_env(invocation_env, "PATH");
    let resolved = if let Some(raw) = lookup_env(invocation_env, "RUSTC").filter(|v| !v.is_empty())
    {
        resolve_program_in_env(raw, path, cwd)?
    } else if let Ok(rustc) = which::which_in("rustc", path, cwd) {
        rustc
    } else {
        // With no compiler available to the script, only the session's
        // toolchain applies. A different selector cannot be verified.
        return ["RUSTUP_TOOLCHAIN", "RUSTUP_HOME"]
            .into_iter()
            .all(|key| lookup_env(invocation_env, key) == toolchain.env().var_os(key))
            .then(|| (toolchain.vv().as_bytes().to_vec(), None));
    };
    let vv = bs_cache.rustc_verbose_under_env(&resolved, invocation_env, cwd)?;
    Some((vv, Some(resolved)))
}

fn resolve_program_in_env(raw: &OsStr, path_env: Option<&OsStr>, cwd: &Path) -> Option<PathBuf> {
    let as_path = Path::new(raw);
    if as_path.components().count() > 1 {
        let resolved = resolve_against_cwd(as_path, cwd);
        if resolved.is_file() {
            return Some(resolved);
        }
    }
    which::which_in(raw, path_env, cwd).ok()
}

fn extract_executable_token(raw: &OsStr, cwd: &Path) -> Option<OsString> {
    if raw.is_empty() {
        return None;
    }
    let direct = resolve_against_cwd(Path::new(raw), cwd);
    if direct.is_file() {
        return Some(raw.to_os_string());
    }
    let Some(text) = raw.to_str() else {
        return Some(raw.to_os_string());
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let token = trimmed.split_whitespace().next()?;
    Some(OsString::from(token))
}

fn probe_native_toolchains_under_env(
    bs_cache: &BuildScriptDaemonCache,
    cc_cache: &CcDaemonCache,
    invocation_env: &[(OsString, OsString)],
    cwd: &Path,
) -> Result<NativeToolchainProbes, String> {
    let mut probes = NativeToolchainProbes::default();
    let path_env = lookup_env(invocation_env, "PATH");
    let target_str = lookup_env(invocation_env, "TARGET").and_then(OsStr::to_str);
    let host_str = lookup_env(invocation_env, "HOST").and_then(OsStr::to_str);

    probe_c_compilers_under_env(
        cc_cache,
        invocation_env,
        path_env,
        target_str,
        host_str,
        cwd,
        &mut probes,
    )?;
    probe_build_tools_under_env(bs_cache, invocation_env, path_env, cwd, &mut probes);
    probe_apple_sdk_under_env(
        bs_cache,
        invocation_env,
        path_env,
        target_str,
        cwd,
        &mut probes,
    );
    Ok(probes)
}

fn collect_c_compiler_candidates(
    invocation_env: &[(OsString, OsString)],
    target_str: Option<&str>,
    host_str: Option<&str>,
    cwd: &Path,
) -> Vec<(String, OsString)> {
    let mut cc_candidates: Vec<(String, OsString)> = Vec::new();
    let mut found_c_var = false;
    let mut found_cxx_var = false;

    let mut push_compiler_var = |var_name: &str, is_cxx: bool| {
        if let Some(raw) = lookup_env(invocation_env, var_name)
            && !raw.is_empty()
            && !is_stow_cc_shim(raw)
            && let Some(prog) = extract_executable_token(raw, cwd)
            && !is_stow_cc_shim(&prog)
        {
            if is_cxx {
                found_cxx_var = true;
            } else {
                found_c_var = true;
            }
            cc_candidates.push((var_name.to_owned(), prog));
        }
    };

    push_compiler_var("STOW_REAL_CC", false);
    push_compiler_var("STOW_REAL_CXX", true);
    if let Some(target) = target_str {
        let target_u = target.replace(['-', '.'], "_");
        push_compiler_var(&format!("CC_{target_u}"), false);
        push_compiler_var(&format!("CC_{target}"), false);
        push_compiler_var(&format!("CXX_{target_u}"), true);
        push_compiler_var(&format!("CXX_{target}"), true);
    }
    if let Some(host) = host_str
        && host_str != target_str
    {
        let host_u = host.replace(['-', '.'], "_");
        push_compiler_var(&format!("CC_{host_u}"), false);
        push_compiler_var(&format!("CC_{host}"), false);
        push_compiler_var(&format!("CXX_{host_u}"), true);
        push_compiler_var(&format!("CXX_{host}"), true);
    }
    push_compiler_var("TARGET_CC", false);
    push_compiler_var("HOST_CC", false);
    push_compiler_var("TARGET_CXX", true);
    push_compiler_var("HOST_CXX", true);
    push_compiler_var("CC", false);
    push_compiler_var("CXX", true);

    #[cfg(unix)]
    {
        let path = lookup_env(invocation_env, "PATH");
        // Rust-only hosts may have no default C or C++ driver.
        for (explicit, label, program) in [
            (found_c_var, "default_cc", "cc"),
            (found_cxx_var, "default_cxx", "c++"),
        ] {
            if !explicit && which::which_in(program, path, cwd).is_ok() {
                cc_candidates.push((label.to_owned(), OsString::from(program)));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (found_c_var, found_cxx_var);

    cc_candidates
}

fn probe_c_compilers_under_env(
    cc_cache: &CcDaemonCache,
    invocation_env: &[(OsString, OsString)],
    path_env: Option<&OsStr>,
    target_str: Option<&str>,
    host_str: Option<&str>,
    cwd: &Path,
    probes: &mut NativeToolchainProbes,
) -> Result<(), String> {
    let mut probe = |label: String, compiler: &OsStr, env| {
        let Some(driver) =
            CompilerSelection::resolve(cc_cache, compiler, env, invocation_env, path_env, cwd)
        else {
            return Err(format!(
                "cannot identify {label} compiler {}",
                compiler.display()
            ));
        };
        let fingerprint = driver
            .probe(invocation_env, cwd)
            .map_err(|e| format!("probe {label}: {e}"))?;
        probes.compiler_fingerprints.push((label, fingerprint));
        probes.compilers.push(driver);
        Ok(())
    };
    for (label, prog) in collect_c_compiler_candidates(invocation_env, target_str, host_str, cwd) {
        probe(label, &prog, Vec::new())?;
    }
    #[cfg(windows)]
    if target_str
        .into_iter()
        .chain(host_str)
        .any(|t| t.to_ascii_lowercase().contains("msvc"))
    {
        let resolved = crate::cc::resolve_compiler(crate::cc::CcKind::C, target_str)
            .map_err(|e| format!("resolve MSVC compiler: {e}"))?;
        probe("msvc_cl".to_owned(), &resolved.program, resolved.env)?;
    }
    Ok(())
}

fn probe_build_tools_under_env(
    bs_cache: &BuildScriptDaemonCache,
    invocation_env: &[(OsString, OsString)],
    path_env: Option<&OsStr>,
    cwd: &Path,
    probes: &mut NativeToolchainProbes,
) {
    for tool in ["cmake", "pkg-config", "protoc"] {
        if let Ok(resolved) = which::which_in(tool, path_env, cwd)
            && let Some(version) =
                bs_cache.probe_tool_version_under_env(tool, &resolved, invocation_env, cwd)
        {
            probes.tool_fingerprints.push((tool.to_owned(), version));
        }
    }
    if let Some(clang_path) = lookup_env(invocation_env, "CLANG_PATH").filter(|v| !v.is_empty()) {
        if let Some(resolved) = resolve_program_in_env(clang_path, path_env, cwd)
            && let Some(version) =
                bs_cache.probe_tool_version_under_env("CLANG_PATH", &resolved, invocation_env, cwd)
        {
            probes
                .tool_fingerprints
                .push(("CLANG_PATH".to_owned(), version));
        }
    } else if let Ok(resolved) = which::which_in("clang", path_env, cwd)
        && let Some(version) =
            bs_cache.probe_tool_version_under_env("clang", &resolved, invocation_env, cwd)
    {
        probes.tool_fingerprints.push(("clang".to_owned(), version));
    }
    if let Some(libclang_raw) =
        lookup_env(invocation_env, "LIBCLANG_PATH").filter(|v| !v.is_empty())
    {
        let libclang_path = resolve_against_cwd(Path::new(libclang_raw), cwd);
        if let Some(digest) = hash_libclang_path(bs_cache, &libclang_path) {
            probes
                .tool_fingerprints
                .push(("LIBCLANG_PATH".to_owned(), digest));
        }
    }
}

fn probe_apple_sdk_under_env(
    bs_cache: &BuildScriptDaemonCache,
    invocation_env: &[(OsString, OsString)],
    path_env: Option<&OsStr>,
    target_str: Option<&str>,
    cwd: &Path,
    probes: &mut NativeToolchainProbes,
) {
    let apple_applicable = cfg!(target_os = "macos")
        || lookup_env(invocation_env, "SDKROOT").is_some()
        || lookup_env(invocation_env, "DEVELOPER_DIR").is_some()
        || target_str.is_some_and(|t| t.contains("apple"));
    if !apple_applicable {
        return;
    }
    let xcrun = which::which_in("xcrun", path_env, cwd).ok().or_else(|| {
        let sys_xcrun = PathBuf::from("/usr/bin/xcrun");
        sys_xcrun.is_file().then_some(sys_xcrun)
    });
    if let Some(xcrun) = xcrun {
        let sdk_arg = if lookup_env(invocation_env, "SDKROOT").is_some() {
            None
        } else {
            target_str.and_then(apple_sdk_name_for_target)
        };
        if let Some((sdk_ver, sdk_path)) =
            bs_cache.probe_apple_sdk_under_env(&xcrun, sdk_arg, invocation_env, cwd)
        {
            if let Ok(path_str) = std::str::from_utf8(&sdk_path) {
                let candidate = PathBuf::from(path_str);
                if candidate.exists() {
                    probes.apple_sdk_path = Some(candidate);
                }
            }
            probes.apple_sdk = Some((sdk_ver, sdk_path));
        }
    }
}

fn apple_sdk_name_for_target(target: &str) -> Option<&'static str> {
    if target.contains("-apple-ios-sim") || target == "x86_64-apple-ios" {
        Some("iphonesimulator")
    } else if target.contains("-apple-ios") {
        Some("iphoneos")
    } else if target.contains("-apple-tvos-sim") || target == "x86_64-apple-tvos" {
        Some("appletvsimulator")
    } else if target.contains("-apple-tvos") {
        Some("appletvos")
    } else if target.contains("-apple-watchos-sim") || target == "x86_64-apple-watchos-sim" {
        Some("watchsimulator")
    } else if target.contains("-apple-watchos") {
        Some("watchos")
    } else if target.contains("-apple-visionos-sim") {
        Some("xrsimulator")
    } else if target.contains("-apple-visionos") {
        Some("xros")
    } else {
        None
    }
}

fn hash_libclang_path(bs_cache: &BuildScriptDaemonCache, path: &Path) -> Option<Vec<u8>> {
    let meta = fs::metadata(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    if meta.is_file() {
        let digest = bs_cache.sha256_file(path).ok()?;
        hash_field(&mut hasher, b"file", digest.as_bytes());
        return Some(hasher.finalize().as_bytes().to_vec());
    }
    if meta.is_dir() {
        let mut entries: Vec<(String, PathBuf)> = fs::read_dir(path)
            .ok()?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let lower = name.to_ascii_lowercase();
                if lower.contains("clang") {
                    Some((name, entry.path()))
                } else {
                    None
                }
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, child) in entries {
            if let Ok(child_meta) = fs::metadata(&child)
                && child_meta.is_file()
                && let Ok(digest) = bs_cache.sha256_file(&child)
            {
                hash_field(&mut hasher, b"lib_name", name.as_bytes());
                hash_field(&mut hasher, b"lib_sha256", digest.as_bytes());
            }
        }
        return Some(hasher.finalize().as_bytes().to_vec());
    }
    None
}

struct HashedDepPaths {
    hashes: Vec<(String, Vec<u8>)>,
    granted_paths: Vec<PathBuf>,
}

/// Deterministically hash the contents of every `DEP_*` environment variable in
/// `invocation_env` whose value points to an existing file or directory on disk
/// (`stow#1881`).
fn collect_and_hash_dep_paths(
    bs_cache: &BuildScriptDaemonCache,
    invocation_env: &[(OsString, OsString)],
    cwd: &Path,
) -> stow_types::error::Result<HashedDepPaths> {
    let mut dep_vars: Vec<(String, &OsStr)> = invocation_env
        .iter()
        .filter_map(|(k, v)| {
            let name = k.to_str()?;
            if env_name::starts_with(name, "DEP_") && !v.is_empty() {
                Some((env_name::canonical(name), v.as_os_str()))
            } else {
                None
            }
        })
        .collect();
    dep_vars.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hashes = Vec::new();
    let mut granted_paths = Vec::new();
    for (name, val) in dep_vars {
        let raw = Path::new(val);
        if !raw.is_absolute() && raw.components().count() <= 1 {
            continue;
        }
        let resolved = resolve_against_cwd(raw, cwd);
        match fs::symlink_metadata(&resolved) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => continue,
        }
        let canonical = fs::canonicalize(&resolved)
            .wrap_err_with(|| format!("canonicalize DEP_* path {}", resolved.display()))?;
        let digest = hash_dep_path_contents(bs_cache, &canonical)?;
        hashes.push((name, digest));
        if !granted_paths.contains(&canonical) {
            granted_paths.push(canonical);
        }
    }
    Ok(HashedDepPaths {
        hashes,
        granted_paths,
    })
}

fn hash_dep_path_contents(
    bs_cache: &BuildScriptDaemonCache,
    canonical: &Path,
) -> stow_types::error::Result<Vec<u8>> {
    let meta = fs::metadata(canonical)
        .wrap_err_with(|| format!("stat DEP_* path {}", canonical.display()))?;
    let mut hasher = blake3::Hasher::new();
    if meta.is_file() {
        let sha = bs_cache
            .sha256_file(canonical)
            .wrap_err_with(|| format!("hash DEP_* file {}", canonical.display()))?;
        hash_field(&mut hasher, b"dep_file", sha.as_bytes());
        return Ok(hasher.finalize().as_bytes().to_vec());
    }
    if !meta.is_dir() {
        return Err(stow_types::stow_error!(
            "DEP_* path {} is neither a regular file nor a directory",
            canonical.display()
        ));
    }
    let mut entries: Vec<(Vec<u8>, u8, Vec<u8>)> = Vec::new();
    for entry in walkdir::WalkDir::new(canonical).follow_links(false) {
        let entry = entry.wrap_err_with(|| format!("walk DEP_* dir {}", canonical.display()))?;
        let path = entry.path();
        if path == canonical {
            continue;
        }
        let rel = path
            .strip_prefix(canonical)
            .wrap_err("strip DEP_* root prefix")?;
        let rel_bytes = canonical_relative_path_bytes(rel);
        let ft = entry.file_type();
        if ft.is_dir() {
            entries.push((rel_bytes, 1, Vec::new()));
        } else if ft.is_file() {
            let sha = bs_cache
                .sha256_file(path)
                .wrap_err_with(|| format!("hash DEP_* file {}", path.display()))?;
            entries.push((rel_bytes, 2, sha.into_bytes()));
        } else if ft.is_symlink() {
            let target = fs::read_link(path)
                .wrap_err_with(|| format!("read DEP_* symlink {}", path.display()))?;
            let mut payload = target.as_os_str().as_encoded_bytes().to_vec();
            if let Ok(resolved_meta) = fs::metadata(path)
                && resolved_meta.is_file()
            {
                let sha = bs_cache
                    .sha256_file(path)
                    .wrap_err_with(|| format!("hash DEP_* symlink target {}", path.display()))?;
                payload.push(0);
                payload.extend_from_slice(sha.as_bytes());
            }
            entries.push((rel_bytes, 3, payload));
        } else {
            return Err(stow_types::stow_error!(
                "DEP_* entry {} is a special filesystem entry",
                path.display()
            ));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    hasher.update(b"dep_dir\0");
    for (rel_bytes, kind, payload) in entries {
        hash_field(&mut hasher, b"rel", &rel_bytes);
        hasher.update(&[kind]);
        hash_field(&mut hasher, b"val", &payload);
    }
    Ok(hasher.finalize().as_bytes().to_vec())
}

fn canonical_relative_path_bytes(rel: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, comp) in rel.components().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(comp.as_os_str().as_encoded_bytes());
    }
    out
}

#[cfg(test)]
fn fingerprint_include_dir(root: &Path) -> Option<[u8; 32]> {
    scan_include_dir(root, &|_| Ok(())).ok()
}

#[cfg(any(target_os = "linux", test))]
fn hash_header_file(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // A concurrent replacement must not turn the scan into a blocking FIFO read.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(format!(
            "expected regular file {}",
            path.display()
        )));
    }
    crate::toolchain::hash_reader(file)
}

#[cfg(any(target_os = "linux", test))]
struct HeaderInput {
    path: PathBuf,
    link: Option<(PathBuf, PathBuf)>,
    meta: fs::Metadata,
    digest: Option<[u8; 32]>,
}

#[cfg(any(target_os = "linux", test))]
impl HeaderInput {
    fn read(
        entry: &fs::DirEntry,
        watch: &impl Fn(&Path) -> std::io::Result<()>,
    ) -> std::io::Result<Self> {
        let path = entry.path();
        let mut meta = entry.metadata()?;
        let link = if meta.is_symlink() {
            watch(&path)?;
            let link = fs::read_link(&path)?;
            let target = path.canonicalize()?;
            meta = target.symlink_metadata()?;
            Some((link, target))
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                // Changes through another name need not notify this directory.
                if meta.is_file() && meta.nlink() > 1 {
                    watch(&path)?;
                }
            }
            None
        };
        let input = link.as_ref().map_or(&path, |(_, target)| target);
        let digest = if meta.is_file() {
            Some(hash_header_file(input)?)
        } else if meta.is_dir() {
            None
        } else {
            return Err(std::io::Error::other(format!(
                "special file {}",
                input.display()
            )));
        };
        Ok(Self {
            path,
            link,
            meta,
            digest,
        })
    }

    fn append(&self, root: &Path, hasher: &mut blake3::Hasher) -> std::io::Result<()> {
        let rel = self.path.strip_prefix(root).expect("walk stays below root");
        hash_field(hasher, b"rel", &canonical_relative_path_bytes(rel));
        if let Some((link, target)) = &self.link {
            hash_field(hasher, b"sym", link.as_os_str().as_encoded_bytes());
            hash_field(hasher, b"target", target.as_os_str().as_encoded_bytes());
        }
        let modified = self
            .meta
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(std::io::Error::other)?;
        hasher.update(&modified.as_nanos().to_le_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            hasher.update(&self.meta.ctime().to_le_bytes());
            hasher.update(&self.meta.ctime_nsec().to_le_bytes());
            hasher.update(&self.meta.ino().to_le_bytes());
        }
        if let Some(digest) = &self.digest {
            hash_field(hasher, b"file", digest);
        } else {
            hasher.update(b"dir\0");
        }
        Ok(())
    }
}

/// Keep the blocking executor free for existing sandboxes. The lookup already
/// runs on that executor, so waiting for nested work there could starve it.
#[cfg(any(target_os = "linux", test))]
fn scan_include_dir(
    root: &Path,
    watch: &(impl Fn(&Path) -> std::io::Result<()> + Sync),
) -> std::io::Result<[u8; 32]> {
    let workers = std::thread::available_parallelism()?.get();
    std::thread::scope(|scope| {
        let (send, jobs) =
            smol::channel::bounded::<(fs::DirEntry, std::sync::mpsc::Sender<_>)>(workers);
        for _ in 0..workers {
            let jobs = jobs.clone();
            std::thread::Builder::new().spawn_scoped(scope, move || {
                while let Ok((entry, reply)) = jobs.recv_blocking() {
                    if reply.send(HeaderInput::read(&entry, watch)).is_err() {
                        break;
                    }
                }
            })?;
        }
        drop(jobs);
        scan_header_tree(root, watch, workers, |entry| {
            let (reply, result) = std::sync::mpsc::channel();
            send.send_blocking((entry, reply))
                .expect("header workers live through the scan");
            move || {
                result
                    .recv()
                    .expect("each header worker returns its result")
            }
        })
    })
}

/// Discover the next directory without waiting on file contents. The sorted
/// stack still selects the same path when two names reach the same tree.
#[cfg(any(target_os = "linux", test))]
fn scan_header_tree<F: FnOnce() -> std::io::Result<HeaderInput>>(
    root: &Path,
    watch: &impl Fn(&Path) -> std::io::Result<()>,
    workers: usize,
    submit: impl Fn(fs::DirEntry) -> F,
) -> std::io::Result<[u8; 32]> {
    let mut visited = std::collections::BTreeSet::new();
    let mut dirs = vec![root.to_owned()];
    let mut pending = std::collections::VecDeque::new();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"include-dir-v2\0");
    let mut fold = |(directory, read): (bool, F)| {
        let input = read()?;
        if directory != input.meta.is_dir() {
            return Err(std::io::Error::other(format!(
                "header entry changed type during fingerprinting: {}",
                input.path.display()
            )));
        }
        input.append(root, &mut hasher)
    };
    while let Some(dir) = dirs.pop() {
        watch(&dir)?;
        if !visited.insert(dir.canonicalize()?) {
            continue;
        }
        let mut entries = fs::read_dir(&dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_cached_key(fs::DirEntry::file_name);
        // Carry the current directory and one result per worker across the
        // boundary. The bounded job queue limits work in flight, and even
        // with a stalled first file we buffer at most two directories plus
        // that allowance, never the whole tree.
        let drain = pending.len().saturating_sub(workers);
        for entry in entries {
            let kind = entry.file_type()?;
            let directory =
                kind.is_dir() || (kind.is_symlink() && entry.path().metadata()?.is_dir());
            if directory {
                dirs.push(entry.path());
            }
            pending.push_back((directory, submit(entry)));
        }
        pending.drain(..drain).try_for_each(&mut fold)?;
    }
    pending.into_iter().try_for_each(fold)?;
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(any(target_os = "linux", test))]
fn is_directory(
    path: &Path,
    watch: &impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<bool> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_symlink() => {
            watch(path)?;
            Ok(path.metadata()?.is_dir())
        }
        Ok(meta) => Ok(meta.is_dir()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(any(target_os = "linux", test))]
fn collect_linux_system_roots(
    usr_root: &Path,
    watch: &impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<Vec<PathBuf>> {
    // Watch the parents too, including multiarch directories with no
    // pkgconfig subdirectory yet. Missing roots are themselves inputs.
    watch(usr_root)?;
    let mut candidates = vec![usr_root.join("include")];
    for name in ["share", "lib", "lib64"] {
        let parent = usr_root.join(name);
        if !is_directory(&parent, watch)? {
            continue;
        }
        watch(&parent)?;
        candidates.push(parent.join("pkgconfig"));
        if name != "lib" {
            continue;
        }
        for entry in fs::read_dir(&parent)? {
            let entry = entry?;
            if entry.file_name() == "pkgconfig" {
                continue;
            }
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() || (kind.is_symlink() && is_directory(&path, watch)?) {
                watch(&path)?;
                candidates.push(path.join("pkgconfig"));
            }
        }
    }
    candidates.sort_unstable();
    Ok(candidates)
}

#[cfg(test)]
fn fingerprint_linux_system_headers(usr_root: &Path) -> Result<Option<[u8; 32]>, String> {
    scan_linux_system_headers(usr_root, &|_| Ok(()))
}

#[cfg(any(target_os = "linux", test))]
fn scan_linux_system_headers(
    usr_root: &Path,
    watch: &(impl Fn(&Path) -> std::io::Result<()> + Sync),
) -> Result<Option<[u8; 32]>, String> {
    let roots = collect_linux_system_roots(usr_root, watch)
        .map_err(|e| format!("discover system headers under {}: {e}", usr_root.display()))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"linux-system-headers-v2\0");
    let mut found = false;
    for root in roots {
        let failure = |e| format!("fingerprint system root {}: {e}", root.display());
        if !is_directory(&root, watch).map_err(failure)? {
            continue;
        }
        let digest = scan_include_dir(&root, watch).map_err(failure)?;
        let rel = root.strip_prefix(usr_root).expect("system root under usr");
        hash_field(&mut hasher, b"root", &canonical_relative_path_bytes(rel));
        hash_field(&mut hasher, b"digest", &digest);
        found = true;
    }
    Ok(found.then(|| *hasher.finalize().as_bytes()))
}

#[allow(clippy::too_many_arguments)]
fn compute_cache_key(
    real_binary_sha256: &str,
    pkg_name: &str,
    pkg_version: &str,
    slot_package: &str,
    slot_version: &str,
    slot_index_dir: &str,
    rustc_verbose: &[u8],
    native_probes: &NativeToolchainProbes,
    dep_hashes: &[(String, Vec<u8>)],
    invocation_env: &[(OsString, OsString)],
    output_roots: &OutputRoots,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CACHE_KEY_DOMAIN);
    hash_field(&mut hasher, b"bin", real_binary_sha256.as_bytes());
    hash_field(&mut hasher, b"pkg", pkg_name.as_bytes());
    hash_field(&mut hasher, b"ver", pkg_version.as_bytes());
    hash_field(&mut hasher, b"slot_pkg", slot_package.as_bytes());
    hash_field(&mut hasher, b"slot_ver", slot_version.as_bytes());
    hash_field(&mut hasher, b"slot_idx", slot_index_dir.as_bytes());
    hash_field(&mut hasher, b"rustc", rustc_verbose);
    for (label, fp) in &native_probes.compiler_fingerprints {
        hash_field(&mut hasher, b"cc_label", label.as_bytes());
        hash_field(&mut hasher, b"cc_fp", fp);
    }
    for (label, version) in &native_probes.tool_fingerprints {
        hash_field(&mut hasher, b"tool_label", label.as_bytes());
        hash_field(&mut hasher, b"tool_ver", version);
    }
    if let Some((sdk_ver, sdk_path)) = &native_probes.apple_sdk {
        hash_field(&mut hasher, b"apple_sdk_ver", sdk_ver);
        hash_field(&mut hasher, b"apple_sdk_path", sdk_path);
    }
    if let Some(headers_digest) = &native_probes.linux_system_headers {
        hash_field(&mut hasher, b"linux_system_headers", headers_digest);
    }
    for (name, digest) in dep_hashes {
        hash_field(&mut hasher, b"dep_name", name.as_bytes());
        hash_field(&mut hasher, b"dep_digest", digest);
    }
    let heel_sandboxed = lookup_env(invocation_env, "HEEL_IPC_ENDPOINT").is_some();
    let mut sorted_env: Vec<(&[u8], std::borrow::Cow<'_, [u8]>)> = invocation_env
        .iter()
        .filter(|(k, _)| !is_excluded_env_var(k))
        .map(|(k, v)| {
            (
                k.as_encoded_bytes(),
                normalize_env_value_for_key(k, v, output_roots, heel_sandboxed),
            )
        })
        .collect();
    sorted_env.sort_unstable();
    for (k, v) in sorted_env {
        hash_field(&mut hasher, b"env_k", k);
        hash_field(&mut hasher, b"env_v", &v);
    }
    hasher.finalize().to_hex().to_string()
}

fn hash_field(hasher: &mut blake3::Hasher, tag: &[u8], bytes: &[u8]) {
    hasher.update(tag);
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Sentinel replacing `heel`'s ephemeral loopback audit proxy URL
/// (`http://127.0.0.1:<port>` or `http://[::1]:<port>`) in proxy env vars
/// when running inside a `heel` sandbox.
const HEEL_LOOPBACK_PROXY_SENTINEL: &[u8] = b"__STOW_HEEL_LOOPBACK_PROXY__";

const fn is_proxy_env_var(name: &str) -> bool {
    name.eq_ignore_ascii_case("HTTP_PROXY") || name.eq_ignore_ascii_case("HTTPS_PROXY")
}

fn is_loopback_http_proxy(value: &OsStr) -> bool {
    let Some(text) = value.to_str() else {
        return false;
    };
    let Some(rest) = text
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| text.strip_prefix("http://[::1]:"))
    else {
        return false;
    };
    let port = rest.strip_suffix('/').unwrap_or(rest);
    !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_heel_shim_path_entry(entry: &Path) -> bool {
    entry
        .components()
        .any(|comp| comp.as_os_str() == OsStr::new(".heel"))
}

/// Cargo prepends `<build_dir>/<profile>/deps` and `<build_dir>/<profile>` to
/// the dynamic loader search path (`DYLD_FALLBACK_LIBRARY_PATH` /
/// `LD_LIBRARY_PATH` / `PATH` on Windows) before spawning a build script, and
/// `heel` prepends its per-sandbox `.heel/wrappers` dir to `PATH` and sets
/// loopback proxy env vars with an ephemeral port per sandbox. Normalize those
/// ephemeral per-invocation segments while preserving every system, sysroot,
/// and user-configured directory or proxy.
fn normalize_env_value_for_key<'a>(
    name: &OsStr,
    value: &'a OsStr,
    output_roots: &OutputRoots,
    heel_sandboxed: bool,
) -> std::borrow::Cow<'a, [u8]> {
    if heel_sandboxed
        && name.to_str().is_some_and(is_proxy_env_var)
        && is_loopback_http_proxy(value)
    {
        return std::borrow::Cow::Borrowed(HEEL_LOOPBACK_PROXY_SENTINEL);
    }
    let is_loader_path = name.to_str().is_some_and(|s| {
        env_name::eq_any(
            s,
            &[
                "PATH",
                "LD_LIBRARY_PATH",
                "DYLD_LIBRARY_PATH",
                "DYLD_FALLBACK_LIBRARY_PATH",
            ],
        )
    });
    if !is_loader_path {
        return std::borrow::Cow::Borrowed(value.as_encoded_bytes());
    }
    let mut kept = Vec::new();
    let mut stripped_any = false;
    for entry in std::env::split_paths(value) {
        if !entry.as_os_str().is_empty()
            && (path_within_output_roots(&entry, output_roots)
                || (heel_sandboxed && is_heel_shim_path_entry(&entry)))
        {
            stripped_any = true;
        } else {
            kept.push(entry);
        }
    }
    if !stripped_any {
        return std::borrow::Cow::Borrowed(value.as_encoded_bytes());
    }
    let joined = std::env::join_paths(kept).map_or_else(
        |_| value.as_encoded_bytes().to_vec(),
        OsString::into_encoded_bytes,
    );
    std::borrow::Cow::Owned(joined)
}

/// Per-session SSH/terminal environment variables stripped from confined
/// build-script executions and excluded from the build-script cache key so
/// reconnecting SSH or opening a new terminal/tmux pane never busts cached
/// crates.io build scripts.
const VOLATILE_SESSION_ENV_VARS: &[&str] = &[
    "SSH_CLIENT",
    "SSH_CONNECTION",
    "SSH_TTY",
    "SSH_AUTH_SOCK",
    "TMUX",
    "TMUX_PANE",
    "TERM_SESSION_ID",
    "ITERM_SESSION_ID",
    "WINDOWID",
    "GPG_TTY",
];

const EXCLUDED_ENV_VAR_NAMES: &[&str] = &[
    "OUT_DIR",
    "NUM_JOBS",
    "CARGO_MAKEFLAGS",
    "MAKELEVEL",
    "PWD",
    "OLDPWD",
    "SHLVL",
    "_",
    "TMPDIR",
    "TEMPDIR",
    "TEMP",
    "TMP",
    "CARGO_TARGET_TMPDIR",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
];

/// Environment variables that vary per invocation without changing a crates.io
/// build script's semantics. Everything else — including `MAKEFLAGS` and
/// `MFLAGS` (which steer child `make` invocations), `CARGO_FEATURE_*`,
/// `CARGO_CFG_*`, `DEP_*`, `OPT_LEVEL`, `DEBUG`, `PROFILE`, `TARGET`, `HOST`,
/// `RUSTFLAGS`, `CC*`, `CXX*`, `CFLAGS*`, `PKG_CONFIG*`, `CMAKE*`,
/// `JEMALLOC_*`, `LIBGIT2_*`, `OPENSSL_*`, `RUSTONIG_*`, `PATH`,
/// `STOW_REAL_CC`, `STOW_REAL_CXX` — IS hashed into the key (`stow#1881`).
fn is_excluded_env_var(name: &OsStr) -> bool {
    let Some(s) = name.to_str() else {
        return false;
    };
    is_excluded_env_var_name(s, cfg!(windows))
}

fn has_ascii_prefix_ignore_case(s: &str, prefix: &[u8]) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn is_excluded_env_var_name(s: &str, case_insensitive: bool) -> bool {
    let eq = |a: &str, b: &str| {
        if case_insensitive {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    if eq(s, "STOW_REAL_CC") || eq(s, "STOW_REAL_CXX") {
        return false;
    }
    if has_ascii_prefix_ignore_case(s, b"STOW_") || has_ascii_prefix_ignore_case(s, b"HEEL_") {
        return true;
    }
    EXCLUDED_ENV_VAR_NAMES
        .iter()
        .chain(VOLATILE_SESSION_ENV_VARS.iter())
        .any(|&excluded| eq(s, excluded))
}

fn is_stow_cc_shim(raw: &OsStr) -> bool {
    Path::new(raw)
        .file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|stem| {
            stem.eq_ignore_ascii_case("stow-cc")
                || stem.eq_ignore_ascii_case("stow-cxx")
                || stem.eq_ignore_ascii_case("stow-cc-launcher")
        })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn is_stow_rustc_wrapper(raw: &OsStr) -> bool {
    Path::new(raw)
        .file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|stem| stem.eq_ignore_ascii_case("stow-rustc-wrapper"))
}

enum ConfinedRunResult {
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    Executed {
        status: std::process::ExitStatus,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        truncated: bool,
        denials: Vec<String>,
    },
    Unavailable {
        reason: String,
    },
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn is_ambient_pkg_bin_dir(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/opt/homebrew/bin" | "/usr/local/bin" | "/opt/homebrew/sbin" | "/usr/local/sbin")
    )
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn push_existing_grant(
    raw_grants: &mut Vec<(PathBuf, heel::Access)>,
    path: PathBuf,
    access: heel::Access,
) {
    if path.exists() {
        raw_grants.push((path, access));
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn push_toolchain_exe_grants(raw_grants: &mut Vec<(PathBuf, heel::Access)>, exe: &Path) {
    use heel::Access;

    push_existing_grant(raw_grants, exe.to_path_buf(), Access::READ | Access::EXEC);
    if let Some(parent) = exe.parent()
        && !is_ambient_pkg_bin_dir(parent)
    {
        push_existing_grant(
            raw_grants,
            parent.to_path_buf(),
            Access::READ | Access::EXEC,
        );
    }
    if let Ok(canon) = fs::canonicalize(exe) {
        push_existing_grant(raw_grants, canon.clone(), Access::READ | Access::EXEC);
        if let Some(parent) = canon.parent()
            && !is_ambient_pkg_bin_dir(parent)
        {
            push_existing_grant(
                raw_grants,
                parent.to_path_buf(),
                Access::READ | Access::EXEC,
            );
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn collect_confinement_grants(
    prepared: &PreparedBuildScript,
    toolchain: &BuildToolchain,
) -> Result<Vec<(heel::ResolvedPath, heel::Access)>, String> {
    use heel::{Access, PathRequest};

    let mut raw_grants: Vec<(PathBuf, Access)> = Vec::new();
    push_existing_grant(&mut raw_grants, prepared.manifest_dir.clone(), Access::READ);
    for dep in &prepared.dep_paths {
        push_existing_grant(&mut raw_grants, dep.clone(), Access::READ);
    }
    if let Some(sdk) = &prepared.apple_sdk_path {
        push_existing_grant(&mut raw_grants, sdk.clone(), Access::READ);
    }
    push_existing_grant(
        &mut raw_grants,
        prepared.real_exe.clone(),
        Access::READ | Access::EXEC,
    );
    if let Some(exe_parent) = prepared.real_exe.parent() {
        push_existing_grant(
            &mut raw_grants,
            exe_parent.to_path_buf(),
            Access::READ | Access::EXEC,
        );
    }
    if let Ok(sysroot) = toolchain.sysroot().await {
        push_existing_grant(
            &mut raw_grants,
            sysroot.to_path_buf(),
            Access::READ | Access::EXEC,
        );
    }
    push_toolchain_exe_grants(&mut raw_grants, toolchain.rustc());
    push_toolchain_exe_grants(&mut raw_grants, toolchain.launcher());
    if let Some(rustup_home) = toolchain.rustup_home() {
        push_existing_grant(&mut raw_grants, rustup_home, Access::READ | Access::EXEC);
    }
    if let Some(resolved_rustc) = &prepared.resolved_rustc {
        push_toolchain_exe_grants(&mut raw_grants, resolved_rustc);
    }
    for compiler_path in prepared
        .compilers
        .iter()
        .flat_map(|c| [c.key.real_path(), c.key.invoked_path()])
    {
        let canon = fs::canonicalize(compiler_path).unwrap_or_else(|_| compiler_path.to_owned());
        if canon.starts_with("/opt/homebrew") || canon.starts_with("/usr/local") {
            push_existing_grant(&mut raw_grants, canon, Access::READ | Access::EXEC);
        } else if let Some(parent) = canon.parent() {
            push_existing_grant(
                &mut raw_grants,
                parent.to_path_buf(),
                Access::READ | Access::EXEC,
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        // Standard OS runtime data, C headers, and system `pkgconfig` metadata
        // outside `heel`'s `/usr/{bin,lib,libexec}` strict rules: glibc/kernel
        // headers under `/usr/include` (parallel to `apple_sdk_path` on macOS),
        // `/usr/share/pkgconfig` (fingerprinted alongside `/usr/include` and
        // `/usr/lib*/pkgconfig` into `linux_system_headers`), Ubuntu `uutils`
        // Fluent `.ftl` catalogs under `/usr/share/coreutils` or
        // `/usr/share/locales`, and POSIX locale/timezone/terminfo tables.
        // `/usr/share/cmake` remains ungranted.
        for runtime_dir in [
            "/usr/include",
            "/usr/share/pkgconfig",
            "/usr/share/coreutils",
            "/usr/share/locales",
            "/usr/share/locale",
            "/usr/share/zoneinfo",
            "/usr/share/terminfo",
        ] {
            push_existing_grant(&mut raw_grants, PathBuf::from(runtime_dir), Access::READ);
        }
        // When `/usr/bin/ld` symlinks into `/usr/local/bin/mold` (e.g. Linux mold
        // installations), grant only that canonical linker binary so C link probes
        // inside confinement succeed while custom entries under `/usr/local/{include,lib}`
        // remain denied.
        if let Ok(canon_ld) = fs::canonicalize("/usr/bin/ld")
            && canon_ld.starts_with("/usr/local")
        {
            push_existing_grant(&mut raw_grants, canon_ld, Access::READ | Access::EXEC);
        }
    }
    push_existing_grant(
        &mut raw_grants,
        prepared.out_dir.clone(),
        Access::WRITE | Access::EXEC,
    );

    smol::unblock(move || {
        let requests = raw_grants.into_iter().map(|(path, access)| {
            let req = if access.can_write() {
                PathRequest::writable(path)
            } else {
                PathRequest::readable(path)
            };
            (req, access)
        });
        heel::resolve_paths(requests)
    })
    .await
    .map_err(|error| format!("resolve confinement grants: {error}"))
}

#[cfg(target_os = "linux")]
fn collect_direct_children_to_deny(
    dir: &Path,
    resolved_grants: &[(heel::ResolvedPath, heel::Access)],
) -> Vec<PathBuf> {
    let path_overlaps_grant = |path: &Path| {
        resolved_grants.iter().any(|(resolved, _)| {
            resolved.as_path().starts_with(path) || path.starts_with(resolved.as_path())
        })
    };
    if !dir.exists() || path_overlaps_grant(dir) {
        return Vec::new();
    }
    match fs::read_dir(dir) {
        Ok(entries) => {
            let mut children = Vec::new();
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let child = entry.path();
                        if !path_overlaps_grant(&child) {
                            children.push(child);
                        }
                    }
                    Err(_) => return vec![dir.to_path_buf()],
                }
            }
            children.sort();
            children
        }
        Err(_) => vec![dir.to_path_buf()],
    }
}

#[cfg(target_os = "linux")]
fn deny_direct_children_or_dir(
    mut denylist: heel::ReadDenylist,
    dir: &Path,
    resolved_grants: &[(heel::ResolvedPath, heel::Access)],
) -> heel::ReadDenylist {
    for path in collect_direct_children_to_deny(dir, resolved_grants) {
        denylist = denylist.deny(path);
    }
    denylist
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn build_confinement_denylist(
    resolved_grants: &[(heel::ResolvedPath, heel::Access)],
) -> heel::ReadDenylist {
    let mut denylist = heel::ReadDenylist::credentials();
    for pkg_prefix in ["/opt/homebrew", "/usr/local"] {
        let prefix_path = Path::new(pkg_prefix);
        if !prefix_path.exists() {
            continue;
        }
        let canon_prefix =
            fs::canonicalize(prefix_path).unwrap_or_else(|_| prefix_path.to_path_buf());
        #[cfg(target_os = "linux")]
        if pkg_prefix == "/usr/local" {
            // Linux GCC probes `/usr/local/include/stdc-predef.h` before
            // `/usr/include` on every C compile, and the linker probes
            // `/usr/local/lib`. Denying the empty directory itself turns those
            // probes into `EACCES` + `DenialRecorder` denials. Deny existing
            // direct children of `include`/`lib`/`lib64` instead so absent
            // standard headers return `ENOENT` while any host-installed header
            // or library still fails closed to uncached passthrough.
            for sub in ["include", "lib", "lib64"] {
                denylist =
                    deny_direct_children_or_dir(denylist, &canon_prefix.join(sub), resolved_grants);
            }
            for sub in ["share/pkgconfig", "share/cmake"] {
                let sub_path = canon_prefix.join(sub);
                if sub_path.exists()
                    && !resolved_grants
                        .iter()
                        .any(|(resolved, _)| resolved.as_path().starts_with(&sub_path))
                {
                    denylist = denylist.deny(sub_path);
                }
            }
            continue;
        }
        let grant_under_prefix = resolved_grants
            .iter()
            .any(|(resolved, _)| resolved.as_path().starts_with(&canon_prefix));
        if grant_under_prefix {
            for sub in ["include", "lib", "share/pkgconfig", "share/cmake"] {
                let sub_path = canon_prefix.join(sub);
                if sub_path.exists()
                    && !resolved_grants
                        .iter()
                        .any(|(resolved, _)| resolved.as_path().starts_with(&sub_path))
                {
                    denylist = denylist.deny(sub_path);
                }
            }
        } else {
            denylist = denylist.deny(&canon_prefix);
        }
    }
    denylist
}

/// Execute an eligible crates.io build script inside a tightly confined
/// `heel::Sandbox<heel::DenyAll>` with `DenialRecorder` active (`stow#1881`).
///
/// Pre-existing `OUT_DIR` contents are atomically relocated into a sibling
/// backup directory before running and restored (after clearing partial
/// outputs) whenever confined execution fails, records denials, truncates
/// output, or becomes unavailable (`stow#1924`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn run_confined_build_script(
    prepared: &PreparedBuildScript,
    toolchain: &BuildToolchain,
    output_roots: &OutputRoots,
    runtime: &BuildScriptRuntime,
) -> stow_types::error::Result<ConfinedRunResult> {
    let Some(real_exe_str) = prepared.real_exe.to_str().map(str::to_owned) else {
        return Ok(ConfinedRunResult::Unavailable {
            reason: "build-script path is not valid UTF-8".to_owned(),
        });
    };

    // Only misses queue. Leave OUT_DIR untouched until admitted, and
    // keep the permit through runner teardown and output restoration.
    let permit = Arc::clone(&runtime.slots)
        .acquire_owned()
        .await
        .expect("the daemon never closes sandbox admission");
    let out_dir_for_prepare = prepared.out_dir.clone();
    let out_dir_backup = smol::unblock(move || OutDirBackup::prepare(&out_dir_for_prepare)).await?;

    let mut sandbox = None;
    let result = run_confined_in_prepared_out_dir(
        prepared,
        toolchain,
        output_roots,
        real_exe_str,
        runtime,
        &mut sandbox,
    )
    .await;
    let succeeded_cleanly = matches!(
        &result,
        ConfinedRunResult::Executed {
            status,
            stdout,
            truncated,
            denials,
            ..
        } if confined_run_succeeded_cleanly(*status, stdout, *truncated, denials)
    );
    // Teardown can scan the process table and wait for children. Transfer
    // the backup and admission with the sandbox so even a disconnect while
    // reaping cannot restore OUT_DIR under a live process.
    crate::daemon::blocking(move || {
        let _permit = permit;
        drop(sandbox);
        if succeeded_cleanly {
            out_dir_backup.commit()
        } else {
            out_dir_backup.restore()
        }
    })
    .await?;
    Ok(result)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn run_confined_in_prepared_out_dir(
    prepared: &PreparedBuildScript,
    toolchain: &BuildToolchain,
    output_roots: &OutputRoots,
    real_exe_str: String,
    runtime: &BuildScriptRuntime,
    running: &mut Option<heel::Sandbox<heel::DenyAll>>,
) -> ConfinedRunResult {
    use heel::{
        DenyAll, ProcessIsolation, Sandbox, SandboxConfigBuilder, SecurityConfig, StdioConfig,
    };

    let resolved_grants = match collect_confinement_grants(prepared, toolchain).await {
        Ok(grants) => grants,
        Err(reason) => return ConfinedRunResult::Unavailable { reason },
    };
    let denylist = build_confinement_denylist(&resolved_grants);

    let mut builder = SandboxConfigBuilder::<DenyAll>::default()
        .process_isolation(ProcessIsolation::Subreaper)
        .broker_sync_wake_up(false)
        .audit_file_read_denials(true)
        .filesystem_strict(true)
        .writable_file_system(false)
        .security(SecurityConfig::strict())
        .allow_loopback_outbound(false)
        .read_denylist(denylist);
    for (path, access) in resolved_grants {
        builder = builder.grant(path, access);
    }

    // `Sandbox::with_config` starts the persistent `heel` runner child via
    // `Command::spawn` with `pre_exec` (forcing `fork` + `execve` inside the
    // daemon), so serialize it against concurrent executable writes (`stow#1933`).
    let sandbox = match runtime
        .compilers
        .exec_write_gate
        .spawn_process_async(Sandbox::with_config(builder.build()))
        .await
    {
        Ok(sandbox) => running.insert(sandbox),
        Err(error) => {
            return ConfinedRunResult::Unavailable {
                reason: format!("start confinement sandbox: {error}"),
            };
        }
    };
    let recorder = match sandbox.record_denials().await {
        Ok(recorder) => recorder,
        Err(error) => {
            return ConfinedRunResult::Unavailable {
                reason: format!("start sandbox denial recorder: {error}"),
            };
        }
    };
    let sandbox_home = sandbox.working_dir().join("home");
    let sandbox_home_for_create = sandbox_home.clone();
    if let Err(error) = smol::unblock(move || fs::create_dir_all(&sandbox_home_for_create)).await {
        return ConfinedRunResult::Unavailable {
            reason: format!("prepare confined sandbox HOME: {error}"),
        };
    }
    let rustup_home = toolchain.rustup_home();
    let Some(sanitized_env) = sanitize_sandbox_env(
        &prepared.invocation_env,
        sandbox.working_dir(),
        &sandbox_home,
        rustup_home.as_deref(),
        output_roots,
    ) else {
        return ConfinedRunResult::Unavailable {
            reason: "build-script environment contains non-UTF-8 entries".to_owned(),
        };
    };

    let mut child = match runtime
        .compilers
        .exec_write_gate
        .spawn_process_async(
            sandbox
                .command(real_exe_str)
                .envs(sanitized_env)
                .current_dir(&prepared.cwd)
                .stdin(StdioConfig::Null)
                .stdout(StdioConfig::Piped)
                .stderr(StdioConfig::Piped)
                .spawn(),
        )
        .await
    {
        Ok(child) => child,
        Err(error) => {
            return ConfinedRunResult::Unavailable {
                reason: format!("spawn build script in confinement sandbox: {error}"),
            };
        }
    };
    #[cfg(test)]
    runtime.script_spawned.notify_one();
    collect_confined_child_output(&mut child, recorder).await
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn collect_confined_child_output(
    child: &mut heel::Child,
    recorder: heel::DenialRecorder,
) -> ConfinedRunResult {
    let child_stdout = child.take_stdout();
    let child_stderr = child.take_stderr();
    let (stdout_res, stderr_res, status_res) = futures_util::future::join3(
        read_bounded_stream(child_stdout, MAX_CAPTURED_STREAM_BYTES),
        read_bounded_stream(child_stderr, MAX_CAPTURED_STREAM_BYTES),
        child.wait(),
    )
    .await;

    let denials = match recorder.finish().await {
        Ok(denials) => denials,
        Err(error) => {
            return ConfinedRunResult::Unavailable {
                reason: format!("collect sandbox denials: {error}"),
            };
        }
    };
    let status = match status_res {
        Ok(status) => status,
        Err(error) => {
            return ConfinedRunResult::Unavailable {
                reason: format!("wait for confined build script: {error}"),
            };
        }
    };
    let (stdout, stdout_truncated) = match stdout_res {
        Ok(pair) => pair,
        Err(error) => {
            return ConfinedRunResult::Unavailable {
                reason: format!("read confined build-script stdout: {error}"),
            };
        }
    };
    let (stderr, stderr_truncated) = match stderr_res {
        Ok(pair) => pair,
        Err(error) => {
            return ConfinedRunResult::Unavailable {
                reason: format!("read confined build-script stderr: {error}"),
            };
        }
    };
    let denials: Vec<String> = denials
        .iter()
        .filter(|d| !is_benign_os_runtime_denial(d))
        .map(|d| format!("{} {} ({})", d.operation, d.target, d.process))
        .collect();
    ConfinedRunResult::Executed {
        status,
        stdout,
        stderr,
        truncated: stdout_truncated || stderr_truncated,
        denials,
    }
}

/// macOS Seatbelt `(deny default ...)` logs benign OS runtime telemetry probes
/// emitted unconditionally by `dyld` / `libSystem` / `CoreFoundation` / `bash`
/// / `rustc` / `rustup` on process startup or `statfs` (`/dev/dtracehelper`
/// USDT registration, `com.apple.logd`/`diagnosticd` Mach lookups, `system-info
/// vfs.disk-space`, and `user-preference-read kCFPreferencesAnyApplication`
/// global locale initialization) even for completely pure binaries that never
/// read or write outside their grants. Filter only these exact runtime probes
/// so every filesystem, exec, network, app-specific preference, and other
/// denial still disqualifies caching (`stow#1881`).
#[cfg(target_os = "macos")]
fn is_benign_os_runtime_denial(denial: &heel::Denial) -> bool {
    (denial.operation == "file-write-data" && denial.target == "/dev/dtracehelper")
        || (denial.operation == "system-info" && denial.target == "vfs.disk-space")
        || (denial.operation == "mach-lookup"
            && matches!(
                denial.target.as_str(),
                "com.apple.logd" | "com.apple.diagnosticd"
            ))
        || (denial.operation == "user-preference-read"
            && denial
                .target
                .eq_ignore_ascii_case("kcfpreferencesanyapplication"))
}

#[cfg(target_os = "linux")]
const fn is_benign_os_runtime_denial(_denial: &heel::Denial) -> bool {
    false
}

/// Platforms without sandbox file-read denial tracking (e.g. Windows) fail
/// closed cleanly to uncached passthrough (`stow#1881`).
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
async fn run_confined_build_script(
    _prepared: &PreparedBuildScript,
    _toolchain: &BuildToolchain,
    _output_roots: &OutputRoots,
    _runtime: &BuildScriptRuntime,
) -> stow_types::error::Result<ConfinedRunResult> {
    Ok(ConfinedRunResult::Unavailable {
        reason: "sandbox denial recording is unsupported on this platform".to_owned(),
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn filter_path_var(
    value: &OsStr,
    output_roots: &OutputRoots,
    strip_heel_shims: bool,
) -> Option<String> {
    let kept: Vec<PathBuf> = std::env::split_paths(value)
        .filter(|entry| {
            !entry.as_os_str().is_empty()
                && !path_within_output_roots(entry, output_roots)
                && (!strip_heel_shims || !is_heel_shim_path_entry(entry))
        })
        .collect();
    if kept.is_empty() && !strip_heel_shims {
        return None;
    }
    std::env::join_paths(kept)
        .ok()
        .and_then(|joined| joined.to_str().map(str::to_owned))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn is_stripped_sandbox_env_key(key: &str, value: &OsStr, heel_sandboxed: bool) -> bool {
    if env_name::eq_any(
        key,
        &[
            "TMPDIR",
            "TEMP",
            "TMP",
            "TEMPDIR",
            "CARGO_TARGET_TMPDIR",
            "CARGO_MAKEFLAGS",
            "MAKELEVEL",
            // Redirect per-user config roots into the confined sandbox home so
            // standard tools spawned by build scripts (`git`, Debian `print` /
            // `run-mailcap`, `cmake`, `python`) probe empty sandbox paths
            // instead of hitting strict read denials on host dotfiles such as
            // `$HOME/.gitconfig` or `$HOME/.mailcap`.
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_NOSYSTEM",
            "MAILCAPS",
        ],
    ) {
        return true;
    }
    if env_name::eq_any(key, VOLATILE_SESSION_ENV_VARS) {
        return true;
    }
    if has_ascii_prefix_ignore_case(key, b"HEEL_") {
        return true;
    }
    if has_ascii_prefix_ignore_case(key, b"STOW_")
        && !env_name::eq(key, "STOW_REAL_CC")
        && !env_name::eq(key, "STOW_REAL_CXX")
    {
        return true;
    }
    if heel_sandboxed && is_proxy_env_var(key) && is_loopback_http_proxy(value) {
        return true;
    }
    if env_name::eq(key, "RUSTC_WRAPPER") && is_stow_rustc_wrapper(value) {
        return true;
    }
    env_name::eq_any(
        key,
        &["CMAKE_C_COMPILER_LAUNCHER", "CMAKE_CXX_COMPILER_LAUNCHER"],
    ) && is_stow_cc_shim(value)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn push_confined_sandbox_dirs_env(
    out: &mut Vec<(String, String)>,
    sandbox_tmp_dir: &Path,
    sandbox_home_dir: &Path,
    rustup_home: Option<&Path>,
    has_explicit_rustup_home: bool,
) -> Option<()> {
    let tmp_str = sandbox_tmp_dir.to_str()?.to_owned();
    let home_str = sandbox_home_dir.to_str()?.to_owned();
    let xdg_config_str = sandbox_home_dir.join(".config").to_str()?.to_owned();
    let xdg_cache_str = sandbox_home_dir.join(".cache").to_str()?.to_owned();
    let xdg_data_str = sandbox_home_dir
        .join(".local")
        .join("share")
        .to_str()?
        .to_owned();
    let xdg_state_str = sandbox_home_dir
        .join(".local")
        .join("state")
        .to_str()?
        .to_owned();
    if !has_explicit_rustup_home && let Some(dir) = rustup_home {
        out.push(("RUSTUP_HOME".to_owned(), dir.to_str()?.to_owned()));
    }
    for tmp_key in ["TMPDIR", "TEMP", "TMP", "TEMPDIR"] {
        out.push((tmp_key.to_owned(), tmp_str.clone()));
    }
    out.push(("HOME".to_owned(), home_str));
    out.push(("XDG_CONFIG_HOME".to_owned(), xdg_config_str));
    out.push(("XDG_CACHE_HOME".to_owned(), xdg_cache_str));
    out.push(("XDG_DATA_HOME".to_owned(), xdg_data_str));
    out.push(("XDG_STATE_HOME".to_owned(), xdg_state_str));
    out.push(("GIT_CONFIG_GLOBAL".to_owned(), "/dev/null".to_owned()));
    out.push(("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()));
    out.push(("MAILCAPS".to_owned(), "/dev/null".to_owned()));
    Some(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn sanitize_sandbox_env(
    invocation_env: &[(OsString, OsString)],
    sandbox_tmp_dir: &Path,
    sandbox_home_dir: &Path,
    rustup_home: Option<&Path>,
    output_roots: &OutputRoots,
) -> Option<Vec<(String, String)>> {
    let heel_sandboxed = lookup_env(invocation_env, "HEEL_IPC_ENDPOINT").is_some();
    let has_explicit_rustup_home =
        lookup_env(invocation_env, "RUSTUP_HOME").is_some_and(|value| !value.is_empty());
    let real_cc = lookup_env(invocation_env, "STOW_REAL_CC")
        .and_then(OsStr::to_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let real_cxx = lookup_env(invocation_env, "STOW_REAL_CXX")
        .and_then(OsStr::to_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut out = Vec::with_capacity(invocation_env.len() + 13);
    for (k, v) in invocation_env {
        let key = k.to_str()?;
        let val = v.to_str()?;

        if is_stripped_sandbox_env_key(key, v, heel_sandboxed) {
            continue;
        }
        if is_stow_cc_shim(v) {
            let is_cxx_key = key.to_ascii_uppercase().contains("CXX");
            if is_cxx_key {
                if let Some(real) = &real_cxx {
                    out.push((key.to_owned(), real.clone()));
                }
            } else if let Some(real) = &real_cc {
                out.push((key.to_owned(), real.clone()));
            }
            continue;
        }
        if env_name::eq_any(
            key,
            &[
                "LD_LIBRARY_PATH",
                "DYLD_LIBRARY_PATH",
                "DYLD_FALLBACK_LIBRARY_PATH",
            ],
        ) {
            if let Some(joined) = filter_path_var(v, output_roots, false) {
                out.push((key.to_owned(), joined));
            }
            continue;
        }
        if env_name::eq(key, "PATH")
            && let Some(joined) = filter_path_var(v, output_roots, heel_sandboxed)
        {
            out.push((key.to_owned(), joined));
            continue;
        }
        out.push((key.to_owned(), val.to_owned()));
    }
    push_confined_sandbox_dirs_env(
        &mut out,
        sandbox_tmp_dir,
        sandbox_home_dir,
        rustup_home,
        has_explicit_rustup_home,
    )?;
    Some(out)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn read_bounded_stream(
    stream: Option<fs::File>,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    use tokio::io::AsyncReadExt as _;

    let Some(pipe) = stream else {
        return Ok((Vec::new(), false));
    };
    let mut reader = tokio::net::unix::pipe::Receiver::from_file(pipe)?;
    let mut captured = Vec::new();
    // Read directly into the result. At the limit the child can still be
    // writing, so drain to EOF before reporting a truncated stream.
    let size = (&mut reader)
        .take(limit as u64)
        .read_to_end(&mut captured)
        .await?;
    if size == limit && tokio::io::copy(&mut reader, &mut tokio::io::sink()).await? != 0 {
        return Ok((Vec::new(), true));
    }
    Ok((captured, false))
}

fn lookup_env<'a>(env: &'a [(OsString, OsString)], key: &str) -> Option<&'a OsStr> {
    env.iter()
        .find(|(name, _)| env_name::eq(name, key))
        .map(|(_, value)| value.as_os_str())
}

fn os_to_bytes(os: &OsStr) -> Vec<u8> {
    os.as_encoded_bytes().to_vec()
}

fn trim_ascii_bytes(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |idx| idx + 1);
    &bytes[start..end]
}

fn resolve_against_cwd(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

fn path_within_output_roots(path: &Path, roots: &OutputRoots) -> bool {
    let resolved = resolve_lenient(path);
    roots.admit(&resolved).is_ok()
}

fn resolve_lenient(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cursor = path;
    while let Some(name) = cursor.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        if let Ok(canon) = fs::canonicalize(parent) {
            let mut out = canon;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        cursor = parent;
    }
    normalize_lexical(path)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                Some(Component::ParentDir | Component::CurDir) | None => {
                    out.push(Component::ParentDir);
                }
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn is_safe_relative_path(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .all(|comp| matches!(comp, Component::Normal(_)))
}

fn pinned_slot_name(out_dir_str: &str) -> String {
    let digest = blake3::hash(out_dir_str.as_bytes()).to_hex();
    format!("pinned-{}", &digest.as_str()[..16])
}

fn blake3_file_uncached(path: &Path) -> std::io::Result<String> {
    let hash = crate::toolchain::blake3_file_uncached(path)?;
    Ok(blake3::Hash::from(hash).to_hex().to_string())
}

pub fn file_contains_any_bytes(
    path: &Path,
    needles: &[Vec<u8>],
) -> stow_types::error::Result<bool> {
    let max_len = needles
        .iter()
        .map(Vec::len)
        .filter(|&len| len > 0)
        .max()
        .unwrap_or(0);
    if max_len == 0 {
        return Ok(false);
    }
    let mut file = fs::File::open(path)
        .wrap_err_with(|| format!("open {} to scan for OUT_DIR", path.display()))?;
    let overlap = max_len.saturating_sub(1);
    let chunk_size = (64 * 1024).max(max_len * 2);
    let mut buf = vec![0u8; chunk_size + overlap];
    let mut valid = 0usize;
    loop {
        let read = file
            .read(&mut buf[valid..])
            .wrap_err_with(|| format!("read {} to scan for OUT_DIR", path.display()))?;
        if read == 0 {
            return Ok(false);
        }
        let total = valid + read;
        if contains_any_bytes(&buf[..total], needles) {
            return Ok(true);
        }
        if total > overlap {
            buf.copy_within(total - overlap..total, 0);
            valid = overlap;
        } else {
            valid = total;
        }
    }
}

pub fn contains_any_bytes(haystack: &[u8], needles: &[Vec<u8>]) -> bool {
    needles
        .iter()
        .any(|needle| !needle.is_empty() && contains_bytes(haystack, needle))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    let mut idx = 0;
    while idx <= last_start {
        if haystack[idx] == first && &haystack[idx..idx + needle.len()] == needle {
            return true;
        }
        idx += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use super::{
        BuildScriptDaemonCache, BuildScriptPlanDecision, LookupOutcome, NativeToolchainProbes,
        contains_bytes, is_excluded_env_var, is_excluded_env_var_name,
        lookup_build_script_blocking, out_dir_needles_for_strings, parse_rerun_directives,
        record_build_script_blocking, relative_symlink_escapes_out_dir, rewrite_out_dir_in_stream,
    };
    use crate::RegistrySources;
    use crate::cc::CcDaemonCache;
    use crate::config::StowConfig;
    use crate::daemon::session::invocation::OutputRoots;

    use crate::toolchain::{BuildToolchain, ToolchainFacts};

    #[test]
    fn restore_preserves_the_previous_output_until_staging_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("generated");
        let output = dir.path().join("output");
        let gate = crate::wrapper_shim::ExecWriteGate::default();
        std::fs::write(&output, b"previous").unwrap();
        assert!(super::materialize_single_file(&source, &output, false, &gate).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"previous");
        std::fs::write(&source, b"restored").unwrap();
        super::materialize_single_file(&source, &output, false, &gate).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"restored");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    fn test_toolchain(dir: &Path) -> BuildToolchain {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(test_toolchain_async(dir))
    }

    async fn test_toolchain_async(dir: &Path) -> BuildToolchain {
        let bin_dir = dir.join("fake-toolchain-bin");
        std::fs::create_dir_all(&bin_dir).expect("create fake toolchain dir");
        let fake_rustc = bin_dir.join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&fake_rustc, b"fake").expect("write fake rustc");
        let facts = ToolchainFacts {
            rustc: fake_rustc.clone(),
            launcher: fake_rustc,
            workspace_wrapper: None,
            host_target: "x86_64-unknown-linux-gnu".to_owned(),
            release: "1.91.1".to_owned(),
            full_version: "rustc 1.91.1 (000000000 2026-01-01)".to_owned(),
            vv: "rustc 1.91.1 (000000000 2026-01-01)\nbinary: rustc\ncommit-hash: 000000000\ncommit-date: 2026-01-01\nhost: x86_64-unknown-linux-gnu\nrelease: 1.91.1\n".to_owned(),
        };
        BuildToolchain::from_facts(facts, &crate::session_env::SessionEnv::for_tests([]))
            .await
            .expect("toolchain")
    }

    fn test_config(cache_dir: &Path, local_crates_io: bool) -> StowConfig {
        StowConfig {
            cache: crate::config::CacheLayers {
                local_crates_io,
                ..Default::default()
            },
            edge_url: "http://127.0.0.1:8787".to_owned(),
            registry_base_url: "http://127.0.0.1:8787".to_owned(),
            cache_dir: cache_dir.to_path_buf(),
            request_timeout: std::time::Duration::from_secs(15),
            negative_cache_ttl: std::time::Duration::from_mins(5),
            circuit_reset_after: std::time::Duration::from_mins(1),
            circuit_trip_threshold: 5,
            artifact_cache_max_bytes: crate::config::DEFAULT_ARTIFACT_CACHE_MAX_BYTES,
            index_refresh_interval: std::time::Duration::from_mins(1),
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

    fn registry_sources() -> RegistrySources {
        let mut hosts = BTreeSet::new();
        hosts.insert("index.crates.io".to_owned());
        RegistrySources::CargoConfig(hosts)
    }

    fn base_env(manifest_dir: &Path, out_dir: &Path) -> Vec<(OsString, OsString)> {
        vec![
            (
                OsString::from("CARGO_MANIFEST_DIR"),
                manifest_dir.as_os_str().to_os_string(),
            ),
            (
                OsString::from("OUT_DIR"),
                out_dir.as_os_str().to_os_string(),
            ),
            (OsString::from("CARGO_PKG_NAME"), OsString::from("demo-sys")),
            (OsString::from("CARGO_PKG_VERSION"), OsString::from("1.2.3")),
            (OsString::from("OPT_LEVEL"), OsString::from("0")),
            (
                OsString::from("TARGET"),
                OsString::from("x86_64-unknown-linux-gnu"),
            ),
            (
                OsString::from("HOST"),
                OsString::from("x86_64-unknown-linux-gnu"),
            ),
        ]
    }

    #[test]
    fn bytes_helpers_env_exclusion_and_symlink_escape_checks() {
        assert!(contains_bytes(b"hello /tmp/out/lib.a world", b"/tmp/out"));
        assert!(!contains_bytes(b"hello world", b"/tmp/out"));
        let literal = b"\xff__STOW_BS_OUT_DIR__";
        let stream = rewrite_out_dir_in_stream(
            &[b"/tmp/out/tmp/out".as_slice(), literal, b"/tmp/out"].concat(),
            &["/tmp/out".to_owned()],
        );
        assert_eq!(
            stream.render("/new"),
            b"/new/new\xff__STOW_BS_OUT_DIR__/new"
        );

        let directives = parse_rerun_directives(
            b"cargo:rerun-if-changed=build.rs\r\ncargo::rerun-if-changed=/etc/foo\ncargo:rerun-if-env-changed=FOO\ncargo::rerun-if-env-changed=BAR\n",
        );
        assert_eq!(directives.rerun_if_changed, vec!["build.rs", "/etc/foo"]);
        assert_eq!(directives.rerun_if_env_changed, vec!["FOO", "BAR"]);

        assert!(is_excluded_env_var(std::ffi::OsStr::new("OUT_DIR")));
        assert!(is_excluded_env_var(std::ffi::OsStr::new("STOW_SESSION")));
        assert!(!is_excluded_env_var(std::ffi::OsStr::new("STOW_REAL_CC")));
        assert!(!is_excluded_env_var(std::ffi::OsStr::new(
            "CARGO_FEATURE_STD"
        )));
        // MAKEFLAGS and MFLAGS steer child make invocations and MUST NOT be excluded.
        assert!(!is_excluded_env_var(std::ffi::OsStr::new("MAKEFLAGS")));
        assert!(!is_excluded_env_var(std::ffi::OsStr::new("MFLAGS")));

        // Windows case-insensitive env exclusion matching.
        assert!(is_excluded_env_var_name("Out_Dir", true));
        assert!(is_excluded_env_var_name("Temp", true));
        assert!(is_excluded_env_var_name("Tmp", true));
        assert!(!is_excluded_env_var_name("Stow_Real_Cc", true));
        assert!(is_excluded_env_var_name("Stow_Session", true));
        assert!(!is_excluded_env_var_name("MakeFlags", true));

        // Relative symlink containment.
        assert!(!relative_symlink_escapes_out_dir(
            Path::new("sub/link.a"),
            Path::new("../lib.a")
        ));
        assert!(relative_symlink_escapes_out_dir(
            Path::new("sub/link.a"),
            Path::new("../../outside.a")
        ));
        assert!(relative_symlink_escapes_out_dir(
            Path::new("link.a"),
            Path::new("../sub/back_in.a")
        ));

        // Windows forward-slash, double-backslash, and UTF-16LE OUT_DIR needles.
        let needles = out_dir_needles_for_strings(&[r"C:\work\target\out".to_owned()]);
        assert!(needles.iter().any(|n| n == b"C:\\work\\target\\out"));
        assert!(needles.iter().any(|n| n == b"C:/work/target/out"));
        assert!(needles.iter().any(|n| n == b"C:\\\\work\\\\target\\\\out"));
        let utf16: Vec<u8> = r"C:\work\target\out"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(needles.iter().any(|n| n == &utf16));
    }

    #[test]
    fn portable_entry_hits_cleans_stale_out_dir_stamps_mtime_and_replays_stderr() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out1 = target_dir.join("build/demo-1/out");
        let out2 = target_dir.join("build/demo-2/out");
        let real_exe = target_dir.join("build/demo-1/build_script_build.stow-real");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out1).expect("out1");
        std::fs::create_dir_all(&out2).expect("out2");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);

        let LookupOutcome::Miss(prepared) = lookup_build_script_blocking(
            &config,
            &bs_cache,
            &cc_cache,
            &toolchain,
            &sources,
            &roots,
            &real_exe,
            &[],
            base_env(&manifest_dir, &out1),
            tmp.path(),
        )
        .expect("lookup") else {
            panic!("first run must miss");
        };
        let gen_file = out1.join("generated.rs");
        std::fs::write(&gen_file, b"pub const X: u32 = 42;").expect("write out");
        // Set an old mtime on the recorded file so we can verify mtime stamping on restore.
        let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&gen_file)
            .expect("open gen_file");
        file.set_modified(old_time).expect("set old mtime");
        drop(file);

        let stdout1 = format!(
            "cargo:rustc-link-search=native={}\ncargo:rerun-if-changed=build.rs\n",
            out1.display()
        );
        let stderr1 = format!("warning: built in {}\n", out1.display());
        record_build_script_blocking(
            &config,
            &bs_cache,
            &prepared,
            stdout1.as_bytes(),
            stderr1.as_bytes(),
        );

        // Plant a stale file in out2 BEFORE hit to verify OUT_DIR cleanup.
        std::fs::write(out2.join("stale.txt"), b"must-be-removed").expect("write stale");

        let LookupOutcome::Hit { stdout, stderr } = lookup_build_script_blocking(
            &config,
            &bs_cache,
            &cc_cache,
            &toolchain,
            &sources,
            &roots,
            &real_exe,
            &[],
            base_env(&manifest_dir, &out2),
            tmp.path(),
        )
        .expect("lookup") else {
            panic!("second run with portable output must hit across OUT_DIR");
        };
        assert_eq!(
            String::from_utf8_lossy(&stdout),
            format!(
                "cargo:rustc-link-search=native={}\ncargo:rerun-if-changed=build.rs\n",
                out2.display()
            )
        );
        assert_eq!(
            String::from_utf8_lossy(&stderr),
            format!("warning: built in {}\n", out2.display())
        );
        assert!(
            !out2.join("stale.txt").exists(),
            "stale files in OUT_DIR must be cleaned before materializing a hit"
        );
        let restored = out2.join("generated.rs");
        assert_eq!(
            std::fs::read(&restored).expect("materialized file"),
            b"pub const X: u32 = 42;"
        );
        let restored_mtime = std::fs::metadata(&restored)
            .expect("stat restored")
            .modified()
            .expect("mtime");
        assert!(
            restored_mtime > old_time + std::time::Duration::from_secs(60),
            "materialized output must carry a freshly stamped mtime"
        );
    }

    #[test]
    fn out_dir_pinned_entry_detects_utf16_and_escaping_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out1 = target_dir.join("build/ws1/out");
        let out2 = target_dir.join("build/ws2/out");
        let real_exe = target_dir.join("build/ws1/build_script_build.stow-real");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out1).expect("out1");
        std::fs::create_dir_all(&out2).expect("out2");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);

        let LookupOutcome::Miss(prepared) = lookup_build_script_blocking(
            &config,
            &bs_cache,
            &cc_cache,
            &toolchain,
            &sources,
            &roots,
            &real_exe,
            &[],
            base_env(&manifest_dir, &out1),
            tmp.path(),
        )
        .expect("lookup") else {
            panic!("first run must miss");
        };
        // Output embeds OUT_DIR as UTF-16LE bytes only (no UTF-8 match).
        let utf16_embedded: Vec<u8> = out1
            .to_string_lossy()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        std::fs::write(out1.join("wide.bin"), &utf16_embedded).expect("write utf16");
        record_build_script_blocking(&config, &bs_cache, &prepared, b"cargo:rustc-cfg=ok\n", b"");

        // Different OUT_DIR must MISS safely because UTF-16LE OUT_DIR pinned the entry.
        assert!(matches!(
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                base_env(&manifest_dir, &out2),
                tmp.path(),
            )
            .expect("lookup"),
            LookupOutcome::Miss(_)
        ));

        // Same OUT_DIR MUST HIT.
        assert!(matches!(
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                base_env(&manifest_dir, &out1),
                tmp.path(),
            )
            .expect("lookup"),
            LookupOutcome::Hit { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn escaping_relative_symlink_pins_out_dir_slot() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out1 = target_dir.join("build/ws1/out");
        let out2 = target_dir.join("build/ws2/out");
        let real_exe = target_dir.join("build/ws1/build_script_build.stow-real");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out1).expect("out1");
        std::fs::create_dir_all(&out2).expect("out2");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);

        let LookupOutcome::Miss(prepared) = lookup_build_script_blocking(
            &config,
            &bs_cache,
            &cc_cache,
            &toolchain,
            &sources,
            &roots,
            &real_exe,
            &[],
            base_env(&manifest_dir, &out1),
            tmp.path(),
        )
        .expect("lookup") else {
            panic!("first run must miss");
        };
        std::os::unix::fs::symlink(Path::new("../../outside.txt"), out1.join("escape.link"))
            .expect("create escaping symlink");
        record_build_script_blocking(&config, &bs_cache, &prepared, b"cargo:rustc-cfg=ok\n", b"");

        assert!(
            matches!(
                lookup_build_script_blocking(
                    &config,
                    &bs_cache,
                    &cc_cache,
                    &toolchain,
                    &sources,
                    &roots,
                    &real_exe,
                    &[],
                    base_env(&manifest_dir, &out2),
                    tmp.path(),
                )
                .expect("lookup"),
                LookupOutcome::Miss(_)
            ),
            "escaping relative symlink must pin entry and miss a different OUT_DIR"
        );
    }

    #[test]
    fn dep_dir_content_and_makeflags_changes_invalidate_cache_key() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let dep_inc = tmp.path().join("dep-openssl/include");
        let out_dir = target_dir.join("build/demo/out");
        let real_exe = target_dir.join("build/demo/build_script_build.stow-real");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&dep_inc).expect("dep_inc");
        std::fs::create_dir_all(&out_dir).expect("out dir");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");
        std::fs::write(dep_inc.join("ssl.h"), b"#define SSL_V 1\n").expect("write ssl.h v1");

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);

        let mut env1 = base_env(&manifest_dir, &out_dir);
        env1.push((
            OsString::from("DEP_OPENSSL_INCLUDE"),
            dep_inc.as_os_str().to_os_string(),
        ));
        env1.push((OsString::from("MAKEFLAGS"), OsString::from("-rR")));

        let LookupOutcome::Miss(prepared1) = lookup_build_script_blocking(
            &config,
            &bs_cache,
            &cc_cache,
            &toolchain,
            &sources,
            &roots,
            &real_exe,
            &[],
            env1.clone(),
            tmp.path(),
        )
        .expect("lookup") else {
            panic!("first run must miss");
        };
        record_build_script_blocking(&config, &bs_cache, &prepared1, b"cargo:rustc-cfg=v1\n", b"");

        assert!(matches!(
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                env1.clone(),
                tmp.path(),
            )
            .expect("lookup"),
            LookupOutcome::Hit { .. }
        ));

        // Changing MAKEFLAGS changes the cache key.
        let mut env_make = env1.clone();
        env_make.retain(|(k, _)| k != "MAKEFLAGS");
        env_make.push((OsString::from("MAKEFLAGS"), OsString::from("-s")));
        assert!(matches!(
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                env_make,
                tmp.path(),
            )
            .expect("lookup"),
            LookupOutcome::Miss(_)
        ));

        // Editing a file inside DEP_OPENSSL_INCLUDE invalidates the cache key!
        std::fs::write(dep_inc.join("ssl.h"), b"#define SSL_V 2\n").expect("write ssl.h v2");
        assert!(matches!(
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                env1,
                tmp.path(),
            )
            .expect("lookup"),
            LookupOutcome::Miss(_)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn script_rechecks_the_session_launcher_in_its_own_directory() {
        use std::fs;
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rustup = root.join("rustup");
        let rustc = root.join("rustc");
        let probes = root.join("calls");
        let compiler = root.join("selected");
        fs::write(&rustup, include_str!("../tests/fixtures/rustup-probe.sh")).unwrap();
        fs::set_permissions(&rustup, fs::Permissions::from_mode(0o755)).unwrap();
        fs::hard_link(&rustup, &rustc).unwrap();
        fs::write(&compiler, b"1.92.0\n").unwrap();
        let mut file = fs::File::create(root.join("selection")).unwrap();
        writeln!(file, "{}", compiler.display()).unwrap();
        drop(file);
        let mut facts = test_toolchain_async(root).await.facts();
        facts.launcher.clone_from(&rustc);
        let toolchain =
            BuildToolchain::from_facts(facts, &crate::session_env::SessionEnv::for_tests([]))
                .await
                .unwrap();
        let mut env = vec![
            ("PATH".into(), root.as_os_str().to_owned()),
            ("SELECTION".into(), "selection".into()),
            ("PROBES".into(), probes.into_os_string()),
        ];
        let cache = BuildScriptDaemonCache::default();
        for _ in 0..2 {
            let (vv, _) =
                super::probe_rustc_verbose_under_env(&cache, &toolchain, &env, root).unwrap();
            assert!(vv.starts_with(b"rustc 1.92.0"));
            env.push(("RUSTC".into(), rustc.as_os_str().to_owned()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn probes_run_strictly_under_invocation_env_not_daemon_env() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).expect("bin dir");
        let fake_rustc = bin_dir.join("custom-rustc");
        std::fs::write(
            &fake_rustc,
            "#!/bin/sh\necho \"rustc 1.91.1 ($PROBE_TAG)\"\n",
        )
        .expect("write fake rustc");
        let mut perms = std::fs::metadata(&fake_rustc).expect("stat").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_rustc, perms).expect("chmod");

        let fake_cc = bin_dir.join("custom-cc");
        std::fs::write(
            &fake_cc,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"custom-cc $SDKROOT\"; else echo \"x86_64-test\"; fi\n",
        )
        .expect("write fake cc");
        let mut perms = std::fs::metadata(&fake_cc).expect("stat").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_cc, perms).expect("chmod");

        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());

        let environment = |sdk: &str| {
            vec![
                (OsString::from("RUSTC"), fake_rustc.as_os_str().to_owned()),
                (OsString::from("CC"), fake_cc.as_os_str().to_owned()),
                (OsString::from("CXX"), fake_cc.as_os_str().to_owned()),
                (OsString::from("PROBE_TAG"), OsString::from("alpha")),
                (OsString::from("SDKROOT"), OsString::from(sdk)),
                (OsString::from("PATH"), bin_dir.as_os_str().to_owned()),
            ]
        };
        let env_a = environment("/sdk/v1");
        let env_b = environment("/sdk/v2");

        let (vv_a, _) =
            super::probe_rustc_verbose_under_env(&bs_cache, &toolchain, &env_a, tmp.path())
                .expect("probe rustc");
        assert!(
            String::from_utf8_lossy(&vv_a).contains("alpha"),
            "rustc probe must observe invocation_env variables"
        );

        let probe = |env: &[(OsString, OsString)]| {
            let mut probes = NativeToolchainProbes::default();
            super::probe_c_compilers_under_env(
                &cc_cache,
                env,
                Some(bin_dir.as_os_str()),
                None,
                None,
                tmp.path(),
                &mut probes,
            )?;
            Ok::<_, String>(probes)
        };
        let probes_a = probe(&env_a).expect("probe native toolchains a");
        let probes_b = probe(&env_b).expect("probe native toolchains b");
        assert_eq!(probes_a.compilers.len(), 2);
        assert_ne!(
            probes_a.compiler_fingerprints, probes_b.compiler_fingerprints,
            "CC probe must run under invocation_env and reflect its SDKROOT differences"
        );
        let selected = &probes_a.compilers[0];
        assert!(selected.matches(&env_a, tmp.path()));
        std::fs::copy(which::which("false").expect("false"), &fake_cc).expect("replace compiler");
        assert!(!selected.matches(&env_a, tmp.path()));
        assert!(probe(&env_a).is_err());
    }

    #[test]
    fn rerun_if_changed_and_rerun_if_env_changed_invalidate_cache() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_dir = target_dir.join("build/demo/out");
        let real_exe = target_dir.join("build/demo/build_script_build.stow-real");
        let external_hdr = tmp.path().join("sys/header.h");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out_dir).expect("out dir");
        std::fs::create_dir_all(external_hdr.parent().expect("parent")).expect("sys dir");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");
        std::fs::write(&external_hdr, b"#define V 1\n").expect("hdr v1");

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);

        let lookup_with = |env: Vec<(OsString, OsString)>| {
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                env,
                tmp.path(),
            )
            .expect("lookup")
        };

        let mut env1 = base_env(&manifest_dir, &out_dir);
        env1.push((OsString::from("TMPDIR"), OsString::from("/tmp/a")));

        let LookupOutcome::Miss(prepared) = lookup_with(env1.clone()) else {
            panic!("first run must miss");
        };

        let stdout = format!(
            "cargo:rerun-if-changed={}\ncargo:rerun-if-env-changed=TMPDIR\n",
            external_hdr.display()
        );
        record_build_script_blocking(&config, &bs_cache, &prepared, stdout.as_bytes(), b"");
        assert!(matches!(
            lookup_with(env1.clone()),
            LookupOutcome::Hit { .. }
        ));

        let mut env_changed = base_env(&manifest_dir, &out_dir);
        env_changed.push((OsString::from("TMPDIR"), OsString::from("/tmp/b")));
        assert!(matches!(lookup_with(env_changed), LookupOutcome::Miss(_)));

        std::fs::write(&external_hdr, b"#define V 2\n").expect("hdr v2");
        assert!(matches!(lookup_with(env1), LookupOutcome::Miss(_)));
    }

    #[test]
    fn disabled_local_crates_io_and_workspace_crates_passthrough() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_dir = target_dir.join("build/demo/out");
        let real_exe = target_dir.join("build/demo/build_script_build.stow-real");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out_dir).expect("out dir");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");

        let config = test_config(&cache_dir, true);
        let disabled = test_config(&cache_dir, false);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);

        assert!(matches!(
            lookup_build_script_blocking(
                &disabled,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                base_env(&manifest_dir, &out_dir),
                tmp.path(),
            )
            .expect("lookup"),
            LookupOutcome::Passthrough
        ));

        let ws_manifest = PathBuf::from(tmp.path()).join("workspace/my-crate");
        std::fs::create_dir_all(&ws_manifest).expect("ws dir");
        assert!(matches!(
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                base_env(&ws_manifest, &out_dir),
                tmp.path(),
            )
            .expect("lookup"),
            LookupOutcome::Passthrough
        ));
    }

    #[test]
    fn loader_path_normalization_strips_output_roots_and_preserves_custom_entries() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target_a = tmp.path().join("target-a");
        let target_b = tmp.path().join("target-b");
        std::fs::create_dir_all(target_a.join("debug/deps")).expect("target_a deps");
        std::fs::create_dir_all(target_b.join("debug/deps")).expect("target_b deps");
        let roots_a = OutputRoots::new(target_a.clone(), None);
        let roots_b = OutputRoots::new(target_b.clone(), None);

        let sysroot = tmp.path().join("sysroot/lib");
        let custom = tmp.path().join("opt/custom/lib");
        let ld_a = std::env::join_paths([target_a.join("debug/deps"), sysroot.clone()])
            .expect("join ld_a");
        let ld_b = std::env::join_paths([target_b.join("debug/deps"), sysroot.clone()])
            .expect("join ld_b");
        let ld_custom = std::env::join_paths([target_b.join("debug/deps"), sysroot, custom])
            .expect("join ld_custom");

        let env_a = vec![
            (OsString::from("DYLD_FALLBACK_LIBRARY_PATH"), ld_a),
            (
                OsString::from("CARGO_TARGET_DIR"),
                target_a.into_os_string(),
            ),
        ];
        let env_b = vec![
            (OsString::from("DYLD_FALLBACK_LIBRARY_PATH"), ld_b),
            (
                OsString::from("CARGO_TARGET_DIR"),
                target_b.clone().into_os_string(),
            ),
        ];
        let env_custom = vec![
            (OsString::from("DYLD_FALLBACK_LIBRARY_PATH"), ld_custom),
            (
                OsString::from("CARGO_TARGET_DIR"),
                target_b.into_os_string(),
            ),
        ];
        let probes = NativeToolchainProbes::default();

        let key_a = super::compute_cache_key(
            "binsha",
            "demo",
            "1.0.0",
            "demo",
            "1.0.0",
            "index.crates.io-0123abcd",
            b"rustc 1.91.1",
            &probes,
            &[],
            &env_a,
            &roots_a,
        );
        let key_b = super::compute_cache_key(
            "binsha",
            "demo",
            "1.0.0",
            "demo",
            "1.0.0",
            "index.crates.io-0123abcd",
            b"rustc 1.91.1",
            &probes,
            &[],
            &env_b,
            &roots_b,
        );
        let key_custom = super::compute_cache_key(
            "binsha",
            "demo",
            "1.0.0",
            "demo",
            "1.0.0",
            "index.crates.io-0123abcd",
            b"rustc 1.91.1",
            &probes,
            &[],
            &env_custom,
            &roots_b,
        );

        assert_eq!(
            key_a, key_b,
            "target-dir loader paths must normalize identically"
        );
        assert_ne!(
            key_b, key_custom,
            "custom library path entries must remain part of the key"
        );
    }

    #[test]
    fn cache_key_normalizes_heel_ephemeral_endpoint_proxy_and_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let roots = OutputRoots::new(dir.path().to_path_buf(), None);
        let probes = NativeToolchainProbes {
            compiler_fingerprints: vec![("CC".to_owned(), b"gcc 13".to_vec())],
            ..Default::default()
        };
        let key_for = |sandbox: &str, http_proxy: &str, https_proxy: &str| {
            let path = std::env::join_paths([
                dir.path().join(format!("{sandbox}/.heel/wrappers")),
                PathBuf::from("/usr/bin"),
            ])
            .expect("join path");
            let env = vec![
                (
                    OsString::from("HEEL_IPC_ENDPOINT"),
                    OsString::from(format!("/tmp/{sandbox}/ipc.sock")),
                ),
                (OsString::from("HTTP_PROXY"), OsString::from(http_proxy)),
                (OsString::from("https_proxy"), OsString::from(https_proxy)),
                (OsString::from("PATH"), path),
            ];
            super::compute_cache_key(
                "binsha",
                "jemalloc-sys",
                "0.5.4",
                "jemalloc-sys",
                "0.5.4",
                "index.crates.io-0123abcd",
                b"rustc 1.100.0",
                &probes,
                &[],
                &env,
                &roots,
            )
        };
        let key_1 = key_for(
            "sandbox-1",
            "http://127.0.0.1:41234",
            "http://127.0.0.1:41234",
        );
        let key_2 = key_for(
            "sandbox-2",
            "http://127.0.0.1:59876",
            "http://127.0.0.1:59876",
        );
        let key_corp = key_for(
            "sandbox-2",
            "http://proxy.corp.internal:8080",
            "http://127.0.0.1:59876",
        );
        assert_eq!(
            key_1, key_2,
            "ephemeral heel endpoint, loopback proxy ports, and .heel/wrappers PATH must normalize identically"
        );
        assert_ne!(
            key_2, key_corp,
            "non-loopback corporate proxy must remain part of the key"
        );
    }

    #[cfg(unix)]
    fn set_file_mtime(path: &Path, mtime: std::time::SystemTime) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open file to set mtime");
        file.set_modified(mtime).expect("set_modified");
    }

    #[cfg(unix)]
    fn retarget_symlink(target: &Path, link: &Path) {
        let _ = std::fs::remove_file(link);
        std::os::unix::fs::symlink(target, link).expect("create symlink");
    }

    #[cfg(unix)]
    #[test]
    fn rerun_if_changed_symlink_retarget_invalidates_and_re_caches() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_dir = target_dir.join("build/demo/out");
        let real_exe = target_dir.join("build/demo/build_script_build.stow-real");
        let ext_dir = tmp.path().join("external");
        let v1 = ext_dir.join("v1.h");
        let v2 = ext_dir.join("v2.h");
        let current = ext_dir.join("current.h");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out_dir).expect("out dir");
        std::fs::create_dir_all(&ext_dir).expect("ext dir");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");
        std::fs::write(&v1, b"#define VERSION 1\n").expect("write v1");
        std::fs::write(&v2, b"#define VERSION 2\n").expect("write v2");
        retarget_symlink(&v1, &current);

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);
        let env = base_env(&manifest_dir, &out_dir);
        let stdout = format!("cargo:rerun-if-changed={}\n", current.display());

        let lookup = || {
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                env.clone(),
                tmp.path(),
            )
            .expect("lookup")
        };

        let LookupOutcome::Miss(prepared1) = lookup() else {
            panic!("first run must miss");
        };
        std::fs::write(out_dir.join("ver.rs"), b"pub const VER: u32 = 1;").expect("write v1 out");
        record_build_script_blocking(&config, &bs_cache, &prepared1, stdout.as_bytes(), b"");

        assert!(matches!(lookup(), LookupOutcome::Hit { .. }));
        assert_eq!(
            std::fs::read(out_dir.join("ver.rs")).expect("read v1 out"),
            b"pub const VER: u32 = 1;"
        );

        retarget_symlink(&v2, &current);
        let LookupOutcome::Miss(prepared2) = lookup() else {
            panic!("retargeted rerun-if-changed symlink must invalidate cache");
        };
        std::fs::write(out_dir.join("ver.rs"), b"pub const VER: u32 = 2;").expect("write v2 out");
        record_build_script_blocking(&config, &bs_cache, &prepared2, stdout.as_bytes(), b"");

        assert!(matches!(lookup(), LookupOutcome::Hit { .. }));
        assert_eq!(
            std::fs::read(out_dir.join("ver.rs")).expect("read v2 out"),
            b"pub const VER: u32 = 2;"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rerun_if_changed_same_len_and_settled_mtime_invalidates_on_retarget_and_replace() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_dir = target_dir.join("build/demo/out");
        let real_exe = target_dir.join("build/demo/build_script_build.stow-real");
        let ext_dir = tmp.path().join("external");
        let v1 = ext_dir.join("v1.h");
        let v2 = ext_dir.join("v2.h");
        let current = ext_dir.join("current.h");
        let direct = ext_dir.join("direct.h");
        let direct_tmp = ext_dir.join("direct.h.tmp");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out_dir).expect("out dir");
        std::fs::create_dir_all(&ext_dir).expect("ext dir");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");

        let settled = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        let bytes_v1 = b"#define VAL 1111\n";
        let bytes_v2 = b"#define VAL 2222\n";
        assert_eq!(bytes_v1.len(), bytes_v2.len());
        std::fs::write(&v1, bytes_v1).expect("write v1");
        std::fs::write(&v2, bytes_v2).expect("write v2");
        set_file_mtime(&v1, settled);
        set_file_mtime(&v2, settled);
        retarget_symlink(&v1, &current);

        std::fs::write(&direct, bytes_v1).expect("write direct v1");
        set_file_mtime(&direct, settled);

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);
        let env = base_env(&manifest_dir, &out_dir);
        let stdout = format!(
            "cargo:rerun-if-changed={}\ncargo:rerun-if-changed={}\n",
            current.display(),
            direct.display()
        );

        let lookup = || {
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                env.clone(),
                tmp.path(),
            )
            .expect("lookup")
        };

        let LookupOutcome::Miss(prepared1) = lookup() else {
            panic!("first run must miss");
        };
        record_build_script_blocking(&config, &bs_cache, &prepared1, stdout.as_bytes(), b"");
        assert!(matches!(lookup(), LookupOutcome::Hit { .. }));

        retarget_symlink(&v2, &current);
        let LookupOutcome::Miss(prepared2) = lookup() else {
            panic!("symlink retarget with identical len and settled mtime must miss");
        };
        record_build_script_blocking(&config, &bs_cache, &prepared2, stdout.as_bytes(), b"");
        assert!(matches!(lookup(), LookupOutcome::Hit { .. }));

        std::fs::write(&direct_tmp, bytes_v2).expect("write direct tmp");
        set_file_mtime(&direct_tmp, settled);
        std::fs::rename(&direct_tmp, &direct).expect("replace direct.h");
        assert!(
            matches!(lookup(), LookupOutcome::Miss(_)),
            "file replacement with identical path, len, and settled mtime must invalidate StatKey memo"
        );
    }

    #[cfg(unix)]
    #[test]
    fn relative_rerun_if_changed_symlink_retarget_invalidates() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let registry_root = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd");
        let manifest_dir = registry_root.join("demo-sys-1.2.3");
        let ext_dir = registry_root.join("external");
        let out_dir = target_dir.join("build/demo/out");
        let real_exe = target_dir.join("build/demo/build_script_build.stow-real");
        let v1 = ext_dir.join("v1.h");
        let v2 = ext_dir.join("v2.h");
        let current = ext_dir.join("current.h");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&ext_dir).expect("ext dir");
        std::fs::create_dir_all(&out_dir).expect("out dir");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");
        std::fs::write(&v1, b"#define REL 1\n").expect("write v1");
        std::fs::write(&v2, b"#define REL 2\n").expect("write v2");
        retarget_symlink(&v1, &current);

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);
        let env = base_env(&manifest_dir, &out_dir);
        let stdout = b"cargo:rerun-if-changed=../external/current.h\n";

        let lookup = || {
            lookup_build_script_blocking(
                &config,
                &bs_cache,
                &cc_cache,
                &toolchain,
                &sources,
                &roots,
                &real_exe,
                &[],
                env.clone(),
                tmp.path(),
            )
            .expect("lookup")
        };

        let LookupOutcome::Miss(prepared1) = lookup() else {
            panic!("first run must miss");
        };
        std::fs::write(out_dir.join("rel.rs"), b"pub const REL: u32 = 1;").expect("write rel v1");
        record_build_script_blocking(&config, &bs_cache, &prepared1, stdout, b"");
        assert!(matches!(lookup(), LookupOutcome::Hit { .. }));

        retarget_symlink(&v2, &current);
        let LookupOutcome::Miss(prepared2) = lookup() else {
            panic!("retargeted relative rerun-if-changed symlink must miss");
        };
        std::fs::write(out_dir.join("rel.rs"), b"pub const REL: u32 = 2;").expect("write rel v2");
        record_build_script_blocking(&config, &bs_cache, &prepared2, stdout, b"");

        assert!(matches!(lookup(), LookupOutcome::Hit { .. }));
        assert_eq!(
            std::fs::read(out_dir.join("rel.rs")).expect("read rel v2"),
            b"pub const REL: u32 = 2;"
        );
    }

    #[test]
    fn unsupported_manifest_format_version_is_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_dir = target_dir.join("build/demo/out");
        let real_exe = target_dir.join("build/demo/build_script_build.stow-real");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out_dir).expect("out dir");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);
        let env = base_env(&manifest_dir, &out_dir);

        let LookupOutcome::Miss(prepared) = lookup_build_script_blocking(
            &config,
            &bs_cache,
            &cc_cache,
            &toolchain,
            &sources,
            &roots,
            &real_exe,
            &[],
            env.clone(),
            tmp.path(),
        )
        .expect("lookup") else {
            panic!("first run must miss");
        };
        record_build_script_blocking(&config, &bs_cache, &prepared, b"cargo:rustc-cfg=ok\n", b"");

        let manifest_path = super::build_scripts_cache_dir(&config)
            .join(&prepared.cache_key)
            .join(super::PORTABLE_SLOT_NAME)
            .join(super::MANIFEST_FILE_NAME);
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).expect("read manifest"))
                .expect("parse manifest");
        raw["format_version"] = serde_json::json!(2);
        std::fs::write(
            &manifest_path,
            serde_json::to_vec(&raw).expect("serialize v2 manifest"),
        )
        .expect("write v2 manifest");

        assert!(
            matches!(
                lookup_build_script_blocking(
                    &config,
                    &bs_cache,
                    &cc_cache,
                    &toolchain,
                    &sources,
                    &roots,
                    &real_exe,
                    &[],
                    env,
                    tmp.path(),
                )
                .expect("lookup"),
                LookupOutcome::Miss(_)
            ),
            "format_version=2 manifest must be rejected with no fallback"
        );
    }

    #[test]
    fn concurrent_slot_readers_and_writers_serialize_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_seed = target_dir.join("build/seed/out");
        let real_exe = target_dir.join("build/seed/build_script_build.stow-real");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(&out_seed).expect("out_seed");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");
        std::fs::write(out_seed.join("a.rs"), b"const A: u32 = 1;").expect("write a.rs");

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = test_toolchain(tmp.path());
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir.clone(), None);

        let LookupOutcome::Miss(prepared) = lookup_build_script_blocking(
            &config,
            &bs_cache,
            &cc_cache,
            &toolchain,
            &sources,
            &roots,
            &real_exe,
            &[],
            base_env(&manifest_dir, &out_seed),
            tmp.path(),
        )
        .expect("lookup") else {
            panic!("seed miss");
        };
        record_build_script_blocking(&config, &bs_cache, &prepared, b"cargo:rustc-cfg=ok\n", b"");

        std::thread::scope(|scope| {
            for worker in 0..4 {
                let config = config.clone();
                let bs_cache = bs_cache.clone();
                let cc_cache = cc_cache.clone();
                let toolchain = &toolchain;
                let sources = &sources;
                let roots = &roots;
                let prepared = prepared.clone();
                let real_exe = real_exe.clone();
                let manifest_dir = manifest_dir.clone();
                let out_worker = target_dir.join(format!("build/w-{worker}/out"));
                let cwd = tmp.path();
                scope.spawn(move || {
                    for iter in 0..5 {
                        if (worker + iter) % 2 == 0 {
                            record_build_script_blocking(
                                &config,
                                &bs_cache,
                                &prepared,
                                b"cargo:rustc-cfg=ok\n",
                                b"err-line\n",
                            );
                        } else {
                            let res = lookup_build_script_blocking(
                                &config,
                                &bs_cache,
                                &cc_cache,
                                toolchain,
                                sources,
                                roots,
                                &real_exe,
                                &[],
                                base_env(&manifest_dir, &out_worker),
                                cwd,
                            )
                            .expect("lookup");
                            assert!(
                                matches!(res, LookupOutcome::Hit { .. }),
                                "concurrent reader must never observe half-replaced slot"
                            );
                            assert_eq!(
                                std::fs::read(out_worker.join("a.rs")).expect("read a.rs"),
                                b"const A: u32 = 1;"
                            );
                        }
                    }
                });
            }
        });
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn write_executable_shell_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, body).expect("write shell script");
        let mut perms = std::fs::metadata(path).expect("stat").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).expect("chmod script");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[allow(clippy::too_many_arguments)]
    async fn diagnose_confined_passthrough(
        config: &StowConfig,
        bs_cache: &BuildScriptDaemonCache,
        cc_cache: &CcDaemonCache,
        toolchain: &BuildToolchain,
        sources: &RegistrySources,
        roots: &OutputRoots,
        pure_exe: &Path,
        manifest_dir: &Path,
        out_pure_1: &Path,
    ) -> String {
        let mut diag_env = base_env(manifest_dir, out_pure_1);
        diag_env.push((OsString::from("PATH"), OsString::from("/usr/bin:/bin")));
        match lookup_build_script_blocking(
            config,
            bs_cache,
            cc_cache,
            toolchain,
            sources,
            roots,
            pure_exe,
            &[],
            diag_env,
            manifest_dir,
        )
        .expect("lookup")
        {
            LookupOutcome::Miss(prepared) => {
                match super::run_confined_build_script(
                    &prepared,
                    toolchain,
                    roots,
                    &bs_cache.runtime,
                )
                .await
                .expect("sandbox outputs")
                {
                    super::ConfinedRunResult::Executed {
                        status,
                        stdout,
                        stderr,
                        truncated,
                        denials,
                    } => format!(
                        "Executed(status={status}, truncated={truncated}, denials={denials:?}, stdout={:?}, stderr={:?})",
                        String::from_utf8_lossy(&stdout),
                        String::from_utf8_lossy(&stderr),
                    ),
                    super::ConfinedRunResult::Unavailable { reason } => {
                        format!("Unavailable({reason})")
                    }
                }
            }
            other => format!("lookup={other:?}"),
        }
    }

    // CI run 49061154469 measured 84.198 s for a successful cold burst.
    // The permit precedes sandbox setup. Start the script deadline
    // only when the first sandbox has spawned its child.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn first_script_progress<T>(
        runtime: &super::BuildScriptRuntime,
        progress: impl std::future::Future<Output = T>,
    ) -> T {
        use std::time::Duration;
        use tokio::time::timeout;

        tokio::pin!(progress);
        tokio::select! {
            result = &mut progress => return result,
            ready = timeout(Duration::from_secs(85), runtime.script_spawned.notified()) => {
                ready.expect("no child spawned within 85 s of cold lookup");
            }
        }
        timeout(Duration::from_secs(60), progress)
            .await
            .expect("no script progress within 60 s of spawn")
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_build_script_disconnect_reaps_the_runner_and_restores_output() {
        check_cancelled_script(true).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_session_end_reaps_the_runner_and_restores_output() {
        check_cancelled_script(false).await;
    }

    #[cfg(target_os = "linux")]
    async fn check_cancelled_script(disconnect_wrapper: bool) {
        use crate::daemon::{protocol::Negotiated, while_script_connected};
        use std::sync::Arc;
        use std::time::Duration;

        super::BuildScriptRuntime::configure_blocking_workers().expect("daemon workers");
        let tmp = tempfile::tempdir().expect("fixture");
        let manifest = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let target = tmp.path().join("target");
        let out = target.join("build/demo/out");
        std::fs::create_dir_all(&manifest).expect("registry");
        std::fs::create_dir_all(&out).expect("output");
        std::fs::write(out.join("prior"), b"original").expect("seed prior output");
        let exe = target.join("build_script_build.stow-real");
        write_executable_shell_script(
            &exe,
            "#!/bin/sh\nset -e\necho \"$$ $PPID\" > \"$OUT_DIR/pids\"\nexec sleep 60\n",
        );
        let mut env = base_env(&manifest, &out);
        env.push(("PATH".into(), "/usr/bin:/bin".into()));
        let cache = BuildScriptDaemonCache::default();
        let permits = cache.runtime.slots.available_permits();
        let plan = super::handle_build_script_plan(
            test_config(&tmp.path().join("cache"), true),
            cache.clone(),
            CcDaemonCache::default(),
            Arc::new(test_toolchain_async(tmp.path()).await),
            registry_sources(),
            OutputRoots::new(target, None),
            exe,
            Vec::new(),
            env,
            manifest,
        );
        let (wrapper, mut daemon) = tokio::net::UnixStream::pair().expect("socket pair");
        let disconnect = async {
            loop {
                if let Ok(line) = std::fs::read_to_string(out.join("pids"))
                    && line.ends_with('\n')
                {
                    let pids = line.trim().split_once(' ').expect("script and runner");
                    let processes =
                        <[&str; 2]>::from(pids).map(|pid| PathBuf::from("/proc").join(pid));
                    assert!(processes.iter().all(|proc| proc.exists()));
                    assert!(!out.join("prior").exists());
                    break processes;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let reports = crate::daemon::session::handler::Reports::default();
        let serving = while_script_connected(
            &mut daemon,
            Negotiated::for_tests(),
            Duration::from_secs(60),
            &reports,
            Box::pin(plan),
        );
        tokio::pin!(serving);
        let processes = tokio::select! {
            result = &mut serving => panic!("script stopped before disconnect: {result:?}"),
            ready = first_script_progress(&cache.runtime, disconnect) => ready,
        };
        if disconnect_wrapper {
            drop(wrapper);
        } else {
            reports.drain(Duration::from_secs(1)).await;
        }
        let result = tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("session end or wrapper disconnect should cancel a live sandbox");
        assert!(result.expect("serve").is_none());
        assert!(processes.iter().all(|proc| !proc.exists()), "{processes:?}");
        assert_eq!(
            std::fs::read(out.join("prior")).expect("restored"),
            b"original"
        );
        assert!(!out.join("pids").exists());
        assert!(!has_out_dir_backup_sibling(&out));
        assert_eq!(cache.runtime.slots.available_permits(), permits);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn script_pipes_drain_past_truncation_without_blocking_the_reactor() {
        use std::os::fd::OwnedFd;
        use tokio::io::AsyncWriteExt as _;

        let capture = |bytes: Vec<u8>, limit| async move {
            let (reader, writer) = std::io::pipe().unwrap();
            let mut sender = tokio::net::unix::pipe::Sender::from_owned_fd(writer.into()).unwrap();
            let drain = super::read_bounded_stream(Some(OwnedFd::from(reader).into()), limit);
            let produce = async move { sender.write_all(&bytes).await };
            let (result, ()) = tokio::try_join!(drain, produce).unwrap();
            result
        };
        let (out, err) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(capture(vec![1; 1024 * 1024], 16), capture(vec![2; 16], 16))
        })
        .await
        .expect("pipe did not drain");
        assert_eq!(out, (vec![], true));
        assert_eq!(err, (vec![2; 16], false));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn cold_lookups_and_running_scripts_have_independent_admission() {
        let runtime = super::BuildScriptRuntime::default();
        let workers = std::thread::available_parallelism().unwrap().get();
        let permits = u32::try_from(workers).unwrap();
        let busy = runtime.lookups.try_acquire_many(permits).unwrap();
        let probe = runtime.lookup(|| std::env::current_dir().unwrap());
        tokio::pin!(probe);
        assert!(futures_util::poll!(&mut probe).is_pending());
        let scripts = runtime.slots.try_acquire_many(permits).unwrap();
        drop(busy);
        // Even with all children running, a cache hit can still complete.
        assert_eq!(probe.await, std::env::current_dir().unwrap());
        assert_eq!(runtime.lookups.available_permits(), workers);
        drop(scripts);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn build_script_burst_drains_across_cache_directories() {
        use std::sync::Arc;
        use std::time::Duration;

        use futures_util::stream::{FuturesUnordered, StreamExt as _};

        // The reported workload had about sixty simultaneous build scripts.
        const SCRIPTS: usize = 64;
        super::BuildScriptRuntime::configure_blocking_workers().expect("daemon workers");
        let tmp = tempfile::tempdir().expect("burst fixture");
        let manifest = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        std::fs::create_dir_all(&manifest).expect("registry");
        let target = tmp.path().join("target");
        std::fs::create_dir_all(&target).expect("target");
        let exe = target.join("build_script_build.stow-real");
        write_executable_shell_script(
            &exe,
            "#!/bin/sh\nset -e\necho \"$JOB\" > \"$OUT_DIR/job\"\necho \"$JOB\"\n",
        );
        let toolchain = Arc::new(test_toolchain_async(tmp.path()).await);
        let mut resources = crate::daemon::session::Resources::default();
        let caches = ["a", "b"].map(|dir| {
            let path = tmp.path().join(dir);
            (test_config(&path, true), resources.handles_for(&path))
        });
        let runtime = &caches[0].1.build_script_cache().runtime;
        assert!(Arc::ptr_eq(
            runtime,
            &caches[1].1.build_script_cache().runtime
        ));
        let slots = runtime.slots.available_permits();
        let runs = (0..SCRIPTS).map(|job| {
            let (config, handles) = &caches[job % caches.len()];
            let out = target.join(format!("build/{job}/out"));
            std::fs::create_dir_all(&out).expect("output directory");
            let mut env = base_env(&manifest, &out);
            env.push(("PATH".into(), "/usr/bin:/bin".into()));
            env.push(("JOB".into(), job.to_string().into()));
            let plan = super::handle_build_script_plan(
                config.clone(),
                handles.build_script_cache().clone(),
                handles.cc_cache().clone(),
                Arc::clone(&toolchain),
                registry_sources(),
                OutputRoots::new(target.clone(), None),
                exe.clone(),
                Vec::new(),
                env,
                manifest.clone(),
            );
            async move {
                let BuildScriptPlanDecision::Hit { stdout, stderr } =
                    plan.await.expect("script plan")
                else {
                    panic!("script {job} did not complete in confinement")
                };
                assert_eq!(stdout, format!("{job}\n").as_bytes());
                assert_eq!(stderr, [] as [u8; 0]);
                assert_eq!(std::fs::read(out.join("job")).expect("job output"), stdout);
            }
        });
        // Bound stalls, including a single runner left at the tail. A busy
        // host can take several waves to drain the admitted work.
        let mut pending: FuturesUnordered<_> = runs.collect();
        first_script_progress(runtime, pending.next())
            .await
            .expect("a pending script must finish");
        let limit = Duration::from_secs(60);
        while !pending.is_empty() {
            let remaining = pending.len();
            tokio::time::timeout(limit, pending.next())
                .await
                .unwrap_or_else(|_| {
                    let admitted = slots - runtime.slots.available_permits();
                    panic!(
                        "{remaining} pending, {admitted} admitted after {limit:?} without progress"
                    )
                })
                .expect("a pending script must finish");
        }
        assert_eq!(runtime.slots.available_permits(), slots);
        assert_eq!(runtime.lookups.available_permits(), slots);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn heel_confinement_caches_pure_script_and_passthroughs_untracked_external_read() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_pure_1 = target_dir.join("build/pure-1/out");
        let out_pure_2 = target_dir.join("build/pure-2/out");
        let out_dirty = target_dir.join("build/dirty/out");
        let pure_exe = target_dir.join("build/pure-1/build_script_build.stow-real");
        let dirty_exe = target_dir.join("build/dirty/build_script_build.stow-real");
        let secret_file = tmp.path().join("untracked-secret.txt");
        for dir in [&manifest_dir, &out_pure_1, &out_pure_2, &out_dirty] {
            std::fs::create_dir_all(dir).expect("create test dir");
        }
        std::fs::write(manifest_dir.join("input.txt"), b"manifest-data\n").expect("manifest file");
        std::fs::write(&secret_file, b"secret-v1\n").expect("secret");
        write_executable_shell_script(
            &pure_exe,
            "#!/bin/sh\nset -e\ncat input.txt > \"$OUT_DIR/out.txt\"\necho \"cargo:rustc-cfg=pure\"\necho \"pure-stderr-marker\" >&2\n",
        );
        write_executable_shell_script(
            &dirty_exe,
            &format!(
                "#!/bin/sh\necho partial > \"$OUT_DIR/partial.txt\"\ncat \"{}\" > \"$OUT_DIR/leaked.txt\"\necho \"cargo:rustc-cfg=dirty\"\n",
                secret_file.display()
            ),
        );

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = std::sync::Arc::new(test_toolchain_async(tmp.path()).await);
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);
        let run_plan = |exe: &Path, out_dir: &Path| {
            let mut env = base_env(&manifest_dir, out_dir);
            env.push((OsString::from("PATH"), OsString::from("/usr/bin:/bin")));
            super::handle_build_script_plan(
                config.clone(),
                bs_cache.clone(),
                cc_cache.clone(),
                std::sync::Arc::clone(&toolchain),
                sources.clone(),
                roots.clone(),
                exe.to_path_buf(),
                Vec::new(),
                env,
                manifest_dir.clone(),
            )
        };

        match run_plan(&pure_exe, &out_pure_1).await.expect("script plan") {
            BuildScriptPlanDecision::Hit { stdout, stderr } => {
                assert_eq!(stdout, b"cargo:rustc-cfg=pure\n");
                assert_eq!(stderr, b"pure-stderr-marker\n");
                assert_eq!(
                    std::fs::read(out_pure_1.join("out.txt")).expect("out_pure_1"),
                    b"manifest-data\n"
                );
                let BuildScriptPlanDecision::Hit { stdout, stderr } =
                    run_plan(&pure_exe, &out_pure_2).await.expect("script plan")
                else {
                    panic!("second pure build-script invocation must hit cache");
                };
                assert_eq!(stdout, b"cargo:rustc-cfg=pure\n");
                assert_eq!(stderr, b"pure-stderr-marker\n");
                assert_eq!(
                    std::fs::read(out_pure_2.join("out.txt")).expect("out_pure_2"),
                    b"manifest-data\n"
                );
            }
            BuildScriptPlanDecision::Passthrough => {
                let diag = diagnose_confined_passthrough(
                    &config,
                    &bs_cache,
                    &cc_cache,
                    &toolchain,
                    &sources,
                    &roots,
                    &pure_exe,
                    &manifest_dir,
                    &out_pure_1,
                )
                .await;
                panic!(
                    "pure build-script confinement unexpectedly fell back to Passthrough: {diag}"
                );
            }
        }

        assert!(
            matches!(
                run_plan(&dirty_exe, &out_dirty).await.expect("script plan"),
                BuildScriptPlanDecision::Passthrough
            ),
            "untracked external file read must fall back to uncached Passthrough"
        );
        assert!(
            !out_dirty.join("partial.txt").exists(),
            "partial OUT_DIR files from a denied confined run must be cleaned before Passthrough"
        );
    }

    #[test]
    fn cargo_error_directive_detection_handles_legacy_modern_and_crlf() {
        assert!(super::has_cargo_error_directive(
            b"cargo::warning=heads up\ncargo::error=download failed\n"
        ));
        assert!(super::has_cargo_error_directive(
            b"cargo:error=legacy error\r\n"
        ));
        assert!(!super::has_cargo_error_directive(
            b"cargo::warning=just a warning\ncargo:rustc-cfg=ok\n"
        ));
        assert!(!super::has_cargo_error_directive(
            b"not-a-directive cargo::error=ignored\n"
        ));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn confined_exit_zero_with_cargo_error_directive_falls_back_to_passthrough_and_restores_out_dir()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp.path().join("registry/src/index/ort-sys-2.0.0-rc.12");
        let build_dir = target_dir.join("debug/build/ort-sys-deadbeef");
        let out_dir = build_dir.join("out");
        let exe = build_dir.join("build_script_build.stow-real");
        for dir in [&manifest_dir, &out_dir] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        std::fs::write(out_dir.join("prior.txt"), b"prior-content\n").expect("prior");
        write_executable_shell_script(
            &exe,
            "#!/bin/sh\necho partial > \"$OUT_DIR/partial.txt\"\necho \"cargo::error=failed to download prebuilt binaries\"\nexit 0\n",
        );

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = std::sync::Arc::new(test_toolchain_async(tmp.path()).await);
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);
        let mut env = base_env(&manifest_dir, &out_dir);
        env.push((OsString::from("PATH"), OsString::from("/usr/bin:/bin")));

        let decision = super::handle_build_script_plan(
            config.clone(),
            bs_cache.clone(),
            cc_cache.clone(),
            std::sync::Arc::clone(&toolchain),
            sources.clone(),
            roots.clone(),
            exe.clone(),
            Vec::new(),
            env.clone(),
            manifest_dir.clone(),
        )
        .await
        .expect("script plan");

        assert!(
            matches!(decision, BuildScriptPlanDecision::Passthrough),
            "exit-0 build script emitting cargo::error= must fall back to Passthrough"
        );
        assert!(
            !out_dir.join("partial.txt").exists(),
            "partial OUT_DIR files from a cargo::error= confined run must be cleaned"
        );
        assert_eq!(
            std::fs::read(out_dir.join("prior.txt")).expect("prior restored"),
            b"prior-content\n"
        );

        // Second invocation must still fall back to Passthrough (nothing cached).
        let second = super::handle_build_script_plan(
            config,
            bs_cache,
            cc_cache,
            toolchain,
            sources,
            roots,
            exe,
            Vec::new(),
            env,
            manifest_dir,
        )
        .await
        .expect("script plan");
        assert!(
            matches!(second, BuildScriptPlanDecision::Passthrough),
            "cargo::error= confined run must not populate the build-script cache"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn heel_confinement_restores_preexisting_out_dir_on_denial_and_cleans_backup_on_hit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_pure = target_dir.join("build/pure/out");
        let out_dirty = target_dir.join("build/dirty/out");
        let pure_exe = target_dir.join("build/pure/build_script_build.stow-real");
        let dirty_exe = target_dir.join("build/dirty/build_script_build.stow-real");
        let secret_file = tmp.path().join("secret.txt");
        for dir in [&manifest_dir, &out_pure, &out_dirty] {
            std::fs::create_dir_all(dir).expect("create test dir");
        }
        std::fs::write(&secret_file, b"secret\n").expect("write secret");
        std::fs::write(out_pure.join("stale_before_pure.txt"), b"stale\n")
            .expect("write stale pure file");
        std::fs::create_dir_all(out_dirty.join("prior_sub")).expect("create prior_sub");
        std::fs::write(out_dirty.join("prior.txt"), b"keep-prior\n").expect("write prior");
        std::fs::write(out_dirty.join("prior_sub/keep.txt"), b"keep-nested\n")
            .expect("write prior nested");
        write_executable_shell_script(
            &pure_exe,
            "#!/bin/sh\nset -e\necho ok > \"$OUT_DIR/out.txt\"\necho \"cargo:rustc-cfg=pure\"\n",
        );
        write_executable_shell_script(
            &dirty_exe,
            &format!(
                "#!/bin/sh\necho partial > \"$OUT_DIR/partial.txt\"\ncat \"{}\" > \"$OUT_DIR/leaked.txt\"\n",
                secret_file.display()
            ),
        );

        let config = test_config(&cache_dir, true);
        let bs_cache = BuildScriptDaemonCache::default();
        let cc_cache = CcDaemonCache::default();
        let toolchain = std::sync::Arc::new(test_toolchain_async(tmp.path()).await);
        let sources = registry_sources();
        let roots = OutputRoots::new(target_dir, None);
        let run_plan = |exe: &Path, out_dir: &Path| {
            let mut env = base_env(&manifest_dir, out_dir);
            env.push((OsString::from("PATH"), OsString::from("/usr/bin:/bin")));
            super::handle_build_script_plan(
                config.clone(),
                bs_cache.clone(),
                cc_cache.clone(),
                std::sync::Arc::clone(&toolchain),
                sources.clone(),
                roots.clone(),
                exe.to_path_buf(),
                Vec::new(),
                env,
                manifest_dir.clone(),
            )
        };

        assert!(matches!(
            run_plan(&pure_exe, &out_pure).await.expect("script plan"),
            BuildScriptPlanDecision::Hit { .. }
        ));
        assert!(!out_pure.join("stale_before_pure.txt").exists());
        assert_eq!(
            std::fs::read(out_pure.join("out.txt")).expect("read pure out.txt"),
            b"ok\n"
        );
        assert!(!has_out_dir_backup_sibling(&out_pure));

        assert!(matches!(
            run_plan(&dirty_exe, &out_dirty).await.expect("script plan"),
            BuildScriptPlanDecision::Passthrough
        ));
        assert!(!out_dirty.join("partial.txt").exists());
        assert_eq!(
            std::fs::read(out_dirty.join("prior.txt")).expect("restored prior.txt"),
            b"keep-prior\n"
        );
        assert_eq!(
            std::fs::read(out_dirty.join("prior_sub/keep.txt")).expect("restored nested file"),
            b"keep-nested\n"
        );
        assert!(!has_out_dir_backup_sibling(&out_dirty));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_benign_runtime_denial_filter_allows_corefoundation_global_probe_only() {
        let denial = |operation: &str, target: &str| heel::Denial {
            timestamp: String::new(),
            process: "rustup".to_owned(),
            pid: 1,
            operation: operation.to_owned(),
            target: target.to_owned(),
            repeats: 1,
        };
        assert!(super::is_benign_os_runtime_denial(&denial(
            "user-preference-read",
            "kcfpreferencesanyapplication",
        )));
        assert!(super::is_benign_os_runtime_denial(&denial(
            "user-preference-read",
            "kCFPreferencesAnyApplication",
        )));
        assert!(!super::is_benign_os_runtime_denial(&denial(
            "user-preference-read",
            "com.example.secret",
        )));
        assert!(!super::is_benign_os_runtime_denial(&denial(
            "file-read-data",
            "/Users/example/secret.txt",
        )));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn sanitize_sandbox_env_strips_cargo_makeflags_and_makelevel() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sandbox_home = tmp.path().join("home");
        let roots = OutputRoots::new(tmp.path().join("target"), None);
        let env = vec![
            (
                OsString::from("CARGO_MAKEFLAGS"),
                OsString::from("-j --jobserver-fds=3,5 --jobserver-auth=3,5"),
            ),
            (OsString::from("MAKELEVEL"), OsString::from("1")),
            (OsString::from("MAKEFLAGS"), OsString::from("-s")),
            (OsString::from("CC"), OsString::from("/usr/bin/cc")),
        ];
        let sanitized = super::sanitize_sandbox_env(&env, tmp.path(), &sandbox_home, None, &roots)
            .expect("sanitized");
        assert!(
            !sanitized.iter().any(|(k, _)| k == "CARGO_MAKEFLAGS"),
            "CARGO_MAKEFLAGS carries closed jobserver fds and must be stripped"
        );
        assert!(
            !sanitized.iter().any(|(k, _)| k == "MAKELEVEL"),
            "MAKELEVEL must be stripped"
        );
        assert!(
            sanitized.iter().any(|(k, v)| k == "MAKEFLAGS" && v == "-s"),
            "explicit MAKEFLAGS must be preserved"
        );
        assert!(
            sanitized
                .iter()
                .any(|(k, v)| k == "CC" && v == "/usr/bin/cc")
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn sanitize_sandbox_env_isolates_home_xdg_and_pins_rustup_home() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sandbox_home = tmp.path().join("home");
        let rustup_home = tmp.path().join("rustup");
        let roots = OutputRoots::new(tmp.path().join("target"), None);
        let env = vec![
            (OsString::from("HOME"), OsString::from("/home/alice")),
            (
                OsString::from("XDG_CONFIG_HOME"),
                OsString::from("/home/alice/.config"),
            ),
            (
                OsString::from("GIT_CONFIG_GLOBAL"),
                OsString::from("/home/alice/.gitconfig"),
            ),
            (
                OsString::from("GIT_CONFIG_SYSTEM"),
                OsString::from("/etc/gitconfig"),
            ),
            (
                OsString::from("MAILCAPS"),
                OsString::from("/home/alice/.mailcap"),
            ),
            (
                OsString::from("SSH_CONNECTION"),
                OsString::from("10.0.0.1 54321 10.0.0.2 22"),
            ),
            (OsString::from("TMUX_PANE"), OsString::from("%3")),
        ];
        let sanitized = super::sanitize_sandbox_env(
            &env,
            tmp.path(),
            &sandbox_home,
            Some(&rustup_home),
            &roots,
        )
        .expect("sanitized");
        assert!(
            sanitized
                .iter()
                .any(|(k, v)| k == "HOME" && Path::new(v) == sandbox_home),
            "HOME must point to the confined sandbox home"
        );
        assert!(
            sanitized.iter().any(
                |(k, v)| k == "XDG_CONFIG_HOME" && Path::new(v) == sandbox_home.join(".config")
            ),
            "XDG_CONFIG_HOME must point inside the confined sandbox home"
        );
        assert!(
            sanitized
                .iter()
                .any(|(k, v)| k == "GIT_CONFIG_GLOBAL" && v == "/dev/null")
        );
        assert!(
            sanitized
                .iter()
                .any(|(k, v)| k == "GIT_CONFIG_NOSYSTEM" && v == "1")
        );
        assert!(!sanitized.iter().any(|(k, _)| k == "GIT_CONFIG_SYSTEM"));
        assert!(
            sanitized
                .iter()
                .any(|(k, v)| k == "MAILCAPS" && v == "/dev/null")
        );
        assert!(!sanitized.iter().any(|(k, _)| k == "SSH_CONNECTION"));
        assert!(!sanitized.iter().any(|(k, _)| k == "TMUX_PANE"));
        assert!(super::is_excluded_env_var(std::ffi::OsStr::new(
            "SSH_CONNECTION"
        )));
        assert!(super::is_excluded_env_var(std::ffi::OsStr::new(
            "TMUX_PANE"
        )));
        assert!(
            sanitized
                .iter()
                .any(|(k, v)| k == "RUSTUP_HOME" && Path::new(v) == rustup_home),
            "implicit RUSTUP_HOME must be pinned before redirecting HOME"
        );

        let mut env_with_explicit_rustup = env;
        env_with_explicit_rustup.push((
            OsString::from("RUSTUP_HOME"),
            OsString::from("/custom/rustup"),
        ));
        let sanitized_explicit = super::sanitize_sandbox_env(
            &env_with_explicit_rustup,
            tmp.path(),
            &sandbox_home,
            Some(&rustup_home),
            &roots,
        )
        .expect("sanitized explicit");
        let rustup_entries: Vec<&str> = sanitized_explicit
            .iter()
            .filter(|(k, _)| k == "RUSTUP_HOME")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(rustup_entries, vec!["/custom/rustup"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_deny_direct_children_allows_empty_dir_probes_and_denies_existing_entries() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let empty_dir = tmp.path().join("empty");
        let populated_dir = tmp.path().join("populated");
        std::fs::create_dir_all(&empty_dir).expect("empty dir");
        std::fs::create_dir_all(&populated_dir).expect("populated dir");
        let custom_header = populated_dir.join("custom.h");
        std::fs::write(&custom_header, "/* host header */").expect("write custom header");

        let empty_denied = super::collect_direct_children_to_deny(&empty_dir, &[]);
        assert!(
            empty_denied.is_empty(),
            "empty directory should add no denylist paths: {empty_denied:?}"
        );

        let populated_denied = super::collect_direct_children_to_deny(&populated_dir, &[]);
        assert_eq!(
            populated_denied,
            vec![custom_header],
            "existing child entry must be denied while leaving the parent directory traversable"
        );
    }

    fn has_out_dir_backup_sibling(out_dir: &Path) -> bool {
        let Some(parent) = out_dir.parent() else {
            return false;
        };
        std::fs::read_dir(parent)
            .expect("read out_dir parent")
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(".stow-out-dir-backup-"))
            })
    }

    #[test]
    fn out_dir_backup_restore_and_drop_preserve_existing_entries_and_clean_partial_outputs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let out_dir = tmp.path().join("build/pkg/out");
        std::fs::create_dir_all(out_dir.join("nested")).expect("create out_dir");
        std::fs::write(out_dir.join("keep.txt"), b"original-file").expect("write keep");
        std::fs::write(out_dir.join("nested/inner.txt"), b"original-nested").expect("write nested");
        #[cfg(unix)]
        std::os::unix::fs::symlink(Path::new("keep.txt"), out_dir.join("link.txt"))
            .expect("create symlink");

        let backup = super::OutDirBackup::prepare(&out_dir).expect("prepare backup");
        let backup_path = backup
            .backup_dir()
            .expect("non-empty OUT_DIR must create sibling backup")
            .to_path_buf();
        assert!(backup_path.is_dir(), "backup dir must exist while active");
        assert!(
            std::fs::read_dir(&out_dir)
                .expect("read out_dir")
                .next()
                .is_none(),
            "OUT_DIR must be empty after prepare"
        );

        std::fs::create_dir_all(out_dir.join("dirty_sub")).expect("create dirty_sub");
        std::fs::write(out_dir.join("partial.txt"), b"dirty").expect("write partial");
        std::fs::write(out_dir.join("dirty_sub/temp.o"), b"dirty-obj").expect("write dirty obj");

        backup.restore().expect("restore backup");
        assert!(
            !backup_path.exists() && !has_out_dir_backup_sibling(&out_dir),
            "restore must remove backup directory"
        );
        assert!(!out_dir.join("partial.txt").exists());
        assert!(!out_dir.join("dirty_sub").exists());
        assert_eq!(
            std::fs::read(out_dir.join("keep.txt")).expect("read keep"),
            b"original-file"
        );
        assert_eq!(
            std::fs::read(out_dir.join("nested/inner.txt")).expect("read nested"),
            b"original-nested"
        );
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(out_dir.join("link.txt")).expect("read symlink"),
            Path::new("keep.txt")
        );

        // Verify RAII Drop restores OUT_DIR and cleans up the backup on early return.
        {
            let _guard = super::OutDirBackup::prepare(&out_dir).expect("prepare drop guard");
            std::fs::write(out_dir.join("aborted.txt"), b"partial").expect("write aborted");
        }
        assert!(!out_dir.join("aborted.txt").exists());
        assert_eq!(
            std::fs::read(out_dir.join("keep.txt")).expect("read keep after drop"),
            b"original-file"
        );
        assert!(!has_out_dir_backup_sibling(&out_dir));
    }

    #[test]
    fn failed_slot_install_preserves_the_previous_entry() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let slot = tmp.path().join("slot");
        std::fs::create_dir(&slot).expect("slot");
        std::fs::write(slot.join("prior"), b"original").expect("prior");
        let missing = tmp.path().join("missing");
        super::install_staged_entry_dir(&missing, &slot, tmp.path()).expect_err("missing staging");
        assert_eq!(
            std::fs::read(slot.join("prior")).expect("restored"),
            b"original"
        );
        assert_eq!(std::fs::read_dir(tmp.path()).expect("entries").count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn cancelled_script_never_clears_a_substituted_symlink() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let out = tmp.path().join("out");
        let other = tmp.path().join("other");
        std::fs::create_dir(&other).expect("other directory");
        std::fs::write(other.join("keep"), b"other").expect("unrelated file");
        let backup = super::OutDirBackup::prepare(&out).expect("prepare");
        std::fs::remove_dir(&out).expect("remove output directory");
        std::os::unix::fs::symlink(&other, &out).expect("redirect output");
        drop(backup);
        assert_eq!(
            std::fs::read(other.join("keep")).expect("preserved"),
            b"other"
        );
    }

    #[test]
    fn partial_preparation_keeps_every_unrestored_original() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let out = tmp.path().join("out");
        let backup = tmp.path().join("backup");
        std::fs::create_dir_all(out.join("blocked")).expect("directory conflict");
        std::fs::create_dir(&backup).expect("backup");
        std::fs::write(out.join("untouched"), b"still here").expect("untouched");
        for name in ["blocked", "other"] {
            std::fs::write(backup.join(name), name).expect("original");
        }
        let error = super::OutDirBackup::restore_entries(&backup, &out).expect_err("conflict");
        assert!(error.to_string().contains("blocked"));
        assert_eq!(
            std::fs::read(backup.join("blocked")).expect("retained"),
            b"blocked"
        );
        assert_eq!(
            std::fs::read(out.join("other")).expect("restored"),
            b"other"
        );
        assert_eq!(
            std::fs::read(out.join("untouched")).expect("untouched"),
            b"still here"
        );
        std::fs::remove_dir(out.join("blocked")).expect("resolve conflict");
        super::OutDirBackup::restore_entries(&backup, &out).expect("finish rollback");
        assert!(!backup.exists());
        assert_eq!(
            std::fs::read(out.join("blocked")).expect("recovered"),
            b"blocked"
        );
    }

    #[test]
    fn cache_copy_misses_only_after_restoring_the_prior_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let out = tmp.path().join("out");
        std::fs::create_dir(&out).expect("directory");
        std::fs::write(out.join("prior"), b"original").expect("prior");
        let entries = [super::RecordedOutDirEntry {
            relative_path: "partial/missing".into(),
            kind: super::RecordedOutDirKind::File { executable: false },
        }];
        let gate = crate::wrapper_shim::ExecWriteGate::default();
        let copy = |dest: &Path| {
            super::materialize_out_dir(&tmp.path().join("cache"), dest, &entries, &gate)
        };
        assert!(!copy(&out).expect("safe miss"));
        assert!(!out.join("partial").exists());
        assert!(!has_out_dir_backup_sibling(&out));
        assert!(copy(&out.join("prior")).is_err());
        assert_eq!(
            std::fs::read(out.join("prior")).expect("restored"),
            b"original"
        );
    }

    #[test]
    fn failed_script_restore_retains_the_backup_and_reports_its_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let out = tmp.path().join("out");
        std::fs::create_dir(&out).expect("directory");
        std::fs::write(out.join("prior"), b"original").expect("prior");
        let backup = super::OutDirBackup::prepare(&out).expect("prepare");
        let path = backup.backup_dir().expect("backup").to_owned();
        std::fs::remove_dir(&out).expect("remove output directory");
        std::fs::write(&out, b"conflict").expect("conflicting file");
        let error = backup.restore().expect_err("restore must fail");
        assert!(error.to_string().contains(".stow-out-dir-backup-"));
        assert_eq!(
            std::fs::read(path.join("prior")).expect("retained"),
            b"original"
        );
    }

    #[test]
    fn out_dir_backup_commit_removes_backup_dir_and_keeps_fresh_outputs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let out_dir = tmp.path().join("build/pkg/out");
        std::fs::create_dir_all(out_dir.join("old_dir")).expect("create out_dir");
        std::fs::write(out_dir.join("old.txt"), b"old").expect("write old");
        std::fs::write(out_dir.join("old_dir/stale.txt"), b"stale").expect("write stale");

        let backup = super::OutDirBackup::prepare(&out_dir).expect("prepare backup");
        let backup_path = backup
            .backup_dir()
            .expect("non-empty OUT_DIR must create sibling backup")
            .to_path_buf();
        std::fs::write(out_dir.join("fresh.txt"), b"fresh").expect("write fresh");

        backup.commit().expect("commit backup");
        assert!(
            !backup_path.exists() && !has_out_dir_backup_sibling(&out_dir),
            "commit must remove backup directory"
        );
        assert_eq!(
            std::fs::read(out_dir.join("fresh.txt")).expect("read fresh"),
            b"fresh"
        );
        assert!(!out_dir.join("old.txt").exists());
        assert!(!out_dir.join("old_dir").exists());

        // Preparing an empty OUT_DIR creates no backup dir, yet restore still cleans partial files.
        let empty_out = tmp.path().join("build/empty/out");
        std::fs::create_dir_all(&empty_out).expect("create empty_out");
        let empty_backup = super::OutDirBackup::prepare(&empty_out).expect("prepare empty");
        assert!(empty_backup.backup_dir().is_none());
        assert!(!has_out_dir_backup_sibling(&empty_out));
        std::fs::write(empty_out.join("partial.txt"), b"dirty").expect("write partial");
        empty_backup.restore().expect("restore empty");
        assert!(!empty_out.join("partial.txt").exists());
    }

    #[tokio::test]
    async fn unavailable_confinement_fallback_preserves_preexisting_out_dir_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache_dir = tmp.path().join("cache");
        let target_dir = tmp.path().join("target");
        let manifest_dir = tmp
            .path()
            .join("cargo/registry/src/index.crates.io-0123abcd/demo-sys-1.2.3");
        let out_dir = target_dir.join("build/unavail/out");
        let real_exe = target_dir.join("build/unavail/build_script_build.stow-real");
        std::fs::create_dir_all(&manifest_dir).expect("manifest dir");
        std::fs::create_dir_all(out_dir.join("sub")).expect("out dir");
        std::fs::write(&real_exe, b"binary-v1").expect("real exe");
        std::fs::write(out_dir.join("prior.txt"), b"prior-data").expect("write prior");
        std::fs::write(out_dir.join("sub/nested.txt"), b"nested-data").expect("write nested");

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let env = {
            use std::os::unix::ffi::OsStringExt as _;
            let mut env = base_env(&manifest_dir, &out_dir);
            // Triggers `ConfinedRunResult::Unavailable` during sandbox env
            // sanitization after `OutDirBackup::prepare`.
            env.push((
                OsString::from("STOW_TEST_NON_UTF8"),
                OsString::from_vec(vec![0xff, 0xfe]),
            ));
            env
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let env = base_env(&manifest_dir, &out_dir);

        let decision = super::handle_build_script_plan(
            test_config(&cache_dir, true),
            BuildScriptDaemonCache::default(),
            CcDaemonCache::default(),
            std::sync::Arc::new(test_toolchain_async(tmp.path()).await),
            registry_sources(),
            OutputRoots::new(target_dir, None),
            real_exe,
            Vec::new(),
            env,
            manifest_dir,
        )
        .await
        .expect("script plan");
        assert!(
            matches!(decision, BuildScriptPlanDecision::Passthrough),
            "unavailable confinement must fall back to Passthrough"
        );
        assert_eq!(
            std::fs::read(out_dir.join("prior.txt")).expect("prior.txt preserved"),
            b"prior-data"
        );
        assert_eq!(
            std::fs::read(out_dir.join("sub/nested.txt")).expect("nested.txt preserved"),
            b"nested-data"
        );
        assert!(
            !has_out_dir_backup_sibling(&out_dir),
            "Unavailable fallback must leave no orphaned backup dir"
        );
    }

    fn cache_key_with_linux_headers(
        roots: &OutputRoots,
        linux_system_headers: Option<[u8; 32]>,
    ) -> String {
        let probes = NativeToolchainProbes {
            linux_system_headers,
            ..Default::default()
        };
        super::compute_cache_key(
            "binsha",
            "demo-sys",
            "1.0.0",
            "demo-sys",
            "1.0.0",
            "index.crates.io-0123abcd",
            b"rustc 1.91.1",
            &probes,
            &[],
            &[],
            roots,
        )
    }

    #[test]
    fn fingerprint_include_dir_tracks_header_changes_and_invalidates_cache_key() {
        let tmp = tempfile::tempdir().expect("tempdir");
        assert!(super::fingerprint_include_dir(&tmp.path().join("does-not-exist")).is_none());

        let regular_file = tmp.path().join("not-a-dir.h");
        std::fs::write(&regular_file, b"/* file */").expect("write regular file");
        assert!(super::fingerprint_include_dir(&regular_file).is_none());

        let include_dir = tmp.path().join("include");
        std::fs::create_dir_all(&include_dir).expect("create include_dir");
        let roots = OutputRoots::new(tmp.path().join("target"), None);

        let fp_empty = super::fingerprint_include_dir(&include_dir).expect("empty include dir");
        assert_eq!(
            super::fingerprint_include_dir(&include_dir),
            Some(fp_empty),
            "fingerprint must be deterministic across scans"
        );
        assert_ne!(
            cache_key_with_linux_headers(&roots, None),
            cache_key_with_linux_headers(&roots, Some(fp_empty))
        );

        let header = include_dir.join("stdio.h");
        std::fs::write(&header, b"#define STDIO_V 1111\n").expect("write stdio.h");
        let fp_added = super::fingerprint_include_dir(&include_dir).expect("added header");
        assert_ne!(fp_added, fp_empty);
        assert_ne!(
            cache_key_with_linux_headers(&roots, Some(fp_added)),
            cache_key_with_linux_headers(&roots, Some(fp_empty))
        );

        std::fs::write(&header, b"#define STDIO_V 1111000\n").expect("modify stdio.h");
        let fp_modified = super::fingerprint_include_dir(&include_dir).expect("modified header");
        assert_ne!(fp_modified, fp_added);
        assert_ne!(
            cache_key_with_linux_headers(&roots, Some(fp_modified)),
            cache_key_with_linux_headers(&roots, Some(fp_added))
        );

        #[cfg(unix)]
        {
            let settled = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
            let bytes_v1 = b"#define STDIO_V 1111\n";
            let bytes_v2 = b"#define STDIO_V 2222\n";
            assert_eq!(bytes_v1.len(), bytes_v2.len());
            std::fs::write(&header, bytes_v1).expect("write settled v1");
            set_file_mtime(&header, settled);
            let fp_before_replace =
                super::fingerprint_include_dir(&include_dir).expect("before replace");

            let replacement = tmp.path().join("stdio.h.tmp");
            std::fs::write(&replacement, bytes_v2).expect("write replacement");
            set_file_mtime(&replacement, settled);
            std::fs::rename(&replacement, &header).expect("replace header");
            let fp_after_replace =
                super::fingerprint_include_dir(&include_dir).expect("after replace");
            assert_ne!(
                fp_after_replace, fp_before_replace,
                "replacing a header with identical length and mtime must change digest via ino/ctime"
            );
            assert_ne!(
                cache_key_with_linux_headers(&roots, Some(fp_after_replace)),
                cache_key_with_linux_headers(&roots, Some(fp_before_replace))
            );

            std::fs::write(include_dir.join("other.h"), bytes_v1).unwrap();
            let alias = include_dir.join("alias.h");
            retarget_symlink(Path::new("stdio.h"), &alias);
            let fp_sym1 = super::fingerprint_include_dir(&include_dir).expect("sym1");
            assert_ne!(fp_sym1, fp_after_replace);
            retarget_symlink(Path::new("other.h"), &alias);
            let fp_sym2 = super::fingerprint_include_dir(&include_dir).expect("sym2");
            assert_ne!(fp_sym2, fp_sym1);
            std::fs::remove_file(include_dir.join("other.h")).unwrap();
            assert!(super::fingerprint_include_dir(&include_dir).is_none());
            std::fs::remove_file(alias).unwrap();
            assert_ne!(
                cache_key_with_linux_headers(&roots, Some(fp_sym2)),
                cache_key_with_linux_headers(&roots, Some(fp_sym1))
            );
        }

        let sys_dir = include_dir.join("sys");
        std::fs::create_dir_all(&sys_dir).expect("create sys subdir");
        std::fs::write(sys_dir.join("types.h"), b"typedef int my_t;\n").expect("write types.h");
        let fp_nested = super::fingerprint_include_dir(&include_dir).expect("nested header");
        assert_ne!(fp_nested, fp_modified);
        assert_ne!(
            cache_key_with_linux_headers(&roots, Some(fp_nested)),
            cache_key_with_linux_headers(&roots, Some(fp_modified))
        );
    }

    #[test]
    fn fingerprint_linux_system_headers_tracks_pkgconfig_roots_and_invalidates_cache_key() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let usr_root = tmp.path().join("usr");
        std::fs::create_dir_all(&usr_root).expect("create usr_root");
        let roots = OutputRoots::new(tmp.path().join("target"), None);

        assert_eq!(
            super::fingerprint_linux_system_headers(&usr_root),
            Ok(None),
            "empty usr prefix with no include/pkgconfig dirs returns Ok(None)"
        );

        let include_dir = usr_root.join("include");
        std::fs::create_dir_all(&include_dir).expect("create include");
        std::fs::write(include_dir.join("stdio.h"), b"/* stdio */").expect("write stdio.h");
        let fp_inc = super::fingerprint_linux_system_headers(&usr_root)
            .expect("probe include only")
            .expect("include digest");

        let share_pc_dir = usr_root.join("share/pkgconfig");
        std::fs::create_dir_all(&share_pc_dir).expect("create share/pkgconfig");
        let share_pc = share_pc_dir.join("shared.pc");
        std::fs::write(&share_pc, b"Name: shared\nVersion: 1.0\n").expect("write shared.pc");
        let fp_share_added = super::fingerprint_linux_system_headers(&usr_root)
            .expect("probe with share/pkgconfig")
            .expect("share/pkgconfig digest");
        assert_ne!(fp_share_added, fp_inc);
        assert_ne!(
            cache_key_with_linux_headers(&roots, Some(fp_share_added)),
            cache_key_with_linux_headers(&roots, Some(fp_inc))
        );

        std::fs::write(&share_pc, b"Name: shared\nVersion: 2.0.0\n").expect("modify shared.pc");
        let fp_share_mod = super::fingerprint_linux_system_headers(&usr_root)
            .expect("probe modified share/pkgconfig")
            .expect("modified share/pkgconfig digest");
        assert_ne!(fp_share_mod, fp_share_added);
        assert_ne!(
            cache_key_with_linux_headers(&roots, Some(fp_share_mod)),
            cache_key_with_linux_headers(&roots, Some(fp_share_added))
        );

        let lib_pc_dir = usr_root.join("lib/pkgconfig");
        let lib64_pc_dir = usr_root.join("lib64/pkgconfig");
        let multiarch_pc_dir = usr_root.join("lib/x86_64-linux-gnu/pkgconfig");
        for dir in [&lib_pc_dir, &lib64_pc_dir, &multiarch_pc_dir] {
            std::fs::create_dir_all(dir).expect("create pkgconfig dir");
        }
        std::fs::write(usr_root.join("lib/not-a-dir.so"), b"elf").expect("write regular lib file");
        std::fs::write(lib_pc_dir.join("base.pc"), b"Version: 1\n").expect("write base.pc");
        std::fs::write(lib64_pc_dir.join("alt.pc"), b"Version: 1\n").expect("write alt.pc");
        let libgit2_pc = multiarch_pc_dir.join("libgit2.pc");
        std::fs::write(&libgit2_pc, b"Name: libgit2\nVersion: 1.7\n").expect("write libgit2.pc");
        let fp_multi_added = super::fingerprint_linux_system_headers(&usr_root)
            .expect("probe with multiarch pkgconfig")
            .expect("multiarch pkgconfig digest");
        assert_ne!(fp_multi_added, fp_share_mod);
        assert_ne!(
            cache_key_with_linux_headers(&roots, Some(fp_multi_added)),
            cache_key_with_linux_headers(&roots, Some(fp_share_mod))
        );

        std::fs::write(&libgit2_pc, b"Name: libgit2\nVersion: 1.8.1\n").expect("modify libgit2.pc");
        let fp_multi_mod = super::fingerprint_linux_system_headers(&usr_root)
            .expect("probe modified libgit2.pc")
            .expect("modified libgit2.pc digest");
        assert_ne!(fp_multi_mod, fp_multi_added);
        assert_ne!(
            cache_key_with_linux_headers(&roots, Some(fp_multi_mod)),
            cache_key_with_linux_headers(&roots, Some(fp_multi_added))
        );

        std::fs::remove_file(&libgit2_pc).expect("remove libgit2.pc");
        let fp_multi_removed = super::fingerprint_linux_system_headers(&usr_root)
            .expect("probe removed libgit2.pc")
            .expect("removed libgit2.pc digest");
        assert_ne!(fp_multi_removed, fp_multi_mod);
        assert_ne!(fp_multi_removed, fp_multi_added);
        assert_ne!(
            cache_key_with_linux_headers(&roots, Some(fp_multi_removed)),
            cache_key_with_linux_headers(&roots, Some(fp_multi_mod))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_system_headers_refresh_immediately_across_caches() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let runtime = std::sync::Arc::new(super::BuildScriptRuntime::default());
        let a = BuildScriptDaemonCache::new(runtime.clone());
        let b = BuildScriptDaemonCache::new(runtime);
        let probe = |cache: &BuildScriptDaemonCache| {
            cache.probe_linux_system_headers_in(root).unwrap().digest
        };
        assert_eq!(probe(&a), None);
        let include = root.join("include/sub");
        std::fs::create_dir_all(&include).unwrap();
        let header = include.join("a.h");
        std::fs::write(&header, b"v1").unwrap();
        let initial = probe(&b).unwrap();
        assert_eq!(probe(&a), Some(initial));
        std::fs::write(&header, b"v2").unwrap();
        let changed = probe(&a).unwrap();
        assert_ne!(initial, changed);
        let multi = root.join("lib/arch");
        std::fs::create_dir_all(&multi).unwrap();
        assert_eq!(probe(&b), Some(changed));
        let pkg = multi.join("pkgconfig");
        std::fs::create_dir(&pkg).unwrap();
        std::fs::write(pkg.join("demo.pc"), b"Version: 1").unwrap();
        assert_ne!(probe(&a), Some(changed));
        std::fs::remove_dir_all(pkg).unwrap();
        assert_eq!(probe(&b), Some(changed));
    }

    #[test]
    fn header_reads_overlap_but_fold_in_tree_order() {
        use std::cell::Cell;

        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        std::fs::write(root.join("b.h"), b"second").unwrap();
        std::fs::write(root.join("a.h"), b"first").unwrap();
        std::fs::write(root.join("c.h"), b"third").unwrap();
        std::fs::create_dir(root.join("left")).unwrap();
        std::fs::create_dir(root.join("right")).unwrap();
        std::fs::write(root.join("left/x.h"), b"left").unwrap();
        std::fs::write(root.join("right/y.h"), b"right").unwrap();
        let watch = |_: &Path| Ok(());
        // Each sorted directory precedes its descendants, with siblings
        // visited in stack order.
        let order = [
            "a.h",
            "b.h",
            "c.h",
            "left",
            "right",
            "right/y.h",
            "left/x.h",
        ];
        // The digest includes directory and file mtimes. Fix them after
        // creating the children so all three scans see the same inputs.
        let modified = std::time::UNIX_EPOCH;
        let times = std::fs::FileTimes::new().set_modified(modified);
        for name in order.iter().rev() {
            std::fs::set_times(root.join(name), times).unwrap();
        }
        let mut expected = blake3::Hasher::new();
        expected.update(b"include-dir-v2\0");
        for name in order {
            let path = root.join(name);
            let entry = std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .map(Result::unwrap)
                .find(|entry| entry.path() == path)
                .unwrap();
            let input = super::HeaderInput::read(&entry, &watch).unwrap();
            assert_eq!(input.meta.modified().unwrap(), modified, "{name}");
            input.append(root, &mut expected).unwrap();
        }
        let expected = *expected.finalize().as_bytes();
        // Model a read that cannot complete until the next directory starts.
        // An early wait fails immediately instead of hanging the test.
        let started = &Cell::new(0);
        let actual = super::scan_header_tree(root, &watch, 2, |entry| {
            started.set(started.get() + 1);
            let name = entry.file_name();
            let value = super::HeaderInput::read(&entry, &watch);
            move || {
                if name == "a.h" {
                    assert!(started.get() >= 6);
                } else if name == "y.h" {
                    assert_eq!(started.get(), 7);
                }
                value
            }
        })
        .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(super::scan_include_dir(root, &watch).unwrap(), expected);
    }

    #[test]
    fn a_header_replaced_by_a_subtree_cannot_seed_a_digest() {
        let root = tempfile::tempdir().unwrap();
        let input = root.path().join("a.h");
        std::fs::write(&input, b"file").unwrap();
        let watch = |_: &Path| Ok(());
        let result = super::scan_header_tree(root.path(), &watch, 1, |_| {
            std::fs::remove_file(&input).unwrap();
            std::fs::create_dir(&input).unwrap();
            std::fs::write(input.join("nested.h"), b"subtree").unwrap();
            let entry = std::fs::read_dir(root.path())
                .unwrap()
                .next()
                .unwrap()
                .unwrap();
            move || super::HeaderInput::read(&entry, &watch)
        });
        assert!(result.unwrap_err().to_string().contains("changed type"));
    }

    #[test]
    fn header_bytes_change_the_key_even_with_identical_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let roots = OutputRoots::new(tmp.path().join("target"), None);
        let input = tmp.path().join("a.h");
        std::fs::write(&input, b"v1").unwrap();
        let frozen = input.metadata().unwrap();
        let key = || {
            let mut hasher = blake3::Hasher::new();
            let entry = std::fs::read_dir(tmp.path())
                .unwrap()
                .next()
                .unwrap()
                .unwrap();
            let mut header = super::HeaderInput::read(&entry, &|_| Ok(())).unwrap();
            header.meta = frozen.clone();
            header.append(tmp.path(), &mut hasher).unwrap();
            cache_key_with_linux_headers(&roots, Some(*hasher.finalize().as_bytes()))
        };
        let old = key();
        std::fs::write(&input, b"v2").unwrap();
        assert_ne!(key(), old);
        std::fs::write(&input, b"v1").unwrap();
        assert_eq!(key(), old);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scripts_retain_their_header_watch_across_rescans_and_restored_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let pkg = root.join("lib/arch/pkgconfig");
        std::fs::create_dir_all(&pkg).unwrap();
        let input = pkg.join("demo.pc");
        std::fs::write(&input, b"Version: 1").unwrap();
        let cache = BuildScriptDaemonCache::default();
        let probe = || cache.probe_linux_system_headers_in(root).unwrap();
        let old = probe();
        let other = probe();
        assert!(std::sync::Arc::ptr_eq(&old, &other));
        std::fs::write(&input, b"Version: 2").unwrap();
        let changed = probe();
        assert_ne!(old.digest, changed.digest);
        std::fs::write(&input, b"Version: 1").unwrap();
        let new = probe();
        for prior in [old, other, changed] {
            assert!(!prior.unchanged().unwrap());
        }
        assert!(new.unchanged().unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn changed_system_inputs_prevent_hit_and_store_even_after_rescan() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("usr");
        let header = root.join("include/a.h");
        let out_dir = tmp.path().join("out");
        let output = out_dir.join("binding.rs");
        std::fs::create_dir_all(header.parent().unwrap()).unwrap();
        std::fs::create_dir(&out_dir).unwrap();
        std::fs::write(&header, b"v1").unwrap();
        let config = test_config(&tmp.path().join("cache"), true);
        let cache = BuildScriptDaemonCache::default();
        let headers = cache.probe_linux_system_headers_in(&root).unwrap();
        let roots = OutputRoots::new(tmp.path().to_owned(), None);
        let prepared = super::PreparedBuildScript {
            cache_key: cache_key_with_linux_headers(&roots, headers.digest),
            headers,
            pkg_name: "demo".into(),
            pkg_version: "1.0.0".into(),
            real_binary_sha256: "hash".into(),
            manifest_dir: tmp.path().to_owned(),
            out_dir,
            real_exe: tmp.path().join("build-script-build"),
            cwd: tmp.path().to_owned(),
            invocation_env: Vec::new(),
            dep_paths: Vec::new(),
            resolved_rustc: None,
            compilers: Vec::new(),
            apple_sdk_path: None,
        };
        let scripts = super::build_scripts_cache_dir(&config);
        let lookup = || {
            super::try_serve_cached_build_script(
                &scripts.join(&prepared.cache_key),
                &scripts.join(super::LOCKS_SUBDIR_NAME),
                &cache,
                &prepared,
            )
            .unwrap()
        };
        let record = || super::try_record_build_script(&config, &cache, &prepared, b"", b"");
        std::fs::write(&output, b"old").unwrap();
        record().unwrap();
        assert!(matches!(lookup(), Some(LookupOutcome::Hit { .. })));
        std::fs::write(&header, b"v2").unwrap();
        std::fs::write(&output, b"new").unwrap();
        std::fs::write(&header, b"v1").unwrap();
        assert!(
            cache
                .probe_linux_system_headers_in(&root)
                .unwrap()
                .unchanged()
                .unwrap()
        );
        assert!(matches!(lookup(), Some(LookupOutcome::Passthrough)));
        assert!(
            record()
                .unwrap_err()
                .to_string()
                .contains("system headers changed")
        );
        assert_eq!(std::fs::read(output).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_system_root_cannot_seed_a_negative_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("share");
        std::fs::create_dir(&share).unwrap();
        retarget_symlink(Path::new("missing"), &share.join("pkgconfig"));
        assert!(super::fingerprint_linux_system_headers(tmp.path()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linked_header_inputs_invalidate_the_original_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("usr");
        let headers = root.join("include");
        std::fs::create_dir_all(&headers).unwrap();
        let sdk = tmp.path().join("sdk");
        let next = tmp.path().join("next");
        let alias = tmp.path().join("current");
        for path in [&sdk, &next] {
            std::fs::create_dir_all(path.join("include")).unwrap();
            std::fs::write(path.join("include/a.h"), b"first").unwrap();
            std::fs::write(path.join("b.h"), b"third").unwrap();
        }
        retarget_symlink(&sdk, &alias);
        retarget_symlink(&alias.join("include"), &headers.join("system"));
        retarget_symlink(&alias.join("b.h"), &headers.join("b.h"));
        let external = tmp.path().join("hard.h");
        std::fs::write(&external, b"first").unwrap();
        std::fs::hard_link(&external, headers.join("hard.h")).unwrap();
        let cache = BuildScriptDaemonCache::default();
        let probe = || cache.probe_linux_system_headers_in(&root).unwrap();
        let mut prior = probe();
        for path in [sdk.join("include/a.h"), sdk.join("b.h"), external] {
            std::fs::write(path, b"other").unwrap();
            let new = probe();
            assert!(!prior.unchanged().unwrap());
            assert_ne!(prior.digest, new.digest);
            prior = new;
        }
        retarget_symlink(&next, &alias);
        assert!(!prior.unchanged().unwrap());
        assert_ne!(prior.digest, probe().digest);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_special_header_cannot_block_the_daemon_or_seed_a_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("a.h");
        rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, rustix::fs::Mode::RUSR).unwrap();
        assert!(super::hash_header_file(&fifo).is_err());
        assert!(super::fingerprint_include_dir(tmp.path()).is_none());
    }

    #[test]
    fn incomplete_system_header_scan_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let nested = root.join("include/nested");
        std::fs::create_dir_all(&nested).unwrap();
        for denied in [root, nested.as_path()] {
            assert!(
                super::scan_linux_system_headers(root, &|dir| {
                    if dir == denied {
                        Err(std::io::ErrorKind::PermissionDenied.into())
                    } else {
                        Ok(())
                    }
                })
                .is_err()
            );
        }
    }

    #[test]
    fn utf8_env_prefix_checks_never_panic_and_match_ascii_prefixes() {
        for case_insensitive in [false, true] {
            assert!(!is_excluded_env_var_name("ABCDé", case_insensitive));
            assert!(!is_excluded_env_var_name("éSTOW_X", case_insensitive));
            assert!(!is_excluded_env_var_name("é", case_insensitive));
            assert!(is_excluded_env_var_name("STOW_FOO", case_insensitive));
            assert!(is_excluded_env_var_name("stow_bar", case_insensitive));
            assert!(is_excluded_env_var_name("heel_bar", case_insensitive));
            assert!(is_excluded_env_var_name("HEEL_FOO", case_insensitive));
            assert!(!is_excluded_env_var_name("STOW_REAL_CC", case_insensitive));
            assert!(!is_excluded_env_var_name("STOW_REAL_CXX", case_insensitive));
        }

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let val = std::ffi::OsStr::new("1");
            assert!(!super::is_stripped_sandbox_env_key("ABCDé", val, false));
            assert!(!super::is_stripped_sandbox_env_key("éSTOW_X", val, false));
            assert!(!super::is_stripped_sandbox_env_key("é", val, false));
            assert!(super::is_stripped_sandbox_env_key("STOW_FOO", val, false));
            assert!(super::is_stripped_sandbox_env_key("stow_bar", val, false));
            assert!(super::is_stripped_sandbox_env_key("heel_bar", val, false));
            assert!(super::is_stripped_sandbox_env_key("HEEL_FOO", val, false));
            assert!(!super::is_stripped_sandbox_env_key(
                "STOW_REAL_CC",
                val,
                false
            ));
            assert!(!super::is_stripped_sandbox_env_key(
                "STOW_REAL_CXX",
                val,
                false
            ));
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn heel_sandbox_startup_gated_by_exec_write_gate_avoids_etxtbsy() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use heel::{DenyAll, ProcessIsolation, Sandbox, SandboxConfigBuilder, SecurityConfig};

        let tmp = tempfile::tempdir().expect("tempdir");
        let launcher = tmp.path().join("fake-stow");
        write_executable_shell_script(&launcher, "#!/bin/sh\nexit 0\n");

        let gate = crate::wrapper_shim::ExecWriteGate::default();
        let stop = Arc::new(AtomicBool::new(false));
        let mut sandbox_tasks = Vec::new();
        for _ in 0..2 {
            let gate = gate.clone();
            let stop = Arc::clone(&stop);
            sandbox_tasks.push(tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    let config = SandboxConfigBuilder::<DenyAll>::default()
                        .process_isolation(ProcessIsolation::Subreaper)
                        .broker_sync_wake_up(false)
                        .filesystem_strict(true)
                        .writable_file_system(false)
                        .security(SecurityConfig::strict())
                        .allow_loopback_outbound(false)
                        .build();
                    let _ = gate.spawn_process_async(Sandbox::with_config(config)).await;
                }
            }));
        }

        for i in 0..60 {
            let exe = tmp.path().join(format!("build_script_build-{i}"));
            std::fs::write(&exe, b"placeholder").expect("write placeholder");
            let exe_wrap = exe.clone();
            let launcher_wrap = launcher.clone();
            let gate_wrap = gate.clone();
            smol::unblock(move || {
                crate::wrapper_shim::wrap_build_script_executable_with_gate(
                    &exe_wrap,
                    &launcher_wrap,
                    &gate_wrap,
                )
            })
            .await
            .expect("wrap build script with gate");
            let status = std::process::Command::new(&exe)
                .status()
                .unwrap_or_else(|error| panic!("exec wrapped build script {i} failed: {error}"));
            assert!(status.success(), "wrapped script {i} exited non-zero");
        }

        stop.store(true, Ordering::Relaxed);
        for task in sandbox_tasks {
            task.await.expect("join sandbox task");
        }
    }
}
