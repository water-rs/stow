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
//! - The cache key covers the real compiled build-script binary's SHA-256,
//!   package identity, `rustc -vV`, cached host C compiler fingerprint when
//!   available, and all sorted invocation environment variables excluding only
//!   known per-invocation ephemeral variables (`OUT_DIR`, `NUM_JOBS`,
//!   `CARGO_MAKEFLAGS`, `MAKEFLAGS`, `STOW_*` except `STOW_REAL_CC`/
//!   `STOW_REAL_CXX`, `PWD`, `OLDPWD`, `SHLVL`, `_`, `TMPDIR`, `TEMP`, `TMP`,
//!   `CARGO_TARGET_TMPDIR`, `CARGO_TARGET_DIR`, `CARGO_BUILD_BUILD_DIR`), and
//!   stripping session-specific build-output entries from `PATH` /
//!   `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` / `DYLD_FALLBACK_LIBRARY_PATH`.
//! - On miss (after exit status 0), every `cargo:rerun-if-changed` /
//!   `cargo::rerun-if-changed` and `cargo:rerun-if-env-changed` /
//!   `cargo::rerun-if-env-changed` directive is parsed from stdout and recorded
//!   in `manifest.json`; any unreadable, missing, or directory external
//!   `rerun-if-changed` path causes the execution to be skipped safely.
//! - `OUT_DIR` relocation safety: occurrences of `OUT_DIR` in stdout are
//!   rewritten to `__STOW_BS_OUT_DIR__` and expanded on hit. Every file and
//!   symlink created in `OUT_DIR` is scanned for literal `OUT_DIR` bytes:
//!   relocatable outputs are stored under `<key>/portable/` and hit across all
//!   workspaces, while `OUT_DIR`-embedding outputs are stored under
//!   `<key>/pinned-<hash>/` and only ever hit when `current_out_dir ==
//!   recorded_out_dir`.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use stow_types::error::Context as _;
use stow_types::public_cache::detect_registry_package_slot_of_path;

use crate::RegistrySources;
use crate::artifact_cache::BUILD_SCRIPTS_DIR;
use crate::cc::CcDaemonCache;
use crate::config::StowConfig;
use crate::daemon::session::invocation::OutputRoots;
use crate::state_db::CacheTier;
use crate::toolchain::BuildToolchain;

/// Current on-disk format version for build-script execution cache manifests.
/// Entries carrying any other version are rejected immediately.
const BUILD_SCRIPT_CACHE_FORMAT_VERSION: u32 = 2;

/// Domain tag mixed into every build-script execution cache key.
const CACHE_KEY_DOMAIN: &[u8] = b"stow-build-script-exec-v2\0";

/// Sentinel replacing literal `OUT_DIR` occurrences inside stored stdout bytes.
const OUT_DIR_SENTINEL: &[u8] = b"__STOW_BS_OUT_DIR__";

const MANIFEST_FILE_NAME: &str = "manifest.json";
const OUT_SUBDIR_NAME: &str = "out";
const STAGING_SUBDIR_NAME: &str = ".staging";
const PORTABLE_SLOT_NAME: &str = "portable";
/// Only memoize file SHA-256 digests once the file's mtime is older than this
/// margin so same-second edits cannot collide with filesystem mtime granularity.
const SETTLED_MTIME_MARGIN: std::time::Duration = std::time::Duration::from_secs(2);

/// File stat stamp used to memoize SHA-256 hashes and `rustc -vV` probes in
/// the daemon without holding open file descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StatKey {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_nanos: i128,
    len: u64,
    mtime_nanos: u128,
}

impl StatKey {
    fn of_metadata(path: PathBuf, meta: &fs::Metadata) -> Self {
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let ctime_nanos =
                i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
            Self {
                path,
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_nanos,
                len: meta.len(),
                mtime_nanos,
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                path,
                len: meta.len(),
                mtime_nanos,
            }
        }
    }
}

/// Daemon-shared in-memory memo for build-script binary SHA-256 digests,
/// external `rerun-if-changed` file digests, and `rustc -vV` verbose output.
/// Held inside `CacheDirHandles` (no global state).
#[derive(Debug, Clone, Default)]
pub struct BuildScriptDaemonCache {
    binary_hashes: Arc<Mutex<HashMap<StatKey, String>>>,
    file_hashes: Arc<Mutex<HashMap<StatKey, String>>>,
    rustc_verbose: Arc<Mutex<HashMap<StatKey, Vec<u8>>>>,
}

impl BuildScriptDaemonCache {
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
        let key = StatKey::of_metadata(path.to_path_buf(), &meta);
        let cached = self
            .binary_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        if let Some(cached) = cached {
            return Ok(cached);
        }
        let digest = blake3_file_uncached(path)?;
        self.binary_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, digest.clone());
        Ok(digest)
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
        let settled = meta
            .modified()
            .ok()
            .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
            .is_some_and(|age| age >= SETTLED_MTIME_MARGIN);
        let key = StatKey::of_metadata(path.to_path_buf(), &meta);
        if settled
            && let Some(cached) = self
                .file_hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&key)
                .cloned()
        {
            return Ok(cached);
        }
        let digest = sha256_file_uncached(path)?;
        if settled {
            self.file_hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key, digest.clone());
        }
        Ok(digest)
    }

    /// Return cached `rustc -vV` stdout for `rustc`, running it at most once
    /// per `StatKey`.
    fn rustc_verbose_version(&self, rustc: &Path, fallback_release: &str, host: &str) -> Vec<u8> {
        let stat_key = fs::metadata(rustc)
            .ok()
            .map(|meta| StatKey::of_metadata(rustc.to_path_buf(), &meta));
        if let Some(key) = &stat_key
            && let Some(cached) = self
                .rustc_verbose
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(key)
                .cloned()
        {
            return cached;
        }
        let output = std::process::Command::new(rustc)
            .arg("-vV")
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map_or_else(
                || format!("rustc {fallback_release}\nhost: {host}\n").into_bytes(),
                |out| out.stdout,
            );
        if let Some(key) = stat_key {
            self.rustc_verbose
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key, output.clone());
        }
        output
    }
}

/// Decision produced by the daemon for one build-script invocation.
#[derive(Debug)]
pub enum BuildScriptPlanDecision {
    /// Cached outputs have been materialized into `OUT_DIR`; the wrapper writes
    /// `stdout` verbatim and exits 0.
    Hit { stdout: Vec<u8> },
    /// Cache miss on an eligible crates.io build script; the wrapper executes
    /// the real binary, captures stdout, and reports back with
    /// `BuildScriptRecord`.
    Run(Box<PendingBuildScript>),
    /// Ineligible invocation (or `local_crates_io` disabled); run the real
    /// binary directly with inherited stdio and no follow-up report.
    Passthrough,
}

/// State held in the daemon connection flight between `BuildScriptPlan` (miss)
/// and `BuildScriptRecord`.
#[derive(Debug, Clone)]
pub struct PendingBuildScript {
    cache_key: String,
    pkg_name: String,
    pkg_version: String,
    real_binary_sha256: String,
    manifest_dir: PathBuf,
    out_dir: PathBuf,
    invocation_env: Vec<(OsString, OsString)>,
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
    stdout_template: Vec<u8>,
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

/// Plan a build-script execution inside the daemon: validate eligibility and
/// output containment, compute the cache key, verify any cached entry, and
/// materialize `OUT_DIR` on hit.
#[allow(clippy::too_many_arguments)]
pub fn plan_build_script_blocking(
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
) -> BuildScriptPlanDecision {
    let Some(eligible) = resolve_eligible_inputs(
        config,
        registry_sources,
        output_roots,
        real_executable,
        args,
        &invocation_env,
        cwd,
    ) else {
        return BuildScriptPlanDecision::Passthrough;
    };

    let Ok(real_binary_sha256) = bs_cache.hash_immutable_binary(&eligible.real_exe) else {
        return BuildScriptPlanDecision::Passthrough;
    };

    let rustc_verbose = bs_cache.rustc_verbose_version(
        toolchain.rustc(),
        toolchain.release(),
        toolchain.host_target(),
    );
    let cc_fingerprint = lookup_or_probe_cc_fingerprint(cc_cache, &invocation_env, cwd);
    let cache_key = compute_cache_key(
        &real_binary_sha256,
        &eligible.pkg_name,
        &eligible.pkg_version,
        &eligible.slot.package,
        &eligible.slot.version,
        &eligible.slot.index_dir,
        &rustc_verbose,
        cc_fingerprint.as_deref(),
        &invocation_env,
        output_roots,
    );

    let root = build_scripts_cache_dir(config);
    let out_dir_str = eligible.out_dir.to_string_lossy().into_owned();
    let candidate_slots = [
        root.join(&cache_key).join(PORTABLE_SLOT_NAME),
        root.join(&cache_key).join(pinned_slot_name(&out_dir_str)),
    ];

    for slot_dir in candidate_slots {
        match try_materialize_hit(
            &slot_dir,
            bs_cache,
            &real_binary_sha256,
            &eligible.manifest_dir,
            &eligible.out_dir,
            &out_dir_str,
            &invocation_env,
        ) {
            Ok(Some(stdout)) => {
                tracing::debug!(
                    pkg_name = %eligible.pkg_name,
                    pkg_version = %eligible.pkg_version,
                    cache_key,
                    "served cached crates.io build-script execution"
                );
                return BuildScriptPlanDecision::Hit { stdout };
            }
            Ok(None) => {}
            Err(error) => {
                tracing::debug!(
                    pkg_name = %eligible.pkg_name,
                    pkg_version = %eligible.pkg_version,
                    cache_key,
                    error = %error,
                    "cached build-script entry unusable; re-running build script"
                );
            }
        }
    }

    BuildScriptPlanDecision::Run(Box::new(PendingBuildScript {
        cache_key,
        pkg_name: eligible.pkg_name,
        pkg_version: eligible.pkg_version,
        real_binary_sha256,
        manifest_dir: eligible.manifest_dir,
        out_dir: eligible.out_dir,
        invocation_env,
    }))
}

/// Record a completed crates.io build-script execution into
/// `<cache_dir>/local-crates-io/build-scripts/<key>/`. Non-zero exits and
/// executions with uncacheable external dependencies are skipped safely.
pub fn record_build_script_blocking(
    config: &StowConfig,
    bs_cache: &BuildScriptDaemonCache,
    pending: &PendingBuildScript,
    success: bool,
    stdout: &[u8],
) {
    if !success || !config.cache.local_crates_io {
        return;
    }
    if let Err(error) = try_record_build_script(config, bs_cache, pending, stdout) {
        tracing::debug!(
            pkg_name = %pending.pkg_name,
            pkg_version = %pending.pkg_version,
            cache_key = %pending.cache_key,
            error = %error,
            "skipped caching build-script execution"
        );
    }
}

fn try_record_build_script(
    config: &StowConfig,
    bs_cache: &BuildScriptDaemonCache,
    pending: &PendingBuildScript,
    stdout: &[u8],
) -> stow_types::error::Result<()> {
    let directives = parse_rerun_directives(stdout);
    let external_rerun_files = collect_external_rerun_files(
        bs_cache,
        &directives.rerun_if_changed,
        &pending.manifest_dir,
        &pending.out_dir,
    )?;
    let rerun_env_vars =
        collect_rerun_env_vars(&directives.rerun_if_env_changed, &pending.invocation_env);

    let root = build_scripts_cache_dir(config);
    let staging_root = root.join(STAGING_SUBDIR_NAME);
    fs::create_dir_all(&staging_root).wrap_err_with(|| {
        format!(
            "create build-script cache staging dir {}",
            staging_root.display()
        )
    })?;
    let staging = tempfile::Builder::new()
        .prefix(&format!("{}-", pending.cache_key))
        .tempdir_in(&staging_root)
        .wrap_err("create temp dir for build-script cache entry")?;
    let staged_out = staging.path().join(OUT_SUBDIR_NAME);
    fs::create_dir_all(&staged_out).wrap_err("create staged build-script out dir")?;

    let out_dir_str = pending.out_dir.to_string_lossy().into_owned();
    let out_dir_bytes = out_dir_str.as_bytes();
    let (entries, out_dir_pinned) = snapshot_out_dir(&pending.out_dir, &staged_out, out_dir_bytes)?;
    let stdout_template = replace_bytes(stdout, out_dir_bytes, OUT_DIR_SENTINEL);

    let manifest = BuildScriptCacheManifest {
        format_version: BUILD_SCRIPT_CACHE_FORMAT_VERSION,
        pkg_name: pending.pkg_name.clone(),
        pkg_version: pending.pkg_version.clone(),
        real_binary_sha256: pending.real_binary_sha256.clone(),
        stdout_template,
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

    let key_dir = root.join(&pending.cache_key);
    fs::create_dir_all(&key_dir)
        .wrap_err_with(|| format!("create build-script key dir {}", key_dir.display()))?;
    let slot_name = if out_dir_pinned {
        pinned_slot_name(&out_dir_str)
    } else {
        PORTABLE_SLOT_NAME.to_owned()
    };
    let target_dir = key_dir.join(slot_name);
    let staged_path = staging.keep();
    install_staged_entry_dir(&staged_path, &target_dir, &staging_root)
}

fn install_staged_entry_dir(
    staged_path: &Path,
    target_dir: &Path,
    staging_root: &Path,
) -> stow_types::error::Result<()> {
    if target_dir.exists() {
        let trash = staging_root.join(format!(
            "old-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        if fs::rename(target_dir, &trash).is_ok() {
            let _ = fs::remove_dir_all(&trash);
        } else {
            let _ = fs::remove_dir_all(target_dir);
        }
    }
    if let Err(error) = fs::rename(staged_path, target_dir) {
        let _ = fs::remove_dir_all(staged_path);
        return Err(error).wrap_err_with(|| {
            format!(
                "move staged build-script entry {} into {}",
                staged_path.display(),
                target_dir.display()
            )
        });
    }
    Ok(())
}

fn try_materialize_hit(
    slot_dir: &Path,
    bs_cache: &BuildScriptDaemonCache,
    expected_binary_sha256: &str,
    current_manifest_dir: &Path,
    current_out_dir: &Path,
    current_out_dir_str: &str,
    invocation_env: &[(OsString, OsString)],
) -> stow_types::error::Result<Option<Vec<u8>>> {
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

    let cached_out = slot_dir.join(OUT_SUBDIR_NAME);
    materialize_out_dir(&cached_out, current_out_dir, &manifest.entries)?;
    let stdout = replace_bytes(
        &manifest.stdout_template,
        OUT_DIR_SENTINEL,
        current_out_dir_str.as_bytes(),
    );
    Ok(Some(stdout))
}

fn materialize_out_dir(
    cached_out: &Path,
    current_out_dir: &Path,
    entries: &[RecordedOutDirEntry],
) -> stow_types::error::Result<()> {
    fs::create_dir_all(current_out_dir)
        .wrap_err_with(|| format!("create OUT_DIR {}", current_out_dir.display()))?;
    let mut files: Vec<(&Path, bool)> = Vec::new();
    let mut symlinks: Vec<(&Path, &Path)> = Vec::new();
    for entry in entries {
        if !is_safe_relative_path(&entry.relative_path) {
            return Err(stow_types::stow_error!(
                "refusing unsafe build-script output path {}",
                entry.relative_path.display()
            ));
        }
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
    materialize_regular_files(cached_out, current_out_dir, &files)?;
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
) -> stow_types::error::Result<()> {
    if files.len() < PARALLEL_MATERIALIZE_THRESHOLD {
        for &(rel, executable) in files {
            materialize_single_file(
                &cached_out.join(rel),
                &current_out_dir.join(rel),
                executable,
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
) -> stow_types::error::Result<()> {
    if fs::symlink_metadata(dest).is_ok() {
        let _ = fs::remove_file(dest);
    }
    if !crate::fuse_cow::try_virtual_clone(src, dest).wrap_err_with(|| {
        format!(
            "virtual-clone cached build-script output {} into {}",
            src.display(),
            dest.display()
        )
    })? && reflink_copy::reflink(src, dest).is_err()
    {
        fs::copy(src, dest).wrap_err_with(|| {
            format!(
                "copy cached build-script output {} into {}",
                src.display(),
                dest.display()
            )
        })?;
    }
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = fs::metadata(dest)
            .wrap_err_with(|| format!("stat {}", dest.display()))?
            .permissions();
        if (perms.mode() & 0o111) == 0 {
            perms.set_mode(perms.mode() | 0o111);
            fs::set_permissions(dest, perms)
                .wrap_err_with(|| format!("chmod +x {}", dest.display()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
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
    out_dir_bytes: &[u8],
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
            if target.is_absolute() || contains_bytes(target_bytes, out_dir_bytes) {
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
            if !out_dir_pinned && file_contains_bytes(path, out_dir_bytes)? {
                out_dir_pinned = true;
            }
            let dest = staged_out.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .wrap_err_with(|| format!("create staged parent {}", parent.display()))?;
            }
            let staged = crate::inject::stage_clone(path, &dest).wrap_err_with(|| {
                format!(
                    "stage build-script output {} into {}",
                    path.display(),
                    dest.display()
                )
            })?;
            let (_, staged_path) = staged.into_parts();
            fs::rename(&staged_path, &dest)
                .wrap_err_with(|| format!("place staged build-script output {}", dest.display()))?;
            let executable = is_executable_file(path)?;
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

#[allow(clippy::too_many_arguments)]
fn compute_cache_key(
    real_binary_sha256: &str,
    pkg_name: &str,
    pkg_version: &str,
    slot_package: &str,
    slot_version: &str,
    slot_index_dir: &str,
    rustc_verbose: &[u8],
    cc_fingerprint: Option<&[u8]>,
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
    if let Some(fp) = cc_fingerprint {
        hash_field(&mut hasher, b"cc_fp", fp);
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
        s.eq_ignore_ascii_case("PATH")
            || matches!(
                s,
                "LD_LIBRARY_PATH" | "DYLD_LIBRARY_PATH" | "DYLD_FALLBACK_LIBRARY_PATH"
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

/// Environment variables that vary per invocation without changing a crates.io
/// build script's semantics. Everything else (all `CARGO_FEATURE_*`,
/// `CARGO_CFG_*`, `DEP_*`, `OPT_LEVEL`, `DEBUG`, `PROFILE`, `TARGET`, `HOST`,
/// `RUSTFLAGS`, `CC*`, `CXX*`, `CFLAGS*`, `PKG_CONFIG*`, `CMAKE*`,
/// `JEMALLOC_*`, `LIBGIT2_*`, `OPENSSL_*`, `RUSTONIG_*`, `PATH`,
/// `STOW_REAL_CC`, `STOW_REAL_CXX`, etc.) IS hashed into the key.
fn is_excluded_env_var(name: &OsStr) -> bool {
    let Some(s) = name.to_str() else {
        return false;
    };
    if s.eq_ignore_ascii_case("STOW_REAL_CC") || s.eq_ignore_ascii_case("STOW_REAL_CXX") {
        return false;
    }
    if s.len() >= 5 && s[..5].eq_ignore_ascii_case("STOW_") {
        return true;
    }
    if s.len() >= 5 && s[..5].eq_ignore_ascii_case("HEEL_") {
        return true;
    }
    matches!(
        s,
        "OUT_DIR"
            | "NUM_JOBS"
            | "CARGO_MAKEFLAGS"
            | "MAKEFLAGS"
            | "MFLAGS"
            | "MAKELEVEL"
            | "PWD"
            | "OLDPWD"
            | "SHLVL"
            | "_"
            | "TMPDIR"
            | "TEMPDIR"
            | "TEMP"
            | "TMP"
            | "CARGO_TARGET_TMPDIR"
            | "CARGO_TARGET_DIR"
            | "CARGO_BUILD_BUILD_DIR"
    )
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

fn lookup_or_probe_cc_fingerprint(
    cc_cache: &CcDaemonCache,
    invocation_env: &[(OsString, OsString)],
    cwd: &Path,
) -> Option<Vec<u8>> {
    let cc_raw = lookup_env(invocation_env, "STOW_REAL_CC")
        .filter(|v| !v.is_empty())
        .or_else(|| {
            lookup_env(invocation_env, "CC").filter(|v| !v.is_empty() && !is_stow_cc_shim(v))
        })
        .or_else(|| {
            #[cfg(unix)]
            {
                Some(OsStr::new("cc"))
            }
            #[cfg(not(unix))]
            {
                None
            }
        })?;
    let path_env = lookup_env(invocation_env, "PATH");
    let key = crate::cc::resolve_compiler_fingerprint_key_in_cache(
        Some(cc_cache),
        cc_raw,
        &[],
        invocation_env,
        path_env,
        cwd,
    )?;
    if let Some(cached) = cc_cache.get_fingerprint(&key) {
        return Some(cached);
    }
    let fingerprint =
        crate::cc::probe_compiler_fingerprint_blocking(&key, cc_raw, &[], invocation_env).ok()?;
    cc_cache.insert_fingerprint(key, fingerprint.clone());
    Some(fingerprint)
}

fn lookup_env<'a>(env: &'a [(OsString, OsString)], key: &str) -> Option<&'a OsStr> {
    env.iter()
        .find(|(name, _)| stow_types::env_name::eq(name, key))
        .map(|(_, value)| value.as_os_str())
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
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(&mut file)?;
    Ok(hasher.finalize().to_hex().to_string())
}

fn sha256_file_uncached(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn file_contains_bytes(path: &Path, needle: &[u8]) -> stow_types::error::Result<bool> {
    if needle.is_empty() {
        return Ok(false);
    }
    let mut file = fs::File::open(path)
        .wrap_err_with(|| format!("open {} to scan for OUT_DIR", path.display()))?;
    let overlap = needle.len().saturating_sub(1);
    let chunk_size = (64 * 1024).max(needle.len() * 2);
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
        if contains_bytes(&buf[..total], needle) {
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

fn replace_bytes(input: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() || from.len() > input.len() {
        return input.to_vec();
    }
    let mut out = Vec::with_capacity(input.len());
    let mut idx = 0;
    let last_start = input.len() - from.len();
    while idx <= last_start {
        if input[idx] == from[0] && &input[idx..idx + from.len()] == from {
            out.extend_from_slice(to);
            idx += from.len();
        } else {
            out.push(input[idx]);
            idx += 1;
        }
    }
    out.extend_from_slice(&input[idx..]);
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{
        BuildScriptDaemonCache, BuildScriptPlanDecision, OUT_DIR_SENTINEL, contains_bytes,
        is_excluded_env_var, parse_rerun_directives, plan_build_script_blocking,
        record_build_script_blocking, replace_bytes,
    };
    use crate::RegistrySources;
    use crate::cc::CcDaemonCache;
    use crate::config::StowConfig;
    use crate::daemon::session::invocation::OutputRoots;
    use crate::toolchain::{BuildToolchain, ToolchainFacts};

    fn test_toolchain(dir: &std::path::Path) -> BuildToolchain {
        let fake_rustc = dir.join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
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
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(BuildToolchain::from_facts(
            facts,
            &crate::session_env::SessionEnv::for_tests([]),
        ))
        .expect("toolchain")
    }

    fn test_config(cache_dir: &std::path::Path, local_crates_io: bool) -> StowConfig {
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
        }
    }

    fn registry_sources() -> RegistrySources {
        let mut hosts = BTreeSet::new();
        hosts.insert("index.crates.io".to_owned());
        RegistrySources::CargoConfig(hosts)
    }

    fn base_env(
        manifest_dir: &std::path::Path,
        out_dir: &std::path::Path,
    ) -> Vec<(OsString, OsString)> {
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
    fn bytes_helpers_and_directive_parser_handle_both_syntaxes() {
        assert!(contains_bytes(b"hello /tmp/out/lib.a world", b"/tmp/out"));
        assert!(!contains_bytes(b"hello world", b"/tmp/out"));
        let replaced = replace_bytes(b"a=/tmp/out/x b=/tmp/out/y", b"/tmp/out", OUT_DIR_SENTINEL);
        assert_eq!(
            replace_bytes(&replaced, OUT_DIR_SENTINEL, b"/var/out"),
            b"a=/var/out/x b=/var/out/y"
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
    }

    #[test]
    fn portable_entry_hits_across_different_out_dirs_and_expands_stdout() {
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

        let plan1 = plan_build_script_blocking(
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
        );
        let BuildScriptPlanDecision::Run(pending) = plan1 else {
            panic!("first run must miss");
        };
        std::fs::write(out1.join("generated.rs"), b"pub const X: u32 = 42;").expect("write out");
        let stdout1 = format!(
            "cargo:rustc-link-search=native={}\ncargo:rerun-if-changed=build.rs\n",
            out1.display()
        );
        record_build_script_blocking(&config, &bs_cache, &pending, true, stdout1.as_bytes());

        // Second run with a DIFFERENT OUT_DIR must hit because output is portable.
        let plan2 = plan_build_script_blocking(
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
        );
        let BuildScriptPlanDecision::Hit { stdout } = plan2 else {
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
            std::fs::read(out2.join("generated.rs")).expect("materialized file"),
            b"pub const X: u32 = 42;"
        );
    }

    #[test]
    fn out_dir_pinned_entry_hits_same_out_dir_and_misses_different_out_dir() {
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

        let BuildScriptPlanDecision::Run(pending) = plan_build_script_blocking(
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
        ) else {
            panic!("first run must miss");
        };
        // Output embeds literal OUT_DIR path bytes.
        let embedded = format!("prefix={}\n", out1.display());
        std::fs::write(out1.join("libdemo.pc"), embedded.as_bytes()).expect("write pc");
        record_build_script_blocking(&config, &bs_cache, &pending, true, b"cargo:rustc-cfg=ok\n");

        // Different OUT_DIR must MISS safely!
        let plan_other = plan_build_script_blocking(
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
        );
        assert!(
            matches!(plan_other, BuildScriptPlanDecision::Run(_)),
            "pinned OUT_DIR entry must miss on a different OUT_DIR"
        );

        // Clean out1 and re-run with the SAME OUT_DIR -> MUST HIT!
        std::fs::remove_dir_all(&out1).expect("clean out1");
        std::fs::create_dir_all(&out1).expect("recreate out1");
        let plan_same = plan_build_script_blocking(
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
        );
        assert!(
            matches!(plan_same, BuildScriptPlanDecision::Hit { .. }),
            "pinned OUT_DIR entry must hit on identical OUT_DIR"
        );
        assert_eq!(
            std::fs::read_to_string(out1.join("libdemo.pc")).expect("restored pc"),
            embedded
        );
    }

    #[test]
    fn rerun_if_changed_and_rerun_if_env_changed_invalidate_cache_and_nonzero_never_caches() {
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

        let plan_with = |env: Vec<(OsString, OsString)>| {
            plan_build_script_blocking(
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
        };

        let mut env1 = base_env(&manifest_dir, &out_dir);
        // Excluded from primary key (`TMPDIR`), but explicitly tracked by rerun-if-env-changed!
        env1.push((OsString::from("TMPDIR"), OsString::from("/tmp/a")));

        let BuildScriptPlanDecision::Run(pending) = plan_with(env1.clone()) else {
            panic!("first run must miss");
        };

        // Non-zero exit must NOT cache.
        let stdout = format!(
            "cargo:rerun-if-changed={}\ncargo:rerun-if-env-changed=TMPDIR\n",
            external_hdr.display()
        );
        record_build_script_blocking(&config, &bs_cache, &pending, false, stdout.as_bytes());
        assert!(matches!(
            plan_with(env1.clone()),
            BuildScriptPlanDecision::Run(_)
        ));

        // Now record success=true -> hits with identical env + external header.
        record_build_script_blocking(&config, &bs_cache, &pending, true, stdout.as_bytes());
        assert!(matches!(
            plan_with(env1.clone()),
            BuildScriptPlanDecision::Hit { .. }
        ));

        // Changing rerun-if-env-changed var invalidates hit.
        let mut env_changed = base_env(&manifest_dir, &out_dir);
        env_changed.push((OsString::from("TMPDIR"), OsString::from("/tmp/b")));
        assert!(matches!(
            plan_with(env_changed),
            BuildScriptPlanDecision::Run(_)
        ));

        // Changing external rerun-if-changed file invalidates hit.
        std::fs::write(&external_hdr, b"#define V 2\n").expect("hdr v2");
        assert!(matches!(plan_with(env1), BuildScriptPlanDecision::Run(_)));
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
            plan_build_script_blocking(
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
            ),
            BuildScriptPlanDecision::Passthrough
        ));

        let ws_manifest = PathBuf::from(tmp.path()).join("workspace/my-crate");
        std::fs::create_dir_all(&ws_manifest).expect("ws dir");
        assert!(matches!(
            plan_build_script_blocking(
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
            ),
            BuildScriptPlanDecision::Passthrough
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

        let key_a = super::compute_cache_key(
            "binsha",
            "demo",
            "1.0.0",
            "demo",
            "1.0.0",
            "index.crates.io-0123abcd",
            b"rustc 1.91.1",
            None,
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
            None,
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
            None,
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
                Some(b"gcc 13"),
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
    fn set_file_mtime(path: &std::path::Path, mtime: std::time::SystemTime) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open file to set mtime");
        file.set_modified(mtime).expect("set_modified");
    }

    #[cfg(unix)]
    fn retarget_symlink(target: &std::path::Path, link: &std::path::Path) {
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

        let plan = || {
            plan_build_script_blocking(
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
        };

        let BuildScriptPlanDecision::Run(pending1) = plan() else {
            panic!("first run must miss");
        };
        std::fs::write(out_dir.join("ver.rs"), b"pub const VER: u32 = 1;").expect("write v1 out");
        record_build_script_blocking(&config, &bs_cache, &pending1, true, stdout.as_bytes());

        std::fs::remove_dir_all(&out_dir).expect("clean out");
        std::fs::create_dir_all(&out_dir).expect("recreate out");
        assert!(matches!(plan(), BuildScriptPlanDecision::Hit { .. }));
        assert_eq!(
            std::fs::read(out_dir.join("ver.rs")).expect("read v1 out"),
            b"pub const VER: u32 = 1;"
        );

        // Retarget symlink from v1.h to v2.h while v1.h stays untouched on disk.
        retarget_symlink(&v2, &current);
        assert_eq!(
            std::fs::read(&v1).expect("v1 still untouched"),
            b"#define VERSION 1\n"
        );
        let BuildScriptPlanDecision::Run(pending2) = plan() else {
            panic!("retargeted rerun-if-changed symlink must invalidate cache");
        };
        std::fs::write(out_dir.join("ver.rs"), b"pub const VER: u32 = 2;").expect("write v2 out");
        record_build_script_blocking(&config, &bs_cache, &pending2, true, stdout.as_bytes());

        std::fs::remove_dir_all(&out_dir).expect("clean out");
        std::fs::create_dir_all(&out_dir).expect("recreate out");
        assert!(matches!(plan(), BuildScriptPlanDecision::Hit { .. }));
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

        let plan = || {
            plan_build_script_blocking(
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
        };

        // First run caches settled files into bs_cache.file_hashes.
        let BuildScriptPlanDecision::Run(pending1) = plan() else {
            panic!("first run must miss");
        };
        record_build_script_blocking(&config, &bs_cache, &pending1, true, stdout.as_bytes());
        assert!(matches!(plan(), BuildScriptPlanDecision::Hit { .. }));

        // Retarget symlink to v2.h with identical length and identical settled mtime.
        retarget_symlink(&v2, &current);
        let BuildScriptPlanDecision::Run(pending2) = plan() else {
            panic!("symlink retarget with identical len and settled mtime must miss");
        };
        record_build_script_blocking(&config, &bs_cache, &pending2, true, stdout.as_bytes());
        assert!(matches!(plan(), BuildScriptPlanDecision::Hit { .. }));

        // Atomically replace direct.h with a new inode carrying identical length and settled mtime.
        std::fs::write(&direct_tmp, bytes_v2).expect("write direct tmp");
        set_file_mtime(&direct_tmp, settled);
        std::fs::rename(&direct_tmp, &direct).expect("replace direct.h");
        assert!(
            matches!(plan(), BuildScriptPlanDecision::Run(_)),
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

        let plan = || {
            plan_build_script_blocking(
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
        };

        let BuildScriptPlanDecision::Run(pending1) = plan() else {
            panic!("first run must miss");
        };
        std::fs::write(out_dir.join("rel.rs"), b"pub const REL: u32 = 1;").expect("write rel v1");
        record_build_script_blocking(&config, &bs_cache, &pending1, true, stdout);
        assert!(matches!(plan(), BuildScriptPlanDecision::Hit { .. }));

        retarget_symlink(&v2, &current);
        let BuildScriptPlanDecision::Run(pending2) = plan() else {
            panic!("retargeted relative rerun-if-changed symlink must miss");
        };
        std::fs::write(out_dir.join("rel.rs"), b"pub const REL: u32 = 2;").expect("write rel v2");
        record_build_script_blocking(&config, &bs_cache, &pending2, true, stdout);

        std::fs::remove_dir_all(&out_dir).expect("clean out");
        std::fs::create_dir_all(&out_dir).expect("recreate out");
        assert!(matches!(plan(), BuildScriptPlanDecision::Hit { .. }));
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

        let BuildScriptPlanDecision::Run(pending) = plan_build_script_blocking(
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
        ) else {
            panic!("first run must miss");
        };
        record_build_script_blocking(&config, &bs_cache, &pending, true, b"cargo:rustc-cfg=ok\n");

        let manifest_path = super::build_scripts_cache_dir(&config)
            .join(&pending.cache_key)
            .join(super::PORTABLE_SLOT_NAME)
            .join(super::MANIFEST_FILE_NAME);
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).expect("read manifest"))
                .expect("parse manifest");
        raw["format_version"] = serde_json::json!(1);
        std::fs::write(
            &manifest_path,
            serde_json::to_vec(&raw).expect("serialize v1 manifest"),
        )
        .expect("write v1 manifest");

        assert!(
            matches!(
                plan_build_script_blocking(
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
                ),
                BuildScriptPlanDecision::Run(_)
            ),
            "format_version=1 manifest must be rejected with no fallback"
        );
    }
}
