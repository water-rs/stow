//! The toolchain a build compiles with, resolved once.
//!
//! Every fact the cache path needs about rustc — where it is, which file
//! it is, the host triple it compiles for, its release and the CPU
//! `native` stands for — is read from the build's own rustc. The driver
//! resolves a [`BuildToolchain`] before cargo starts; the daemon resolves
//! one for a plain cargo from the rustc its first wrapper names, through
//! the same code. A rustc spelling
//! a request carries is only ever compared against it, never run.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(not(unix))]
use same_file::Handle;

use crate::rustc_args::{self, BuildRustc};
use crate::session_env::SessionEnv;

/// Only memoize file hashes once the file's mtime is older than this
/// margin so same-second edits in rebuilds or tests never collide with
/// filesystem mtime granularity.
const SETTLED_MTIME_MARGIN: Duration = Duration::from_secs(2);

/// Upper bound on in-memory memoized file hashes per daemon cache directory
/// so long-lived daemons hashing source files across many workspaces stay
/// bounded in memory without eviction lock contention.
const MAX_CACHED_FILE_HASHES: usize = 65_536;

/// Which compiler driver a verified invocation runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvocationDriver {
    /// The build's `rustc` directly.
    Rustc,
    /// `clippy-driver` wrapping the build's `rustc` (either inserted by
    /// `cargo clippy` or explicitly configured via `RUSTC_WORKSPACE_WRAPPER`).
    ClippyDriver(PathBuf),
    /// Any other configured `RUSTC_WORKSPACE_WRAPPER` wrapping the build's
    /// `rustc`. Caching is bypassed completely for custom workspace wrappers.
    CustomWorkspaceWrapper(PathBuf),
}

/// Stat stamp keying memoized BLAKE3 hashes of toolchain binaries and sysroot
/// shared libraries without holding open file descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileStatKey {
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

impl FileStatKey {
    fn of_metadata(path: PathBuf, meta: &std::fs::Metadata) -> Self {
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

/// Daemon-shared in-memory BLAKE3 file hash memo for toolchain executables
/// (`rustc`, `clippy-driver`) and sysroot shared libraries, held in
/// [`crate::daemon::session::CacheDirHandles`] (no global state).
#[derive(Debug, Clone, Default)]
pub struct ToolchainFileHashCache {
    hashes: Arc<Mutex<HashMap<FileStatKey, [u8; 32]>>>,
}

impl ToolchainFileHashCache {
    /// Compute or reuse the BLAKE3 digest of `path` after resolving symlinks.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `path` cannot be canonicalized, is not a
    /// regular file, or cannot be read.
    pub fn hash_file(&self, path: &Path) -> std::io::Result<[u8; 32]> {
        let canonical = std::fs::canonicalize(path)?;
        let meta = std::fs::metadata(&canonical)?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", canonical.display()),
            ));
        }
        let settled = meta
            .modified()
            .ok()
            .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
            .is_some_and(|age| age >= SETTLED_MTIME_MARGIN);
        let key = FileStatKey::of_metadata(canonical.clone(), &meta);
        if settled
            && let Some(cached) = self
                .hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&key)
                .copied()
        {
            return Ok(cached);
        }
        let digest = blake3_file_uncached(&canonical)?;
        if settled {
            let mut guard = self
                .hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= MAX_CACHED_FILE_HASHES {
                guard.clear();
            }
            guard.insert(key, digest);
        }
        Ok(digest)
    }
}

fn blake3_file_uncached(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Whether `file_name` is a `clippy-driver` executable name on Unix or Windows.
#[must_use]
pub fn is_clippy_driver_executable(path: &Path) -> bool {
    let matches_name = |candidate: &Path| {
        candidate
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| {
                name.eq_ignore_ascii_case("clippy-driver")
                    || name.eq_ignore_ascii_case("clippy-driver.exe")
            })
    };
    if matches_name(path) {
        return true;
    }
    std::fs::canonicalize(path).is_ok_and(|resolved| matches_name(&resolved))
}

#[cfg(unix)]
fn is_sysroot_shared_lib_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dylib") || ext.eq_ignore_ascii_case("so"))
        || name
            .split_once(".so.")
            .is_some_and(|(stem, rest)| !stem.is_empty() && !rest.is_empty())
}

#[cfg(not(unix))]
fn is_sysroot_shared_lib_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
}

/// Compute a portable BLAKE3 digest over the resolved `rustc` binary and every
/// shared library in `<sysroot>/lib` (Unix) or `<sysroot>/bin` (Windows),
/// sorted by relative filename under `sysroot` so identical toolchains at
/// different install paths produce the exact same digest.
fn compute_sysroot_digest_blocking(
    sysroot: &Path,
    fallback_rustc: &Path,
    file_hashes: &ToolchainFileHashCache,
) -> Result<String, String> {
    let sysroot_rustc = sysroot
        .join("bin")
        .join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
    let rustc_bin = if sysroot_rustc.is_file() {
        sysroot_rustc.as_path()
    } else {
        fallback_rustc
    };
    let rustc_digest = file_hashes
        .hash_file(rustc_bin)
        .map_err(|error| format!("hash rustc binary {}: {error}", rustc_bin.display()))?;

    let (shlib_subdir, shlib_dir) = if cfg!(unix) {
        ("lib", sysroot.join("lib"))
    } else {
        ("bin", sysroot.join("bin"))
    };
    let entries = std::fs::read_dir(&shlib_dir).map_err(|error| {
        format!(
            "read sysroot shared-library directory {}: {error}",
            shlib_dir.display()
        )
    })?;

    let mut shlibs: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "iterate sysroot shared-library directory {}: {error}",
                shlib_dir.display()
            )
        })?;
        let path = entry.path();
        let Some(file_name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if !is_sysroot_shared_lib_name(&file_name) {
            continue;
        }
        // Follow symlinks so versioned `.so` links are checked as files while
        // still failing closed on unreadable/broken targets.
        let meta = std::fs::metadata(&path)
            .map_err(|error| format!("stat sysroot shared library {}: {error}", path.display()))?;
        if !meta.is_file() {
            continue;
        }
        shlibs.push((format!("{shlib_subdir}/{file_name}"), path));
    }
    shlibs.sort_by(|left, right| left.0.cmp(&right.0));

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"stow-sysroot-shlibs-v1\0");
    hasher.update(b"rustc\0");
    hasher.update(&rustc_digest);
    hasher.update(&(shlibs.len() as u64).to_le_bytes());
    for (relative_name, path) in shlibs {
        let digest = file_hashes
            .hash_file(&path)
            .map_err(|error| format!("hash sysroot shared library {}: {error}", path.display()))?;
        hasher.update(&(relative_name.len() as u64).to_le_bytes());
        hasher.update(relative_name.as_bytes());
        hasher.update(&digest);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// File identity compared without holding an open file descriptor on Unix
/// (stow#1690): `(dev, ino)` from `stat` identifies the same file with zero
/// long-lived FDs across concurrent daemon sessions.
#[derive(Debug, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev_ino: (u64, u64),
    #[cfg(not(unix))]
    handle: Handle,
}

impl FileIdentity {
    fn from_path(path: &Path) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let meta = std::fs::metadata(path)?;
            Ok(Self {
                dev_ino: (meta.dev(), meta.ino()),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                handle: Handle::from_path(path)?,
            })
        }
    }
}

/// The build's rustc and the facts probed from it.
#[derive(Debug)]
pub struct BuildToolchain {
    /// The rustc file, resolved to the path it was found at.
    rustc: PathBuf,
    /// The rustc's file identity: what a request's executable is compared
    /// with.
    rustc_file: FileIdentity,
    /// The file the build's own rustc spelling resolves to — what the
    /// driver itself runs. Under rustup with no `RUSTC` set that is the
    /// `rustc` proxy on `PATH`, a different file from the toolchain's
    /// `<sysroot>/bin/rustc`; cargo hands its wrapper one or the other
    /// depending on whether it took its rustup bypass.
    launcher_file: FileIdentity,
    /// The path `launcher_file` was found at.
    launcher: PathBuf,
    /// The configured `RUSTC_WORKSPACE_WRAPPER`, which cargo runs with the
    /// rustc as its first argument for workspace members, and the path it
    /// was found at.
    workspace_wrapper: Option<(PathBuf, FileIdentity)>,
    /// The toolchain's own clippy-driver, beside rustc — the workspace
    /// wrapper `cargo clippy` inserts itself, whether or not one is
    /// configured (stow#1456). `None` when the toolchain ships none.
    clippy_driver: Option<(PathBuf, FileIdentity)>,
    /// The launcher-side clippy-driver beside `launcher` (e.g. rustup's proxy
    /// `~/.cargo/bin/clippy-driver` when `launcher` is `~/.cargo/bin/rustc`).
    /// `None` when absent or identical to `clippy_driver`.
    launcher_clippy_driver: Option<(PathBuf, FileIdentity)>,
    /// The environment the toolchain was resolved in: its `PATH` and
    /// working directory are what bare and relative spellings resolve
    /// against, and the rustc probes run in it.
    env: SessionEnv,
    /// The rustc's own `host:` triple — where a unit with no `--target`
    /// compiles, which is not the consumer target under a `--target` build.
    host_target: String,
    /// The rustc's `release:` version.
    release: String,
    /// The full first line of `rustc -vV` (matching `rustc --version` and
    /// `ArtifactIndexHeader.rustc_full_version`, e.g.
    /// `"rustc 1.99.0 (a1b2c3d4e 2026-08-17)"`).
    full_version: String,
    /// Full verbatim `rustc -vV` stdout (commit hash, LLVM version, host,
    /// release, binary) used in local & remote-bucket fingerprints.
    vv: String,
    /// The concrete CPU `native` resolves to, probed on first use.
    native_cpu: tokio::sync::OnceCell<Option<String>>,
    /// Resolved `rustc --print sysroot` directory, probed lazily once per toolchain.
    sysroot_dir: tokio::sync::OnceCell<Result<PathBuf, String>>,
    /// Portable BLAKE3 digest of `rustc` and its sysroot shared libraries,
    /// computed lazily on first local/bucket fingerprint lookup or store.
    sysroot_digest: tokio::sync::OnceCell<Result<String, String>>,
}

impl BuildToolchain {
    /// Resolve the toolchain of the build's rustc from the driver's shared
    /// `rustc -vV`. `workspace_wrapper` is the configured
    /// `RUSTC_WORKSPACE_WRAPPER`, when there is one; `env` is the build's
    /// environment, which bare spellings resolve in.
    ///
    /// # Errors
    ///
    /// A failed probe, or a rustc or wrapper that does not resolve to a
    /// file: the build fails there, as plain cargo would.
    pub async fn for_build(
        build_rustc: &BuildRustc,
        workspace_wrapper: Option<PathBuf>,
        vv: &rustc_args::SharedRustcVv,
        env: &SessionEnv,
    ) -> Result<Self, String> {
        let (spelling, vv) =
            tokio::join!(build_rustc.facade_spelling(env), async { vv.clone().await });
        Self::from_probe(
            spelling?,
            build_rustc.executable().to_owned(),
            workspace_wrapper,
            &vv?,
            env,
        )
        .await
    }

    /// Resolve the toolchain of the rustc a build's first wrapper was
    /// invoked for, from `vv`, the `rustc -vV` output of that rustc in
    /// `env`. `workspace_wrapper` is the configured
    /// `RUSTC_WORKSPACE_WRAPPER`, when there is one.
    ///
    /// # Errors
    ///
    /// As [`Self::for_build`].
    pub async fn for_opener(
        rustc: &OsStr,
        workspace_wrapper: Option<PathBuf>,
        vv: &str,
        env: &SessionEnv,
    ) -> Result<Self, String> {
        Self::from_probe(
            rustc.to_owned(),
            rustc.to_owned(),
            workspace_wrapper,
            vv,
            env,
        )
        .await
    }

    async fn from_probe(
        spelling: OsString,
        launcher: OsString,
        workspace_wrapper: Option<PathBuf>,
        vv: &str,
        env: &SessionEnv,
    ) -> Result<Self, String> {
        let host_target = rustc_args::vv_host(vv)?;
        let release = rustc_args::vv_release(vv)?;
        let full_version = rustc_args::vv_full_version(vv)?;
        let env = env.clone();
        let (files, env) = tokio::task::spawn_blocking(move || {
            let (rustc, rustc_file) = resolve_file(&spelling, &env, env.cwd())?;
            let (launcher, launcher_file) = resolve_file(&launcher, &env, env.cwd())?;
            let workspace_wrapper = workspace_wrapper
                .map(|wrapper| resolve_file(wrapper.as_os_str(), &env, env.cwd()))
                .transpose()?;
            let clippy_driver_name = format!("clippy-driver{}", std::env::consts::EXE_SUFFIX);
            let clippy_driver = resolve_file(
                rustc.with_file_name(&clippy_driver_name).as_os_str(),
                &env,
                env.cwd(),
            )
            .ok();
            let launcher_clippy_driver = if launcher_file == rustc_file {
                None
            } else {
                resolve_file(
                    launcher.with_file_name(&clippy_driver_name).as_os_str(),
                    &env,
                    env.cwd(),
                )
                .ok()
                .filter(|(_, id)| clippy_driver.as_ref().is_none_or(|(_, c)| c != id))
            };
            Ok::<_, String>((
                (
                    rustc,
                    rustc_file,
                    launcher,
                    launcher_file,
                    workspace_wrapper,
                    clippy_driver,
                    launcher_clippy_driver,
                ),
                env,
            ))
        })
        .await
        .map_err(|error| format!("join the rustc resolution task: {error}"))??;
        let (
            rustc,
            rustc_file,
            launcher,
            launcher_file,
            workspace_wrapper,
            clippy_driver,
            launcher_clippy_driver,
        ) = files;
        Ok(Self {
            rustc,
            rustc_file,
            launcher_file,
            launcher,
            workspace_wrapper,
            clippy_driver,
            launcher_clippy_driver,
            env,
            host_target,
            release,
            full_version,
            vv: vv.to_owned(),
            native_cpu: tokio::sync::OnceCell::new(),
            sysroot_dir: tokio::sync::OnceCell::new(),
            sysroot_digest: tokio::sync::OnceCell::new(),
        })
    }

    /// The compiling rustc's `host:` triple.
    #[must_use]
    pub fn host_target(&self) -> &str {
        &self.host_target
    }

    /// The compiling rustc's release version.
    #[must_use]
    pub fn release(&self) -> &str {
        &self.release
    }

    /// The compiling rustc's full first version line (`rustc <release> (<commit> <date>)`).
    #[must_use]
    pub fn full_version(&self) -> &str {
        &self.full_version
    }

    /// The compiling rustc's full verbatim `rustc -vV` output.
    #[must_use]
    pub fn vv(&self) -> &str {
        &self.vv
    }

    /// The rustc this toolchain is.
    #[must_use]
    pub fn rustc(&self) -> &Path {
        &self.rustc
    }

    /// The file the build's rustc launcher resolves to (may be a rustup proxy).
    #[must_use]
    pub fn launcher(&self) -> &Path {
        &self.launcher
    }

    /// The session environment this toolchain was resolved in.
    #[must_use]
    pub const fn env(&self) -> &SessionEnv {
        &self.env
    }

    /// Rustup home directory for this toolchain's session environment, if any.
    #[must_use]
    pub fn rustup_home(&self) -> Option<PathBuf> {
        self.env.rustup_home()
    }

    /// Resolved `rustc --print sysroot` directory, probed lazily once per toolchain.
    ///
    /// # Errors
    ///
    /// Returns an error when `rustc --print sysroot` fails.
    pub async fn sysroot(&self) -> Result<&Path, String> {
        let result = self
            .sysroot_dir
            .get_or_init(|| async {
                rustc_args::rustc_sysroot(self.rustc.as_os_str(), &self.env).await
            })
            .await;
        match result {
            Ok(dir) => Ok(dir.as_path()),
            Err(error) => Err(error.clone()),
        }
    }

    /// Portable BLAKE3 digest of this toolchain's `rustc` binary and sysroot
    /// shared libraries, computed lazily on first call and cached for the
    /// lifetime of this [`BuildToolchain`].
    ///
    /// # Errors
    ///
    /// Returns an error when `rustc --print sysroot` fails or a sysroot binary
    /// or shared library cannot be read.
    pub async fn sysroot_digest(
        &self,
        file_hashes: &ToolchainFileHashCache,
    ) -> Result<&str, String> {
        let result = self
            .sysroot_digest
            .get_or_init(|| async {
                let sysroot = self.sysroot().await?.to_path_buf();
                let fallback_rustc = self.rustc.clone();
                let file_hashes = file_hashes.clone();
                tokio::task::spawn_blocking(move || {
                    compute_sysroot_digest_blocking(&sysroot, &fallback_rustc, &file_hashes)
                })
                .await
                .map_err(|error| format!("join sysroot fingerprint task: {error}"))?
            })
            .await;
        match result {
            Ok(digest) => Ok(digest.as_str()),
            Err(error) => Err(error.clone()),
        }
    }

    /// The concrete CPU `rustc --print target-cpus` reports for `native`,
    /// probed once from this toolchain's rustc. `None` when the probe or
    /// its parse fails: `target-cpu=native` then classifies as unfoldable
    /// and the unit compiles uncached.
    pub async fn native_cpu(&self) -> Option<&str> {
        self.native_cpu
            .get_or_init(|| async {
                self.env
                    .command(&self.rustc)
                    .ok()?
                    .arg("--print")
                    .arg("target-cpus")
                    .output()
                    .await
                    .ok()
                    .filter(|output| output.status.success())
                    .and_then(|output| String::from_utf8(output.stdout).ok())
                    .and_then(|stdout| parse_native_cpu(&stdout))
            })
            .await
            .as_deref()
    }

    /// Whether `spelling`, written in a process running in `cwd`, names
    /// this toolchain's rustc — the toolchain file or the file the driver
    /// launches it through: a bare name resolves through the environment
    /// the toolchain was resolved under ([`SessionEnv::resolve_program`]),
    /// a relative path against `cwd`, and
    /// files are compared by identity, not by string (stow#608). Stats
    /// the file system; callers run it off the runtime workers.
    #[must_use]
    pub fn is_rustc(&self, spelling: &OsStr, cwd: &Path) -> bool {
        resolve_file(spelling, &self.env, cwd).is_ok_and(|(path, file)| {
            !is_clippy_driver_executable(&path)
                && (file == self.rustc_file || file == self.launcher_file)
        })
    }

    /// Resolve `spelling` as `clippy-driver` for this toolchain, returning the
    /// real `clippy-driver` executable path to fingerprint.
    #[must_use]
    fn resolve_clippy_driver_path(&self, spelling: &OsStr, cwd: &Path) -> Option<PathBuf> {
        let (resolved_path, resolved_file) = resolve_file(spelling, &self.env, cwd).ok()?;
        // Under rustup, `~/.cargo/bin/rustc`, `~/.cargo/bin/clippy-driver`, and
        // other shims are hardlinks to the same `rustup` binary (same inode), so
        // require the resolved filename to name `clippy-driver` before matching
        // by file identity.
        if !is_clippy_driver_executable(&resolved_path) {
            return None;
        }
        if let Some((path, id)) = &self.clippy_driver
            && resolved_file == *id
        {
            return Some(path.clone());
        }
        if let Some((_, id)) = &self.launcher_clippy_driver
            && resolved_file == *id
        {
            // Map rustup's launcher proxy to the toolchain's real sysroot
            // `clippy-driver` binary when present so binary hashing tracks the
            // real driver rather than the rustup proxy.
            return Some(
                self.clippy_driver
                    .as_ref()
                    .map_or(resolved_path, |(path, _)| path.clone()),
            );
        }
        if let Some((_, id)) = &self.workspace_wrapper
            && resolved_file == *id
        {
            return Some(resolved_path);
        }
        None
    }

    /// Resolve `spelling` as a configured non-clippy `RUSTC_WORKSPACE_WRAPPER`.
    #[must_use]
    fn resolve_custom_workspace_wrapper_path(
        &self,
        spelling: &OsStr,
        cwd: &Path,
    ) -> Option<PathBuf> {
        let (resolved_path, resolved_file) = resolve_file(spelling, &self.env, cwd).ok()?;
        let (_, wrapper_id) = self.workspace_wrapper.as_ref()?;
        if resolved_file != *wrapper_id || is_clippy_driver_executable(&resolved_path) {
            return None;
        }
        Some(resolved_path)
    }

    /// Classify an invocation's `(executable, args)` in `cwd` as either the
    /// build's `rustc`, `clippy-driver` wrapping `rustc`, or a configured
    /// custom `RUSTC_WORKSPACE_WRAPPER` wrapping `rustc`. Returns `None` when
    /// the executable must be refused.
    #[must_use]
    pub fn classify_executable(
        &self,
        executable: &OsStr,
        args: &[OsString],
        cwd: &Path,
    ) -> Option<InvocationDriver> {
        // Check workspace wrappers (`clippy-driver` or custom
        // `RUSTC_WORKSPACE_WRAPPER`) before `is_rustc`: under rustup the
        // `clippy-driver` proxy can be a hardlink to the same `rustup` inode as
        // the `rustc` launcher, and `rustc` itself never takes `rustc` as
        // `args[0]`.
        if args.first().is_some_and(|first| self.is_rustc(first, cwd)) {
            if let Some(clippy_path) = self.resolve_clippy_driver_path(executable, cwd) {
                return Some(InvocationDriver::ClippyDriver(clippy_path));
            }
            if let Some(wrapper_path) = self.resolve_custom_workspace_wrapper_path(executable, cwd)
            {
                return Some(InvocationDriver::CustomWorkspaceWrapper(wrapper_path));
            }
        }
        if self.is_rustc(executable, cwd) {
            return Some(InvocationDriver::Rustc);
        }
        None
    }

    /// The facts another process needs to rebuild this toolchain: paths
    /// and probed answers, never file handles.
    #[must_use]
    pub fn facts(&self) -> ToolchainFacts {
        ToolchainFacts {
            rustc: self.rustc.clone(),
            launcher: self.launcher.clone(),
            workspace_wrapper: self
                .workspace_wrapper
                .as_ref()
                .map(|(path, _)| path.clone()),
            host_target: self.host_target.clone(),
            release: self.release.clone(),
            full_version: self.full_version.clone(),
            vv: self.vv.clone(),
        }
    }

    /// The toolchain `facts` describe, with every file reopened here: a
    /// file handle is a fact of the process that opened it, so only the
    /// paths travel. `env` is the build's environment, which relative and
    /// bare spellings in later requests resolve in.
    ///
    /// # Errors
    ///
    /// A file the facts name cannot be opened: the toolchain changed
    /// between the driver's resolution and this one.
    pub async fn from_facts(facts: ToolchainFacts, env: &SessionEnv) -> Result<Self, String> {
        let env = env.clone();
        tokio::task::spawn_blocking(move || {
            let identify = |path: &Path| {
                FileIdentity::from_path(path)
                    .map_err(|error| format!("identify {}: {error}", path.display()))
            };
            let rustc_file = identify(&facts.rustc)?;
            let launcher_file = identify(&facts.launcher)?;
            let workspace_wrapper = facts
                .workspace_wrapper
                .map(|path| identify(&path).map(|file| (path, file)))
                .transpose()?;
            let clippy_driver_name = format!("clippy-driver{}", std::env::consts::EXE_SUFFIX);
            let clippy_driver = facts.rustc.with_file_name(&clippy_driver_name);
            let clippy_driver = identify(&clippy_driver)
                .map(|file| (clippy_driver, file))
                .ok();
            let launcher_clippy_driver = if launcher_file == rustc_file {
                None
            } else {
                let candidate = facts.launcher.with_file_name(&clippy_driver_name);
                identify(&candidate)
                    .map(|file| (candidate, file))
                    .ok()
                    .filter(|(_, id)| clippy_driver.as_ref().is_none_or(|(_, c)| c != id))
            };
            Ok(Self {
                rustc: facts.rustc,
                rustc_file,
                launcher_file,
                launcher: facts.launcher,
                workspace_wrapper,
                clippy_driver,
                launcher_clippy_driver,
                env,
                host_target: facts.host_target,
                release: facts.release,
                full_version: facts.full_version,
                vv: facts.vv,
                native_cpu: tokio::sync::OnceCell::new(),
                sysroot_dir: tokio::sync::OnceCell::new(),
                sysroot_digest: tokio::sync::OnceCell::new(),
            })
        })
        .await
        .map_err(|error| format!("join the toolchain reopen task: {error}"))?
    }
}

/// What a [`BuildToolchain`] is, as data: the resolved paths of the rustc,
/// the file the driver launches it through and the workspace wrapper, and
/// the answers probed from the rustc. The receiving process reopens the
/// files itself.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ToolchainFacts {
    /// The rustc file.
    pub rustc: PathBuf,
    /// The file the build's own rustc spelling resolves to.
    pub launcher: PathBuf,
    /// The configured `RUSTC_WORKSPACE_WRAPPER`, when there is one.
    pub workspace_wrapper: Option<PathBuf>,
    /// The rustc's `host:` triple.
    pub host_target: String,
    /// The rustc's `release:` version.
    pub release: String,
    /// The full first line of `rustc -vV`.
    pub full_version: String,
    /// Full verbatim `rustc -vV` stdout.
    pub vv: String,
}

#[cfg(test)]
fn synthetic_sysroot_digest(vv: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"stow-synthetic-sysroot-v1\0");
    hasher.update(vv.as_bytes());
    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
impl BuildToolchain {
    /// The test environment's own `rustc`, resolved through `PATH` as a
    /// cargo session resolves its opener's.
    pub async fn for_tests() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::of_the_test_rustc().await)
    }

    async fn of_the_test_rustc() -> Self {
        let env = SessionEnv::of_this_process().expect("the test process's environment");
        let rustc = OsStr::new("rustc");
        let vv = rustc_args::rustc_vv(rustc, &env)
            .await
            .expect("the test environment's rustc answers -vV");
        Self::for_opener(rustc, None, &vv, &env)
            .await
            .expect("resolve the test environment's rustc")
    }

    /// [`Self::for_tests`] with `wrapper` as the configured workspace
    /// wrapper.
    pub async fn for_tests_with_workspace_wrapper(wrapper: &Path) -> std::sync::Arc<Self> {
        let mut toolchain = Self::of_the_test_rustc().await;
        toolchain.workspace_wrapper = Some((
            wrapper.to_path_buf(),
            FileIdentity::from_path(wrapper).expect("identify the workspace wrapper"),
        ));
        std::sync::Arc::new(toolchain)
    }

    /// [`Self::for_tests`] answering the host triple and release a test
    /// fixture names instead of the machine's own, with a deterministic
    /// synthetic `vv` and sysroot digest.
    pub async fn for_tests_with_facts(host_target: &str, release: &str) -> std::sync::Arc<Self> {
        let full_version = format!("rustc {release} (000000000 2026-01-01)");
        Self::for_tests_with_full_version(host_target, release, &full_version).await
    }

    /// [`Self::for_tests_with_facts`] also pinning the full `rustc -vV`
    /// header line.
    pub async fn for_tests_with_full_version(
        host_target: &str,
        release: &str,
        full_version: &str,
    ) -> std::sync::Arc<Self> {
        let vv = format!(
            "{full_version}\nbinary: rustc\ncommit-hash: 000000000\ncommit-date: 2026-01-01\nhost: {host_target}\nrelease: {release}\n"
        );
        let digest = synthetic_sysroot_digest(&vv);
        Self::for_tests_with_vv_and_sysroot_digest(&vv, &digest).await
    }

    /// [`Self::for_tests`] pinning verbatim `rustc -vV` output and an explicit
    /// sysroot shared-library digest for fast cross-nightly and custom-sysroot
    /// fingerprint tests.
    pub async fn for_tests_with_vv_and_sysroot_digest(
        vv: &str,
        sysroot_digest: &str,
    ) -> std::sync::Arc<Self> {
        let mut toolchain = Self::of_the_test_rustc().await;
        toolchain.host_target = rustc_args::vv_host(vv).expect("test vv has host");
        toolchain.release = rustc_args::vv_release(vv).expect("test vv has release");
        toolchain.full_version = rustc_args::vv_full_version(vv).expect("test vv has full_version");
        vv.clone_into(&mut toolchain.vv);
        toolchain.sysroot_digest = tokio::sync::OnceCell::from(Ok(sysroot_digest.to_owned()));
        std::sync::Arc::new(toolchain)
    }
}

/// The `native` line of `--print target-cpus` names the detected CPU:
/// `    native          - Select the CPU of the current host (currently
/// apple-m2).`
fn parse_native_cpu(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix("native")?;
        rest.split("currently ")
            .nth(1)?
            .split(')')
            .next()
            .map(str::to_owned)
    })
}

/// The file `spelling` resolves to in `env`, from `cwd`, and its identity.
fn resolve_file(
    spelling: &OsStr,
    env: &SessionEnv,
    cwd: &Path,
) -> Result<(PathBuf, FileIdentity), String> {
    let path = env
        .resolve_program(spelling, cwd)
        .map_err(|error| format!("resolve {}: {error}", Path::new(spelling).display()))?;
    let file = FileIdentity::from_path(&path)
        .map_err(|error| format!("identify {}: {error}", path.display()))?;
    Ok((path, file))
}

#[cfg(test)]
mod tests {
    use super::parse_native_cpu;

    #[test]
    fn native_cpu_is_the_cpu_named_on_the_native_line() {
        let stdout = "Available CPUs for this target:\n    native          - Select the CPU of the current host (currently apple-m2).\n    generic\n";
        assert_eq!(parse_native_cpu(stdout).as_deref(), Some("apple-m2"));
        assert_eq!(parse_native_cpu("    generic\n"), None);
    }

    /// Cargo hands its wrapper the toolchain's own rustc or the spelling
    /// the driver launched — under rustup two different files. Both are
    /// the build's rustc; a third file is not.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_launcher_and_the_toolchain_file_are_both_the_builds_rustc() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let launcher = dir.path().join("launcher");
        let other = dir.path().join("other");
        for program in [&launcher, &other] {
            std::fs::write(program, b"#!/bin/sh\n").expect("write the program");
            std::fs::set_permissions(program, std::fs::Permissions::from_mode(0o755))
                .expect("chmod the program");
        }
        let rustc = which::which("rustc").expect("the test machine has rustc on PATH");
        let env = crate::session_env::SessionEnv::of_this_process()
            .expect("the test process's environment");
        let vv = crate::rustc_args::rustc_vv(rustc.as_os_str(), &env)
            .await
            .expect("rustc -vV");
        let toolchain = super::BuildToolchain::from_probe(
            rustc.clone().into_os_string(),
            launcher.clone().into_os_string(),
            None,
            &vv,
            &env,
        )
        .await
        .expect("resolve the toolchain");
        let cwd = dir.path();
        assert!(toolchain.is_rustc(rustc.as_os_str(), cwd));
        assert!(toolchain.is_rustc(launcher.as_os_str(), cwd));
        assert!(!toolchain.is_rustc(other.as_os_str(), cwd));
    }

    /// A toolchain rebuilt from its facts — after they crossed a process
    /// boundary as JSON — identifies the same files the original does.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_toolchain_from_facts_identifies_the_same_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let launcher = dir.path().join("launcher");
        let wrapper = dir.path().join("wrapper");
        let other = dir.path().join("other");
        for program in [&launcher, &wrapper, &other] {
            std::fs::write(program, b"#!/bin/sh\n").expect("write the program");
            std::fs::set_permissions(program, std::fs::Permissions::from_mode(0o755))
                .expect("chmod the program");
        }
        let rustc = which::which("rustc").expect("the test machine has rustc on PATH");
        let env = crate::session_env::SessionEnv::of_this_process()
            .expect("the test process's environment");
        let vv = crate::rustc_args::rustc_vv(rustc.as_os_str(), &env)
            .await
            .expect("rustc -vV");
        let original = super::BuildToolchain::from_probe(
            rustc.clone().into_os_string(),
            launcher.clone().into_os_string(),
            Some(wrapper.clone()),
            &vv,
            &env,
        )
        .await
        .expect("resolve the toolchain");
        let facts: super::ToolchainFacts = serde_json::from_slice(
            &serde_json::to_vec(&original.facts()).expect("serialize the facts"),
        )
        .expect("parse the facts");
        let rebuilt = super::BuildToolchain::from_facts(facts, &env)
            .await
            .expect("rebuild the toolchain");
        let cwd = dir.path();
        let wrapped_args = [rustc.as_os_str().to_owned()];
        for spelling in [&rustc, &launcher, &wrapper, &other] {
            assert_eq!(
                rebuilt.is_rustc(spelling.as_os_str(), cwd),
                original.is_rustc(spelling.as_os_str(), cwd),
                "{}",
                spelling.display()
            );
            assert_eq!(
                rebuilt.classify_executable(spelling.as_os_str(), &wrapped_args, cwd),
                original.classify_executable(spelling.as_os_str(), &wrapped_args, cwd),
                "{}",
                spelling.display()
            );
        }
        assert_eq!(rebuilt.host_target(), original.host_target());
        assert_eq!(rebuilt.release(), original.release());
        assert_eq!(rebuilt.full_version(), original.full_version());
        assert_eq!(rebuilt.vv(), original.vv());
        assert_eq!(
            rebuilt.classify_executable(wrapper.as_os_str(), &wrapped_args, cwd),
            Some(super::InvocationDriver::CustomWorkspaceWrapper(
                wrapper.clone()
            ))
        );
        assert_eq!(
            rebuilt.classify_executable(other.as_os_str(), &wrapped_args, cwd),
            None
        );
    }

    /// `cargo clippy` wraps workspace members in the toolchain's own
    /// clippy-driver, the `executable` it hands the rustc wrapper —
    /// accepted as a workspace wrapper, still requiring the build's
    /// rustc as its first argument (stow#1456).
    #[tokio::test]
    async fn clippy_driver_is_a_workspace_wrapper() {
        let toolchain = super::BuildToolchain::of_the_test_rustc().await;
        let driver = toolchain
            .rustc()
            .with_file_name(format!("clippy-driver{}", std::env::consts::EXE_SUFFIX));
        assert!(
            driver.is_file(),
            "the test toolchain ships no clippy-driver"
        );
        let cwd = std::env::current_dir().expect("cwd");
        let rustc_arg = [toolchain.rustc().as_os_str().to_owned()];
        let classified = toolchain.classify_executable(driver.as_os_str(), &rustc_arg, &cwd);
        assert!(matches!(
            classified,
            Some(super::InvocationDriver::ClippyDriver(_))
        ));
        let rebuilt = super::BuildToolchain::from_facts(
            toolchain.facts(),
            &crate::session_env::SessionEnv::of_this_process()
                .expect("the test process's environment"),
        )
        .await
        .expect("rebuild the toolchain");
        assert!(matches!(
            rebuilt.classify_executable(driver.as_os_str(), &rustc_arg, &cwd),
            Some(super::InvocationDriver::ClippyDriver(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_workspace_wrapper_pointing_to_clippy_driver_classifies_as_clippy() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let custom_clippy = dir.path().join("clippy-driver");
        std::fs::write(&custom_clippy, b"#!/bin/sh\n").expect("write clippy-driver");
        std::fs::set_permissions(&custom_clippy, std::fs::Permissions::from_mode(0o755))
            .expect("chmod clippy-driver");
        let toolchain =
            super::BuildToolchain::for_tests_with_workspace_wrapper(&custom_clippy).await;
        let cwd = dir.path();
        let driver = toolchain.classify_executable(
            custom_clippy.as_os_str(),
            &[toolchain.rustc().as_os_str().to_owned()],
            cwd,
        );
        assert_eq!(
            driver,
            Some(super::InvocationDriver::ClippyDriver(custom_clippy))
        );
    }

    #[test]
    fn sysroot_digest_is_relocatable_and_detects_rustc_and_shlib_changes() {
        let root_a = tempfile::tempdir().expect("sysroot a");
        let root_b = tempfile::tempdir().expect("sysroot b");
        let rustc_name = format!("rustc{}", std::env::consts::EXE_SUFFIX);
        let (shlib_dir, shlib_name) = if cfg!(unix) {
            ("lib", "librustc_driver-test.so")
        } else {
            ("bin", "rustc_driver_test.dll")
        };

        for root in [root_a.path(), root_b.path()] {
            std::fs::create_dir_all(root.join("bin")).expect("mkdir bin");
            std::fs::create_dir_all(root.join(shlib_dir)).expect("mkdir shlib dir");
            std::fs::write(root.join("bin").join(&rustc_name), b"rustc-bin-v1")
                .expect("write rustc");
            std::fs::write(root.join(shlib_dir).join(shlib_name), b"driver-shlib-v1")
                .expect("write shlib");
        }

        let hashes = super::ToolchainFileHashCache::default();
        let digest_a = super::compute_sysroot_digest_blocking(
            root_a.path(),
            &root_a.path().join("bin").join(&rustc_name),
            &hashes,
        )
        .expect("digest a");
        let digest_b = super::compute_sysroot_digest_blocking(
            root_b.path(),
            &root_b.path().join("bin").join(&rustc_name),
            &hashes,
        )
        .expect("digest b");
        assert_eq!(
            digest_a, digest_b,
            "identical sysroots at different paths must produce the exact same portable digest"
        );

        // Mutating 1 byte of a sysroot shared library must change the digest.
        std::fs::write(
            root_b.path().join(shlib_dir).join(shlib_name),
            b"driver-shlib-v2",
        )
        .expect("mutate shlib");
        let digest_mutated_shlib = super::compute_sysroot_digest_blocking(
            root_b.path(),
            &root_b.path().join("bin").join(&rustc_name),
            &hashes,
        )
        .expect("digest mutated shlib");
        assert_ne!(digest_a, digest_mutated_shlib);

        // Mutating 1 byte of the rustc binary must also change the digest.
        std::fs::write(root_a.path().join("bin").join(&rustc_name), b"rustc-bin-v2")
            .expect("mutate rustc");
        let digest_mutated_rustc = super::compute_sysroot_digest_blocking(
            root_a.path(),
            &root_a.path().join("bin").join(&rustc_name),
            &hashes,
        )
        .expect("digest mutated rustc");
        assert_ne!(digest_a, digest_mutated_rustc);
    }
}
