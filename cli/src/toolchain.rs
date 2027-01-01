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
use std::io::Seek as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(not(unix))]
use same_file::Handle;

use crate::rustc_args::{self, BuildRustc};
use crate::session_env::SessionEnv;

/// Only memoize file hashes once a file's timestamps are older than this
/// margin so same-second edits in rebuilds or tests never collide with
/// filesystem timestamp granularity.
pub const SETTLED_MTIME_MARGIN: Duration = Duration::from_secs(2);

/// Seconds between the Windows `FILETIME` epoch (`1601-01-01T00:00:00Z`) and
/// the Unix epoch (`1970-01-01T00:00:00Z`): 369 years with 89 leap days
/// (`(369 * 365 + 89) * 86_400`).
#[cfg(any(windows, test))]
const WINDOWS_EPOCH_TO_UNIX_SECS: i128 = 11_644_473_600;

/// Number of 100-nanosecond ticks per second in Windows `FILETIME` and
/// `FILE_BASIC_INFO` timestamps.
#[cfg(any(windows, test))]
const WINDOWS_TICKS_PER_SEC: i128 = 10_000_000;

/// Upper bound on in-memory memoized file hashes per daemon cache directory
/// so long-lived daemons hashing source files across many workspaces stay
/// bounded in memory without eviction lock contention.
pub const MAX_CACHED_FILE_HASHES: usize = 65_536;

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

/// Convert a positive Windows `FILETIME` / `FILE_BASIC_INFO` timestamp
/// (100-nanosecond ticks since `1601-01-01T00:00:00Z`) into signed nanoseconds
/// since the Unix epoch (`1970-01-01T00:00:00Z`). Returns `None` for
/// non-positive ticks (unsupported or unset timestamps).
#[cfg(any(windows, test))]
const fn windows_filetime_ticks_to_unix_nanos(ticks: i64) -> Option<i128> {
    if ticks <= 0 {
        return None;
    }
    let epoch_offset_ticks = WINDOWS_EPOCH_TO_UNIX_SECS * WINDOWS_TICKS_PER_SEC;
    let unix_ticks = ticks as i128 - epoch_offset_ticks;
    Some(unix_ticks * 100)
}

#[cfg(windows)]
fn filetime_to_i64(ft: windows_sys::Win32::Foundation::FILETIME) -> Option<i64> {
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    i64::try_from(ticks).ok()
}

#[cfg(any(unix, windows, test))]
fn system_time_to_unix_nanos(ts: SystemTime) -> Option<i128> {
    match ts.duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos()).ok(),
        Err(err) => i128::try_from(err.duration().as_nanos())
            .ok()
            .and_then(i128::checked_neg),
    }
}

#[cfg(any(unix, windows, test))]
const fn is_unix_nanos_settled(ts_nanos: i128, now_nanos: i128) -> bool {
    let margin_secs = SETTLED_MTIME_MARGIN.as_secs() as i128;
    let margin_subsec = SETTLED_MTIME_MARGIN.subsec_nanos() as i128;
    let margin_nanos = margin_secs * 1_000_000_000 + margin_subsec;
    match now_nanos.checked_sub(ts_nanos) {
        Some(age) => age >= margin_nanos,
        None => false,
    }
}

/// Stat stamp keying memoized BLAKE3 hashes of regular files without holding
/// open file descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileStatKey {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_nanos: i128,
    #[cfg(unix)]
    mtime_nanos: i128,
    #[cfg(windows)]
    volume_serial: u32,
    #[cfg(windows)]
    file_index: u64,
    #[cfg(windows)]
    creation_time: i64,
    #[cfg(windows)]
    change_time: i64,
    #[cfg(windows)]
    last_write_time: i64,
    #[cfg(any(unix, windows))]
    len: u64,
}

impl FileStatKey {
    /// Build a stat stamp for `path` only when it is a regular file whose
    /// modification and change timestamps are at least [`SETTLED_MTIME_MARGIN`]
    /// old and whose filesystem provides strong identity and change-time
    /// metadata. Returns `Ok(None)` when unsettled or unsupported (failing
    /// closed so callers hash uncached).
    pub(crate) fn settled_from_path(path: &Path) -> std::io::Result<Option<Self>> {
        Self::settled_from_path_at(path, SystemTime::now())
    }

    #[cfg(unix)]
    fn settled_from_path_at(path: &Path, now: SystemTime) -> std::io::Result<Option<Self>> {
        Ok(Self::settled_from_metadata_at(
            path,
            &std::fs::metadata(path)?,
            now,
        ))
    }

    #[cfg(unix)]
    fn settled_from_metadata_at(
        path: &Path,
        meta: &std::fs::Metadata,
        now: SystemTime,
    ) -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;

        if !meta.is_file() {
            return None;
        }
        let mtime_nsec = meta.mtime_nsec();
        let ctime_nsec = meta.ctime_nsec();
        if !(0..1_000_000_000).contains(&mtime_nsec) || !(0..1_000_000_000).contains(&ctime_nsec) {
            return None;
        }
        let mtime_nanos = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(mtime_nsec);
        let ctime_nanos = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(ctime_nsec);
        let now_nanos = system_time_to_unix_nanos(now)?;
        if !is_unix_nanos_settled(mtime_nanos, now_nanos)
            || !is_unix_nanos_settled(ctime_nanos, now_nanos)
        {
            return None;
        }
        Some(Self {
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_nanos,
            mtime_nanos,
            len: meta.len(),
        })
    }

    #[cfg(windows)]
    fn settled_from_path_at(path: &Path, now: SystemTime) -> std::io::Result<Option<Self>> {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            return Ok(None);
        }

        let file = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(path)?;
        Self::settled_from_file_at(path, &file, now)
    }

    #[cfg(unix)]
    fn settled_from_file_at(
        path: &Path,
        file: &std::fs::File,
        now: SystemTime,
    ) -> std::io::Result<Option<Self>> {
        Ok(Self::settled_from_metadata_at(path, &file.metadata()?, now))
    }

    #[cfg(windows)]
    fn settled_from_file_at(
        path: &Path,
        file: &std::fs::File,
        now: SystemTime,
    ) -> std::io::Result<Option<Self>> {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_BASIC_INFO, FileBasicInfo,
            GetFileInformationByHandle, GetFileInformationByHandleEx,
        };
        let handle: HANDLE = file.as_raw_handle();

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is an open handle owned by `file` for the
        // duration of the call, and `info` is a valid aligned output struct.
        let ok_info = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
        if ok_info == 0 || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Ok(None);
        }

        let mut basic = FILE_BASIC_INFO::default();
        let Ok(basic_size) = u32::try_from(std::mem::size_of::<FILE_BASIC_INFO>()) else {
            return Ok(None);
        };
        // SAFETY: `handle` is an open handle owned by `file`, and `basic`
        // is a valid `FILE_BASIC_INFO` buffer matching `FileBasicInfo` and
        // `basic_size`.
        let ok_basic = unsafe {
            GetFileInformationByHandleEx(handle, FileBasicInfo, (&raw mut basic).cast(), basic_size)
        };
        if ok_basic == 0 {
            return Ok(None);
        }

        // Fail closed if a concurrent edit raced between the two handle
        // queries so file size and timestamps come from one state.
        if filetime_to_i64(info.ftCreationTime) != Some(basic.CreationTime)
            || filetime_to_i64(info.ftLastWriteTime) != Some(basic.LastWriteTime)
        {
            return Ok(None);
        }

        let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        let len = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if info.dwVolumeSerialNumber == 0 || file_index == 0 || basic.ChangeTime <= 0 {
            return Ok(None);
        }

        let Some(now_nanos) = system_time_to_unix_nanos(now) else {
            return Ok(None);
        };
        let Some(change_nanos) = windows_filetime_ticks_to_unix_nanos(basic.ChangeTime) else {
            return Ok(None);
        };
        let Some(write_nanos) = windows_filetime_ticks_to_unix_nanos(basic.LastWriteTime) else {
            return Ok(None);
        };
        if !is_unix_nanos_settled(change_nanos, now_nanos)
            || !is_unix_nanos_settled(write_nanos, now_nanos)
        {
            return Ok(None);
        }

        Ok(Some(Self {
            path: path.to_path_buf(),
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
            creation_time: basic.CreationTime,
            change_time: basic.ChangeTime,
            last_write_time: basic.LastWriteTime,
            len,
        }))
    }

    #[cfg(not(any(unix, windows)))]
    fn settled_from_file_at(
        _path: &Path,
        _file: &std::fs::File,
        _now: SystemTime,
    ) -> std::io::Result<Option<Self>> {
        Ok(None)
    }

    #[cfg(not(any(unix, windows)))]
    fn settled_from_path_at(path: &Path, _now: SystemTime) -> std::io::Result<Option<Self>> {
        let _ = std::fs::metadata(path)?;
        // Unknown platforms lack verified file-identity and change-time
        // metadata: fail closed so callers compute an uncached digest.
        Ok(None)
    }
}

/// Compiler probes share the daemon's spawn gate and executable digest memo
/// even before a session knows its cache directory.
#[derive(Debug, Clone, Default)]
pub struct CompilerContext {
    pub(crate) exec_write_gate: crate::wrapper_shim::ExecWriteGate,
    pub(crate) hashes: ToolchainFileHashCache,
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
        self.hash_file_at(path, SystemTime::now())
    }

    fn hash_file_at(&self, path: &Path, now: SystemTime) -> std::io::Result<[u8; 32]> {
        let canonical = std::fs::canonicalize(path)?;
        let meta = std::fs::metadata(&canonical)?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", canonical.display()),
            ));
        }
        let key = FileStatKey::settled_from_path_at(&canonical, now)?;
        self.hash_with_key(key, || blake3_file_uncached(&canonical))
    }

    /// A linker may treat a text operand as a script or read the external
    /// members of a thin archive regardless of its name. Check the file
    /// even when another use of it has already populated the digest memo.
    pub(crate) fn hash_link_input(&self, path: &Path) -> stow_types::error::Result<[u8; 32]> {
        self.hash_link_input_at(path, SystemTime::now())
    }

    fn hash_link_input_at(
        &self,
        path: &Path,
        now: SystemTime,
    ) -> stow_types::error::Result<[u8; 32]> {
        use object::read::ReadRef as _;

        let canonical = path.canonicalize()?;
        if let Some(directory) = path.parent()
            && !canonical.starts_with(directory.canonicalize()?)
        {
            return Err(stow_types::stow_error!(
                "linker input escapes its directory"
            ));
        }
        // Opening a FIFO for inspection could block the daemon.
        if !canonical.symlink_metadata()?.is_file() {
            return Err(stow_types::stow_error!("expected a regular linker input"));
        }
        let mut file = stow_types::native_capture::open_regular_nofollow(&canonical)?;
        let key = FileStatKey::settled_from_file_at(&canonical, &file, now)?;
        let reader = object::read::ReadCache::new(&mut file);
        if object::FileKind::parse(&reader)? == object::FileKind::Archive {
            let header = reader
                .read_bytes_at(0, object::archive::THIN_MAGIC.len() as u64)
                .map_err(|()| stow_types::stow_error!("could not read archive header"))?;
            if header == object::archive::THIN_MAGIC {
                return Err(stow_types::stow_error!("thin archive has external members"));
            }
        }
        self.hash_with_key(key, || {
            file.rewind()?;
            hash_reader(file)
        })
        .map_err(Into::into)
    }

    fn hash_with_key(
        &self,
        key: Option<FileStatKey>,
        compute: impl FnOnce() -> std::io::Result<[u8; 32]>,
    ) -> std::io::Result<[u8; 32]> {
        if let Some(ref key) = key
            && let Some(cached) = self
                .hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(key)
                .copied()
        {
            return Ok(cached);
        }
        let digest = compute()?;
        if let Some(key) = key {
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

pub fn blake3_file_uncached(path: &Path) -> std::io::Result<[u8; 32]> {
    hash_reader(std::fs::File::open(path)?)
}

pub fn hash_reader(file: std::fs::File) -> std::io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file)?;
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
    builtin_targets: tokio::sync::OnceCell<Result<String, String>>,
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
            builtin_targets: tokio::sync::OnceCell::new(),
            sysroot_digest: tokio::sync::OnceCell::new(),
        })
    }

    /// The compiling rustc's `host:` triple.
    #[must_use]
    pub fn host_target(&self) -> &str {
        &self.host_target
    }

    /// Built-in targets take precedence over the invocation's `RUST_TARGET_PATH`.
    pub(super) async fn is_builtin_target(&self, name: &str) -> Result<bool, String> {
        let targets = self
            .builtin_targets
            .get_or_init(|| {
                rustc_args::rustc_print(self.rustc.as_os_str(), &self.env, "target-list")
            })
            .await
            .as_ref()
            .map_err(Clone::clone)?;
        Ok(targets.lines().any(|target| target == name))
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
                let mut cmd = self.env.command(&self.rustc).ok()?;
                cmd.arg("--print").arg("target-cpus");
                self.env
                    .output_command(&mut cmd)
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
                builtin_targets: tokio::sync::OnceCell::new(),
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

    pub(crate) fn test_full_version(release: &str) -> String {
        format!("rustc {release} (000000000 2026-01-01)")
    }

    /// [`Self::for_tests`] answering the host triple and release a test
    /// fixture names instead of the machine's own, with a deterministic
    /// synthetic `vv` and sysroot digest.
    pub async fn for_tests_with_facts(host_target: &str, release: &str) -> std::sync::Arc<Self> {
        let full_version = Self::test_full_version(release);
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

    #[test]
    fn windows_filetime_conversion_and_settlement_margin() {
        // Non-positive ticks fail closed (FAT/exFAT/network shares without ChangeTime).
        assert_eq!(super::windows_filetime_ticks_to_unix_nanos(0), None);
        assert_eq!(super::windows_filetime_ticks_to_unix_nanos(-1), None);
        assert_eq!(super::windows_filetime_ticks_to_unix_nanos(i64::MIN), None);

        // 1970-01-01T00:00:00Z is 11_644_473_600s * 10_000_000 ticks/s after 1601-01-01.
        let unix_epoch_ticks: i64 = 116_444_736_000_000_000;
        assert_eq!(
            super::windows_filetime_ticks_to_unix_nanos(unix_epoch_ticks),
            Some(0)
        );
        assert_eq!(
            super::windows_filetime_ticks_to_unix_nanos(unix_epoch_ticks + 1),
            Some(100)
        );
        // 1 second before Unix epoch (1969-12-31T23:59:59Z).
        assert_eq!(
            super::windows_filetime_ticks_to_unix_nanos(unix_epoch_ticks - 10_000_000),
            Some(-1_000_000_000)
        );
        // 2024-01-01T00:00:00Z = 1_704_067_200s after Unix epoch.
        let y2024_unix_secs: i64 = 1_704_067_200;
        let y2024_ticks = unix_epoch_ticks + y2024_unix_secs * 10_000_000;
        assert_eq!(
            super::windows_filetime_ticks_to_unix_nanos(y2024_ticks),
            Some(i128::from(y2024_unix_secs) * 1_000_000_000)
        );

        // Settlement boundary checks (including clock skew / future timestamps).
        let now_nanos: i128 = 1_704_067_200_000_000_000;
        let margin_nanos: i128 = 2_000_000_000;
        assert!(super::is_unix_nanos_settled(
            now_nanos - margin_nanos,
            now_nanos
        ));
        assert!(super::is_unix_nanos_settled(
            now_nanos - margin_nanos - 1,
            now_nanos
        ));
        assert!(!super::is_unix_nanos_settled(
            now_nanos - margin_nanos + 1,
            now_nanos
        ));
        assert!(!super::is_unix_nanos_settled(now_nanos, now_nanos));
        assert!(!super::is_unix_nanos_settled(
            now_nanos + 5_000_000_000,
            now_nanos
        ));
    }

    #[test]
    fn direct_link_input_validation_precedes_digest_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input");
        std::fs::write(&input, "INPUT ( external.o )").unwrap();
        let cache = super::ToolchainFileHashCache::default();
        let now = std::time::SystemTime::now() + super::SETTLED_MTIME_MARGIN;
        cache.hash_file_at(&input, now).unwrap();
        assert_eq!(cache.hashes.lock().unwrap().len(), 1);
        assert!(cache.hash_link_input_at(&input, now).is_err());
    }

    #[test]
    fn file_hash_cache_invalidates_same_length_replacement_with_preserved_settled_mtime() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("target.bin");
        let settled_mtime = std::time::SystemTime::now() - std::time::Duration::from_secs(60);

        {
            let mut file = std::fs::File::create(&path).expect("create v1");
            std::io::Write::write_all(&mut file, b"aaaa").expect("write v1");
            file.set_modified(settled_mtime).expect("set v1 mtime");
        }

        // Freshly created file has unsettled ctime/ChangeTime even though
        // mtime is backdated 60 seconds: settled_from_path must fail closed.
        let now = std::time::SystemTime::now();
        assert_eq!(
            super::FileStatKey::settled_from_path_at(&path, now).expect("stat unsettled"),
            None,
            "fresh file with backdated mtime must remain unsettled until ctime/ChangeTime settles"
        );

        // Once ctime/ChangeTime settles (simulated +10s), hash_file_at memoizes the digest.
        let settled_now = now + std::time::Duration::from_secs(10);
        let cache = super::ToolchainFileHashCache::default();
        let fresh = cache.hash_file_at(&path, now).expect("hash fresh v1");
        assert!(cache.hashes.lock().unwrap().is_empty());
        let digest_v1 = cache
            .hash_file_at(&path, settled_now)
            .expect("hash settled v1");
        assert_eq!(fresh, digest_v1);
        assert_eq!(digest_v1, *blake3::hash(b"aaaa").as_bytes());
        assert_eq!(
            cache
                .hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            1,
            "settled file hash should be memoized"
        );

        // 1) In-place overwrite with different bytes of the exact same length,
        //    restoring the exact same settled mtime: real `hash_file` must
        //    never serve the stale memo because ctime/ChangeTime updated.
        {
            let mut file = std::fs::File::create(&path).expect("overwrite v2");
            std::io::Write::write_all(&mut file, b"bbbb").expect("write v2");
            file.set_modified(settled_mtime).expect("set v2 mtime");
        }
        let digest_v2 = cache.hash_file(&path).expect("hash overwritten v2");
        assert_eq!(
            digest_v2,
            *blake3::hash(b"bbbb").as_bytes(),
            "in-place same-length overwrite preserving mtime must not hit stale memo"
        );

        // 2) Atomic replacement (new file + rename over path) with different
        //    bytes of the exact same length and the exact same settled mtime:
        //    must produce a distinct FileStatKey (inode / file_index) and
        //    return the new digest even once settled again.
        let staged = dir.path().join("staged.bin");
        {
            let mut file = std::fs::File::create(&staged).expect("create staged v3");
            std::io::Write::write_all(&mut file, b"cccc").expect("write staged v3");
            file.set_modified(settled_mtime).expect("set v3 mtime");
        }
        std::fs::rename(&staged, &path).expect("replace path");
        let digest_v3_immediate = cache.hash_file(&path).expect("hash replaced v3");
        assert_eq!(digest_v3_immediate, *blake3::hash(b"cccc").as_bytes());
        let digest_v3_settled = cache
            .hash_file_at(
                &path,
                std::time::SystemTime::now() + std::time::Duration::from_secs(10),
            )
            .expect("hash settled v3");
        assert_eq!(
            digest_v3_settled,
            *blake3::hash(b"cccc").as_bytes(),
            "atomic same-length replacement preserving mtime must not hit stale memo even when settled"
        );

        // Non-regular paths must return None from settled_from_path and
        // InvalidInput from ToolchainFileHashCache::hash_file.
        assert_eq!(
            super::FileStatKey::settled_from_path(dir.path()).expect("stat dir"),
            None
        );
        let dir_err = cache
            .hash_file(dir.path())
            .expect_err("directory must fail hash_file");
        assert_eq!(dir_err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
