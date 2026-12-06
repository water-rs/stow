use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_process::Command;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stow_types::error::Context;

use crate::artifact_cache::{LRU_STAMP_INTERVAL_MS, recorded_millis};
use crate::config::StowConfig;
use crate::daemon::session::os_bytes;
use crate::daemon::wrapper::CcDirectPreprocessData;
use crate::state_db::{CacheTier, db_int, now_millis};

/// Which language the compiler shim was invoked for — the two roles resolve
/// to different POSIX defaults and the same `cl.exe` on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcKind {
    /// The `stow-cc` shim (`CC`).
    C,
    /// The `stow-cxx` shim (`CXX`).
    Cxx,
}

/// The real compiler a shim invocation execs, plus the environment that
/// compiler needs — empty on POSIX; the MSVC toolchain's `PATH`/`LIB`/
/// `INCLUDE` for an msvc target, where `cl.exe` finds nothing on its own.
/// The environment is resolved per invocation (the way the `cc` crate
/// resolves it inside every build script) rather than snapshotted into the
/// cargo configuration, so a Visual Studio update cannot strand it.
#[derive(Debug, Clone)]
pub struct ResolvedCompiler {
    pub program: OsString,
    pub env: Vec<(OsString, OsString)>,
}

impl ResolvedCompiler {
    /// An explicitly recorded compiler: used verbatim with no toolchain env.
    pub const fn explicit(program: OsString) -> Self {
        Self {
            program,
            env: Vec::new(),
        }
    }
}

/// Resolve the compiler an invocation with no recorded toolchain runs.
/// `target` is the `TARGET` variable cargo sets for a build script — the
/// compilation's real destination, so an x64→aarch64 cross build gets the
/// right `cl.exe`/`LIB`/`INCLUDE`; when it is absent (a manual shim call
/// outside a build) the host applies.
///
/// On an msvc target it is the `cl.exe` `find_msvc_tools` locates (the same
/// lookup `cc` performs), carrying that tool's environment; any other
/// Windows target keeps the `cc`/`c++` names.
///
/// # Errors
/// Fails when the target is msvc but no MSVC toolchain can be found —
/// wiring a bare `cl` would produce a spawn error with no hint of the
/// cause.
#[cfg(windows)]
pub fn resolve_compiler(
    kind: CcKind,
    target: Option<&str>,
) -> stow_types::error::Result<ResolvedCompiler> {
    if let Some(target) = target_for_resolution(target) {
        let tool = find_msvc_tools::find_tool(target.as_str(), "cl.exe").ok_or_else(|| {
            stow_types::stow_error!(
                "no MSVC toolchain found for target {target} — install \
                 Visual Studio Build Tools, or set STOW_REAL_CC to a compiler"
            )
        })?;
        return Ok(ResolvedCompiler {
            program: tool.path().as_os_str().to_owned(),
            env: tool
                .env()
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect(),
        });
    }
    Ok(platform_driver(kind))
}

/// The POSIX form of [`resolve_compiler`]: infallible, because the `cc`/
/// `c++` driver names always resolve — `TARGET` is accepted for signature
/// parity and ignored.
#[cfg(not(windows))]
pub fn resolve_compiler(kind: CcKind, _target: Option<&str>) -> ResolvedCompiler {
    platform_driver(kind)
}

/// `cc`/`c++`, the compiler driver the `cc` crate execs on every
/// non-msvc resolution.
fn platform_driver(kind: CcKind) -> ResolvedCompiler {
    ResolvedCompiler::explicit(OsString::from(match kind {
        CcKind::C => "cc",
        CcKind::Cxx => "c++",
    }))
}

/// The `TARGET`-or-host triple an msvc lookup applies, or `None` when the
/// compilation is not for an msvc target (`*-windows-gnu`, `wasm32`, …).
/// `find_tool` needs the host architecture when `TARGET` is absent —
/// cargo sets the variable only for build scripts, not for a shim a user
/// invokes by hand.
#[cfg(windows)]
fn target_for_resolution(target: Option<&str>) -> Option<String> {
    target.map_or_else(
        || Some(format!("{}-pc-windows-msvc", std::env::consts::ARCH)),
        |triple| triple.contains("msvc").then(|| triple.to_owned()),
    )
}

const PROBE_FLAGS: &[&str] = &[
    "--version",
    "-v",
    "-V",
    "-dumpversion",
    "-dumpmachine",
    "-print-search-dirs",
];
/// Value-taking flags whose entire effect is consumed by the preprocessor
/// (`cc -E`) and therefore reflected in the preprocessed output. Keeping them
/// out of `compile_hash_args` prevents ephemeral `-I <OUT_DIR>/...` search
/// paths from busting the object cache across target directories and worktrees
/// (stow#1739). `-iwithprefixbefore` precedes `-iwithprefix` so attached-flag
/// prefix matching selects the longer flag first.
const PREPROCESS_ONLY_FLAGS_WITH_VALUE: &[&str] = &[
    "-I",
    "-isystem",
    "-include",
    "-imacros",
    "-iquote",
    "-idirafter",
    "-iprefix",
    "-iwithprefixbefore",
    "-iwithprefix",
    "-D",
    "-U",
    "-F",
    "-iframework",
];
/// Value-taking flags that affect compilation beyond preprocessing and must
/// stay in `compile_hash_args`.
const COMPILE_FLAGS_WITH_VALUE: &[&str] = &[
    "-x",
    "-std",
    "-target",
    "-arch",
    "-Xpreprocessor",
    "-Xclang",
    "-Xlinker",
    "-Xassembler",
];

/// Canonical placeholder substituted for ephemeral Cargo `OUT_DIR` prefixes in
/// C/C++ cache keys (stow#1739).
const STOW_OUT_DIR_PLACEHOLDER: &str = "<STOW_OUT_DIR>";

/// Which header set the requested depfile must record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepfileMode {
    /// `-MMD`: user headers only.
    UserHeadersOnly,
    /// `-MD`: all headers, including system headers.
    AllHeaders,
}

/// A depfile rule target requested via `-MT` or `-MQ`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepfileTarget {
    /// `-MT`: target name used verbatim.
    Plain(OsString),
    /// `-MQ`: target name the compiler make-quotes when emitting the rule.
    Quoted(OsString),
}

/// A `-MD`/`-MMD` depfile request extracted from the compiler invocation.
#[derive(Debug, Clone)]
pub struct DepfileRequest {
    pub mode: DepfileMode,
    pub path: PathBuf,
    pub targets: Vec<DepfileTarget>,
    pub phony_headers: bool,
}

impl DepfileRequest {
    /// Append the equivalent depfile flags to a compiler command so the
    /// preprocessor pass writes the requested depfile as a side effect.
    fn append_compiler_args(&self, command: &mut Command) {
        command.arg(match self.mode {
            DepfileMode::UserHeadersOnly => "-MMD",
            DepfileMode::AllHeaders => "-MD",
        });
        command.arg("-MF").arg(&self.path);
        for target in &self.targets {
            match target {
                DepfileTarget::Plain(value) => command.arg("-MT").arg(value),
                DepfileTarget::Quoted(value) => command.arg("-MQ").arg(value),
            };
        }
        if self.phony_headers {
            command.arg("-MP");
        }
    }
}

/// How a `-M`-family argument was handled while scanning the command line.
enum DepfileArg {
    /// Not a depfile flag; the main parser handles the argument.
    Unrelated,
    /// A depfile option was recorded.
    Consumed,
    /// A dependency mode that produces no cacheable object (`-M`, `-MM`,
    /// `-MG`, `-MJ`); the invocation must pass through to the real compiler.
    Passthrough,
}

/// Accumulates `-M`-family depfile options while scanning a compile command
/// line.
#[derive(Default)]
struct DepfileOptions {
    mode: Option<DepfileMode>,
    path: Option<PathBuf>,
    targets: Vec<DepfileTarget>,
    phony_headers: bool,
}

impl DepfileOptions {
    fn consume(
        &mut self,
        arg: &str,
        iter: &mut std::slice::Iter<'_, OsString>,
    ) -> stow_types::error::Result<DepfileArg> {
        match arg {
            "-MD" => self.mode = Some(DepfileMode::AllHeaders),
            "-MMD" => self.mode = Some(DepfileMode::UserHeadersOnly),
            "-MP" => self.phony_headers = true,
            "-M" | "-MM" | "-MG" | "-MJ" => return Ok(DepfileArg::Passthrough),
            "-MF" | "-MT" | "-MQ" => {
                let Some(value) = iter.next() else {
                    return Err(stow_types::stow_error!("missing value after {arg}"));
                };
                self.apply(arg, value);
            }
            _ if arg.starts_with("-MJ") => return Ok(DepfileArg::Passthrough),
            _ => {
                if arg.len() <= 3 {
                    return Ok(DepfileArg::Unrelated);
                }
                let (flag, value) = arg.split_at(3);
                if !matches!(flag, "-MF" | "-MT" | "-MQ") {
                    return Ok(DepfileArg::Unrelated);
                }
                self.apply(flag, OsStr::new(value));
            }
        }
        Ok(DepfileArg::Consumed)
    }

    fn apply(&mut self, flag: &str, value: &OsStr) {
        match flag {
            "-MF" => self.path = Some(PathBuf::from(value)),
            "-MT" => self.targets.push(DepfileTarget::Plain(value.to_owned())),
            "-MQ" => self.targets.push(DepfileTarget::Quoted(value.to_owned())),
            _ => unreachable!("depfile value flag {flag}"),
        }
    }

    /// Whether depfile side-options (`-MF`, `-MT`, `-MQ`, `-MP`) were given
    /// without a `-MD`/`-MMD` mode — a shape stow does not reproduce.
    const fn side_options_without_mode(&self) -> bool {
        self.mode.is_none()
            && (self.path.is_some() || !self.targets.is_empty() || self.phony_headers)
    }

    fn build(self, output_path: &Path) -> Option<DepfileRequest> {
        self.mode.map(|mode| DepfileRequest {
            mode,
            path: self.path.unwrap_or_else(|| output_path.with_extension("d")),
            targets: if self.targets.is_empty() {
                vec![DepfileTarget::Plain(output_path.as_os_str().to_owned())]
            } else {
                self.targets
            },
            phony_headers: self.phony_headers,
        })
    }
}

/// A preprocessor-only option (`-I`, `-D`, `-U`, `-isystem`, `-include`, ...)
/// preserved in order for direct-mode key hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectPreprocessArg {
    pub flag: String,
    pub value: OsString,
    /// Whether `value` is a path whose leading `OUT_DIR` prefix may normalize
    /// to [`STOW_OUT_DIR_PLACEHOLDER`]. False for `-D`, `-U`, `-iwithprefix`,
    /// and `-iwithprefixbefore`, which must hash verbatim.
    pub normalize_out_dir: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedCcInvocation {
    pub source_path: PathBuf,
    pub output_path: PathBuf,
    pub depfile: Option<DepfileRequest>,
    pub preprocess_args: Vec<OsString>,
    pub compile_hash_args: Vec<OsString>,
    pub direct_preprocess_args: Vec<DirectPreprocessArg>,
    /// Whether direct-mode manifest caching is sound for this invocation
    /// (false for `-imacros`, stdin `-`, or `-Wp,-M...` / `-Xpreprocessor -M...`).
    pub direct_eligible: bool,
    /// Whether the object records the compile-time working directory
    /// (`DW_AT_comp_dir`), so the directory is part of its identity.
    pub records_working_dir: bool,
}

/// Ambient environment variables that can affect `compiler --version` output
/// or compiler driver selection (e.g. macOS `xcrun` shims, Clang driver
/// overrides, MSVC `CL`/`_CL_`, GCC driver prefix).
const FINGERPRINT_ENV_VARS: &[&str] = &[
    "APPLE_SDK_PLATFORM",
    "APPLE_SDK_VERSION_OVERRIDE",
    "CCC_OVERRIDE_OPTIONS",
    "CL",
    "COMPILER_PATH",
    "DEVELOPER_DIR",
    "GCC_EXEC_PREFIX",
    "SDKROOT",
    "TOOLCHAINS",
    "_CL_",
];

/// Ambient environment variables that can alter object code generation beyond
/// `cc -E` output and `cc --version` stdout (deployment targets, SDK/driver
/// selection, driver option overrides, reproducible-build epoch).
const CODEGEN_ENV_VARS: &[&str] = &[
    "APPLE_SDK_PLATFORM",
    "APPLE_SDK_VERSION_OVERRIDE",
    "CCC_OVERRIDE_OPTIONS",
    "CL",
    "COMPILER_PATH",
    "DEVELOPER_DIR",
    "DRIVERKIT_DEPLOYMENT_TARGET",
    "GCC_EXEC_PREFIX",
    "IPHONEOS_DEPLOYMENT_TARGET",
    "MACOSX_DEPLOYMENT_TARGET",
    "SDKROOT",
    "SOURCE_DATE_EPOCH",
    "TOOLCHAINS",
    "TVOS_DEPLOYMENT_TARGET",
    "WATCHOS_DEPLOYMENT_TARGET",
    "XROS_DEPLOYMENT_TARGET",
    "_CL_",
];

/// Pure preprocessor include-search environment variables. These enter the
/// direct-mode key and header-search chain but stay out of `cache_key` so
/// ephemeral per-worktree include directories do not bust preprocessed hits
/// (stow#1739).
const PREPROCESS_INCLUDE_ENV_VARS: &[&str] = &[
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "OBJC_INCLUDE_PATH",
    "OBJCPLUS_INCLUDE_PATH",
    "INCLUDE",
];

fn env_name_matches(key: &OsStr, expected: &str) -> bool {
    #[cfg(windows)]
    {
        key.to_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(expected))
    }
    #[cfg(not(windows))]
    {
        key == expected
    }
}

fn canonical_env_key(key: &OsStr) -> OsString {
    #[cfg(windows)]
    {
        if let Some(name) = key.to_str() {
            return OsString::from(name.to_ascii_uppercase());
        }
    }
    key.to_os_string()
}

fn is_fingerprint_env_var(key: &OsStr) -> bool {
    FINGERPRINT_ENV_VARS
        .iter()
        .any(|&name| env_name_matches(key, name))
}

fn is_codegen_env_var(key: &OsStr) -> bool {
    CODEGEN_ENV_VARS
        .iter()
        .any(|&name| env_name_matches(key, name))
}

fn is_excluded_compiler_env_var(key: &OsStr) -> bool {
    const TOOLCHAIN_SEARCH_VARS: &[&str] = &["PATH", "LIB", "LIBPATH"];
    PREPROCESS_INCLUDE_ENV_VARS
        .iter()
        .chain(TOOLCHAIN_SEARCH_VARS.iter())
        .any(|&name| env_name_matches(key, name))
}

/// Merge ambient codegen-affecting environment variables with explicit
/// `compiler_env` overrides, excluding toolchain and include search path
/// variables (`PATH`, `LIB`, `LIBPATH`, and [`PREPROCESS_INCLUDE_ENV_VARS`]).
fn effective_codegen_env(
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
) -> BTreeMap<OsString, OsString> {
    let mut merged = BTreeMap::new();
    for (key, value) in ambient_env {
        if is_codegen_env_var(key) {
            merged.insert(canonical_env_key(key), value.clone());
        }
    }
    for (key, value) in compiler_env {
        if !is_excluded_compiler_env_var(key) {
            merged.insert(canonical_env_key(key), value.clone());
        }
    }
    merged
}

/// Collect all currently-set compiler-affecting ambient environment variables
/// in sorted order, for forwarding from the thin wrapper to the daemon.
#[must_use]
pub fn collect_compiler_ambient_env() -> Vec<(OsString, OsString)> {
    let mut pairs = Vec::new();
    for &name in CODEGEN_ENV_VARS
        .iter()
        .chain(PREPROCESS_INCLUDE_ENV_VARS.iter())
    {
        if let Some(value) = std::env::var_os(name) {
            pairs.push((OsString::from(name), value));
        }
    }
    pairs.sort_by(|left, right| left.0.cmp(&right.0));
    pairs
}

/// Minimum file age before the daemon trusts its in-memory `(stat) -> (sha256,
/// has_time_macro)` memo instead of re-reading and hashing the file bytes.
/// Freshly written files (e.g. build-script generated headers or rapid test
/// edits) are always hashed directly so coarse filesystem mtime ticks can
/// never produce a stale hit.
const FILE_MEMO_MIN_AGE: Duration = Duration::from_secs(2);
const MAX_CACHED_FINGERPRINTS: usize = 256;
const MAX_CACHED_FILE_HASHES: usize = 16_384;
const DIRECT_MANIFEST_SCHEMA_VERSION: u32 = 2;
const MAX_DIRECT_MANIFEST_ENTRIES: usize = 16;
const MAX_DIRECT_DEPFILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIRECT_MANIFEST_FILES: usize = 8_192;
const DIRECT_MANIFEST_PRUNE_INTERVAL: u64 = 256;

/// Identity of a resolved compiler binary + its fingerprint-affecting
/// environment, used as the key into [`CcDaemonCache`]'s fingerprint table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CompilerFingerprintKey {
    /// Resolved executable path before canonicalization, preserving multi-call
    /// symlink names such as `clang` vs `clang++`.
    invoked_path: PathBuf,
    /// Canonicalized real path of the compiler binary on disk.
    real_path: PathBuf,
    /// Modification time of `real_path` in nanoseconds since UNIX epoch.
    mtime_ns: i128,
    /// Byte length of `real_path`.
    file_len: u64,
    /// SHA-256 of sorted `compiler_env` and sorted fingerprint-affecting
    /// ambient environment variables.
    sorted_env_hash: [u8; 32],
}

impl CompilerFingerprintKey {
    /// Resolved compiler executable path before canonicalization.
    #[must_use]
    pub fn invoked_path(&self) -> &Path {
        &self.invoked_path
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStatStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_ns: i128,
    mtime_ns: i128,
    size: u64,
}

impl FileStatStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        let mtime_ns = system_time_nanos(meta.modified().ok()?);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_ns,
                mtime_ns,
                size: meta.len(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                mtime_ns,
                size: meta.len(),
            })
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FileHashMemo {
    stamp: FileStatStamp,
    sha256: [u8; 32],
    has_time_macro: bool,
}

#[derive(Debug, Clone, Copy)]
struct HashedFile {
    size: u64,
    sha256: [u8; 32],
    has_time_macro: bool,
}

/// Daemon-resident in-memory caches for C/C++ direct mode:
/// - `cc --version` fingerprints keyed by `(invoked, real_path, mtime_ns, len, env_hash)`
/// - settled-file `(size, sha256, has_time_macro)` memos for headers and sources
///
/// Shared across every session on one cache directory through `CacheDirHandles`.
#[derive(Debug, Clone, Default)]
pub struct CcDaemonCache {
    inner: Arc<CcDaemonCacheInner>,
}

#[derive(Debug, Default)]
struct CcDaemonCacheInner {
    fingerprints: RwLock<HashMap<CompilerFingerprintKey, Vec<u8>>>,
    file_hashes: RwLock<HashMap<PathBuf, FileHashMemo>>,
    manifest_writes: AtomicU64,
}

impl CcDaemonCache {
    /// Look up a previously cached `cc --version` fingerprint.
    #[must_use]
    pub fn get_fingerprint(&self, key: &CompilerFingerprintKey) -> Option<Vec<u8>> {
        self.inner
            .fingerprints
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    /// Record a `cc --version` fingerprint in the daemon cache.
    pub fn insert_fingerprint(&self, key: CompilerFingerprintKey, fingerprint: Vec<u8>) {
        let mut map = self
            .inner
            .fingerprints
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= MAX_CACHED_FINGERPRINTS && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, fingerprint);
    }

    fn get_file_hash(&self, path: &Path) -> Option<FileHashMemo> {
        self.inner
            .file_hashes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
            .copied()
    }

    fn insert_file_hash(&self, path: PathBuf, memo: FileHashMemo) {
        let mut map = self
            .inner
            .file_hashes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= MAX_CACHED_FILE_HASHES && !map.contains_key(&path) {
            map.clear();
        }
        map.insert(path, memo);
    }

    fn bump_manifest_writes(&self) -> u64 {
        self.inner.manifest_writes.fetch_add(1, Ordering::Relaxed) + 1
    }
}

fn system_time_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX),
        Err(error) => -i128::try_from(error.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

fn is_settled_mtime(meta: &std::fs::Metadata) -> bool {
    meta.modified()
        .ok()
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .is_some_and(|age| age >= FILE_MEMO_MIN_AGE)
}

/// Resolve `compiler` against `compiler_env`'s `PATH` (if overridden) or
/// `path_env` in `cwd`, stat its canonical binary, and build its
/// [`CompilerFingerprintKey`]. Returns `None` if the binary cannot be found or
/// is not a regular file.
#[must_use]
pub fn resolve_compiler_fingerprint_key(
    compiler: &OsStr,
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    path_env: Option<&OsStr>,
    cwd: &Path,
) -> Option<CompilerFingerprintKey> {
    let effective_path = compiler_env
        .iter()
        .rev()
        .find(|(name, _)| env_name_matches(name, "PATH"))
        .map(|(_, value)| value.as_os_str())
        .or(path_env);

    let invoked_path = which::which_in(compiler, effective_path, cwd).ok()?;
    let real_path = std::fs::canonicalize(&invoked_path).ok()?;
    let meta = std::fs::metadata(&real_path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = system_time_nanos(meta.modified().ok()?);
    let file_len = meta.len();

    let mut hasher = Sha256::new();
    hasher.update(b"stow-cc-fp-env-v1");
    let mut explicit: Vec<(&OsStr, &OsStr)> = compiler_env
        .iter()
        .map(|(k, v)| (k.as_os_str(), v.as_os_str()))
        .collect();
    explicit.sort();
    hasher.update(b"explicit");
    for (k, v) in explicit {
        hash_os(&mut hasher, k);
        hash_os(&mut hasher, v);
    }
    let mut ambient: Vec<(&OsStr, &OsStr)> = ambient_env
        .iter()
        .filter(|(k, _)| is_fingerprint_env_var(k))
        .map(|(k, v)| (k.as_os_str(), v.as_os_str()))
        .collect();
    ambient.sort();
    hasher.update(b"ambient");
    for (k, v) in ambient {
        hash_os(&mut hasher, k);
        hash_os(&mut hasher, v);
    }
    let sorted_env_hash: [u8; 32] = hasher.finalize().into();

    Some(CompilerFingerprintKey {
        invoked_path,
        real_path,
        mtime_ns,
        file_len,
        sorted_env_hash,
    })
}

/// Whether raw C/C++ source or header bytes reference `__DATE__`, `__TIME__`,
/// or `__TIMESTAMP__`.
fn contains_time_macro(bytes: &[u8]) -> bool {
    const TOKENS: &[&[u8]] = &[b"__DATE__", b"__TIME__", b"__TIMESTAMP__"];
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let Some(rel) = bytes[i..].iter().position(|&byte| byte == b'_') else {
            return false;
        };
        i += rel;
        if bytes.get(i + 1) == Some(&b'_') {
            let tail = &bytes[i..];
            if TOKENS.iter().any(|token| tail.starts_with(token)) {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[cfg(unix)]
fn open_regular_for_hash(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

#[cfg(not(unix))]
fn open_regular_for_hash(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// Stat and hash a source or header file, consulting `cache`'s settled-file
/// memo when the file is at least [`FILE_MEMO_MIN_AGE`] old and reading/hashing
/// directly otherwise. Returns `None` if the file is missing, unreadable, or
/// not a regular file.
fn hash_file_checked(path: &Path, cache: &CcDaemonCache) -> Option<HashedFile> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let stamp = FileStatStamp::from_metadata(&meta)?;
    if is_settled_mtime(&meta)
        && let Some(memo) = cache.get_file_hash(path)
        && memo.stamp == stamp
    {
        return Some(HashedFile {
            size: memo.stamp.size,
            sha256: memo.sha256,
            has_time_macro: memo.has_time_macro,
        });
    }

    let mut file = open_regular_for_hash(path).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(fd_meta.len()).unwrap_or(0));
    std::io::Read::read_to_end(&mut file, &mut bytes).ok()?;
    let sha256: [u8; 32] = Sha256::digest(&bytes).into();
    let has_time_macro = contains_time_macro(&bytes);
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);

    if is_settled_mtime(&fd_meta)
        && let Some(fd_stamp) = FileStatStamp::from_metadata(&fd_meta)
        && fd_stamp.size == size
    {
        cache.insert_file_hash(
            path.to_path_buf(),
            FileHashMemo {
                stamp: fd_stamp,
                sha256,
                has_time_macro,
            },
        );
    }

    Some(HashedFile {
        size,
        sha256,
        has_time_macro,
    })
}

/// Resolve `path` against `cwd` and strip `.` components without collapsing
/// `..` (so symlink resolution semantics are preserved).
fn clean_join(cwd: &Path, path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut cleaned = PathBuf::new();
    for component in joined.components() {
        if component != Component::CurDir {
            cleaned.push(component.as_os_str());
        }
    }
    cleaned
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum StoredDepfileMode {
    UserHeadersOnly,
    AllHeaders,
}

impl From<DepfileMode> for StoredDepfileMode {
    fn from(mode: DepfileMode) -> Self {
        match mode {
            DepfileMode::UserHeadersOnly => Self::UserHeadersOnly,
            DepfileMode::AllHeaders => Self::AllHeaders,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum StoredDepfileTarget {
    Plain(String),
    Quoted(String),
}

impl StoredDepfileTarget {
    fn from_target(target: &DepfileTarget) -> Option<Self> {
        match target {
            DepfileTarget::Plain(value) => value.to_str().map(|s| Self::Plain(s.to_owned())),
            DepfileTarget::Quoted(value) => value.to_str().map(|s| Self::Quoted(s.to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredDepfile {
    mode: StoredDepfileMode,
    targets: Vec<StoredDepfileTarget>,
    phony_headers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    out_dir: Option<String>,
    contents_b64: String,
}

impl StoredDepfile {
    fn matches(&self, request: &DepfileRequest, out_dir: Option<&str>) -> bool {
        if self.mode != StoredDepfileMode::from(request.mode)
            || self.phony_headers != request.phony_headers
            || self.out_dir.as_deref() != out_dir
        {
            return false;
        }
        let Some(targets) = request
            .targets
            .iter()
            .map(StoredDepfileTarget::from_target)
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        self.targets == targets
    }

    fn same_spec(&self, other: &Self) -> bool {
        self.mode == other.mode
            && self.targets == other.targets
            && self.phony_headers == other.phony_headers
            && self.out_dir == other.out_dir
    }

    fn decode_contents(&self) -> Option<Vec<u8>> {
        base64::engine::general_purpose::STANDARD
            .decode(&self.contents_b64)
            .ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ManifestInclude {
    /// Absolute path, or `<STOW_OUT_DIR>/...` when the header lives under
    /// `OUT_DIR`.
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DirectManifestEntry {
    cache_key: String,
    includes: Vec<ManifestInclude>,
    /// Candidate header paths searched before the resolved include (or probed
    /// by `__has_include` / `#include_next`) that did not exist when this entry
    /// was recorded; normalized with `<STOW_OUT_DIR>` like `includes`. Creating
    /// any of these paths invalidates the direct hit.
    absent_includes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requires_exact_out_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    depfile: Option<StoredDepfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DirectManifest {
    version: u32,
    entries: Vec<DirectManifestEntry>,
}

/// Directory storing direct-mode header manifests under `local/cc/manifests/`.
#[must_use]
pub fn cc_manifests_dir(config: &StowConfig) -> PathBuf {
    config.cc_cache_dir().join("manifests")
}

fn direct_manifest_path(config: &StowConfig, direct_key: &str) -> PathBuf {
    cc_manifests_dir(config).join(format!("{direct_key}.json"))
}

fn expand_manifest_include_path(stored: &str, out_dir: Option<&str>) -> Option<PathBuf> {
    if stored == STOW_OUT_DIR_PLACEHOLDER {
        return out_dir.map(PathBuf::from);
    }
    if let Some(rest) = stored.strip_prefix(STOW_OUT_DIR_PLACEHOLDER)
        && (rest.starts_with('/') || rest.starts_with('\\'))
    {
        let out_dir = out_dir?.trim_end_matches(['/', '\\']);
        let mut expanded = String::with_capacity(out_dir.len() + rest.len());
        expanded.push_str(out_dir);
        expanded.push_str(rest);
        return Some(PathBuf::from(expanded));
    }
    Some(PathBuf::from(stored))
}

#[allow(clippy::too_many_arguments)]
fn compute_direct_key(
    compiler_fingerprint: &[u8],
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    parsed: &ParsedCcInvocation,
    cwd: &Path,
    out_dir_prefixes: &[String],
    source_sha256: &[u8; 32],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"stow-cc-direct-v1");
    hash_bytes(&mut hasher, compiler_fingerprint);

    hasher.update(b"compiler-env");
    let mut explicit: Vec<(&OsStr, &OsStr)> = compiler_env
        .iter()
        .map(|(k, v)| (k.as_os_str(), v.as_os_str()))
        .collect();
    explicit.sort();
    for (k, v) in explicit {
        hash_os(&mut hasher, k);
        hash_os(&mut hasher, v);
    }

    hasher.update(b"ambient-env");
    let mut ambient: Vec<(&OsStr, &OsStr)> = ambient_env
        .iter()
        .map(|(k, v)| (k.as_os_str(), v.as_os_str()))
        .collect();
    ambient.sort();
    for (k, v) in ambient {
        hash_os(&mut hasher, k);
        hash_os(&mut hasher, v);
    }

    hasher.update(b"compile-args");
    for arg in &parsed.compile_hash_args {
        let encoded = arg.to_string_lossy();
        let normalized = normalize_out_dir_arg(&encoded, out_dir_prefixes);
        hash_str(&mut hasher, &normalized);
    }

    hasher.update(b"preprocess-args");
    for arg in &parsed.direct_preprocess_args {
        hash_str(&mut hasher, &arg.flag);
        if arg.normalize_out_dir {
            let encoded = arg.value.to_string_lossy();
            let normalized = normalize_out_dir_path(&encoded, out_dir_prefixes);
            hash_str(&mut hasher, &normalized);
        } else {
            hash_os(&mut hasher, &arg.value);
        }
    }

    hasher.update(b"cwd");
    let cwd_encoded = cwd.to_string_lossy();
    let cwd_normalized = normalize_out_dir_path(&cwd_encoded, out_dir_prefixes);
    hash_str(&mut hasher, &cwd_normalized);

    hasher.update(b"source-path");
    let src_encoded = parsed.source_path.to_string_lossy();
    let src_normalized = normalize_out_dir_path(&src_encoded, out_dir_prefixes);
    hash_str(&mut hasher, &src_normalized);

    hasher.update(b"source-sha256");
    hasher.update(source_sha256);

    hex::encode(hasher.finalize())
}

/// A matched direct-mode manifest entry whose headers all verified on disk.
#[derive(Debug, Clone)]
pub struct DirectMatch {
    pub cache_key: String,
    pub depfile: Option<(PathBuf, Vec<u8>)>,
}

/// Inputs needed to persist a direct-mode manifest once the compiled object is
/// cached in `local/cc/<cache_key>.o`.
#[derive(Debug, Clone)]
pub struct PendingDirectManifest {
    pub cache_key: String,
    pub compiler_fingerprint: Vec<u8>,
    pub compiler_env: Vec<(OsString, OsString)>,
    pub ambient_env: Vec<(OsString, OsString)>,
    pub parsed: ParsedCcInvocation,
    pub cwd: PathBuf,
    pub out_dir: Option<OsString>,
    pub out_dir_prefixes: Vec<String>,
    pub included_paths: Vec<PathBuf>,
    pub embeds_out_dir: bool,
    pub depfile_bytes: Option<Vec<u8>>,
}

/// Per-connection C/C++ state held by the daemon between `CcPlan`,
/// `CcPreprocessed`, and `CcCompiled`.
#[derive(Debug)]
pub struct CcFlight {
    pub fingerprint_key: Option<CompilerFingerprintKey>,
    pub compiler_fingerprint: Option<Vec<u8>>,
    pub parsed: ParsedCcInvocation,
    pub compiler_env: Vec<(OsString, OsString)>,
    pub ambient_env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
    pub out_dir: Option<OsString>,
    pub out_dir_prefixes: Vec<String>,
    pub pending_manifest: Option<PendingDirectManifest>,
}

/// Daemon-side outcome of planning a `CcPlanRequest` in a blocking worker.
#[derive(Debug)]
pub enum DaemonCcPlan {
    /// Invocation is not cacheable; run the real compiler directly.
    Passthrough,
    /// Direct-mode manifest matched every header; caller must still verify the
    /// `.o` exists (locally or via bucket pull) before serving.
    DirectCandidate {
        matched: DirectMatch,
        flight: Box<CcFlight>,
    },
    /// Direct mode missed or was ineligible; wrapper must run `cc -E` (and
    /// `cc --version` only if `flight.compiler_fingerprint` is `None`).
    NeedPreprocess { flight: Box<CcFlight> },
}

/// Run the synchronous filesystem portion of `CcPlan` inside a blocking task:
/// expand response files, parse compiler args, resolve the compiler binary's
/// fingerprint key, and attempt a direct-mode manifest lookup when the
/// compiler fingerprint is already cached.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn plan_cc_in_daemon_blocking(
    config: &StowConfig,
    cc_cache: &CcDaemonCache,
    compiler: &OsStr,
    compiler_env: Vec<(OsString, OsString)>,
    ambient_env: Vec<(OsString, OsString)>,
    path_env: Option<&OsStr>,
    args: &[OsString],
    cwd: PathBuf,
    out_dir: Option<OsString>,
) -> DaemonCcPlan {
    let Ok(expanded) = expand_response_args_in(args, &cwd) else {
        return DaemonCcPlan::Passthrough;
    };
    let Ok(Some(parsed)) = ParsedCcInvocation::parse(&expanded) else {
        return DaemonCcPlan::Passthrough;
    };
    let Some(fingerprint_key) =
        resolve_compiler_fingerprint_key(compiler, &compiler_env, &ambient_env, path_env, &cwd)
    else {
        return DaemonCcPlan::Passthrough;
    };
    let cached_fp = cc_cache.get_fingerprint(&fingerprint_key);
    let out_dir_prefixes = out_dir_prefixes_from(out_dir.as_deref());

    let direct_match = if let Some(ref fp) = cached_fp
        && parsed.direct_eligible
    {
        try_direct_lookup_blocking(
            config,
            cc_cache,
            fp,
            &compiler_env,
            &ambient_env,
            &parsed,
            &cwd,
            out_dir.as_deref(),
            &out_dir_prefixes,
        )
    } else {
        None
    };

    let flight = Box::new(CcFlight {
        fingerprint_key: Some(fingerprint_key),
        compiler_fingerprint: cached_fp,
        parsed,
        compiler_env,
        ambient_env,
        cwd,
        out_dir,
        out_dir_prefixes,
        pending_manifest: None,
    });

    if let Some(matched) = direct_match {
        DaemonCcPlan::DirectCandidate { matched, flight }
    } else {
        DaemonCcPlan::NeedPreprocess { flight }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_direct_lookup_blocking(
    config: &StowConfig,
    cc_cache: &CcDaemonCache,
    compiler_fingerprint: &[u8],
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    parsed: &ParsedCcInvocation,
    cwd: &Path,
    out_dir: Option<&OsStr>,
    out_dir_prefixes: &[String],
) -> Option<DirectMatch> {
    let source_abs = clean_join(cwd, &parsed.source_path);
    let source_hashed = hash_file_checked(&source_abs, cc_cache)?;
    if source_hashed.has_time_macro {
        return None;
    }

    let direct_key = compute_direct_key(
        compiler_fingerprint,
        compiler_env,
        ambient_env,
        parsed,
        cwd,
        out_dir_prefixes,
        &source_hashed.sha256,
    );
    let manifest_path = direct_manifest_path(config, &direct_key);
    let manifest_bytes = std::fs::read(&manifest_path).ok()?;
    let manifest: DirectManifest = serde_json::from_slice(&manifest_bytes).ok()?;
    if manifest.version != DIRECT_MANIFEST_SCHEMA_VERSION {
        return None;
    }

    let out_dir_str = match out_dir {
        Some(value) => Some(value.to_str()?),
        None => None,
    };

    for entry in manifest.entries {
        if !is_cache_key(&entry.cache_key) {
            continue;
        }
        if let Some(ref required_out_dir) = entry.requires_exact_out_dir
            && out_dir_str != Some(required_out_dir.as_str())
        {
            continue;
        }
        let depfile_payload = match (&parsed.depfile, &entry.depfile) {
            (None, _) => None,
            (Some(req), Some(stored)) if stored.matches(req, out_dir_str) => {
                let Some(contents) = stored.decode_contents() else {
                    continue;
                };
                Some((req.path.clone(), contents))
            }
            (Some(_), _) => continue,
        };

        let mut all_headers_match = true;
        for include in &entry.includes {
            let Some(resolved) = expand_manifest_include_path(&include.path, out_dir_str) else {
                all_headers_match = false;
                break;
            };
            let Some(hashed) = hash_file_checked(&resolved, cc_cache) else {
                all_headers_match = false;
                break;
            };
            if hashed.has_time_macro
                || hashed.size != include.size
                || hex::encode(hashed.sha256) != include.sha256
            {
                all_headers_match = false;
                break;
            }
        }
        if all_headers_match {
            for absent in &entry.absent_includes {
                let Some(resolved) = expand_manifest_include_path(absent, out_dir_str) else {
                    all_headers_match = false;
                    break;
                };
                match std::fs::symlink_metadata(&resolved) {
                    Err(error) if is_absent_path_error(&error) => {}
                    Ok(_) | Err(_) => {
                        all_headers_match = false;
                        break;
                    }
                }
            }
        }
        if all_headers_match {
            return Some(DirectMatch {
                cache_key: entry.cache_key,
                depfile: depfile_payload,
            });
        }
    }
    None
}

/// Record a direct-mode manifest entry under `local/cc/manifests/<direct_key>.json`
/// via atomic temp-file + rename. Skips recording cleanly if any source/header
/// uses `__DATE__`/`__TIME__`/`__TIMESTAMP__`, uses a computed/macro `#include`
/// or `__has_include`, uses `-I-` or an `.hmap` headermap, cannot be hashed,
/// or is non-UTF-8.
pub async fn record_direct_manifest(
    config: &StowConfig,
    cc_cache: &CcDaemonCache,
    pending: PendingDirectManifest,
) -> stow_types::error::Result<()> {
    let manifests_dir = cc_manifests_dir(config);
    let cc_cache = cc_cache.clone();
    smol::unblock(move || record_direct_manifest_blocking(&manifests_dir, &cc_cache, &pending))
        .await
}

fn is_absent_path_error(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::ENOTDIR)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn read_regular_file_bytes(path: &Path) -> Option<Vec<u8>> {
    let mut file = open_regular_for_hash(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    std::io::Read::read_to_end(&mut file, &mut bytes).ok()?;
    Some(bytes)
}

fn is_headermap_path(path: &Path) -> bool {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("hmap"))
    {
        return true;
    }
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

const fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

const fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

const fn is_hspace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | 0x0b | 0x0c)
}

const fn skip_hspace(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && is_hspace(bytes[i]) {
        i += 1;
    }
    i
}

/// Translation phase 2: splice backslash-newline (`\\\n` and `\\\r\n`) line
/// continuations before comment removal and directive scanning.
fn splice_line_continuations(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn preceding_ident(bytes: &[u8], pos: usize) -> &[u8] {
    let mut start = pos;
    while start > 0 && is_ident_continue(bytes[start - 1]) {
        start -= 1;
    }
    &bytes[start..pos]
}

fn is_char_literal_start(bytes: &[u8], quote_pos: usize) -> bool {
    matches!(
        preceding_ident(bytes, quote_pos),
        b"" | b"L" | b"u" | b"U" | b"u8"
    )
}

const fn skip_quoted_literal(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
            i += 2;
        } else if bytes[i] == quote {
            return i + 1;
        } else if bytes[i] == b'\n' {
            return i;
        } else {
            i += 1;
        }
    }
    i
}

/// If `bytes[r_pos..]` begins a C++ raw string literal (`R"delim(...)delim"`),
/// return the byte index immediately past the closing quote.
fn try_skip_raw_string_literal(bytes: &[u8], r_pos: usize) -> Option<usize> {
    if bytes.get(r_pos) != Some(&b'R') || bytes.get(r_pos + 1) != Some(&b'"') {
        return None;
    }
    if !matches!(
        preceding_ident(bytes, r_pos),
        b"" | b"L" | b"u" | b"U" | b"u8"
    ) {
        return None;
    }
    let delim_start = r_pos + 2;
    let max_end = (delim_start + 16).min(bytes.len());
    let mut open_paren = None;
    for (idx, &byte) in bytes[delim_start..max_end].iter().enumerate() {
        if byte == b'(' {
            open_paren = Some(delim_start + idx);
            break;
        }
        if is_hspace(byte) || matches!(byte, b')' | b'\\' | b'\n') {
            return None;
        }
    }
    let open_paren = open_paren?;
    let delim = &bytes[delim_start..open_paren];
    let mut j = open_paren + 1;
    while j < bytes.len() {
        if bytes[j] == b')'
            && bytes[j + 1..].starts_with(delim)
            && bytes.get(j + 1 + delim.len()) == Some(&b'"')
        {
            return Some(j + 2 + delim.len());
        }
        j += 1;
    }
    None
}

/// Strip `//` and `/* ... */` comments (preserving newlines outside block
/// comments, string/char literals, and collapsing C++ raw string bodies to
/// `""` so embedded `#include` lines inside raw strings are never scanned as
/// directives).
fn strip_comments_and_continuations(bytes: &[u8]) -> Vec<u8> {
    let spliced = splice_line_continuations(bytes);
    let mut out = Vec::with_capacity(spliced.len());
    let mut i = 0;
    while i < spliced.len() {
        match spliced[i] {
            b'/' if spliced.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < spliced.len() && spliced[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if spliced.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < spliced.len() && !(spliced[i] == b'*' && spliced[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(spliced.len());
                out.push(b' ');
            }
            b'R' if spliced.get(i + 1) == Some(&b'"') => {
                if let Some(end) = try_skip_raw_string_literal(&spliced, i) {
                    out.extend_from_slice(b"\"\"");
                    i = end;
                } else {
                    out.push(b'R');
                    i += 1;
                }
            }
            b'"' => {
                let end = skip_quoted_literal(&spliced, i, b'"');
                out.extend_from_slice(&spliced[i..end]);
                i = end;
            }
            b'\'' if is_char_literal_start(&spliced, i) => {
                let end = skip_quoted_literal(&spliced, i, b'\'');
                out.extend_from_slice(&spliced[i..end]);
                i = end;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncludeStyle {
    /// `"header.h"` — searches includer dir, `-iquote`, then angled chain.
    Quoted,
    /// `<header.h>` — searches angled chain only.
    Angled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncludeDirectiveKind {
    /// `#include`, `#import`, or `__has_include`.
    Normal,
    /// `#include_next` or `__has_include_next`.
    Next,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScannedInclude {
    kind: IncludeDirectiveKind,
    style: IncludeStyle,
    probe_only: bool,
    path: String,
}

#[derive(Debug, PartialEq, Eq)]
enum ScanFileIncludes {
    Static(Vec<ScannedInclude>),
    /// Found a computed/macro include (`#include MACRO` or `__has_include(MACRO)`)
    /// or malformed include operand; direct-mode recording must bail out safely.
    Computed,
}

fn parse_header_name(slice: &[u8]) -> Option<(IncludeStyle, String, usize)> {
    let (style, closing) = match *slice.first()? {
        b'"' => (IncludeStyle::Quoted, b'"'),
        b'<' => (IncludeStyle::Angled, b'>'),
        _ => return None,
    };
    let end_rel = slice[1..].iter().position(|&byte| byte == closing)?;
    if end_rel == 0 {
        return None;
    }
    let path = std::str::from_utf8(&slice[1..=end_rel]).ok()?.to_owned();
    Some((style, path, end_rel + 2))
}

fn scan_has_include_expr(slice: &[u8], out: &mut Vec<ScannedInclude>) -> bool {
    let mut i = 0;
    while i < slice.len() {
        if slice[i] == b'"' {
            i = skip_quoted_literal(slice, i, b'"');
            continue;
        }
        if slice[i] == b'\'' && is_char_literal_start(slice, i) {
            i = skip_quoted_literal(slice, i, b'\'');
            continue;
        }
        if is_ident_start(slice[i]) {
            let start = i;
            i += 1;
            while i < slice.len() && is_ident_continue(slice[i]) {
                i += 1;
            }
            let kind = match &slice[start..i] {
                b"__has_include" => Some(IncludeDirectiveKind::Normal),
                b"__has_include_next" => Some(IncludeDirectiveKind::Next),
                _ => None,
            };
            if let Some(kind) = kind {
                let mut j = skip_hspace(slice, i);
                if slice.get(j) == Some(&b'(') {
                    j = skip_hspace(slice, j + 1);
                    let Some((style, path, consumed)) = parse_header_name(&slice[j..]) else {
                        return false;
                    };
                    j = skip_hspace(slice, j + consumed);
                    if slice.get(j) != Some(&b')') {
                        return false;
                    }
                    out.push(ScannedInclude {
                        kind,
                        style,
                        probe_only: true,
                        path,
                    });
                    i = j + 1;
                }
            }
            continue;
        }
        i += 1;
    }
    true
}

fn scan_directive_line(line: &[u8], out: &mut Vec<ScannedInclude>) -> bool {
    let mut i = skip_hspace(line, 0);
    if line.get(i) == Some(&b'#') {
        i += 1;
    } else if line[i..].starts_with(b"%:") {
        i += 2;
    } else {
        return true;
    }
    i = skip_hspace(line, i);
    let name_start = i;
    while i < line.len() && is_ident_continue(line[i]) {
        i += 1;
    }
    if i == name_start {
        return true;
    }
    match &line[name_start..i] {
        b"include" | b"import" | b"include_next" => {
            let kind = if &line[name_start..i] == b"include_next" {
                IncludeDirectiveKind::Next
            } else {
                IncludeDirectiveKind::Normal
            };
            let pos = skip_hspace(line, i);
            let Some((style, path, _)) = parse_header_name(&line[pos..]) else {
                return false;
            };
            out.push(ScannedInclude {
                kind,
                style,
                probe_only: false,
                path,
            });
            true
        }
        b"if" | b"elif" => scan_has_include_expr(&line[i..], out),
        b"define" => {
            let mut pos = skip_hspace(line, i);
            while pos < line.len() && is_ident_continue(line[pos]) {
                pos += 1;
            }
            // Skip a function-like macro parameter list so fallback definitions
            // like `#define __has_include(x) 0` (used by macOS SDK headers) are
            // not misread as computed `__has_include(x)` invocations.
            if line.get(pos) == Some(&b'(') {
                pos += 1;
                while pos < line.len() && line[pos] != b')' {
                    pos += 1;
                }
                if pos < line.len() {
                    pos += 1;
                }
            }
            scan_has_include_expr(&line[pos..], out)
        }
        _ => true,
    }
}

/// Scan raw C/C++ source or header bytes for `#include`, `#include_next`,
/// `__has_include`, and `__has_include_next` references, stripping comments
/// and splicing line continuations first.
fn scan_file_includes(bytes: &[u8]) -> ScanFileIncludes {
    let stripped = strip_comments_and_continuations(bytes);
    let mut includes = Vec::new();
    for line in stripped.split(|&byte| byte == b'\n') {
        if !scan_directive_line(line, &mut includes) {
            return ScanFileIncludes::Computed;
        }
    }
    ScanFileIncludes::Static(includes)
}

#[derive(Debug, Clone)]
enum SearchEntry {
    Dir(PathBuf),
    Framework(PathBuf),
}

fn is_tunneled_search_flag(flag: &str) -> bool {
    matches!(
        flag,
        "-I-"
            | "-isystem"
            | "-iquote"
            | "-idirafter"
            | "-iprefix"
            | "-iwithprefix"
            | "-iwithprefixbefore"
            | "-include"
            | "-imacros"
            | "-F"
            | "-iframework"
            | "-headermap"
    ) || flag.starts_with("-I")
        || flag.starts_with("-F")
        || flag.starts_with("-isystem")
        || flag.starts_with("-iquote")
        || flag.starts_with("-idirafter")
        || flag.starts_with("-include")
}

fn has_tunneled_search_flags(compile_hash_args: &[OsString]) -> bool {
    let mut iter = compile_hash_args.iter();
    while let Some(arg) = iter.next() {
        let Some(text) = arg.to_str() else {
            continue;
        };
        if text == "-Xpreprocessor" {
            if let Some(next) = iter.next().and_then(|value| value.to_str())
                && is_tunneled_search_flag(next)
            {
                return true;
            }
        } else if let Some(rest) = text.strip_prefix("-Wp,")
            && rest.split(',').any(is_tunneled_search_flag)
        {
            return true;
        }
    }
    false
}

fn split_framework_include(header: &str) -> Option<(&str, &str)> {
    let (framework, rest) = header.split_once('/')?;
    if framework.is_empty()
        || rest.is_empty()
        || framework == "."
        || framework == ".."
        || framework.contains('\\')
    {
        return None;
    }
    Some((framework, rest))
}

fn framework_header_path(dir: &Path, framework: &str, subdir: &str, rest: &str) -> PathBuf {
    let mut path = dir.to_path_buf();
    path.push(format!("{framework}.framework"));
    path.push(subdir);
    clean_join(&path, Path::new(rest))
}

struct IncludedFileIndex {
    paths: HashSet<PathBuf>,
    #[cfg(unix)]
    inodes: HashSet<(u64, u64)>,
}

impl IncludedFileIndex {
    fn new() -> Self {
        Self {
            paths: HashSet::new(),
            #[cfg(unix)]
            inodes: HashSet::new(),
        }
    }

    fn insert(&mut self, abs: &Path) {
        self.paths.insert(abs.to_path_buf());
        if let Ok(canonical) = std::fs::canonicalize(abs) {
            self.paths.insert(canonical);
        }
        #[cfg(unix)]
        if let Ok(meta) = std::fs::metadata(abs) {
            use std::os::unix::fs::MetadataExt as _;
            self.inodes.insert((meta.dev(), meta.ino()));
        }
    }

    fn matches_existing(&self, candidate: &Path, meta: &std::fs::Metadata) -> bool {
        if self.paths.contains(candidate) {
            return true;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if self.inodes.contains(&(meta.dev(), meta.ino())) {
                return true;
            }
        }
        #[cfg(not(unix))]
        let _ = meta;
        std::fs::canonicalize(candidate).is_ok_and(|canonical| self.paths.contains(&canonical))
    }
}

enum CandidateStep {
    MatchedIncluded,
    Continue,
    FailSafe,
}

fn check_search_candidate(
    candidate: &Path,
    probe_only: bool,
    included: &IncludedFileIndex,
    out_dir_prefixes: &[String],
    absent_out: &mut BTreeSet<String>,
) -> CandidateStep {
    if included.paths.contains(candidate) {
        return CandidateStep::MatchedIncluded;
    }
    match std::fs::symlink_metadata(candidate) {
        Err(error) if is_absent_path_error(&error) => {
            let Some(cand_str) = candidate.to_str() else {
                return CandidateStep::FailSafe;
            };
            let normalized = normalize_out_dir_path(cand_str, out_dir_prefixes);
            absent_out.insert(normalized.into_owned());
            CandidateStep::Continue
        }
        Ok(_) => std::fs::metadata(candidate).map_or(
            // Broken symlink or unreadable target: `symlink_metadata` is Ok so
            // recording it as absent would fail every lookup, while ignoring it
            // could miss a newly appearing target. Fail safe to `-E`.
            CandidateStep::FailSafe,
            |meta| {
                if included.matches_existing(candidate, &meta) {
                    CandidateStep::MatchedIncluded
                } else if probe_only && meta.is_file() {
                    // `__has_include` resolved to an existing regular file that
                    // was never `#include`d into `entry.includes`; deleting it
                    // later would flip the probe without touching `includes`.
                    CandidateStep::FailSafe
                } else {
                    CandidateStep::Continue
                }
            },
        ),
        Err(_) => CandidateStep::FailSafe,
    }
}

/// Ordered header search chain extracted from compiler flags, environment
/// include paths, and working directory for direct-mode shadowing checks.
#[derive(Debug)]
struct HeaderSearchChain {
    iquote_dirs: Vec<PathBuf>,
    user_angled: Vec<SearchEntry>,
    withprefixbefore_dirs: Vec<PathBuf>,
    env_dirs: Vec<PathBuf>,
    system_angled: Vec<SearchEntry>,
    withprefix_dirs: Vec<PathBuf>,
    dirafter_dirs: Vec<PathBuf>,
    cmd_includes: Vec<String>,
}

impl HeaderSearchChain {
    fn from_invocation(
        parsed: &ParsedCcInvocation,
        compiler_env: &[(OsString, OsString)],
        ambient_env: &[(OsString, OsString)],
        cwd: &Path,
    ) -> Option<Self> {
        if has_tunneled_search_flags(&parsed.compile_hash_args) {
            return None;
        }
        let mut chain = Self {
            iquote_dirs: Vec::new(),
            user_angled: Vec::new(),
            withprefixbefore_dirs: Vec::new(),
            env_dirs: Vec::new(),
            system_angled: Vec::new(),
            withprefix_dirs: Vec::new(),
            dirafter_dirs: Vec::new(),
            cmd_includes: Vec::new(),
        };
        let mut iprefix = OsString::new();
        for arg in &parsed.direct_preprocess_args {
            chain.push_preprocess_arg(arg, cwd, &mut iprefix)?;
        }
        chain.push_env_include_dirs(compiler_env, ambient_env, cwd)?;
        Some(chain)
    }

    fn push_preprocess_arg(
        &mut self,
        arg: &DirectPreprocessArg,
        cwd: &Path,
        iprefix: &mut OsString,
    ) -> Option<()> {
        let checked_dir = |raw: &OsStr| -> Option<PathBuf> {
            let dir = clean_join(cwd, Path::new(raw));
            (!is_headermap_path(&dir)).then_some(dir)
        };
        match arg.flag.as_str() {
            "-I" => {
                if arg.value == "-" {
                    return None;
                }
                self.user_angled
                    .push(SearchEntry::Dir(checked_dir(&arg.value)?));
            }
            "-iquote" => self.iquote_dirs.push(checked_dir(&arg.value)?),
            "-isystem" => self
                .system_angled
                .push(SearchEntry::Dir(checked_dir(&arg.value)?)),
            "-idirafter" => self.dirafter_dirs.push(checked_dir(&arg.value)?),
            "-iprefix" => iprefix.clone_from(&arg.value),
            "-iwithprefixbefore" => {
                let mut combined = iprefix.clone();
                combined.push(&arg.value);
                self.withprefixbefore_dirs.push(checked_dir(&combined)?);
            }
            "-iwithprefix" => {
                let mut combined = iprefix.clone();
                combined.push(&arg.value);
                self.withprefix_dirs.push(checked_dir(&combined)?);
            }
            "-F" => self
                .user_angled
                .push(SearchEntry::Framework(checked_dir(&arg.value)?)),
            "-iframework" => self
                .system_angled
                .push(SearchEntry::Framework(checked_dir(&arg.value)?)),
            "-include" => self.cmd_includes.push(arg.value.to_str()?.to_owned()),
            _ => {}
        }
        Some(())
    }

    fn push_env_include_dirs(
        &mut self,
        compiler_env: &[(OsString, OsString)],
        ambient_env: &[(OsString, OsString)],
        cwd: &Path,
    ) -> Option<()> {
        for &name in PREPROCESS_INCLUDE_ENV_VARS {
            let effective = compiler_env
                .iter()
                .rev()
                .find(|(k, _)| env_name_matches(k, name))
                .or_else(|| {
                    ambient_env
                        .iter()
                        .rev()
                        .find(|(k, _)| env_name_matches(k, name))
                })
                .map(|(_, v)| v.as_os_str());
            let Some(value) = effective else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            for entry in std::env::split_paths(value) {
                #[cfg(windows)]
                if entry.as_os_str().is_empty() {
                    continue;
                }
                let dir = clean_join(cwd, &entry);
                if is_headermap_path(&dir) {
                    return None;
                }
                self.env_dirs.push(dir);
            }
        }
        Some(())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_absent_for_include(
        &self,
        header: &str,
        kind: IncludeDirectiveKind,
        style: IncludeStyle,
        probe_only: bool,
        includer_dirs: &[&Path],
        included: &IncludedFileIndex,
        out_dir_prefixes: &[String],
        absent_out: &mut BTreeSet<String>,
    ) -> bool {
        let header_path = Path::new(header);
        if header_path.is_absolute() {
            let cleaned = clean_join(Path::new(""), header_path);
            return !matches!(
                check_search_candidate(
                    &cleaned,
                    probe_only,
                    included,
                    out_dir_prefixes,
                    absent_out
                ),
                CandidateStep::FailSafe
            );
        }

        let mut visit = |candidate: &Path| -> Option<bool> {
            match check_search_candidate(
                candidate,
                probe_only,
                included,
                out_dir_prefixes,
                absent_out,
            ) {
                CandidateStep::MatchedIncluded => {
                    if kind == IncludeDirectiveKind::Normal {
                        Some(true)
                    } else {
                        None
                    }
                }
                CandidateStep::Continue => None,
                CandidateStep::FailSafe => Some(false),
            }
        };

        if style == IncludeStyle::Quoted {
            for &dir in includer_dirs {
                let candidate = clean_join(dir, header_path);
                if let Some(done) = visit(&candidate) {
                    return done;
                }
            }
            for dir in &self.iquote_dirs {
                let candidate = clean_join(dir, header_path);
                if let Some(done) = visit(&candidate) {
                    return done;
                }
            }
        }

        let fw_parts = split_framework_include(header);
        for entry in &self.user_angled {
            if let Some(done) = visit_search_entry(entry, header_path, fw_parts, &mut visit) {
                return done;
            }
        }
        for dir in self
            .withprefixbefore_dirs
            .iter()
            .chain(self.env_dirs.iter())
        {
            let candidate = clean_join(dir, header_path);
            if let Some(done) = visit(&candidate) {
                return done;
            }
        }
        for entry in &self.system_angled {
            if let Some(done) = visit_search_entry(entry, header_path, fw_parts, &mut visit) {
                return done;
            }
        }
        for dir in self.withprefix_dirs.iter().chain(self.dirafter_dirs.iter()) {
            let candidate = clean_join(dir, header_path);
            if let Some(done) = visit(&candidate) {
                return done;
            }
        }
        true
    }
}

fn visit_search_entry(
    entry: &SearchEntry,
    header_path: &Path,
    fw_parts: Option<(&str, &str)>,
    visit: &mut impl FnMut(&Path) -> Option<bool>,
) -> Option<bool> {
    match entry {
        SearchEntry::Dir(dir) => visit(&clean_join(dir, header_path)),
        SearchEntry::Framework(dir) => {
            let (fw, rest) = fw_parts?;
            let headers = framework_header_path(dir, fw, "Headers", rest);
            if let Some(done) = visit(&headers) {
                return Some(done);
            }
            let private = framework_header_path(dir, fw, "PrivateHeaders", rest);
            visit(&private)
        }
    }
}

fn collect_absent_includes(
    chain: &HeaderSearchChain,
    pending: &PendingDirectManifest,
    source_abs: &Path,
    included_abs_paths: &[PathBuf],
    included_index: &IncludedFileIndex,
) -> Option<Vec<String>> {
    let mut absent_set = BTreeSet::new();
    let mut cmd_includer_dirs: Vec<&Path> = vec![pending.cwd.as_path()];
    if let Some(source_parent) = source_abs.parent()
        && source_parent != pending.cwd.as_path()
    {
        cmd_includer_dirs.push(source_parent);
    }
    for cmd_inc in &chain.cmd_includes {
        if !chain.collect_absent_for_include(
            cmd_inc,
            IncludeDirectiveKind::Normal,
            IncludeStyle::Quoted,
            false,
            &cmd_includer_dirs,
            included_index,
            &pending.out_dir_prefixes,
            &mut absent_set,
        ) {
            return None;
        }
    }

    for file_abs in
        std::iter::once(source_abs).chain(included_abs_paths.iter().map(PathBuf::as_path))
    {
        let bytes = read_regular_file_bytes(file_abs)?;
        let ScanFileIncludes::Static(directives) = scan_file_includes(&bytes) else {
            return None;
        };
        let includer_dirs: Vec<&Path> = file_abs.parent().into_iter().collect();
        for directive in directives {
            if !chain.collect_absent_for_include(
                &directive.path,
                directive.kind,
                directive.style,
                directive.probe_only,
                &includer_dirs,
                included_index,
                &pending.out_dir_prefixes,
                &mut absent_set,
            ) {
                return None;
            }
        }
    }
    Some(absent_set.into_iter().collect())
}

fn build_direct_manifest_entry(
    cc_cache: &CcDaemonCache,
    pending: &PendingDirectManifest,
    source_abs: &Path,
) -> Option<DirectManifestEntry> {
    let out_dir_str = match pending.out_dir.as_deref() {
        Some(value) => Some(value.to_str()?.to_owned()),
        None => None,
    };
    let stored_depfile = match (&pending.parsed.depfile, &pending.depfile_bytes) {
        (None, _) => None,
        (Some(req), Some(bytes)) if bytes.len() <= MAX_DIRECT_DEPFILE_BYTES => {
            let targets = req
                .targets
                .iter()
                .map(StoredDepfileTarget::from_target)
                .collect::<Option<Vec<_>>>()?;
            Some(StoredDepfile {
                mode: StoredDepfileMode::from(req.mode),
                targets,
                phony_headers: req.phony_headers,
                out_dir: out_dir_str.clone(),
                contents_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
            })
        }
        (Some(_), _) => return None,
    };

    let chain = HeaderSearchChain::from_invocation(
        &pending.parsed,
        &pending.compiler_env,
        &pending.ambient_env,
        &pending.cwd,
    )?;

    let mut seen_paths = BTreeSet::new();
    let mut includes = Vec::new();
    let mut included_abs_paths = Vec::new();
    let mut included_index = IncludedFileIndex::new();
    included_index.insert(source_abs);

    for raw_path in &pending.included_paths {
        let abs = clean_join(&pending.cwd, raw_path);
        if abs == source_abs || !seen_paths.insert(abs.clone()) {
            continue;
        }
        let hashed = hash_file_checked(&abs, cc_cache)?;
        if hashed.has_time_macro {
            return None;
        }
        let abs_str = abs.to_str()?;
        let normalized = normalize_out_dir_path(abs_str, &pending.out_dir_prefixes);
        includes.push(ManifestInclude {
            path: normalized.into_owned(),
            size: hashed.size,
            sha256: hex::encode(hashed.sha256),
        });
        included_index.insert(&abs);
        included_abs_paths.push(abs);
    }

    let absent_includes = collect_absent_includes(
        &chain,
        pending,
        source_abs,
        &included_abs_paths,
        &included_index,
    )?;

    Some(DirectManifestEntry {
        cache_key: pending.cache_key.clone(),
        includes,
        absent_includes,
        requires_exact_out_dir: if pending.embeds_out_dir {
            out_dir_str
        } else {
            None
        },
        depfile: stored_depfile,
    })
}

fn record_direct_manifest_blocking(
    manifests_dir: &Path,
    cc_cache: &CcDaemonCache,
    pending: &PendingDirectManifest,
) -> stow_types::error::Result<()> {
    if !pending.parsed.direct_eligible || !is_cache_key(&pending.cache_key) {
        return Ok(());
    }
    let source_abs = clean_join(&pending.cwd, &pending.parsed.source_path);
    let Some(source_hashed) = hash_file_checked(&source_abs, cc_cache) else {
        return Ok(());
    };
    if source_hashed.has_time_macro {
        return Ok(());
    }
    let Some(new_entry) = build_direct_manifest_entry(cc_cache, pending, &source_abs) else {
        return Ok(());
    };

    let direct_key = compute_direct_key(
        &pending.compiler_fingerprint,
        &pending.compiler_env,
        &pending.ambient_env,
        &pending.parsed,
        &pending.cwd,
        &pending.out_dir_prefixes,
        &source_hashed.sha256,
    );

    std::fs::create_dir_all(manifests_dir).wrap_err_with(|| {
        format!(
            "create C direct manifest directory {}",
            manifests_dir.display()
        )
    })?;
    let manifest_path = manifests_dir.join(format!("{direct_key}.json"));
    let mut entries = std::fs::read(&manifest_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<DirectManifest>(&bytes).ok())
        .filter(|manifest| manifest.version == DIRECT_MANIFEST_SCHEMA_VERSION)
        .map_or_default(|manifest| manifest.entries);

    entries.retain(|existing| {
        !(existing.includes == new_entry.includes
            && existing.absent_includes == new_entry.absent_includes
            && existing.requires_exact_out_dir == new_entry.requires_exact_out_dir
            && match (&existing.depfile, &new_entry.depfile) {
                (None, None) => true,
                (Some(a), Some(b)) => a.same_spec(b),
                _ => false,
            })
    });
    entries.insert(0, new_entry);
    entries.truncate(MAX_DIRECT_MANIFEST_ENTRIES);

    let manifest = DirectManifest {
        version: DIRECT_MANIFEST_SCHEMA_VERSION,
        entries,
    };
    let payload = serde_json::to_vec(&manifest).wrap_err("encode C direct manifest")?;
    let mut temp = tempfile::Builder::new()
        .prefix(".manifest-")
        .suffix(".json")
        .tempfile_in(manifests_dir)
        .wrap_err_with(|| {
            format!(
                "create temporary C direct manifest in {}",
                manifests_dir.display()
            )
        })?;
    std::io::Write::write_all(&mut temp, &payload).wrap_err("write temporary C direct manifest")?;
    temp.persist(&manifest_path).map_err(|error| {
        stow_types::error::Error::from(error.error).wrap_err(format!(
            "persist C direct manifest {}",
            manifest_path.display()
        ))
    })?;

    if cc_cache
        .bump_manifest_writes()
        .is_multiple_of(DIRECT_MANIFEST_PRUNE_INTERVAL)
    {
        prune_direct_manifests_blocking(manifests_dir);
    }
    Ok(())
}

/// Keep `local/cc/manifests/` bounded by evicting oldest-mtime manifests once
/// the directory exceeds [`MAX_DIRECT_MANIFEST_FILES`].
fn prune_direct_manifests_blocking(manifests_dir: &Path) {
    let Ok(read_dir) = std::fs::read_dir(manifests_dir) else {
        return;
    };
    let mut files: Vec<(i128, PathBuf)> = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        if path.extension() != Some(OsStr::new("json")) {
            continue;
        }
        if path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.starts_with('.'))
        {
            continue;
        }
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .map_or(0, system_time_nanos);
        files.push((mtime, path));
    }
    if files.len() <= MAX_DIRECT_MANIFEST_FILES {
        return;
    }
    files.sort_by_key(|(mtime, _)| *mtime);
    let target = (MAX_DIRECT_MANIFEST_FILES * 3) / 4;
    let remove_count = files.len().saturating_sub(target);
    for (_, path) in files.into_iter().take(remove_count) {
        let _ = std::fs::remove_file(path);
    }
}

/// Materialize a requested depfile on a direct-mode hit via atomic write.
pub async fn write_depfile(path: &Path, contents: &[u8]) -> stow_types::error::Result<()> {
    let path = path.to_path_buf();
    let contents = contents.to_vec();
    smol::unblock(move || write_depfile_blocking(&path, &contents)).await
}

fn write_depfile_blocking(path: &Path, contents: &[u8]) -> stow_types::error::Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            std::fs::create_dir_all(parent)
                .wrap_err_with(|| format!("create C depfile directory {}", parent.display()))?;
            parent
        }
        _ => Path::new("."),
    };
    let mut temp = tempfile::Builder::new()
        .prefix(".dep-")
        .suffix(".d")
        .tempfile_in(parent)
        .wrap_err_with(|| format!("create temporary C depfile in {}", parent.display()))?;
    std::io::Write::write_all(&mut temp, contents).wrap_err("write temporary C depfile")?;
    temp.persist(path).map_err(|error| {
        stow_types::error::Error::from(error.error)
            .wrap_err(format!("persist C depfile {}", path.display()))
    })?;
    Ok(())
}

/// Output of the wrapper's slow-path preprocessing (`cc -E`, plus `cc --version`
/// only when the daemon did not already hold a cached compiler fingerprint).
#[derive(Debug)]
pub struct PreprocessedForDaemon {
    pub cache_key: String,
    pub output_path: PathBuf,
    pub learned_fingerprint: Option<Vec<u8>>,
    pub direct: Option<CcDirectPreprocessData>,
}

/// Run preprocessing in the wrapper after [`Answer::CcPreprocess`].
///
/// When `cached_fingerprint` is `Some`, `cc --version` is skipped completely.
/// When `None`, `cc --version` and `cc -E` run concurrently so the first
/// compile on a fresh daemon pays only the slower of the two.
pub async fn preprocess_for_daemon(
    compiler: &ResolvedCompiler,
    ambient_env: &[(OsString, OsString)],
    compiler_args: &[OsString],
    working_dir: &Path,
    out_dir: Option<&OsStr>,
    cached_fingerprint: Option<Vec<u8>>,
) -> stow_types::error::Result<Option<PreprocessedForDaemon>> {
    let expanded_args = expand_response_args_in(compiler_args, working_dir)?;
    let Some(parsed) = ParsedCcInvocation::parse(&expanded_args)? else {
        return Ok(None);
    };
    if let Some(depfile) = parsed.depfile.as_ref()
        && let Some(parent) = depfile.path.parent()
        && !parent.as_os_str().is_empty()
    {
        // clang creates the depfile's parent directory while gcc errors on a
        // missing one; stow follows clang.
        async_fs::create_dir_all(parent)
            .await
            .wrap_err_with(|| format!("create C depfile directory {}", parent.display()))?;
    }
    let (fingerprint, learned_fingerprint, preprocessed) = if let Some(fp) = cached_fingerprint {
        let preprocessed = preprocess_source(compiler, &parsed).await?;
        (fp, None, preprocessed)
    } else {
        let (fp, preprocessed) = futures_util::future::try_join(
            compiler_fingerprint(compiler),
            preprocess_source(compiler, &parsed),
        )
        .await?;
        (fp.clone(), Some(fp), preprocessed)
    };

    let out_dir_prefixes = out_dir_prefixes_from(out_dir);
    let cache_key = cache_key(
        &fingerprint,
        &compiler.env,
        ambient_env,
        &parsed,
        working_dir,
        &preprocessed,
        &out_dir_prefixes,
    );

    let direct = if parsed.direct_eligible {
        let (included_paths, embeds_out_dir) =
            extract_direct_preprocess_info(&preprocessed, &out_dir_prefixes);
        let depfile_bytes = match parsed.depfile.as_ref() {
            Some(depfile) => match async_fs::read(&depfile.path).await {
                Ok(bytes) if bytes.len() <= MAX_DIRECT_DEPFILE_BYTES => Some(bytes),
                _ => None,
            },
            None => None,
        };
        Some(CcDirectPreprocessData::new(
            &included_paths,
            embeds_out_dir,
            depfile_bytes,
        ))
    } else {
        None
    };

    Ok(Some(PreprocessedForDaemon {
        cache_key,
        output_path: parsed.output_path,
        learned_fingerprint,
        direct,
    }))
}

/// What a compiler invocation asks of the object cache.
#[cfg(test)]
#[derive(Debug, Clone)]
pub enum CcPlan {
    /// Nothing cacheable: a probe, or a mode that yields no object.
    Passthrough,
    /// An object keyed by everything that shapes it.
    Keyed {
        cache_key: String,
        output_path: PathBuf,
    },
}

/// Parse the invocation and compute its cache key: the compiler runs
/// twice (`--version`, the preprocessor) and nothing touches the state
/// database or the cache directory — this is the part of a C compile the
/// wrapper process owns in every configuration.
#[cfg(test)]
pub async fn plan_compile(
    compiler: &ResolvedCompiler,
    compiler_args: &[OsString],
) -> stow_types::error::Result<CcPlan> {
    let expanded_args = expand_response_args(compiler_args)?;
    let Some(parsed) = ParsedCcInvocation::parse(&expanded_args)? else {
        return Ok(CcPlan::Passthrough);
    };
    let compiler_fingerprint = compiler_fingerprint(compiler).await?;
    if let Some(depfile) = parsed.depfile.as_ref()
        && let Some(parent) = depfile.path.parent()
        && !parent.as_os_str().is_empty()
    {
        // clang creates the depfile's parent directory while gcc errors on a
        // missing one; stow follows clang.
        async_fs::create_dir_all(parent)
            .await
            .wrap_err_with(|| format!("create C depfile directory {}", parent.display()))?;
    }
    let preprocessed = preprocess_source(compiler, &parsed).await?;
    let working_dir = std::env::current_dir().wrap_err("read the compiler working directory")?;
    let out_dir_prefixes = out_dir_prefixes_from(std::env::var_os("OUT_DIR").as_deref());
    let ambient_env = collect_compiler_ambient_env();
    let cache_key = cache_key(
        &compiler_fingerprint,
        &compiler.env,
        &ambient_env,
        &parsed,
        &working_dir,
        &preprocessed,
        &out_dir_prefixes,
    );
    Ok(CcPlan::Keyed {
        cache_key,
        output_path: parsed.output_path,
    })
}

/// The stored object at `cache_key`, if there is one. Makes sure the
/// object directory exists so a later store has somewhere to stage.
pub async fn locate_cached_object(
    config: &StowConfig,
    cache_key: &str,
) -> stow_types::error::Result<Option<PathBuf>> {
    let cache_path = cc_cache_path(config, cache_key);
    if let Some(parent) = cache_path.parent() {
        async_fs::create_dir_all(parent)
            .await
            .wrap_err_with(|| format!("create C cache directory {}", parent.display()))?;
    }
    Ok(cache_path.exists().then_some(cache_path))
}

/// Place a stored object at the compiler's output path.
pub async fn serve_cached_object(
    cache_path: &Path,
    output_path: &Path,
) -> stow_types::error::Result<()> {
    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        async_fs::create_dir_all(parent)
            .await
            .wrap_err_with(|| format!("create C output directory {}", parent.display()))?;
    }
    let source = cache_path.to_path_buf();
    let output = output_path.to_path_buf();
    smol::unblock(move || serve_cached_object_blocking(&source, &output))
        .await
        .map(|_| ())
}

#[cfg(test)]
fn expand_response_args(args: &[OsString]) -> stow_types::error::Result<Vec<OsString>> {
    expand_response_args_in(args, Path::new(""))
}

fn expand_response_args_in(
    args: &[OsString],
    cwd: &Path,
) -> stow_types::error::Result<Vec<OsString>> {
    let mut expanded = Vec::with_capacity(args.len());
    for arg in args {
        expand_response_arg(arg, cwd, 0, &mut expanded)?;
    }
    Ok(expanded)
}

fn expand_response_arg(
    arg: &OsString,
    cwd: &Path,
    depth: usize,
    output: &mut Vec<OsString>,
) -> stow_types::error::Result<()> {
    if depth > 8 {
        return Err(stow_types::stow_error!(
            "C compiler response file nesting exceeds maximum depth"
        ));
    }
    let Some(raw) = arg.to_str() else {
        output.push(arg.clone());
        return Ok(());
    };
    let Some(path) = raw.strip_prefix('@') else {
        output.push(arg.clone());
        return Ok(());
    };
    if path.is_empty() {
        return Err(stow_types::stow_error!(
            "invalid empty C compiler response file argument"
        ));
    }
    let resolved = if Path::new(path).is_absolute() || cwd.as_os_str().is_empty() {
        PathBuf::from(path)
    } else {
        cwd.join(path)
    };
    let contents = std::fs::read_to_string(&resolved)
        .wrap_err_with(|| format!("read C compiler response file {}", resolved.display()))?;
    let tokens = shell_words::split(&contents).map_err(|error| {
        stow_types::stow_error!(
            "parse C compiler response file {}: {error}",
            resolved.display()
        )
    })?;
    for token in tokens {
        let nested = OsString::from(token);
        expand_response_arg(&nested, cwd, depth + 1, output)?;
    }
    Ok(())
}

/// A compiled object cloned into the C object cache directory, not yet
/// visible at its cache key: the snapshot a store takes while the
/// compiler's output is still in place, so the publish and its
/// bookkeeping can run after the compiler's wrapper has exited.
///
/// A store clones the object into a uniquely named file beside the key
/// and renames that into place, so a concurrent lookup sees either no
/// object or a complete one (stow#837). The first writer wins; a later
/// store of the same key leaves it alone.
pub struct StagedCcObject {
    cache_key: String,
    staged: StagedObject,
}

/// Clone the compiled object `source`, already opened and checked by
/// [`open_reported_output`], beside the key `cache_path` names: the staged
/// bytes are that descriptor's.
///
/// # Errors
/// A cache path with no key file name, or a clone that fails.
pub async fn stage_opened_object(
    cache_path: &Path,
    source: std::fs::File,
    label: &Path,
) -> stow_types::error::Result<StagedCcObject> {
    let cache_key = cache_path
        .file_stem()
        .and_then(OsStr::to_str)
        .ok_or_else(|| {
            stow_types::stow_error!(
                "C object cache path {} has no cache-key file name",
                cache_path.display()
            )
        })?
        .to_owned();
    let cache_path = cache_path.to_path_buf();
    let label = label.to_path_buf();
    let staged =
        smol::unblock(move || stage_open_object_blocking(&cache_path, &source, &label)).await?;
    Ok(StagedCcObject { cache_key, staged })
}

/// Publish a staged object at its key, add it to the shared LRU and run
/// the post-store eviction pass.
///
/// # Errors
/// A rename that fails, or the state database.
pub async fn publish_staged_object(
    config: &StowConfig,
    staged: StagedCcObject,
) -> stow_types::error::Result<()> {
    let StagedCcObject { cache_key, staged } = staged;
    let cache_path = staged.cache_path.clone();
    smol::unblock(move || staged.publish()).await?;
    let size_bytes = async_fs::metadata(&cache_path)
        .await
        .wrap_err_with(|| format!("stat stored C/C++ object {}", cache_path.display()))?
        .len();
    let connection = config.tier_db_pool(CacheTier::Local).await?;
    upsert_cc_cache_entry(&connection, &cache_key, size_bytes, now_millis()).await?;
    crate::artifact_cache::evict_after_cc_store(config, &cache_key).await
}

/// The cache path `cache_key` is stored at under `config`.
pub fn cached_object_path(config: &StowConfig, cache_key: &str) -> PathBuf {
    cc_cache_path(config, cache_key)
}

/// The records a session's C compile leaves for the daemon to write once
/// the wrapper has its answer: they cost the wrapper — and the job slot
/// cargo holds for it — nothing.
pub enum CcRecord {
    /// A cache hit the wrapper is serving.
    Hit {
        cache_key: String,
        direct: bool,
        direct_manifest: Option<Box<PendingDirectManifest>>,
    },
    /// A compile that failed.
    Failed { cache_key: String },
    /// A compile that succeeded and was staged, or whose staging failed.
    Compiled {
        cache_key: String,
        staged: Option<StagedCcObject>,
        direct_manifest: Option<Box<PendingDirectManifest>>,
    },
}

/// Write a [`CcRecord`] against the daemon's own state database: the LRU
/// row, any direct-mode header manifest, and the hit, miss or error statistic.
pub async fn write_record(config: &StowConfig, cc_cache: &CcDaemonCache, record: CcRecord) {
    match record {
        CcRecord::Hit {
            cache_key,
            direct,
            direct_manifest,
        } => {
            let cache_path = cc_cache_path(config, &cache_key);
            crate::log_nonfatal_result(
                "failed to record C/C++ cache hit",
                record_cc_hit(config, &cache_key, &cache_path).await,
            );
            if let Some(pending) = direct_manifest {
                crate::log_nonfatal_result(
                    "failed to record C/C++ direct manifest",
                    record_direct_manifest(config, cc_cache, *pending).await,
                );
            }
            crate::log_nonfatal_result(
                "failed to record C/C++ cache hit stats",
                crate::stats::record_hit(config, &format!("cc:{cache_key}")).await,
            );
            tracing::info!(
                cache_key = %cache_key,
                direct,
                "served C/C++ compilation from local stow cache"
            );
        }
        CcRecord::Failed { cache_key } => {
            crate::log_nonfatal_result(
                "failed to record C/C++ cache error stats",
                crate::stats::record_error(config, &format!("cc:{cache_key}")).await,
            );
        }
        CcRecord::Compiled {
            cache_key,
            staged,
            direct_manifest,
        } => {
            let stored = match staged {
                Some(staged) => publish_staged_object(config, staged).await,
                None => Err(stow_types::stow_error!(
                    "the compiled object could not be staged"
                )),
            };
            if let Err(error) = stored {
                tracing::warn!(
                    error = %error,
                    cache_key = %cache_key,
                    "failed to store C/C++ compilation in local stow cache"
                );
                crate::log_nonfatal_result(
                    "failed to record C/C++ cache error stats",
                    crate::stats::record_error(config, &format!("cc:{cache_key}")).await,
                );
                return;
            }
            if let Some(pending) = direct_manifest {
                crate::log_nonfatal_result(
                    "failed to record C/C++ direct manifest",
                    record_direct_manifest(config, cc_cache, *pending).await,
                );
            }
            crate::bucket_cache::enqueue_cc_upload(config, &cache_key);
            crate::log_nonfatal_result(
                "failed to record C/C++ cache miss stats",
                crate::stats::record_miss(config, &format!("cc:{cache_key}")).await,
            );
            tracing::info!(cache_key = %cache_key, "stored C/C++ compilation in local stow cache");
        }
    }
}

/// How a file reached its destination: a copy-on-write clone sharing the
/// source's blocks, or a byte copy on a filesystem that cannot clone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement {
    Cloned,
    Copied,
}

/// Clone an open file to the not-yet-existing `destination` (APFS
/// `clonefile`, Linux `FICLONE`): the clone is taken from the descriptor,
/// and a filesystem that cannot clone gets a byte copy of the same
/// descriptor.
fn clone_or_copy_file(source: &std::fs::File, destination: &Path) -> std::io::Result<Placement> {
    if reflink_copy::reflink_file_to_path(source, destination).is_ok() {
        return Ok(Placement::Cloned);
    }
    let mut destination_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    std::io::copy(&mut &*source, &mut destination_file)?;
    tracing::debug!(
        destination = %destination.display(),
        "filesystem cannot clone; copied C/C++ object bytes"
    );
    Ok(Placement::Copied)
}

/// Open a compiler output a wrapper reported, on the wrapper's word and
/// outside its sandbox, and decide from the open descriptor — nothing is
/// checked by path and then used by path.
///
/// The final component is not followed (`O_NOFOLLOW`, or the reparse
/// point itself on Windows), the file must be a regular one, and the
/// descriptor's own real path must lie under one of `roots`, the build's
/// target and build directories: a wrapper cannot name a file the sandbox
/// keeps from it, or a link through those directories to one, and have
/// the session read it for the cache the sandbox can read.
///
/// # Errors
/// The reason the report is refused, naming the path.
pub fn open_reported_output(
    path: &Path,
    roots: &crate::daemon::session::invocation::OutputRoots,
) -> Result<std::fs::File, String> {
    let file = open_without_following(path).map_err(|error| {
        format!(
            "cannot open reported C/C++ output {}: {error}",
            path.display()
        )
    })?;
    let metadata = file.metadata().map_err(|error| {
        format!(
            "cannot stat reported C/C++ output {}: {error}",
            path.display()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "reported C/C++ output {} is not a regular file",
            path.display()
        ));
    }
    let real = file_real_path(&file).map_err(|error| {
        format!(
            "cannot resolve reported C/C++ output {}: {error}",
            path.display()
        )
    })?;
    roots.admit(&real).map_err(|roots| {
        format!(
            "reported C/C++ output {} (resolved {}) is outside the build's target and build directories ({roots})",
            path.display(),
            real.display()
        )
    })?;
    Ok(file)
}

#[cfg(unix)]
fn open_without_following(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // `O_NONBLOCK` keeps the open of a FIFO from hanging the session;
    // the regular-file check refuses it right after.
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(windows)]
fn open_without_following(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// The real path the open descriptor refers to, from the descriptor.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn file_real_path(file: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// The real path the open descriptor refers to, from the descriptor.
#[cfg(target_os = "macos")]
fn file_real_path(file: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let mut buffer = [0_u8; libc::PATH_MAX as usize];
    // SAFETY: `F_GETPATH` writes a NUL-terminated path of at most
    // `PATH_MAX` bytes into the buffer it is given.
    let code = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buffer.as_mut_ptr()) };
    if code == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let length = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(
        &buffer[..length],
    )))
}

/// The real path the open handle refers to, from the handle.
#[cfg(windows)]
fn file_real_path(file: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let handle = file.as_raw_handle();
    let mut buffer = vec![0_u16; 1024];
    loop {
        let capacity = u32::try_from(buffer.len()).expect("the path buffer fits u32");
        // SAFETY: `handle` is the live handle of `file`, and the buffer
        // holds `capacity` UTF-16 units.
        let length =
            unsafe { GetFinalPathNameByHandleW(handle.cast(), buffer.as_mut_ptr(), capacity, 0) };
        if length == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let length = length as usize;
        if length < buffer.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buffer[..length])));
        }
        buffer.resize(length + 1, 0);
    }
}

/// Whether `key` is a C/C++ cache key as [`cache_key`] makes it: the hex
/// of a SHA-256 digest. A key from a wrapper names a file in the cache
/// directory, so nothing else — a separator, `..` — reaches a path.
pub fn is_cache_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// A compiled object cloned into the cache directory under a temporary
/// name, not yet visible at its cache key.
struct StagedObject {
    staged: tempfile::NamedTempFile<Placement>,
    cache_path: PathBuf,
}

impl StagedObject {
    /// Rename the staged object onto its cache key unless another writer
    /// got there first; either way the key then holds a complete object.
    fn publish(self) -> stow_types::error::Result<()> {
        match self.staged.persist_noclobber(&self.cache_path) {
            Ok(_) => Ok(()),
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(
                stow_types::error::Error::from(error.error).wrap_err(format!(
                    "move compiled object into cache at {}",
                    self.cache_path.display()
                )),
            ),
        }
    }
}

/// Clone the open `source` — `label` names it in errors — to a temporary
/// file beside `cache_path`. The bytes come from the descriptor, never
/// from a path looked up again, so what was checked is what is staged.
fn stage_open_object_blocking(
    cache_path: &Path,
    source: &std::fs::File,
    label: &Path,
) -> stow_types::error::Result<StagedObject> {
    let cache_dir = cache_path.parent().ok_or_else(|| {
        stow_types::stow_error!("C object cache path {} has no parent", cache_path.display())
    })?;
    std::fs::create_dir_all(cache_dir)
        .wrap_err_with(|| format!("create C object cache directory {}", cache_dir.display()))?;
    let staged = tempfile::Builder::new()
        .prefix(".stage-")
        .suffix(".o")
        .make_in(cache_dir, |staged| clone_or_copy_file(source, staged))
        .wrap_err_with(|| {
            format!(
                "stage compiled object {} in C object cache {}",
                label.display(),
                cache_dir.display()
            )
        })?;
    Ok(StagedObject {
        staged,
        cache_path: cache_path.to_path_buf(),
    })
}

/// Serve a cached object at `output_path` through
/// [`crate::inject::serve_output`]: an output that already holds the
/// cache entry's bytes is left in place, and any other gets a clone of
/// the entry staged beside it, so concurrent serves of one output all
/// succeed and none replaces an object another already placed
/// (stow#1444). `None` when the output already held the bytes.
fn serve_cached_object_blocking(
    cache_path: &Path,
    output_path: &Path,
) -> stow_types::error::Result<Option<Placement>> {
    let cached_len = std::fs::metadata(cache_path)
        .wrap_err_with(|| format!("stat cached object {}", cache_path.display()))?
        .len();
    let served = crate::inject::serve_output(
        output_path,
        |found| output_holds_cached_object(found, cache_path, output_path, cached_len),
        || {
            let staged =
                crate::inject::stage_clone(cache_path, output_path).wrap_err_with(|| {
                    format!(
                        "clone or copy cached object {} into {}",
                        cache_path.display(),
                        output_path.display()
                    )
                })?;
            let (copied, path) = staged.into_parts();
            let placement = if copied.is_some() {
                Placement::Copied
            } else {
                Placement::Cloned
            };
            Ok(tempfile::NamedTempFile::from_parts(placement, path))
        },
    )
    .wrap_err_with(|| {
        format!(
            "serve cached object {} at {}",
            cache_path.display(),
            output_path.display()
        )
    })?;
    let crate::inject::Served::Placed(placement) = served else {
        return Ok(None);
    };
    if placement == Placement::Copied {
        tracing::debug!(
            source = %cache_path.display(),
            destination = %output_path.display(),
            "filesystem cannot clone; copied C/C++ object bytes"
        );
    }
    Ok(Some(placement))
}

/// Whether `found`, the file open at `output_path`, already holds the
/// bytes of the cached object at `cache_path`, `cached_len` long.
fn output_holds_cached_object(
    mut found: &std::fs::File,
    cache_path: &Path,
    output_path: &Path,
    cached_len: u64,
) -> stow_types::error::Result<bool> {
    let found_len = found
        .metadata()
        .wrap_err_with(|| format!("stat served object {}", output_path.display()))?
        .len();
    if found_len != cached_len {
        return Ok(false);
    }
    let mut found_bytes = Vec::new();
    std::io::Read::read_to_end(&mut found, &mut found_bytes)
        .wrap_err_with(|| format!("read served object {}", output_path.display()))?;
    let cached_bytes = std::fs::read(cache_path)
        .wrap_err_with(|| format!("read cached object {}", cache_path.display()))?;
    Ok(found_bytes == cached_bytes)
}

fn cc_cache_path(config: &StowConfig, cache_key: &str) -> PathBuf {
    cc_object_path(&config.cc_cache_dir(), cache_key)
}

/// The object file `cache_key` is stored at inside the C/C++ object
/// cache directory — `cc_dir` is `StowConfig::cc_cache_dir`.
pub fn cc_object_path(cc_dir: &Path, cache_key: &str) -> PathBuf {
    cc_dir.join(format!("{cache_key}.o"))
}

/// Remove an object's row — `evict_entries` deletes the file itself.
pub async fn delete_cc_cache_entry(
    connection: &sqlx::SqlitePool,
    cache_key: &str,
) -> stow_types::error::Result<()> {
    sqlx::query("DELETE FROM cc_cache_entries WHERE cache_key = ?")
        .bind(cache_key)
        .execute(connection)
        .await?;
    Ok(())
}

/// Bump the object's LRU stamp for a hit, under the same staleness
/// window `artifact_cache_entries` uses. A file at the key with no row
/// is a store that died after publishing — the bytes are
/// content-addressed and already complete, so the hit adopts them into
/// the budget rather than leave them off the LRU.
async fn record_cc_hit(
    config: &StowConfig,
    cache_key: &str,
    cache_path: &Path,
) -> stow_types::error::Result<()> {
    let connection = config.tier_db_pool(CacheTier::Local).await?;
    let stamp: Option<i64> =
        sqlx::query_scalar("SELECT last_accessed_ms FROM cc_cache_entries WHERE cache_key = ?")
            .bind(cache_key)
            .fetch_optional(&connection)
            .await?;
    let now = now_millis();
    if let Some(stamp) = stamp {
        if now.saturating_sub(recorded_millis(stamp)) > LRU_STAMP_INTERVAL_MS {
            touch_cc_cache_entry(&connection, cache_key, now).await?;
        }
    } else {
        let size_bytes = async_fs::metadata(cache_path)
            .await
            .wrap_err_with(|| format!("stat C/C++ object {}", cache_path.display()))?
            .len();
        upsert_cc_cache_entry(&connection, cache_key, size_bytes, now).await?;
    }
    Ok(())
}

/// Write the object's row — on a store, or a hit adopting a published
/// object whose row never landed. The upsert stays one statement against
/// a racing store of the same key: the content is identical, so the
/// later writer's stamp wins.
pub async fn upsert_cc_cache_entry(
    connection: &sqlx::SqlitePool,
    cache_key: &str,
    size_bytes: u64,
    last_accessed_ms: u64,
) -> stow_types::error::Result<()> {
    sqlx::query(
        "INSERT INTO cc_cache_entries (cache_key, size_bytes, last_accessed_ms) \
         VALUES (?, ?, ?) \
         ON CONFLICT(cache_key) DO UPDATE SET \
             size_bytes = excluded.size_bytes, \
             last_accessed_ms = excluded.last_accessed_ms",
    )
    .bind(cache_key)
    .bind(db_int::<_, i64>(size_bytes, "cc cache entry size_bytes")?)
    .bind(db_int::<_, i64>(
        last_accessed_ms,
        "cc cache entry last_accessed_ms",
    )?)
    .execute(connection)
    .await?;
    Ok(())
}

/// Rewrite the object's LRU stamp — the same fail-fast as
/// `touch_artifact_cache_entry`: a row that vanished mid-hit was
/// evicted, which is not a state to bump over.
async fn touch_cc_cache_entry(
    connection: &sqlx::SqlitePool,
    cache_key: &str,
    last_accessed_ms: u64,
) -> stow_types::error::Result<()> {
    let result =
        sqlx::query("UPDATE cc_cache_entries SET last_accessed_ms = ? WHERE cache_key = ?")
            .bind(db_int::<_, i64>(
                last_accessed_ms,
                "cc cache entry last_accessed_ms",
            )?)
            .bind(cache_key)
            .execute(connection)
            .await?;
    if result.rows_affected() != 1 {
        return Err(stow_types::stow_error!(
            "cc cache entry {cache_key} is missing from the state database"
        ));
    }
    Ok(())
}

async fn compiler_fingerprint(compiler: &ResolvedCompiler) -> stow_types::error::Result<Vec<u8>> {
    let output = Command::new(&compiler.program)
        .arg("--version")
        .envs(compiler.env.iter().cloned())
        .output()
        .await
        .wrap_err("spawn compiler --version")?;
    if !output.status.success() {
        return Err(stow_types::stow_error!(
            "compiler --version failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output.stdout)
}

async fn preprocess_source(
    compiler: &ResolvedCompiler,
    parsed: &ParsedCcInvocation,
) -> stow_types::error::Result<Vec<u8>> {
    let mut command = Command::new(&compiler.program);
    command
        .args(&parsed.preprocess_args)
        .envs(compiler.env.iter().cloned());
    if let Some(depfile) = parsed.depfile.as_ref() {
        depfile.append_compiler_args(&mut command);
    }
    let output = command.output().await.wrap_err("spawn C preprocessor")?;
    if !output.status.success() {
        return Err(stow_types::stow_error!(
            "C preprocessing failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output.stdout)
}

/// Collect raw and canonicalized forms of Cargo's `OUT_DIR` so cache keys stay
/// stable across target directories and worktrees even when paths pass through
/// symlinks (such as `/var` vs `/private/var` on macOS) or escaped Windows
/// preprocessor line markers (stow#1739).
fn out_dir_prefixes_from(out_dir: Option<&OsStr>) -> Vec<String> {
    let Some(raw_os) = out_dir else {
        return Vec::new();
    };
    let mut prefixes = Vec::new();
    let mut push_variant = |path: &Path| {
        let raw = path.to_string_lossy();
        let trimmed = raw
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw)
            .trim_end_matches(['/', '\\']);
        if trimmed.is_empty() {
            return;
        }
        prefixes.push(trimmed.to_owned());
        if trimmed.contains('\\') {
            prefixes.push(trimmed.replace('\\', "/"));
            prefixes.push(trimmed.replace('\\', r"\\"));
        }
    };
    let raw_path = Path::new(raw_os);
    push_variant(raw_path);
    if let Ok(canonical) = std::fs::canonicalize(raw_path) {
        push_variant(&canonical);
    }
    prefixes.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    prefixes.dedup();
    prefixes
}

/// Replace a leading `OUT_DIR` prefix at a path boundary with
/// [`STOW_OUT_DIR_PLACEHOLDER`]. Paths outside `OUT_DIR` are returned verbatim.
fn normalize_out_dir_path<'a>(value: &'a str, prefixes: &[String]) -> Cow<'a, str> {
    for prefix in prefixes {
        if value == prefix {
            return Cow::Borrowed(STOW_OUT_DIR_PLACEHOLDER);
        }
        if let Some(rest) = value.strip_prefix(prefix.as_str())
            && (rest.starts_with('/') || rest.starts_with('\\'))
        {
            let mut normalized = String::with_capacity(STOW_OUT_DIR_PLACEHOLDER.len() + rest.len());
            normalized.push_str(STOW_OUT_DIR_PLACEHOLDER);
            normalized.push_str(rest);
            return Cow::Owned(normalized);
        }
    }
    Cow::Borrowed(value)
}

/// Replace `OUT_DIR` prefixes inside a compiler flag value (such as
/// `-fdebug-prefix-map=<OUT_DIR>=/dst`) when bounded by a path or flag
/// delimiter.
fn normalize_out_dir_arg<'a>(value: &'a str, prefixes: &[String]) -> Cow<'a, str> {
    if prefixes.is_empty() {
        return Cow::Borrowed(value);
    }
    for prefix in prefixes {
        if !value.contains(prefix.as_str()) {
            continue;
        }
        let mut out = String::with_capacity(value.len());
        let mut rest = value;
        let mut replaced = false;
        while let Some(pos) = rest.find(prefix.as_str()) {
            let after = &rest[pos + prefix.len()..];
            let valid_end = after.is_empty()
                || after.starts_with('/')
                || after.starts_with('\\')
                || after.starts_with('=')
                || after.starts_with(':');
            if valid_end {
                out.push_str(&rest[..pos]);
                out.push_str(STOW_OUT_DIR_PLACEHOLDER);
                rest = after;
                replaced = true;
            } else {
                out.push_str(&rest[..pos + prefix.len()]);
                rest = after;
            }
        }
        if replaced {
            out.push_str(rest);
            return Cow::Owned(out);
        }
    }
    Cow::Borrowed(value)
}

#[derive(Debug, Clone, Copy)]
struct LineMarker {
    path_start: usize,
    path_end: usize,
    entered: bool,
    has_any_gnu_flag: bool,
}

/// Parse a C/C++ preprocessor line marker (`# <digits> "<path>" [flags...]` or
/// `#line <digits> "<path>" [flags...]`), returning the quoted path byte range
/// and GNU enter/system flags.
fn parse_line_marker(line: &[u8]) -> Option<LineMarker> {
    let mut i = 0;
    while i < line.len() && matches!(line[i], b' ' | b'\t') {
        i += 1;
    }
    if line.get(i) != Some(&b'#') {
        return None;
    }
    i += 1;
    while i < line.len() && matches!(line[i], b' ' | b'\t') {
        i += 1;
    }
    if line[i..].starts_with(b"line") && line.get(i + 4).is_some_and(|b| matches!(b, b' ' | b'\t'))
    {
        i += 4;
        while i < line.len() && matches!(line[i], b' ' | b'\t') {
            i += 1;
        }
    }
    let digits_start = i;
    while i < line.len() && line[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return None;
    }
    let space_start = i;
    while i < line.len() && matches!(line[i], b' ' | b'\t') {
        i += 1;
    }
    if i == space_start || line.get(i) != Some(&b'"') {
        return None;
    }
    let path_start = i + 1;
    let mut j = path_start;
    let mut path_end = None;
    while j < line.len() {
        match line[j] {
            b'\\' if j + 1 < line.len() => j += 2,
            b'"' => {
                path_end = Some(j);
                j += 1;
                break;
            }
            b'\r' | b'\n' => return None,
            _ => j += 1,
        }
    }
    let path_end = path_end?;
    let mut entered = false;
    let mut has_any_gnu_flag = false;
    while j < line.len() {
        while j < line.len() && matches!(line[j], b' ' | b'\t' | b'\r' | b'\n') {
            j += 1;
        }
        if j >= line.len() {
            break;
        }
        let flag_start = j;
        while j < line.len() && line[j].is_ascii_digit() {
            j += 1;
        }
        if j == flag_start {
            break;
        }
        match &line[flag_start..j] {
            b"1" => {
                entered = true;
                has_any_gnu_flag = true;
            }
            b"2" | b"3" | b"4" => {
                has_any_gnu_flag = true;
            }
            _ => {}
        }
    }
    Some(LineMarker {
        path_start,
        path_end,
        entered,
        has_any_gnu_flag,
    })
}

/// Return the byte range `(start, end)` of the quoted path inside a C/C++
/// preprocessor line marker (`# <digits> "<path>"...` or
/// `#line <digits> "<path>"...`), or `None` for any non-marker line.
fn line_marker_path_span(line: &[u8]) -> Option<(usize, usize)> {
    parse_line_marker(line).map(|marker| (marker.path_start, marker.path_end))
}

/// Decode C string escapes (`\\`, `\"`, octal `\NNN`) inside a preprocessor
/// line marker path.
fn unescape_line_marker_path(raw: &[u8]) -> Option<PathBuf> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            i += 1;
            match raw[i] {
                b'\\' => {
                    bytes.push(b'\\');
                    i += 1;
                }
                b'"' => {
                    bytes.push(b'"');
                    i += 1;
                }
                b'n' => {
                    bytes.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    bytes.push(b'\r');
                    i += 1;
                }
                b't' => {
                    bytes.push(b'\t');
                    i += 1;
                }
                b'0'..=b'7' => {
                    let mut val = u16::from(raw[i] - b'0');
                    i += 1;
                    for _ in 0..2 {
                        if let Some(&digit) = raw.get(i)
                            && (b'0'..=b'7').contains(&digit)
                        {
                            val = val * 8 + u16::from(digit - b'0');
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    bytes.push(u8::try_from(val).ok()?);
                }
                other => {
                    bytes.push(other);
                    i += 1;
                }
            }
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    if bytes.is_empty() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        Some(PathBuf::from(OsStr::from_bytes(&bytes)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

fn is_synthetic_marker_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    text.is_empty()
        || (text.starts_with('<') && text.ends_with('>'))
        || text.ends_with("//")
        || text.ends_with(r"\\")
}

fn bytes_contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Extract included file paths from `# <line> "<path>"` markers in `cc -E`
/// output (preferring GNU flag-`1` enter-file markers so synthetic user
/// `#line "foo.y"` directives are ignored) and detect whether any non-marker
/// line embeds an `OUT_DIR` prefix (e.g. via `__FILE__` inside `OUT_DIR`).
fn extract_direct_preprocess_info(
    preprocessed: &[u8],
    out_dir_prefixes: &[String],
) -> (Vec<PathBuf>, bool) {
    let mut entered_paths = Vec::new();
    let mut all_paths = Vec::new();
    let mut saw_any_gnu_flag = false;
    let mut embeds_out_dir = false;

    for line in preprocessed.split_inclusive(|&byte| byte == b'\n') {
        if let Some(marker) = parse_line_marker(line) {
            if marker.has_any_gnu_flag {
                saw_any_gnu_flag = true;
            }
            if let Some(path) = unescape_line_marker_path(&line[marker.path_start..marker.path_end])
                && !is_synthetic_marker_path(&path)
            {
                if marker.entered {
                    entered_paths.push(path);
                } else if !saw_any_gnu_flag {
                    all_paths.push(path);
                }
            }
        } else if !embeds_out_dir && !out_dir_prefixes.is_empty() {
            embeds_out_dir = out_dir_prefixes
                .iter()
                .any(|prefix| bytes_contains_subslice(line, prefix.as_bytes()));
        }
    }

    let raw_paths = if saw_any_gnu_flag {
        entered_paths
    } else {
        all_paths
    };
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(raw_paths.len());
    for path in raw_paths {
        if seen.insert(path.clone()) {
            unique.push(path);
        }
    }
    (unique, embeds_out_dir)
}

/// Hash preprocessed source while normalizing `OUT_DIR` prefixes inside
/// `# <line> "<path>"` / `#line` markers only. Actual C/C++ code — including
/// string literals that embed a build path — is hashed verbatim.
fn hash_preprocessed_normalized(hasher: &mut Sha256, preprocessed: &[u8], prefixes: &[String]) {
    if prefixes.is_empty() {
        hasher.update(preprocessed);
        return;
    }
    for line in preprocessed.split_inclusive(|&byte| byte == b'\n') {
        if let Some((start, end)) = line_marker_path_span(line)
            && let Ok(path_str) = std::str::from_utf8(&line[start..end])
            && let Cow::Owned(normalized) = normalize_out_dir_path(path_str, prefixes)
        {
            hasher.update(&line[..start]);
            hasher.update(normalized.as_bytes());
            hasher.update(&line[end..]);
            continue;
        }
        hasher.update(line);
    }
}

/// The key covers everything that shapes the object: compiler fingerprint,
/// effective codegen-affecting environment (deployment targets, SDK/driver
/// overrides, `SOURCE_DATE_EPOCH`, etc., excluding pure include/toolchain
/// search paths), compile flags, optional working directory, and preprocessed
/// source. `preprocessed` keeps its line markers (`# <line> "<file>"`): they
/// carry the source and header paths and the line numbers `__builtin_LINE()`,
/// `__builtin_FILE()` and the `.file` / debug line tables are compiled from,
/// none of which survive `-P`. Ephemeral Cargo `OUT_DIR` prefixes inside
/// codegen env values, `compile_hash_args`, `working_dir`, and preprocessor
/// line markers normalize to [`STOW_OUT_DIR_PLACEHOLDER`] so identical C
/// compiles share objects across target directories and worktrees (stow#1739).
/// The working directory enters only when the object records it.
fn cache_key(
    compiler_fingerprint: &[u8],
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    parsed: &ParsedCcInvocation,
    working_dir: &Path,
    preprocessed: &[u8],
    out_dir_prefixes: &[String],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"stow-cc-v4");
    hash_bytes(&mut hasher, compiler_fingerprint);

    hasher.update(b"codegen-env");
    let codegen_env = effective_codegen_env(compiler_env, ambient_env);
    hasher.update((codegen_env.len() as u64).to_le_bytes());
    for (key, value) in codegen_env {
        hash_os(&mut hasher, &key);
        if let Some(text) = value.to_str() {
            let normalized = normalize_out_dir_arg(text, out_dir_prefixes);
            hash_str(&mut hasher, &normalized);
        } else {
            hash_os(&mut hasher, &value);
        }
    }

    hasher.update(b"compile-args");
    for arg in &parsed.compile_hash_args {
        let encoded = arg.to_string_lossy();
        let normalized = normalize_out_dir_arg(&encoded, out_dir_prefixes);
        hash_str(&mut hasher, &normalized);
    }
    if parsed.records_working_dir {
        hasher.update(b"cwd");
        let encoded = working_dir.to_string_lossy();
        let normalized = normalize_out_dir_path(&encoded, out_dir_prefixes);
        hash_str(&mut hasher, &normalized);
    }
    hasher.update(b"preprocessed");
    hash_preprocessed_normalized(&mut hasher, preprocessed, out_dir_prefixes);
    hex::encode(hasher.finalize())
}

/// Whether the last debug-info flag in `args` leaves debug info on. Any
/// `-g` spelling other than `-g0` counts (`-gline-tables-only` still records
/// the compilation directory); an over-approximation only costs hits.
fn debug_info_enabled(args: &[OsString]) -> bool {
    args.iter()
        .filter_map(|arg| arg.to_str())
        .rfind(|arg| arg.starts_with("-g"))
        .is_some_and(|arg| arg != "-g0")
}

fn hash_bytes(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn hash_str(hasher: &mut Sha256, value: &str) {
    hash_bytes(hasher, value.as_bytes());
}

fn hash_os(hasher: &mut Sha256, value: &OsStr) {
    let encoded = os_bytes::encode(value);
    hash_bytes(hasher, &encoded);
}

fn preprocess_flag_normalizes_out_dir(flag: &str) -> bool {
    matches!(
        flag,
        "-I" | "-isystem"
            | "-include"
            | "-iquote"
            | "-idirafter"
            | "-iprefix"
            | "-F"
            | "-iframework"
    )
}

fn split_preprocess_only_attached_flag(arg: &str) -> Option<(&'static str, &str)> {
    PREPROCESS_ONLY_FLAGS_WITH_VALUE.iter().find_map(|&prefix| {
        (arg.len() > prefix.len() && arg.starts_with(prefix))
            .then(|| (prefix, &arg[prefix.len()..]))
    })
}

struct CcArgParser {
    source_path: Option<PathBuf>,
    output_path: Option<PathBuf>,
    depfile_options: DepfileOptions,
    preprocess_args: Vec<OsString>,
    compile_hash_args: Vec<OsString>,
    direct_preprocess_args: Vec<DirectPreprocessArg>,
    direct_eligible: bool,
    seen_compile_flag: bool,
}

impl CcArgParser {
    fn new() -> Self {
        Self {
            source_path: None,
            output_path: None,
            depfile_options: DepfileOptions::default(),
            preprocess_args: Vec::new(),
            compile_hash_args: Vec::new(),
            direct_preprocess_args: Vec::new(),
            direct_eligible: true,
            seen_compile_flag: false,
        }
    }

    fn record_preprocess_flag(&mut self, flag: &str, value: OsString) {
        if flag == "-imacros" {
            self.direct_eligible = false;
        }
        self.direct_preprocess_args.push(DirectPreprocessArg {
            flag: flag.to_owned(),
            value,
            normalize_out_dir: preprocess_flag_normalizes_out_dir(flag),
        });
    }

    fn consume_arg(
        &mut self,
        arg: &OsString,
        iter: &mut std::slice::Iter<'_, OsString>,
    ) -> stow_types::error::Result<bool> {
        let Some(arg_str) = arg.to_str() else {
            return Ok(false);
        };
        match self.depfile_options.consume(arg_str, iter)? {
            DepfileArg::Consumed => return Ok(true),
            DepfileArg::Passthrough => return Ok(false),
            DepfileArg::Unrelated => {}
        }
        match arg_str {
            "-c" => self.seen_compile_flag = true,
            "-o" => {
                let Some(path) = iter.next() else {
                    return Err(stow_types::stow_error!("missing value after -o"));
                };
                self.output_path = Some(PathBuf::from(path));
            }
            flag if PREPROCESS_ONLY_FLAGS_WITH_VALUE.contains(&flag) => {
                let Some(value) = iter.next() else {
                    return Err(stow_types::stow_error!("missing value after {arg_str}"));
                };
                self.preprocess_args.push(arg.clone());
                self.preprocess_args.push(value.clone());
                self.record_preprocess_flag(flag, value.clone());
            }
            flag if COMPILE_FLAGS_WITH_VALUE.contains(&flag) => {
                let Some(value) = iter.next() else {
                    return Err(stow_types::stow_error!("missing value after {arg_str}"));
                };
                if flag == "-Xpreprocessor" && value.to_str().is_some_and(|v| v.starts_with("-M")) {
                    self.direct_eligible = false;
                }
                self.preprocess_args.push(arg.clone());
                self.preprocess_args.push(value.clone());
                self.compile_hash_args.push(arg.clone());
                self.compile_hash_args.push(value.clone());
            }
            value if value.starts_with("-o") && value.len() > 2 => {
                self.output_path = Some(PathBuf::from(&value[2..]));
            }
            value if split_preprocess_only_attached_flag(value).is_some() => {
                let (flag, attached) =
                    split_preprocess_only_attached_flag(value).expect("matched prefix");
                self.preprocess_args.push(arg.clone());
                self.record_preprocess_flag(flag, OsString::from(attached));
            }
            value if value.starts_with('-') => {
                if value.starts_with("-Wp,")
                    && (value.starts_with("-Wp,-M") || value.contains(",-M"))
                {
                    self.direct_eligible = false;
                }
                self.preprocess_args.push(arg.clone());
                self.compile_hash_args.push(arg.clone());
            }
            _ => {
                if self.source_path.is_some() {
                    return Ok(false);
                }
                self.source_path = Some(PathBuf::from(arg));
                self.preprocess_args.push(arg.clone());
            }
        }
        Ok(true)
    }
}

impl ParsedCcInvocation {
    pub fn parse(args: &[OsString]) -> stow_types::error::Result<Option<Self>> {
        if args.is_empty()
            || args
                .iter()
                .filter_map(|arg| arg.to_str())
                .any(|arg| PROBE_FLAGS.contains(&arg))
        {
            return Ok(None);
        }

        let mut parser = CcArgParser::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if !parser.consume_arg(arg, &mut iter)? {
                return Ok(None);
            }
        }

        let (true, Some(source_path), Some(output_path)) = (
            parser.seen_compile_flag,
            parser.source_path,
            parser.output_path,
        ) else {
            return Ok(None);
        };
        if parser.depfile_options.side_options_without_mode() {
            return Ok(None);
        }
        if source_path.as_os_str() == "-" {
            parser.direct_eligible = false;
        }
        let depfile = parser.depfile_options.build(&output_path);
        // No `-P`: the line markers stay in the preprocessed text the key hashes.
        parser.preprocess_args.push(OsString::from("-E"));
        let records_working_dir = debug_info_enabled(&parser.compile_hash_args);

        Ok(Some(Self {
            source_path,
            output_path,
            depfile,
            preprocess_args: parser.preprocess_args,
            compile_hash_args: parser.compile_hash_args,
            direct_preprocess_args: parser.direct_preprocess_args,
            direct_eligible: parser.direct_eligible,
            records_working_dir,
        }))
    }
}

#[cfg(test)]
mod tests {
    /// The cache keys of every `cc_cache_entries` row.
    async fn list_cc_cache_keys(pool: &sqlx::SqlitePool) -> std::collections::BTreeSet<String> {
        sqlx::query_scalar("SELECT cache_key FROM cc_cache_entries")
            .fetch_all(pool)
            .await
            .expect("list cc cache entries")
            .into_iter()
            .collect()
    }

    use std::ffi::OsString;
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::time::Duration;

    use super::{DepfileMode, DepfileTarget, ParsedCcInvocation};
    #[cfg(unix)]
    use crate::config::{StowConfig, VerifyMode};
    #[cfg(unix)]
    use crate::state_db::CacheTier;

    fn args(values: &[&str]) -> Vec<std::ffi::OsString> {
        values.iter().map(std::ffi::OsString::from).collect()
    }

    /// Stage the object at `output` beside `cache_path` the way the daemon
    /// stages a reported output: from the open descriptor.
    fn stage(
        cache_path: &std::path::Path,
        output: &std::path::Path,
    ) -> stow_types::error::Result<super::StagedObject> {
        let source = std::fs::File::open(output).expect("open the compiled object");
        super::stage_open_object_blocking(cache_path, &source, output)
    }

    /// Plan a cacheable compile: its cache key and output path.
    #[cfg(unix)]
    async fn plan(cc: &super::ResolvedCompiler, args: &[OsString]) -> (String, std::path::PathBuf) {
        match super::plan_compile(cc, args)
            .await
            .expect("plan the compile")
        {
            super::CcPlan::Keyed {
                cache_key,
                output_path,
            } => (cache_key, output_path),
            super::CcPlan::Passthrough => panic!("the compile must be cacheable"),
        }
    }

    /// Store the object at `output` under `cache_path` the way the daemon
    /// does: stage it from the open descriptor, then publish it into the
    /// shared LRU.
    #[cfg(unix)]
    async fn store(config: &StowConfig, cache_path: &std::path::Path, output: &std::path::Path) {
        let source = std::fs::File::open(output).expect("open the compiled object");
        let staged = super::stage_opened_object(cache_path, source, output)
            .await
            .expect("stage the compiled object");
        super::publish_staged_object(config, staged)
            .await
            .expect("publish the compiled object");
    }

    /// Store a freshly compiled object and then clean the build output it
    /// was cloned from, so on a copy-on-write volume the cached object
    /// shares nothing and frees its full size (stow#1539).
    #[cfg(unix)]
    async fn store_then_clean(
        config: &StowConfig,
        cache_path: &std::path::Path,
        output: &std::path::Path,
    ) {
        std::fs::write(output, b"object bytes").expect("write output object");
        store(config, cache_path, output).await;
        std::fs::remove_file(output).expect("clean the build output");
    }

    #[cfg(unix)]
    fn test_config(cache_dir: PathBuf) -> StowConfig {
        StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url: "http://127.0.0.1:8787".to_owned(),
            registry_base_url: "http://127.0.0.1:8787".to_owned(),
            cache_dir,
            request_timeout: Duration::from_secs(15),
            negative_cache_ttl: Duration::from_mins(5),
            circuit_reset_after: Duration::from_mins(1),
            circuit_trip_threshold: 5,
            artifact_cache_max_bytes: crate::config::DEFAULT_ARTIFACT_CACHE_MAX_BYTES,
            index_refresh_interval: Duration::from_mins(1),
            build_dir_idle: crate::config::DEFAULT_BUILD_DIR_IDLE,
            build_dir_max_bytes: crate::config::DEFAULT_BUILD_DIR_MAX_BYTES,
            build_dir_min_free_bytes: crate::config::DEFAULT_BUILD_DIR_MIN_FREE_BYTES,
            fuse: false,
            verify_mode: VerifyMode::GithubCi,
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

    /// The msvc lookup keys on `TARGET`, not the machine: an
    /// `aarch64-pc-windows-msvc` target resolves for aarch64, a `*-gnu`
    /// target or wasm skips the MSVC path entirely.
    #[cfg(windows)]
    #[test]
    fn target_for_resolution_follows_the_build_target() {
        assert_eq!(
            super::target_for_resolution(Some("aarch64-pc-windows-msvc")).as_deref(),
            Some("aarch64-pc-windows-msvc")
        );
        assert_eq!(
            super::target_for_resolution(Some("x86_64-pc-windows-msvc")).as_deref(),
            Some("x86_64-pc-windows-msvc")
        );
        assert_eq!(
            super::target_for_resolution(Some("x86_64-pc-windows-gnu")),
            None
        );
        assert_eq!(
            super::target_for_resolution(Some("wasm32-unknown-unknown")),
            None
        );
        // No TARGET (a manual shim call) resolves for the host arch.
        assert_eq!(
            super::target_for_resolution(None).as_deref(),
            Some(format!("{}-pc-windows-msvc", std::env::consts::ARCH)).as_deref()
        );
    }

    /// With no MSVC toolchain needed — a non-msvc target or a POSIX host —
    /// the resolution is the plain `cc`/`c++` driver name.
    #[test]
    fn non_msvc_targets_resolve_to_the_platform_driver() {
        #[cfg(not(windows))]
        let cases = [
            ("x86_64-unknown-linux-gnu", "cc"),
            ("x86_64-pc-windows-msvc", "cc"), // unreachable on POSIX
        ];
        #[cfg(windows)]
        let cases = [
            ("x86_64-pc-windows-gnu", "cc"),
            ("wasm32-unknown-unknown", "cc"),
        ];
        for (target, expected) in cases {
            let resolved = super::resolve_compiler(super::CcKind::C, Some(target));
            #[cfg(windows)]
            let resolved = resolved.expect("resolve");
            assert_eq!(resolved.program, OsString::from(expected));
            assert!(resolved.env.is_empty(), "env leaked for {target}");
        }
    }

    #[test]
    fn expands_response_file_arguments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rsp = dir.path().join("args.rsp");
        std::fs::write(&rsp, "-I include -DNAME=VALUE -c source.c -o source.o")
            .expect("write response file");
        let values = vec![OsString::from(format!("@{}", rsp.display()))];
        let expanded = super::expand_response_args(&values).expect("expand response args");
        assert_eq!(
            expanded,
            vec![
                OsString::from("-I"),
                OsString::from("include"),
                OsString::from("-DNAME=VALUE"),
                OsString::from("-c"),
                OsString::from("source.c"),
                OsString::from("-o"),
                OsString::from("source.o"),
            ]
        );
    }

    #[test]
    fn parses_basic_compile_invocation() {
        let parsed = ParsedCcInvocation::parse(&args(&[
            "-O2",
            "-Wall",
            "-I",
            "include",
            "-c",
            "src/foo.c",
            "-o",
            "out/foo.o",
        ]))
        .expect("parse should succeed")
        .expect("compile should be cacheable");

        assert_eq!(parsed.output_path, std::path::PathBuf::from("out/foo.o"));
        assert!(parsed.preprocess_args.iter().any(|arg| arg == "-E"));
    }

    #[test]
    fn treats_version_probe_as_passthrough() {
        let parsed =
            ParsedCcInvocation::parse(&args(&["--version"])).expect("parse should succeed");
        assert!(parsed.is_none());
    }

    #[test]
    fn parses_mmd_depfile_with_defaults_from_output_path() {
        let parsed =
            ParsedCcInvocation::parse(&args(&["-MMD", "-c", "src/foo.c", "-o", "out/foo.o"]))
                .expect("parse should succeed")
                .expect("compile should be cacheable");

        let depfile = parsed.depfile.expect("depfile request");
        assert_eq!(depfile.mode, DepfileMode::UserHeadersOnly);
        assert_eq!(depfile.path, PathBuf::from("out/foo.d"));
        assert_eq!(
            depfile.targets,
            vec![DepfileTarget::Plain(OsString::from("out/foo.o"))]
        );
        assert!(!depfile.phony_headers);
    }

    #[test]
    fn parses_md_depfile_with_explicit_options() {
        let parsed = ParsedCcInvocation::parse(&args(&[
            "-MD",
            "-MF",
            "deps/x.d",
            "-MT",
            "x.o",
            "-MP",
            "-c",
            "src/foo.c",
            "-o",
            "out/foo.o",
        ]))
        .expect("parse should succeed")
        .expect("compile should be cacheable");

        let depfile = parsed.depfile.expect("depfile request");
        assert_eq!(depfile.mode, DepfileMode::AllHeaders);
        assert_eq!(depfile.path, PathBuf::from("deps/x.d"));
        assert_eq!(
            depfile.targets,
            vec![DepfileTarget::Plain(OsString::from("x.o"))]
        );
        assert!(depfile.phony_headers);
    }

    #[test]
    fn parses_attached_depfile_option_forms() {
        let parsed = ParsedCcInvocation::parse(&args(&[
            "-MMD",
            "-MFfoo.d",
            "-MTfoo.o",
            "-MQbar.o",
            "-c",
            "src/foo.c",
            "-o",
            "out/foo.o",
        ]))
        .expect("parse should succeed")
        .expect("compile should be cacheable");

        let depfile = parsed.depfile.expect("depfile request");
        assert_eq!(depfile.mode, DepfileMode::UserHeadersOnly);
        assert_eq!(depfile.path, PathBuf::from("foo.d"));
        assert_eq!(
            depfile.targets,
            vec![
                DepfileTarget::Plain(OsString::from("foo.o")),
                DepfileTarget::Quoted(OsString::from("bar.o")),
            ]
        );
        assert!(!depfile.phony_headers);
    }

    #[test]
    fn xpreprocessor_value_is_not_a_depfile_flag() {
        let parsed = ParsedCcInvocation::parse(&args(&[
            "-Xpreprocessor",
            "-MD",
            "-c",
            "src/foo.c",
            "-o",
            "out/foo.o",
        ]))
        .expect("parse should succeed")
        .expect("compile should be cacheable");

        assert!(parsed.depfile.is_none());
        assert_eq!(parsed.compile_hash_args, args(&["-Xpreprocessor", "-MD"]));
        assert_eq!(
            parsed.preprocess_args,
            args(&["-Xpreprocessor", "-MD", "src/foo.c", "-E"])
        );
    }

    #[test]
    fn xclang_value_is_not_a_depfile_flag() {
        let parsed =
            ParsedCcInvocation::parse(&args(&["-Xclang", "-MF", "x.d", "-c", "-o", "out/foo.o"]))
                .expect("parse should succeed")
                .expect("compile should be cacheable");

        assert!(parsed.depfile.is_none());
        assert_eq!(parsed.compile_hash_args, args(&["-Xclang", "-MF"]));
        assert_eq!(
            parsed.preprocess_args,
            args(&["-Xclang", "-MF", "x.d", "-E"])
        );
    }

    #[test]
    fn repeated_mf_last_wins() {
        let parsed = ParsedCcInvocation::parse(&args(&[
            "-MD",
            "-MF",
            "first.d",
            "-MF",
            "second.d",
            "-c",
            "src/foo.c",
            "-o",
            "out/foo.o",
        ]))
        .expect("parse should succeed")
        .expect("compile should be cacheable");

        assert_eq!(
            parsed.depfile.expect("depfile request").path,
            PathBuf::from("second.d")
        );
    }

    #[test]
    fn repeated_md_mmd_last_wins() {
        for (flags, expected) in [
            (&["-MD", "-MMD"][..], DepfileMode::UserHeadersOnly),
            (&["-MMD", "-MD"][..], DepfileMode::AllHeaders),
        ] {
            let mut argv = flags.to_vec();
            argv.extend(["-c", "src/foo.c", "-o", "out/foo.o"]);
            let parsed = ParsedCcInvocation::parse(&args(&argv))
                .expect("parse should succeed")
                .expect("compile should be cacheable");
            assert_eq!(
                parsed.depfile.expect("depfile request").mode,
                expected,
                "mode for {argv:?}"
            );
        }
    }

    #[test]
    fn repeated_mt_accumulates_in_order() {
        let parsed = ParsedCcInvocation::parse(&args(&[
            "-MMD",
            "-MT",
            "a.o",
            "-MT",
            "b.o",
            "-c",
            "src/foo.c",
            "-o",
            "out/foo.o",
        ]))
        .expect("parse should succeed")
        .expect("compile should be cacheable");

        assert_eq!(
            parsed.depfile.expect("depfile request").targets,
            vec![
                DepfileTarget::Plain(OsString::from("a.o")),
                DepfileTarget::Plain(OsString::from("b.o")),
            ]
        );
    }

    #[test]
    fn depfile_options_without_md_or_mmd_pass_through() {
        for invocation in [
            &["-MF", "x.d"][..],
            &["-MT", "x.o"][..],
            &["-MQ", "x.o"][..],
            &["-MP"][..],
        ] {
            let mut argv = vec!["-c", "src/foo.c", "-o", "out/foo.o"];
            argv.extend_from_slice(invocation);
            let parsed = ParsedCcInvocation::parse(&args(&argv)).expect("parse should succeed");
            assert!(parsed.is_none(), "expected passthrough for {argv:?}");
        }
    }

    #[test]
    fn non_compile_dependency_modes_pass_through() {
        for invocation in [
            &["-M"][..],
            &["-MM"][..],
            &["-MG"][..],
            &["-MJ", "x.json"][..],
            &["-MJx.json"][..],
        ] {
            let mut argv = vec!["-c", "src/foo.c", "-o", "out/foo.o"];
            argv.extend_from_slice(invocation);
            let parsed = ParsedCcInvocation::parse(&args(&argv)).expect("parse should succeed");
            assert!(parsed.is_none(), "expected passthrough for {argv:?}");
        }
    }

    /// A store is invisible at its key until it is complete: the staged
    /// clone sits under a temporary name, so a lookup in that window
    /// misses instead of reading a partial object, and publishing a second
    /// store of the same key keeps the first (stow#837).
    #[test]
    fn a_staged_object_is_invisible_until_published() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("key.o");
        let first_output = dir.path().join("first.o");
        let second_output = dir.path().join("second.o");
        std::fs::write(&first_output, b"first object").expect("write first object");
        std::fs::write(&second_output, b"second object").expect("write second object");

        let first = stage(&cache_path, &first_output).expect("stage first object");
        let second = stage(&cache_path, &second_output).expect("stage second object");
        assert!(!cache_path.exists(), "a staged object must not be visible");

        first.publish().expect("publish first object");
        second.publish().expect("a losing store is not an error");
        assert_eq!(
            std::fs::read(&cache_path).expect("read cached object"),
            b"first object"
        );
        let leftovers = std::fs::read_dir(dir.path())
            .expect("list cache dir")
            .map(|entry| entry.expect("cache dir entry").file_name())
            .filter(|name| name.to_string_lossy().starts_with(".stage-"))
            .collect::<Vec<_>>();
        assert!(
            leftovers.is_empty(),
            "staged files left behind: {leftovers:?}"
        );
    }

    /// On a copy-on-write filesystem — APFS here — both directions clone:
    /// the store shares the compiled object's blocks and the serve shares
    /// the cache entry's.
    #[cfg(target_os = "macos")]
    #[test]
    fn store_and_serve_clone_on_apfs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("key.o");
        let compiled = dir.path().join("compiled.o");
        let served = dir.path().join("served.o");
        std::fs::write(&compiled, b"object bytes").expect("write compiled object");
        std::fs::write(&served, b"stale object").expect("write stale output");

        let staged = stage(&cache_path, &compiled).expect("stage compiled object");
        assert_eq!(*staged.staged.as_file(), super::Placement::Cloned);
        staged.publish().expect("publish compiled object");

        let placement =
            super::serve_cached_object_blocking(&cache_path, &served).expect("serve object");
        assert_eq!(placement, Some(super::Placement::Cloned));
        assert_eq!(
            std::fs::read(&served).expect("read served"),
            b"object bytes"
        );
    }

    /// Serving one cached object to one output from many threads at once
    /// never fails and leaves the object whole (stow#1444).
    #[test]
    fn concurrent_serves_of_one_object_all_succeed() {
        const THREADS: usize = 32;
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("key.o");
        std::fs::write(&cache_path, vec![0x5a_u8; 64 * 1024]).expect("write cached object");
        for round in 0..20 {
            let served = dir.path().join(format!("served-{round}.o"));
            let barrier = std::sync::Barrier::new(THREADS);
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            super::serve_cached_object_blocking(&cache_path, &served)
                        })
                    })
                    .collect();
                for handle in handles {
                    handle
                        .join()
                        .expect("serve thread")
                        .expect("every concurrent serve succeeds");
                }
            });
            assert_eq!(
                std::fs::read(&served).expect("read served"),
                vec![0x5a_u8; 64 * 1024]
            );
        }
    }

    /// Two sources whose preprocessed text is identical but that sit at
    /// different files and lines must not share an object: the
    /// `__builtin_LINE()`/`__builtin_FILE()` they compile in differ (stow#1048).
    #[cfg(unix)]
    #[tokio::test]
    async fn sources_at_different_file_and_line_get_different_keys() {
        let cc = super::ResolvedCompiler::explicit(OsString::from("cc"));
        if let Err(error) = async_process::Command::new(&cc.program)
            .arg("--version")
            .output()
            .await
        {
            if error.kind() == std::io::ErrorKind::NotFound {
                return;
            }
            panic!("spawn cc --version: {error}");
        }
        let tempdir = tempfile::tempdir().expect("tempdir");
        let dir = tempdir.path();
        let body = "const char *where_file(void) { return __builtin_FILE(); }\n\
                    int where_line(void) { return __builtin_LINE(); }\n";
        std::fs::write(dir.join("a.c"), format!("{}{body}", "// pad\n".repeat(10)))
            .expect("write a.c");
        std::fs::write(dir.join("b.c"), format!("{}{body}", "// pad\n".repeat(28)))
            .expect("write b.c");
        let key = |name: &'static str| {
            let compile_args = vec![
                OsString::from("-c"),
                dir.join(name).into_os_string(),
                OsString::from("-o"),
                dir.join(format!("{name}.o")).into_os_string(),
            ];
            let cc = &cc;
            async move { plan(cc, &compile_args).await.0 }
        };

        assert_ne!(
            key("a.c").await,
            key("b.c").await,
            "b.c at another file and line must not share a.c's object"
        );
    }

    /// The working directory keys an object only when debug info records it.
    #[test]
    fn working_dir_keys_only_objects_with_debug_info() {
        let key = |flags: &[&str], dir: &str| {
            let mut all = flags.to_vec();
            all.extend(["-c", "a.c", "-o", "a.o"]);
            let parsed = ParsedCcInvocation::parse(&args(&all))
                .expect("parse")
                .expect("cacheable");
            super::cache_key(
                b"cc 1",
                &[],
                &[],
                &parsed,
                std::path::Path::new(dir),
                b"int x;",
                &[],
            )
        };
        assert_ne!(key(&["-g"], "/one"), key(&["-g"], "/two"));
        assert_ne!(
            key(&["-O2", "-gline-tables-only"], "/one"),
            key(&["-O2", "-gline-tables-only"], "/two")
        );
        assert_eq!(key(&["-O2"], "/one"), key(&["-O2"], "/two"));
        assert_eq!(key(&["-g", "-g0"], "/one"), key(&["-g", "-g0"], "/two"));
        assert_ne!(key(&["-g0", "-g"], "/one"), key(&["-g0", "-g"], "/two"));
    }

    /// Preprocessor-only search/include/define flags stay in `preprocess_args`
    /// and leave `compile_hash_args`, so ephemeral `-I <OUT_DIR>/...` flags do
    /// not split the object cache across target directories (stow#1739).
    #[test]
    fn preprocess_only_flags_leave_compile_hash_args() {
        let parsed = ParsedCcInvocation::parse(&args(&[
            "-O2",
            "-g",
            "-I",
            "/tmp/t1/out/include",
            "-I/tmp/t1/out/gen",
            "-isystem",
            "/tmp/t1/out/sys",
            "-DVERSION=1",
            "-D",
            "FOO=bar",
            "-UOLD",
            "-include",
            "/tmp/t1/out/config.h",
            "-std=c11",
            "-c",
            "src/foo.c",
            "-o",
            "out/foo.o",
        ]))
        .expect("parse")
        .expect("cacheable");

        assert_eq!(parsed.compile_hash_args, args(&["-O2", "-g", "-std=c11"]));
        assert!(parsed.preprocess_args.iter().any(|arg| arg == "-I"));
        assert!(
            parsed
                .preprocess_args
                .iter()
                .any(|arg| arg == "/tmp/t1/out/include")
        );
        assert!(
            parsed
                .preprocess_args
                .iter()
                .any(|arg| arg == "-DVERSION=1")
        );
    }

    /// Ephemeral `OUT_DIR` prefixes in `working_dir`, preprocessor line markers,
    /// and remaining compile flags normalize to the same key across distinct
    /// target directories, while non-`OUT_DIR` paths and string literals inside
    /// C code stay unnormalized (stow#1739).
    #[test]
    fn out_dir_paths_normalize_across_target_dirs() {
        let out_a = "/tmp/target-a/debug/build/jemalloc-1111/out";
        let out_b = "/tmp/target-b/debug/build/jemalloc-2222/out";

        let key_for = |out_dir: &str, body: &str| {
            let parsed = ParsedCcInvocation::parse(&args(&[
                "-g",
                "-O2",
                "-I",
                &format!("{out_dir}/include"),
                &format!("-fdebug-prefix-map={out_dir}=/src"),
                "-c",
                "src/foo.c",
                "-o",
                &format!("{out_dir}/foo.o"),
            ]))
            .expect("parse")
            .expect("cacheable");
            let prefixes = super::out_dir_prefixes_from(Some(std::ffi::OsStr::new(out_dir)));
            let cwd = PathBuf::from(format!("{out_dir}/build"));
            let preprocessed = format!(
                "# 1 \"{out_dir}/build//\"\n\
                 # 1 \"{out_dir}/include/defs.h\" 1\n\
                 #line 12 \"{out_dir}/gen/foo.c\"\n\
                 {body}\n"
            );
            super::cache_key(
                b"cc 1",
                &[],
                &[],
                &parsed,
                &cwd,
                preprocessed.as_bytes(),
                &prefixes,
            )
        };

        // Identical C code with different OUT_DIRs in -I, cwd, -fdebug-prefix-map,
        // and line markers must produce the exact same cache key.
        assert_eq!(
            key_for(out_a, "int answer(void) { return 42; }"),
            key_for(out_b, "int answer(void) { return 42; }")
        );

        // A C string literal embedding OUT_DIR is real object data and must NOT
        // normalize to the same key.
        assert_ne!(
            key_for(
                out_a,
                &format!("const char *dir(void) {{ return \"{out_a}/share\"; }}")
            ),
            key_for(
                out_b,
                &format!("const char *dir(void) {{ return \"{out_b}/share\"; }}")
            )
        );
    }

    /// End-to-end check with the host C compiler: compiling the same source with
    /// `-g`, a generated header in `OUT_DIR`, and `cwd` under `OUT_DIR` produces
    /// the same cache key across two distinct `OUT_DIR`s (stow#1739).
    #[cfg(unix)]
    #[tokio::test]
    async fn real_cc_shares_cache_key_across_distinct_out_dirs() {
        let cc = super::ResolvedCompiler::explicit(OsString::from("cc"));
        if let Err(error) = async_process::Command::new(&cc.program)
            .arg("--version")
            .output()
            .await
        {
            if error.kind() == std::io::ErrorKind::NotFound {
                return;
            }
            panic!("spawn cc --version: {error}");
        }
        let dir_a = tempfile::tempdir().expect("tempdir a");
        let dir_b = tempfile::tempdir().expect("tempdir b");

        let mut keys = Vec::new();
        for root in [dir_a.path(), dir_b.path()] {
            let inc = root.join("include");
            let work = root.join("build");
            std::fs::create_dir_all(&inc).expect("create inc");
            std::fs::create_dir_all(&work).expect("create work");
            std::fs::write(inc.join("defs.h"), "#define ANSWER 42\n").expect("write header");
            let src = work.join("foo.c");
            std::fs::write(
                &src,
                "#include \"defs.h\"\nint answer(void) { return ANSWER; }\n",
            )
            .expect("write source");
            let obj = root.join("foo.o");
            let compile_args = vec![
                OsString::from("-g"),
                OsString::from("-O2"),
                OsString::from("-I"),
                inc.into_os_string(),
                OsString::from("-c"),
                src.into_os_string(),
                OsString::from("-o"),
                obj.into_os_string(),
            ];
            let parsed = ParsedCcInvocation::parse(&compile_args)
                .expect("parse")
                .expect("cacheable");
            let fingerprint = super::compiler_fingerprint(&cc).await.expect("fingerprint");
            let preprocessed = super::preprocess_source(&cc, &parsed)
                .await
                .expect("preprocess");
            let prefixes = super::out_dir_prefixes_from(Some(root.as_os_str()));
            keys.push(super::cache_key(
                &fingerprint,
                &cc.env,
                &[],
                &parsed,
                &work,
                &preprocessed,
                &prefixes,
            ));
        }

        assert_eq!(
            keys[0], keys[1],
            "identical C compiles in distinct OUT_DIRs must share one cache key"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_hit_writes_requested_depfile() {
        let cc = super::ResolvedCompiler::explicit(OsString::from("cc"));
        if let Err(error) = async_process::Command::new(&cc.program)
            .arg("--version")
            .output()
            .await
        {
            if error.kind() == std::io::ErrorKind::NotFound {
                return;
            }
            panic!("spawn cc --version: {error}");
        }
        let tempdir = tempfile::tempdir().expect("tempdir");
        let dir = tempdir.path();
        std::fs::write(dir.join("value.h"), "#define VALUE 1\n").expect("write header");
        std::fs::write(
            dir.join("demo.c"),
            "#include \"value.h\"\nint demo(void) { return VALUE; }\n",
        )
        .expect("write source");
        let build = dir.join("build");
        std::fs::create_dir_all(&build).expect("create build dir");
        let object = build.join("demo.o");
        let config = test_config(dir.join("stow-cache"));

        let compiler_args = vec![
            OsString::from("-MMD"),
            OsString::from("-c"),
            dir.join("demo.c").into_os_string(),
            OsString::from("-o"),
            object.clone().into_os_string(),
        ];

        // What a session's wrapper and daemon do for a miss: plan the
        // compile, find no object at the key, run the compiler, and have
        // the daemon store the reported output.
        let (cache_key, output_path) = plan(&cc, &compiler_args).await;
        assert!(
            super::locate_cached_object(&config, &cache_key)
                .await
                .expect("look the key up")
                .is_none(),
            "the first compile must be a cache miss"
        );
        let status = async_process::Command::new(&cc.program)
            .args(&compiler_args)
            .status()
            .await
            .expect("spawn cc");
        assert!(status.success());
        store(
            &config,
            &super::cached_object_path(&config, &cache_key),
            &output_path,
        )
        .await;

        std::fs::remove_dir_all(&build).expect("remove build dir");

        // The hit: planning writes the depfile again (the preprocessor
        // does), the wrapper clones the object onto the output, and the
        // daemon records the hit.
        let (second_key, output_path) = plan(&cc, &compiler_args).await;
        assert_eq!(second_key, cache_key);
        let cache_path = super::locate_cached_object(&config, &cache_key)
            .await
            .expect("look the key up")
            .expect("the second compile must be a cache hit");
        super::serve_cached_object(&cache_path, &output_path)
            .await
            .expect("serve the cached object");
        super::write_record(
            &config,
            &super::CcDaemonCache::default(),
            super::CcRecord::Hit {
                cache_key: cache_key.clone(),
                direct: false,
                direct_manifest: None,
            },
        )
        .await;
        assert!(object.exists());
        let pool = crate::state_db::connect_tier(&config.cache_dir, CacheTier::Local)
            .await
            .expect("connect local tier db");
        let row: Option<i64> =
            sqlx::query_scalar("SELECT last_accessed_ms FROM cc_cache_entries WHERE cache_key = ?")
                .bind(&cache_key)
                .fetch_optional(&pool)
                .await
                .expect("load cc cache entry");
        assert!(row.is_some(), "a hit object must carry a state-db row");
        let depfile = std::fs::read_to_string(build.join("demo.d")).expect("read depfile");
        assert!(depfile.contains("value.h"), "depfile contents: {depfile}");
        assert!(
            depfile.contains(&format!("{}:", object.display())),
            "depfile contents: {depfile}"
        );
    }

    /// Every store leaves `cc/` inside `artifact_cache_max_bytes`: the
    /// oldest object's file and row go, the freshest stays (stow#980).
    #[cfg(unix)]
    #[tokio::test]
    async fn cc_objects_stay_under_the_budget_across_stores() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path().join("stow-cache"));
        let cc_dir = config.cc_cache_dir();
        std::fs::create_dir_all(&cc_dir).expect("create cc dir");
        let output = tempdir.path().join("output.o");
        std::fs::write(&output, b"object bytes").expect("write output object");
        config.artifact_cache_max_bytes = std::fs::metadata(&output)
            .expect("stat output object")
            .len();

        for key in ["key-a", "key-b", "key-c"] {
            store_then_clean(&config, &cc_dir.join(format!("{key}.o")), &output).await;
        }

        let pool = crate::state_db::connect_tier(&config.cache_dir, CacheTier::Local)
            .await
            .expect("connect local tier db");
        let entries = list_cc_cache_keys(&pool).await;
        assert_eq!(
            entries.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["key-c"],
            "only the freshest object may survive the budget"
        );
        assert!(cc_dir.join("key-c.o").exists());
        for key in ["key-a", "key-b"] {
            assert!(
                !cc_dir.join(format!("{key}.o")).exists(),
                "evicted object {key} left its file behind"
            );
        }
    }

    /// A hit moves the object to the back of the shared LRU: the entry
    /// the bump passed is the one the next store evicts (stow#980).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_hit_refreshes_the_objects_lru_position() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path().join("stow-cache"));
        let cc_dir = config.cc_cache_dir();
        std::fs::create_dir_all(&cc_dir).expect("create cc dir");
        let output = tempdir.path().join("output.o");
        std::fs::write(&output, b"object bytes").expect("write output object");
        let object_size = std::fs::metadata(&output)
            .expect("stat output object")
            .len();
        config.artifact_cache_max_bytes = 2 * object_size;

        let first = cc_dir.join("first.o");
        let second = cc_dir.join("second.o");
        store_then_clean(&config, &first, &output).await;
        store_then_clean(&config, &second, &output).await;

        let pool = crate::state_db::connect_tier(&config.cache_dir, CacheTier::Local)
            .await
            .expect("connect local tier db");
        // `first` starts the pass as the least recently used; the hit
        // must push it behind `second` before `third` is stored. Both
        // stamps are set in the past: a `second` stamped by its store can
        // land on the same millisecond as the hit, and the tie then
        // evicts by cache key instead of recency.
        super::touch_cc_cache_entry(&pool, "first", 1)
            .await
            .expect("stale first object's stamp");
        super::touch_cc_cache_entry(&pool, "second", 2)
            .await
            .expect("stale second object's stamp");
        super::record_cc_hit(&config, "first", &first)
            .await
            .expect("hit on first object");

        store_then_clean(&config, &cc_dir.join("third.o"), &output).await;

        let entries = list_cc_cache_keys(&pool).await;
        assert!(
            entries.contains("first"),
            "the hit keeps first in the cache"
        );
        assert!(
            !entries.contains("second"),
            "the un-touched entry is evicted first"
        );
        assert!(entries.contains("third"));
        assert!(first.exists());
        assert!(!second.exists());
        assert!(cc_dir.join("third.o").exists());
    }

    #[test]
    fn extract_direct_preprocess_info_filters_synthetic_and_user_line_directives() {
        let preprocessed = concat!(
            "# 1 \"src/demo.c\"\n",
            "# 1 \"<built-in>\" 1\n",
            "# 1 \"<command line>\" 1\n",
            "# 1 \"<command-line>\" 1\n",
            "# 1 \"/tmp/build//\"\n",
            "# 1 \"./defs.h\" 1\n",
            "# 1 \"/usr/include/stdint.h\" 1 3 4\n",
            "# 2 \"src/demo.c\" 2\n",
            "# 99 \"nonexistent.y\"\n",
            "int x = 1;\n",
        );
        let (paths, embeds) = super::extract_direct_preprocess_info(
            preprocessed.as_bytes(),
            &["/tmp/out-a".to_owned()],
        );
        assert_eq!(
            paths,
            vec![
                PathBuf::from("./defs.h"),
                PathBuf::from("/usr/include/stdint.h"),
            ]
        );
        assert!(!embeds);

        // Non-marker line embedding OUT_DIR sets `embeds_out_dir = true`, while
        // OUT_DIR inside line markers alone does not.
        let marker_only = "# 1 \"/tmp/out-a/defs.h\" 1\nint y = 2;\n";
        let (_, embeds_marker_only) = super::extract_direct_preprocess_info(
            marker_only.as_bytes(),
            &["/tmp/out-a".to_owned()],
        );
        assert!(!embeds_marker_only);

        let embedded_literal =
            "# 1 \"/tmp/out-a/foo.c\" 1\nconst char *p = \"/tmp/out-a/foo.c\";\n";
        let (_, embeds_literal) = super::extract_direct_preprocess_info(
            embedded_literal.as_bytes(),
            &["/tmp/out-a".to_owned()],
        );
        assert!(embeds_literal);
    }

    #[test]
    fn direct_key_distinguishes_defines_and_normalizes_out_dir_includes() {
        let out_a = "/tmp/target-a/debug/build/demo-1111/out";
        let out_b = "/tmp/target-b/debug/build/demo-2222/out";
        let src_hash = [0xab_u8; 32];

        let key = |out_dir: &str, extra: &[&str]| {
            let mut argv = vec!["-O2", "-I", out_dir];
            argv.extend_from_slice(extra);
            argv.extend(["-c", "src/demo.c", "-o", "demo.o"]);
            let parsed = ParsedCcInvocation::parse(&args(&argv))
                .expect("parse")
                .expect("cacheable");
            let prefixes = super::out_dir_prefixes_from(Some(std::ffi::OsStr::new(out_dir)));
            super::compute_direct_key(
                b"cc 1.0",
                &[],
                &[],
                &parsed,
                std::path::Path::new(out_dir),
                &prefixes,
                &src_hash,
            )
        };

        assert_eq!(
            key(out_a, &["-DFOO=1"]),
            key(out_b, &["-DFOO=1"]),
            "-I <OUT_DIR> and cwd=<OUT_DIR> must normalize to the same direct key"
        );
        assert_ne!(
            key(out_a, &["-DFOO=1"]),
            key(out_a, &["-DFOO=2"]),
            "different -D defines must never share a direct key"
        );
        assert_ne!(
            key(out_a, &[&format!("-DPATH=\"{out_a}\"")]),
            key(out_b, &[&format!("-DPATH=\"{out_b}\"")]),
            "-D values containing OUT_DIR must hash verbatim"
        );
    }

    #[test]
    fn contains_time_macro_detects_date_time_and_timestamp() {
        assert!(super::contains_time_macro(b"const char *d = __DATE__;"));
        assert!(super::contains_time_macro(b"const char *t = __TIME__;"));
        assert!(super::contains_time_macro(
            b"const char *ts = __TIMESTAMP__;"
        ));
        assert!(super::contains_time_macro(b"___TIME__"));
        assert!(!super::contains_time_macro(
            b"int answer(void) { return __LINE__; }"
        ));
        assert!(!super::contains_time_macro(b"__DATETIME__"));
    }

    #[cfg(unix)]
    #[test]
    fn compiler_fingerprint_key_invalidates_on_binary_or_env_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cc = dir.path().join("fake-cc");
        std::fs::write(&cc, "#!/bin/sh\necho v1\n").expect("write fake-cc");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cc, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake-cc");
        }

        let key1 =
            super::resolve_compiler_fingerprint_key(cc.as_os_str(), &[], &[], None, dir.path())
                .expect("resolve key1");
        let key1_repeat =
            super::resolve_compiler_fingerprint_key(cc.as_os_str(), &[], &[], None, dir.path())
                .expect("resolve key1_repeat");
        assert_eq!(key1, key1_repeat);

        // Changing a fingerprint-affecting env var (SDKROOT) invalidates the key.
        let key_sdk = super::resolve_compiler_fingerprint_key(
            cc.as_os_str(),
            &[],
            &[(OsString::from("SDKROOT"), OsString::from("/sdk/v2"))],
            None,
            dir.path(),
        )
        .expect("resolve key_sdk");
        assert_ne!(key1, key_sdk);

        // Changing the compiler binary contents invalidates the key.
        std::fs::write(&cc, "#!/bin/sh\necho version-2-longer\n").expect("rewrite fake-cc");
        let key2 =
            super::resolve_compiler_fingerprint_key(cc.as_os_str(), &[], &[], None, dir.path())
                .expect("resolve key2");
        assert_ne!(key1, key2);
    }

    #[cfg(unix)]
    struct CountingCcFixture {
        _tempdir: tempfile::TempDir,
        dir: PathBuf,
        log_file: PathBuf,
        fake_cc: PathBuf,
        config: StowConfig,
        cc_cache: super::CcDaemonCache,
    }

    #[cfg(unix)]
    impl CountingCcFixture {
        async fn new() -> Option<Self> {
            use std::os::unix::fs::PermissionsExt as _;

            if let Err(error) = async_process::Command::new("cc")
                .arg("--version")
                .output()
                .await
            {
                if error.kind() == std::io::ErrorKind::NotFound {
                    return None;
                }
                panic!("spawn cc --version: {error}");
            }
            let tempdir = tempfile::tempdir().expect("tempdir");
            let dir = tempdir.path().to_path_buf();
            let log_file = dir.join("cc-invocations.log");
            let fake_cc = dir.join("counting-cc.sh");
            std::fs::write(
                &fake_cc,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec cc \"$@\"\n",
                    log_file.display()
                ),
            )
            .expect("write counting-cc.sh");
            std::fs::set_permissions(&fake_cc, std::fs::Permissions::from_mode(0o755))
                .expect("chmod counting-cc.sh");
            let config = test_config(dir.join("stow-cache"));
            Some(Self {
                _tempdir: tempdir,
                dir,
                log_file,
                fake_cc,
                config,
                cc_cache: super::CcDaemonCache::default(),
            })
        }

        fn calls(&self) -> Vec<String> {
            std::fs::read_to_string(&self.log_file)
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        fn plan(&self, compile_args: &[OsString]) -> super::DaemonCcPlan {
            self.plan_with_env(compile_args, Vec::new(), Vec::new(), self.dir.clone(), None)
        }

        fn plan_with_env(
            &self,
            compile_args: &[OsString],
            compiler_env: Vec<(OsString, OsString)>,
            ambient_env: Vec<(OsString, OsString)>,
            cwd: PathBuf,
            out_dir: Option<OsString>,
        ) -> super::DaemonCcPlan {
            super::plan_cc_in_daemon_blocking(
                &self.config,
                &self.cc_cache,
                self.fake_cc.as_os_str(),
                compiler_env,
                ambient_env,
                None,
                compile_args,
                cwd,
                out_dir,
            )
        }

        async fn compile_and_store_miss(
            &self,
            compile_args: &[OsString],
            object: &std::path::Path,
        ) -> String {
            self.compile_and_store_miss_with_env(
                compile_args,
                object,
                Vec::new(),
                Vec::new(),
                self.dir.clone(),
                None,
            )
            .await
        }

        async fn compile_and_store_miss_with_env(
            &self,
            compile_args: &[OsString],
            object: &std::path::Path,
            compiler_env: Vec<(OsString, OsString)>,
            ambient_env: Vec<(OsString, OsString)>,
            cwd: PathBuf,
            out_dir: Option<OsString>,
        ) -> String {
            let super::DaemonCcPlan::NeedPreprocess { flight } = self.plan_with_env(
                compile_args,
                compiler_env.clone(),
                ambient_env.clone(),
                cwd.clone(),
                out_dir.clone(),
            ) else {
                panic!("expected NeedPreprocess on miss");
            };
            let resolved_cc = super::ResolvedCompiler {
                program: self.fake_cc.clone().into_os_string(),
                env: compiler_env.clone(),
            };
            let prep = super::preprocess_for_daemon(
                &resolved_cc,
                &ambient_env,
                compile_args,
                &cwd,
                out_dir.as_deref(),
                flight.compiler_fingerprint.clone(),
            )
            .await
            .expect("preprocess")
            .expect("cacheable");
            let fp = if let Some(learned) = prep.learned_fingerprint {
                self.cc_cache.insert_fingerprint(
                    flight.fingerprint_key.clone().expect("fp key"),
                    learned.clone(),
                );
                learned
            } else {
                flight.compiler_fingerprint.expect("cached fp")
            };
            let status = async_process::Command::new(&self.fake_cc)
                .args(compile_args)
                .envs(ambient_env.iter().cloned())
                .envs(compiler_env.iter().cloned())
                .current_dir(&cwd)
                .status()
                .await
                .expect("compile");
            assert!(status.success());
            let cache_path = super::cached_object_path(&self.config, &prep.cache_key);
            store(&self.config, &cache_path, object).await;
            let direct = prep.direct.expect("direct preprocess data");
            let out_dir_prefixes = super::out_dir_prefixes_from(out_dir.as_deref());
            super::record_direct_manifest(
                &self.config,
                &self.cc_cache,
                super::PendingDirectManifest {
                    cache_key: prep.cache_key.clone(),
                    compiler_fingerprint: fp,
                    compiler_env,
                    ambient_env,
                    parsed: flight.parsed,
                    cwd,
                    out_dir,
                    out_dir_prefixes,
                    included_paths: direct.included_paths().expect("decode paths"),
                    embeds_out_dir: direct.embeds_out_dir,
                    depfile_bytes: direct.depfile_bytes,
                },
            )
            .await
            .expect("record direct manifest");
            prep.cache_key
        }
    }

    /// Direct-mode warm hit serves `.o` and writes `-MMD -MF` depfile with ZERO
    /// compiler spawns, and editing an included header invalidates direct mode
    /// while still reusing the daemon-cached compiler fingerprint.
    #[cfg(unix)]
    #[tokio::test]
    async fn direct_mode_hits_without_spawning_cc_and_invalidates_on_header_edit() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let header = fx.dir.join("value.h");
        let source = fx.dir.join("demo.c");
        std::fs::write(&header, "#define VALUE 7\n").expect("write value.h");
        std::fs::write(
            &source,
            "#include \"value.h\"\nint demo(void) { return VALUE; }\n",
        )
        .expect("write demo.c");

        let build = fx.dir.join("build");
        std::fs::create_dir_all(&build).expect("create build");
        let object = build.join("demo.o");
        let depfile = build.join("deps").join("demo.d");
        let compile_args = vec![
            OsString::from("-O2"),
            OsString::from("-MMD"),
            OsString::from("-MF"),
            depfile.clone().into_os_string(),
            OsString::from("-c"),
            source.clone().into_os_string(),
            OsString::from("-o"),
            object.clone().into_os_string(),
        ];

        let first_key = fx.compile_and_store_miss(&compile_args, &object).await;
        let cold_count = fx.calls().len();
        assert_eq!(cold_count, 3, "cold compile runs --version, -E, and -c");

        // Warm rebuild after deleting `build/`: direct hit with ZERO cc spawns.
        std::fs::remove_dir_all(&build).expect("clean build dir");
        let super::DaemonCcPlan::DirectCandidate { matched, .. } = fx.plan(&compile_args) else {
            panic!("warm rebuild must be a direct hit");
        };
        assert_eq!(matched.cache_key, first_key);
        let (dep_path, dep_bytes) = matched.depfile.expect("direct hit carries depfile");
        assert_eq!(dep_path, depfile);
        super::write_depfile(&dep_path, &dep_bytes)
            .await
            .expect("write depfile on direct hit");
        let cached = super::locate_cached_object(&fx.config, &matched.cache_key)
            .await
            .expect("locate")
            .expect("cached object");
        super::serve_cached_object(&cached, &object)
            .await
            .expect("serve object");

        assert_eq!(
            fx.calls().len(),
            cold_count,
            "direct hit must spawn ZERO compiler processes"
        );
        assert!(object.exists());
        let written_dep = std::fs::read_to_string(&depfile).expect("read written depfile");
        assert!(written_dep.contains("value.h"), "depfile: {written_dep}");
        assert!(
            written_dep.contains(&format!("{}:", object.display())),
            "depfile: {written_dep}"
        );

        // Modify included header: direct mode misses, falls back to `-E`, and
        // still skips `--version` via the daemon-cached fingerprint.
        std::fs::write(&header, "#define VALUE 99\n").expect("modify value.h");
        let super::DaemonCcPlan::NeedPreprocess { flight } = fx.plan(&compile_args) else {
            panic!("modified header must invalidate direct hit");
        };
        assert!(flight.compiler_fingerprint.is_some());
        let resolved_cc = super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string());
        let prep = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            &compile_args,
            &fx.dir,
            None,
            flight.compiler_fingerprint,
        )
        .await
        .expect("preprocess after header edit")
        .expect("cacheable");
        assert_ne!(prep.cache_key, first_key);
        let new_calls = &fx.calls()[cold_count..];
        assert_eq!(new_calls.len(), 1, "expected only -E: {new_calls:?}");
        assert!(new_calls[0].contains("-E") && !new_calls[0].contains("--version"));
    }

    /// `__DATE__`/`__TIME__` in either source or an included header skips
    /// direct-mode caching safely while still reusing the cached fingerprint.
    #[cfg(unix)]
    #[tokio::test]
    async fn time_macros_in_source_or_header_skip_direct_mode() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let build = fx.dir.join("build");
        std::fs::create_dir_all(&build).expect("create build");

        let time_hdr = fx.dir.join("stamp.h");
        let time_src = fx.dir.join("stamped.c");
        std::fs::write(&time_hdr, "#define BUILT_AT __TIME__\n").expect("write stamp.h");
        std::fs::write(
            &time_src,
            "#include \"stamp.h\"\nconst char *when(void) { return BUILT_AT; }\n",
        )
        .expect("write stamped.c");
        let time_obj = build.join("stamped.o");
        let time_args = vec![
            OsString::from("-c"),
            time_src.into_os_string(),
            OsString::from("-o"),
            time_obj.clone().into_os_string(),
        ];

        fx.compile_and_store_miss(&time_args, &time_obj).await;
        let plan_again = fx.plan(&time_args);
        assert!(
            matches!(
                plan_again,
                super::DaemonCcPlan::NeedPreprocess { ref flight }
                    if flight.compiler_fingerprint.is_some()
            ),
            "__TIME__ in included header must skip direct-mode caching while keeping cached fingerprint"
        );
    }

    #[test]
    fn cache_key_hashes_codegen_env_and_ignores_preprocess_include_env() {
        let parsed = ParsedCcInvocation::parse(&args(&["-O2", "-c", "src/a.c", "-o", "a.o"]))
            .expect("parse")
            .expect("cacheable");
        let key_with = |compiler_env: &[(&str, &str)], ambient_env: &[(&str, &str)]| {
            let ce: Vec<_> = compiler_env
                .iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                .collect();
            let ae: Vec<_> = ambient_env
                .iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                .collect();
            super::cache_key(
                b"clang 16",
                &ce,
                &ae,
                &parsed,
                std::path::Path::new("/work"),
                b"int f(void) { return 1; }\n",
                &[],
            )
        };

        let base = key_with(&[], &[]);
        // Codegen-affecting env vars must distinguish cache keys.
        assert_ne!(
            key_with(&[], &[("MACOSX_DEPLOYMENT_TARGET", "13.0")]),
            key_with(&[], &[("MACOSX_DEPLOYMENT_TARGET", "14.0")])
        );
        for (name, v1, v2) in [
            ("CCC_OVERRIDE_OPTIONS", "+-O2", "+-O3"),
            ("SOURCE_DATE_EPOCH", "1000", "2000"),
            ("DRIVERKIT_DEPLOYMENT_TARGET", "22.0", "23.0"),
            ("CL", "/O1", "/O2"),
            ("_CL_", "/Gy", "/Gy-"),
            ("SDKROOT", "/sdk/13", "/sdk/14"),
        ] {
            assert_ne!(
                key_with(&[], &[(name, v1)]),
                key_with(&[], &[(name, v2)]),
                "{name} must distinguish cache keys"
            );
        }

        // Explicit `compiler_env` overrides ambient env cleanly.
        assert_eq!(
            key_with(
                &[("MACOSX_DEPLOYMENT_TARGET", "14.0")],
                &[("MACOSX_DEPLOYMENT_TARGET", "13.0")]
            ),
            key_with(&[], &[("MACOSX_DEPLOYMENT_TARGET", "14.0")])
        );

        // Pure include-search / toolchain-search env vars stay out of `cache_key`.
        assert_eq!(
            base,
            key_with(
                &[
                    ("PATH", "/custom/bin"),
                    ("INCLUDE", "/worktree-a/inc"),
                    ("LIB", "/worktree-a/lib"),
                ],
                &[
                    ("CPATH", "/worktree-a/cpath"),
                    ("C_INCLUDE_PATH", "/worktree-a/c"),
                    ("CPLUS_INCLUDE_PATH", "/worktree-a/cxx"),
                    ("OBJC_INCLUDE_PATH", "/worktree-a/objc"),
                    ("OBJCPLUS_INCLUDE_PATH", "/worktree-a/objcxx"),
                    ("INCLUDE", "/worktree-a/include"),
                ]
            ),
            "include/toolchain search env vars must not bust preprocessed cache keys"
        );
    }

    /// On macOS, `MACOSX_DEPLOYMENT_TARGET=13.0` vs `14.0` yields identical
    /// `clang --version` and `clang -E` bytes while `otool -l` stamps distinct
    /// `minos` values in the `.o`. `cache_key` must keep them separate.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macosx_deployment_target_produces_distinct_keys_and_minos() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let src = fx.dir.join("target_ver.c");
        std::fs::write(&src, "int target_ver(void) { return 42; }\n").expect("write source");

        let build_for = |target: &str| {
            let obj = fx.dir.join(format!("target_ver_{target}.o"));
            let compile_args = vec![
                OsString::from("-O2"),
                OsString::from("-c"),
                src.clone().into_os_string(),
                OsString::from("-o"),
                obj.clone().into_os_string(),
            ];
            let env = vec![(
                OsString::from("MACOSX_DEPLOYMENT_TARGET"),
                OsString::from(target),
            )];
            (obj, compile_args, env)
        };

        let (obj_13, args_13, env_13) = build_for("13.0");
        let (obj_14, args_14, env_14) = build_for("14.0");

        let key_13 = fx
            .compile_and_store_miss_with_env(
                &args_13,
                &obj_13,
                env_13,
                Vec::new(),
                fx.dir.clone(),
                None,
            )
            .await;
        let key_14 = fx
            .compile_and_store_miss_with_env(
                &args_14,
                &obj_14,
                env_14,
                Vec::new(),
                fx.dir.clone(),
                None,
            )
            .await;
        assert_ne!(
            key_13, key_14,
            "distinct MACOSX_DEPLOYMENT_TARGET values must produce distinct cache keys"
        );

        let otool_13 = async_process::Command::new("otool")
            .args(["-l"])
            .arg(&obj_13)
            .output()
            .await
            .expect("run otool -l on 13.0 object");
        let otool_14 = async_process::Command::new("otool")
            .args(["-l"])
            .arg(&obj_14)
            .output()
            .await
            .expect("run otool -l on 14.0 object");
        assert!(otool_13.status.success() && otool_14.status.success());
        let text_13 = String::from_utf8_lossy(&otool_13.stdout);
        let text_14 = String::from_utf8_lossy(&otool_14.stdout);
        assert!(
            text_13.contains("minos 13.0"),
            "expected minos 13.0 in otool -l output:\n{text_13}"
        );
        assert!(
            text_14.contains("minos 14.0"),
            "expected minos 14.0 in otool -l output:\n{text_14}"
        );
    }

    /// With `-Iearly -Ilate`, adding `early/value.h` shadows `late/value.h`
    /// without modifying the source or `late/value.h`; direct mode must
    /// invalidate and recompile with the new header.
    #[cfg(unix)]
    #[tokio::test]
    async fn direct_mode_invalidates_when_earlier_search_dir_shadows_header() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let early = fx.dir.join("early");
        let late = fx.dir.join("late");
        let src_dir = fx.dir.join("src");
        let build = fx.dir.join("build");
        std::fs::create_dir_all(&early).expect("mkdir early");
        std::fs::create_dir_all(&late).expect("mkdir late");
        std::fs::create_dir_all(&src_dir).expect("mkdir src");
        std::fs::create_dir_all(&build).expect("mkdir build");

        std::fs::write(late.join("value.h"), "#define VALUE 1\n").expect("write late/value.h");
        let src = src_dir.join("demo.c");
        std::fs::write(
            &src,
            "#include \"value.h\"\nint demo(void) { return VALUE; }\n",
        )
        .expect("write demo.c");
        let obj = build.join("demo.o");
        let compile_args = vec![
            OsString::from("-O2"),
            OsString::from("-I"),
            early.clone().into_os_string(),
            OsString::from("-I"),
            late.into_os_string(),
            OsString::from("-c"),
            src.into_os_string(),
            OsString::from("-o"),
            obj.clone().into_os_string(),
        ];

        let key_late = fx.compile_and_store_miss(&compile_args, &obj).await;
        assert!(
            matches!(
                fx.plan(&compile_args),
                super::DaemonCcPlan::DirectCandidate { .. }
            ),
            "unchanged search dirs must hit direct mode"
        );

        // Creating `early/value.h` shadows `late/value.h` -> must invalidate!
        std::fs::write(early.join("value.h"), "#define VALUE 2\n").expect("write early/value.h");
        let super::DaemonCcPlan::NeedPreprocess { .. } = fx.plan(&compile_args) else {
            panic!("adding early/value.h must invalidate direct hit");
        };
        let key_early = fx.compile_and_store_miss(&compile_args, &obj).await;
        assert_ne!(
            key_late, key_early,
            "shadowing header in early/ must produce a new cache key"
        );
    }

    /// Adding a header in the includer's own directory shadows `-Ilate` for
    /// `#include "value.h"` and invalidates direct mode.
    #[cfg(unix)]
    #[tokio::test]
    async fn direct_mode_invalidates_when_includer_dir_shadows_quoted_include() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let late = fx.dir.join("late");
        let src_dir = fx.dir.join("src");
        let build = fx.dir.join("build");
        std::fs::create_dir_all(&late).expect("mkdir late");
        std::fs::create_dir_all(&src_dir).expect("mkdir src");
        std::fs::create_dir_all(&build).expect("mkdir build");

        std::fs::write(late.join("value.h"), "#define VALUE 1\n").expect("write late/value.h");
        let src = src_dir.join("demo.c");
        std::fs::write(
            &src,
            "#include \"value.h\"\nint demo(void) { return VALUE; }\n",
        )
        .expect("write demo.c");
        let obj = build.join("demo.o");
        let compile_args = vec![
            OsString::from("-O2"),
            OsString::from("-I"),
            late.into_os_string(),
            OsString::from("-c"),
            src.into_os_string(),
            OsString::from("-o"),
            obj.clone().into_os_string(),
        ];

        let key_late = fx.compile_and_store_miss(&compile_args, &obj).await;
        assert!(matches!(
            fx.plan(&compile_args),
            super::DaemonCcPlan::DirectCandidate { .. }
        ));

        std::fs::write(src_dir.join("value.h"), "#define VALUE 9\n").expect("write src/value.h");
        let super::DaemonCcPlan::NeedPreprocess { .. } = fx.plan(&compile_args) else {
            panic!("adding value.h beside source must invalidate direct hit");
        };
        let key_local = fx.compile_and_store_miss(&compile_args, &obj).await;
        assert_ne!(key_late, key_local);
    }

    /// `#if __has_include("opt.h")` invalidates a direct hit as soon as
    /// `early/opt.h` is created on disk.
    #[cfg(unix)]
    #[tokio::test]
    async fn direct_mode_invalidates_when_has_include_header_appears() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let early = fx.dir.join("early");
        let build = fx.dir.join("build");
        std::fs::create_dir_all(&early).expect("mkdir early");
        std::fs::create_dir_all(&build).expect("mkdir build");

        let src = fx.dir.join("opt.c");
        std::fs::write(
            &src,
            concat!(
                "#if defined(__has_include)\n",
                "#if __has_include(\"opt.h\")\n",
                "#include \"opt.h\"\n",
                "#else\n",
                "#define OPT_VAL 1\n",
                "#endif\n",
                "#endif\n",
                "int opt_val(void) { return OPT_VAL; }\n",
            ),
        )
        .expect("write opt.c");
        let obj = build.join("opt.o");
        let compile_args = vec![
            OsString::from("-O2"),
            OsString::from("-I"),
            early.clone().into_os_string(),
            OsString::from("-c"),
            src.into_os_string(),
            OsString::from("-o"),
            obj.clone().into_os_string(),
        ];

        let key_before = fx.compile_and_store_miss(&compile_args, &obj).await;
        assert!(matches!(
            fx.plan(&compile_args),
            super::DaemonCcPlan::DirectCandidate { .. }
        ));

        std::fs::write(early.join("opt.h"), "#define OPT_VAL 2\n").expect("write early/opt.h");
        let super::DaemonCcPlan::NeedPreprocess { .. } = fx.plan(&compile_args) else {
            panic!("creating early/opt.h must invalidate __has_include direct hit");
        };
        let key_after = fx.compile_and_store_miss(&compile_args, &obj).await;
        assert_ne!(key_before, key_after);

        // Also cover probe-only `__has_include` (where the `#if` body does NOT
        // `#include "probe.h"`): deleting `probe.h` must not hit stale direct cache.
        let probe_src = fx.dir.join("probe_only.c");
        std::fs::write(early.join("probe.h"), "/* present */\n").expect("write early/probe.h");
        std::fs::write(
            &probe_src,
            concat!(
                "#if defined(__has_include)\n",
                "#if __has_include(\"probe.h\")\n",
                "#define PROBE_VAL 2\n",
                "#else\n",
                "#define PROBE_VAL 1\n",
                "#endif\n",
                "#endif\n",
                "int probe_val(void) { return PROBE_VAL; }\n",
            ),
        )
        .expect("write probe_only.c");
        let probe_obj = build.join("probe_only.o");
        let probe_args = vec![
            OsString::from("-O2"),
            OsString::from("-I"),
            early.clone().into_os_string(),
            OsString::from("-c"),
            probe_src.into_os_string(),
            OsString::from("-o"),
            probe_obj.clone().into_os_string(),
        ];
        let key_present = fx.compile_and_store_miss(&probe_args, &probe_obj).await;
        std::fs::remove_file(early.join("probe.h")).expect("remove early/probe.h");
        let super::DaemonCcPlan::NeedPreprocess { .. } = fx.plan(&probe_args) else {
            panic!("deleting probe-only __has_include target must not serve stale direct hit");
        };
        let key_deleted = fx.compile_and_store_miss(&probe_args, &probe_obj).await;
        assert_ne!(key_present, key_deleted);
    }

    /// Cross-`OUT_DIR` direct hit portability (`stow#1739`): when `-I <OUT_DIR>/early`
    /// and `-I <OUT_DIR>/late` are in the search chain, `absent_includes` stores
    /// `<STOW_OUT_DIR>/early/value.h`, allowing a second `OUT_DIR` to get a direct
    /// hit AND invalidating if `early/value.h` is created in that second `OUT_DIR`.
    #[cfg(unix)]
    #[tokio::test]
    async fn direct_mode_absent_includes_stay_portable_across_out_dirs() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let out_a = fx.dir.join("target-a/out");
        let out_b = fx.dir.join("target-b/out");
        for out in [&out_a, &out_b] {
            std::fs::create_dir_all(out.join("early")).expect("mkdir early");
            std::fs::create_dir_all(out.join("late")).expect("mkdir late");
            std::fs::create_dir_all(out.join("work")).expect("mkdir work");
            std::fs::write(out.join("late/value.h"), "#define VALUE 7\n").expect("write value.h");
            std::fs::write(
                out.join("work/demo.c"),
                "#include \"value.h\"\nint demo(void) { return VALUE; }\n",
            )
            .expect("write demo.c");
        }

        let make_args = |out: &std::path::Path| {
            vec![
                OsString::from("-O2"),
                OsString::from("-I"),
                out.join("early").into_os_string(),
                OsString::from("-I"),
                out.join("late").into_os_string(),
                OsString::from("-c"),
                out.join("work/demo.c").into_os_string(),
                OsString::from("-o"),
                out.join("demo.o").into_os_string(),
            ]
        };

        let args_a = make_args(&out_a);
        let key_a = fx
            .compile_and_store_miss_with_env(
                &args_a,
                &out_a.join("demo.o"),
                Vec::new(),
                Vec::new(),
                out_a.join("work"),
                Some(out_a.clone().into_os_string()),
            )
            .await;

        let args_b = make_args(&out_b);
        let super::DaemonCcPlan::DirectCandidate { matched, .. } = fx.plan_with_env(
            &args_b,
            Vec::new(),
            Vec::new(),
            out_b.join("work"),
            Some(out_b.clone().into_os_string()),
        ) else {
            panic!("distinct OUT_DIR with identical headers must hit direct mode");
        };
        assert_eq!(matched.cache_key, key_a);

        // Creating `early/value.h` under `out_b` must invalidate `out_b`'s direct hit.
        std::fs::write(out_b.join("early/value.h"), "#define VALUE 99\n")
            .expect("write out_b/early/value.h");
        assert!(
            matches!(
                fx.plan_with_env(
                    &args_b,
                    Vec::new(),
                    Vec::new(),
                    out_b.join("work"),
                    Some(out_b.clone().into_os_string()),
                ),
                super::DaemonCcPlan::NeedPreprocess { .. }
            ),
            "creating shadowing header under second OUT_DIR must invalidate direct hit"
        );
    }

    #[test]
    fn include_scanner_handles_comments_continuations_and_macro_includes() {
        let normal = concat!(
            "/* #include MACRO_IN_COMMENT */\n",
            "// #include ALSO_IN_COMMENT\n",
            "#ifndef __has_include\n",
            "#define __has_include(x) 0\n",
            "#endif\n",
            "const char *raw = R\"(\n",
            "#include RAW_STRING_FAKE\n",
            ")\";\n",
            "#\\\n",
            "include /* mid */ \"local.h\"\n",
            "#include_next <sys/types.h>\n",
            "#if defined(__has_include) && __has_include( \\\n",
            "    <opt/feat.h>)\n",
            "#elif __has_include_next(\"next.h\")\n",
            "#endif\n",
        );
        assert_eq!(
            super::scan_file_includes(normal.as_bytes()),
            super::ScanFileIncludes::Static(vec![
                super::ScannedInclude {
                    kind: super::IncludeDirectiveKind::Normal,
                    style: super::IncludeStyle::Quoted,
                    probe_only: false,
                    path: "local.h".to_owned(),
                },
                super::ScannedInclude {
                    kind: super::IncludeDirectiveKind::Next,
                    style: super::IncludeStyle::Angled,
                    probe_only: false,
                    path: "sys/types.h".to_owned(),
                },
                super::ScannedInclude {
                    kind: super::IncludeDirectiveKind::Normal,
                    style: super::IncludeStyle::Angled,
                    probe_only: true,
                    path: "opt/feat.h".to_owned(),
                },
                super::ScannedInclude {
                    kind: super::IncludeDirectiveKind::Next,
                    style: super::IncludeStyle::Quoted,
                    probe_only: true,
                    path: "next.h".to_owned(),
                },
            ])
        );

        // Computed/macro includes fail safe.
        assert_eq!(
            super::scan_file_includes(b"#include MY_HEADER\n"),
            super::ScanFileIncludes::Computed
        );
        assert_eq!(
            super::scan_file_includes(b"#if __has_include(MY_HEADER)\n#endif\n"),
            super::ScanFileIncludes::Computed
        );
        assert_eq!(
            super::scan_file_includes(b"#define CHECK(x) __has_include(x)\n"),
            super::ScanFileIncludes::Computed
        );
    }

    #[test]
    fn header_search_chain_rejects_split_search_and_headermaps() {
        let parse = |extra: &[&str]| {
            let mut argv = extra.to_vec();
            argv.extend(["-c", "a.c", "-o", "a.o"]);
            ParsedCcInvocation::parse(&args(&argv))
                .expect("parse")
                .expect("cacheable")
        };
        let cwd = std::path::Path::new("/work");

        assert!(
            super::HeaderSearchChain::from_invocation(&parse(&["-I-"]), &[], &[], cwd).is_none(),
            "-I- must skip direct manifest recording"
        );
        assert!(
            super::HeaderSearchChain::from_invocation(
                &parse(&["-I", "/work/headers.hmap"]),
                &[],
                &[],
                cwd
            )
            .is_none(),
            ".hmap headermap must skip direct manifest recording"
        );
        assert!(
            super::HeaderSearchChain::from_invocation(
                &parse(&["-iquote", "/work/Project.HMAP"]),
                &[],
                &[],
                cwd
            )
            .is_none(),
            "case-insensitive .hmap headermap must skip direct manifest recording"
        );
    }
}
