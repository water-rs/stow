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
use crate::daemon::wrapper::{CcDiagnostics, CcDirectPreprocessData};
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
    "--target",
    "-arch",
    "-isysroot",
    "--sysroot",
    "-B",
    "-mllvm",
    "-working-directory",
    "-ivfsoverlay",
    "-specs",
    "-dumpbase",
    "-dumpdir",
    "-imultilib",
    "-isystem-after",
    "-iwithsysroot",
    "-iframeworkwithsysroot",
    "--param",
    "-Xpreprocessor",
    "-Xclang",
    "-Xlinker",
    "-Xassembler",
];

/// Maximum size per stream (`stdout` or `stderr`) captured and stored alongside
/// a cached C/C++ object. Compiles that exceed this cap still forward live
/// output to the caller and skip cache storage rather than replaying truncated
/// diagnostics.
pub const MAX_CACHED_CC_DIAGNOSTIC_BYTES: usize = 4 * 1024 * 1024;

/// Schema version for local `local/cc/<cache_key>.diag.json` sidecar files.
const CC_DIAGNOSTICS_SCHEMA_VERSION: u32 = 1;

/// Canonical placeholder substituted for ephemeral Cargo `OUT_DIR` prefixes in
/// C/C++ cache keys (stow#1739).
const STOW_OUT_DIR_PLACEHOLDER: &str = "<STOW_OUT_DIR>";

/// Driver language role inferred from the invoked compiler basename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DriverRole {
    C,
    Cxx,
    Msvc,
    Other,
}

impl DriverRole {
    const fn tag(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cxx => "cxx",
            Self::Msvc => "msvc",
            Self::Other => "other",
        }
    }
}

fn compiler_file_name(compiler: &OsStr) -> Option<String> {
    let raw = compiler.to_str()?;
    let name = raw.rsplit(['/', '\\']).next().filter(|s| !s.is_empty())?;
    Some(name.to_owned())
}

fn driver_identity(compiler: &OsStr) -> (DriverRole, String) {
    let Some(name) = compiler_file_name(compiler) else {
        return (DriverRole::Other, String::new());
    };
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    let role = if stem == "cl"
        || stem == "clang-cl"
        || stem.starts_with("clang-cl-")
        || stem.ends_with("-clang-cl")
    {
        DriverRole::Msvc
    } else if stem.contains("++")
        || stem == "cxx"
        || stem.ends_with("-cxx")
        || stem == "icpx"
        || stem == "dpcpp"
    {
        DriverRole::Cxx
    } else if stem == "cc"
        || stem == "gcc"
        || stem == "clang"
        || stem == "c89"
        || stem == "c99"
        || stem == "c11"
        || stem == "c17"
        || stem == "icx"
        || stem == "tcc"
        || stem.starts_with("gcc-")
        || stem.starts_with("clang-")
        || stem.ends_with("-cc")
        || stem.ends_with("-gcc")
        || stem.ends_with("-clang")
        || stem.contains("-gcc-")
        || stem.contains("-clang-")
    {
        DriverRole::C
    } else {
        DriverRole::Other
    };
    #[cfg(windows)]
    let normalized_name = stem.to_owned();
    #[cfg(not(windows))]
    let normalized_name = name;
    (role, normalized_name)
}

/// Whether `compiler` is an MSVC-style driver (`cl.exe` or `clang-cl`) whose
/// flag grammar collides with GCC/Clang options (`/Fo`, `-MD`, `-MT`, `-MTd`,
/// `-MP`, etc.) and must pass through rather than being parsed as GCC/Clang.
#[must_use]
pub fn is_msvc_style_driver(compiler: &OsStr) -> bool {
    driver_identity(compiler).0 == DriverRole::Msvc
}

/// Source input language resolved from `-x <lang>` or the source file's
/// extension. Distinguishes inputs that must run through `cc -E` from
/// non-preprocessed inputs (`.i`, `.ii`, `.mi`, `.mii`, `.s`, `-x assembler`,
/// `-x *-cpp-output`) that must hash raw source bytes directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputLanguage {
    C,
    Cxx,
    ObjectiveC,
    ObjectiveCxx,
    AssemblerWithCpp,
    Assembler,
    CppOutput,
    CxxCppOutput,
    ObjcCppOutput,
    ObjcCxxCppOutput,
    Other(String),
}

impl InputLanguage {
    /// Whether the compiler runs the C preprocessor (`cc -E`) on this input.
    #[must_use]
    pub const fn needs_preprocess(&self) -> bool {
        !matches!(
            self,
            Self::Assembler
                | Self::CppOutput
                | Self::CxxCppOutput
                | Self::ObjcCppOutput
                | Self::ObjcCxxCppOutput
        )
    }

    /// Whether this input is assembly (`.s`, `.S`, `.sx`, `-x assembler`,
    /// `-x assembler-with-cpp`) where assembler `.include` directives load
    /// untracked external files.
    #[must_use]
    pub const fn is_assembly(&self) -> bool {
        matches!(self, Self::Assembler | Self::AssemblerWithCpp)
    }

    /// Explicit language tag hashed into cache keys so identical bytes in
    /// different languages never collide.
    #[must_use]
    pub const fn tag(&self) -> &str {
        match self {
            Self::C => "c",
            Self::Cxx => "c++",
            Self::ObjectiveC => "objective-c",
            Self::ObjectiveCxx => "objective-c++",
            Self::AssemblerWithCpp => "assembler-with-cpp",
            Self::Assembler => "assembler",
            Self::CppOutput => "cpp-output",
            Self::CxxCppOutput => "c++-cpp-output",
            Self::ObjcCppOutput => "objective-c-cpp-output",
            Self::ObjcCxxCppOutput => "objective-c++-cpp-output",
            Self::Other(tag) => tag.as_str(),
        }
    }

    fn from_x_flag(lang: &str) -> Option<Self> {
        match lang {
            "c" => Some(Self::C),
            "c++" => Some(Self::Cxx),
            "objective-c" => Some(Self::ObjectiveC),
            "objective-c++" => Some(Self::ObjectiveCxx),
            "assembler-with-cpp" => Some(Self::AssemblerWithCpp),
            "assembler" => Some(Self::Assembler),
            "cpp-output" => Some(Self::CppOutput),
            "c++-cpp-output" => Some(Self::CxxCppOutput),
            "objective-c-cpp-output" => Some(Self::ObjcCppOutput),
            "objective-c++-cpp-output" => Some(Self::ObjcCxxCppOutput),
            _ => None,
        }
    }

    fn from_source_path(path: &Path) -> Option<Self> {
        match path.extension().and_then(OsStr::to_str)? {
            "c" => Some(Self::C),
            "cc" | "cp" | "cxx" | "cpp" | "CPP" | "c++" | "C" => Some(Self::Cxx),
            "m" => Some(Self::ObjectiveC),
            "mm" | "M" => Some(Self::ObjectiveCxx),
            "S" | "sx" => Some(Self::AssemblerWithCpp),
            "s" => Some(Self::Assembler),
            "i" => Some(Self::CppOutput),
            "ii" => Some(Self::CxxCppOutput),
            "mi" => Some(Self::ObjcCppOutput),
            "mii" => Some(Self::ObjcCxxCppOutput),
            "h" | "hh" | "hpp" | "hxx" | "h++" | "H" | "pch" | "gch" | "pcm" | "o" | "obj"
            | "a" | "so" | "dylib" | "ll" | "bc" => None,
            other => Some(Self::Other(format!("ext:{other}"))),
        }
    }
}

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
    pub input_language: InputLanguage,
    pub depfile: Option<DepfileRequest>,
    pub preprocess_args: Vec<OsString>,
    pub compile_hash_args: Vec<OsString>,
    pub direct_preprocess_args: Vec<DirectPreprocessArg>,
    /// Whether direct-mode manifest caching is sound for this invocation
    /// (false for non-preprocessed inputs, `-imacros`, `-working-directory`,
    /// `-ivfsoverlay`, `-specs`, `-isystem-after`, `-iwithsysroot`, or
    /// `-Wp,-M...` / `-Xpreprocessor -M...`).
    pub direct_eligible: bool,
    /// Whether the object records the compile-time working directory
    /// (`DW_AT_comp_dir`), so the directory is part of its identity.
    pub records_working_dir: bool,
    /// Whether the invocation uses host-specific CPU tuning (`-march=native`,
    /// `-mcpu=native`, `-mtune=native`), keeping it locally cacheable while
    /// blocking cross-machine remote bucket upload.
    pub uses_native_cpu: bool,
}

/// Ambient environment variables that can affect compiler fingerprinting or
/// driver selection (e.g. macOS `xcrun` shims, Clang driver/config overrides,
/// MSVC `CL`/`_CL_`, GCC driver prefix).
const FINGERPRINT_ENV_VARS: &[&str] = &[
    "APPLE_SDK_PLATFORM",
    "APPLE_SDK_VERSION_OVERRIDE",
    "CCC_OVERRIDE_OPTIONS",
    "CL",
    "CLANG_CONFIG_FILE_SYSTEM_DIR",
    "CLANG_CONFIG_FILE_USER_DIR",
    "COMPILER_PATH",
    "DEVELOPER_DIR",
    "GCC_EXEC_PREFIX",
    "SDKROOT",
    "TOOLCHAINS",
    "_CL_",
];

/// Ambient environment variables that can alter object code generation beyond
/// `cc -E` output and `cc --version` stdout (deployment targets, SDK/driver
/// selection, Clang config directories, driver option overrides,
/// reproducible-build epoch).
const CODEGEN_ENV_VARS: &[&str] = &[
    "APPLE_SDK_PLATFORM",
    "APPLE_SDK_VERSION_OVERRIDE",
    "CCC_OVERRIDE_OPTIONS",
    "CL",
    "CLANG_CONFIG_FILE_SYSTEM_DIR",
    "CLANG_CONFIG_FILE_USER_DIR",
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

/// Environment variables that inject unseen compiler/preprocessor flags or
/// config files and therefore disable direct-mode manifest caching.
const DIRECT_DISABLE_ENV_VARS: &[&str] = &[
    "CCC_OVERRIDE_OPTIONS",
    "CL",
    "_CL_",
    "CLANG_CONFIG_FILE_USER_DIR",
    "CLANG_CONFIG_FILE_SYSTEM_DIR",
];

/// Environment variables that produce side-effect files or diagnostic output
/// stow does not replicate, forcing passthrough to the real compiler.
const PASSTHROUGH_ENV_VARS: &[&str] = &[
    "DEPENDENCIES_OUTPUT",
    "SUNPRO_DEPENDENCIES",
    "CC_PRINT_HEADERS",
    "CC_PRINT_HEADERS_FORMAT",
    "CC_PRINT_HEADERS_FILTERING",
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

fn has_any_env_var(
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    names: &[&str],
) -> bool {
    compiler_env
        .iter()
        .chain(ambient_env.iter())
        .any(|(key, _)| names.iter().any(|&name| env_name_matches(key, name)))
}

fn has_passthrough_env(
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
) -> bool {
    has_any_env_var(compiler_env, ambient_env, PASSTHROUGH_ENV_VARS)
}

fn has_direct_disable_env(
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
) -> bool {
    has_any_env_var(compiler_env, ambient_env, DIRECT_DISABLE_ENV_VARS)
}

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
        .chain(PASSTHROUGH_ENV_VARS.iter())
    {
        if let Some(value) = std::env::var_os(name) {
            pairs.push((OsString::from(name), value));
        }
    }
    pairs.sort_by(|left, right| left.0.cmp(&right.0));
    pairs.dedup_by(|left, right| left.0 == right.0);
    pairs
}

/// Minimum file age before the daemon trusts its in-memory `(stat) -> (sha256,
/// has_time_macro)` memo instead of re-reading and hashing the file bytes.
/// Freshly written files (e.g. build-script generated headers or rapid test
/// edits) are always hashed directly so coarse filesystem mtime ticks can
/// never produce a stale hit.
#[cfg(unix)]
const FILE_MEMO_MIN_AGE: Duration = Duration::from_secs(2);
const MAX_CACHED_FINGERPRINTS: usize = 256;
const MAX_CACHED_FILE_HASHES: usize = 16_384;
const DIRECT_MANIFEST_SCHEMA_VERSION: u32 = 4;
const MAX_DIRECT_MANIFEST_ENTRIES: usize = 16;
const MAX_DIRECT_DEPFILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIRECT_MANIFEST_FILES: usize = 8_192;
const DIRECT_MANIFEST_PRUNE_INTERVAL: u64 = 256;

/// Identity of a resolved compiler binary + its fingerprint-affecting
/// environment, used as the key into [`CcDaemonCache`]'s fingerprint table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CompilerFingerprintKey {
    /// Resolved executable path before canonicalization, preserving multi-call
    /// symlink names such as `clang` vs `clang++` and `/usr/bin/cc` vs
    /// `/usr/bin/c++`.
    invoked_path: PathBuf,
    /// Canonicalized real path of the compiler binary on disk (for macOS
    /// `/usr/bin/*` xcrun shims, resolved through `xcrun --find` and then
    /// canonicalized so Xcode/CLT upgrades invalidate the key).
    real_path: PathBuf,
    /// Canonicalized Apple SDK path for macOS xcrun shims, if resolved.
    apple_sdk_path: Option<PathBuf>,
    /// Identity of the binary from which the compiler probes were taken.
    binary_digest: [u8; 32],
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

    /// Canonicalized real compiler binary path on disk.
    #[must_use]
    pub fn real_path(&self) -> &Path {
        &self.real_path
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
    #[cfg(windows)]
    creation_time_ns: i128,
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
        #[cfg(windows)]
        {
            let creation_time_ns = system_time_nanos(meta.created().ok()?);
            Some(Self {
                creation_time_ns,
                mtime_ns,
                size: meta.len(),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Some(Self {
                mtime_ns,
                size: meta.len(),
            })
        }
    }
}

#[derive(Debug, Clone)]
struct FileHashMemo {
    stamp: FileStatStamp,
    hash: HashedFile,
    scan: Option<(InputLanguage, Arc<[ScannedInclude]>)>,
}

#[derive(Debug, Clone, Copy)]
struct HashedFile {
    size: u64,
    sha256: [u8; 32],
    has_time_macro: bool,
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct XcrunCacheKey {
    invoked_path: PathBuf,
    sorted_env_hash: [u8; 32],
    xcode_select_link: Option<PathBuf>,
    has_clt: bool,
    has_xcode: bool,
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
struct XcrunResolution {
    real_path: PathBuf,
    apple_sdk_path: Option<PathBuf>,
}

/// Daemon-resident in-memory caches for C/C++ direct mode:
/// - compiler fingerprints keyed by driver paths, SDK, executable digest and environment
/// - settled-file `(size, sha256, has_time_macro)` memos for headers and sources
///
/// Shared across every session on one cache directory through `CacheDirHandles`.
#[derive(Debug, Clone, Default)]
pub struct CcDaemonCache {
    inner: Arc<CcDaemonCacheInner>,
}

#[derive(Debug, Default)]
struct CcDaemonCacheInner {
    fingerprints:
        crate::probe_memo::ProbeMemo<CompilerFingerprintKey, Vec<u8>, MAX_CACHED_FINGERPRINTS>,
    file_hashes: RwLock<HashMap<PathBuf, FileHashMemo>>,
    #[cfg(target_os = "macos")]
    xcrun_resolutions: RwLock<HashMap<XcrunCacheKey, XcrunResolution>>,
    manifest_writes: AtomicU64,
    compilers: crate::toolchain::CompilerContext,
}

impl CcDaemonCache {
    #[must_use]
    pub(crate) fn with_compilers(compilers: crate::toolchain::CompilerContext) -> Self {
        Self {
            inner: Arc::new(CcDaemonCacheInner {
                compilers,
                ..CcDaemonCacheInner::default()
            }),
        }
    }

    /// Process-wide daemon gate coordinating executable writes with subprocess
    /// spawns on Unix.
    #[must_use]
    pub fn exec_write_gate(&self) -> &crate::wrapper_shim::ExecWriteGate {
        &self.inner.compilers.exec_write_gate
    }
    /// Look up a previously cached compiler fingerprint.
    #[must_use]
    pub fn get_fingerprint(&self, key: &CompilerFingerprintKey) -> Option<Vec<u8>> {
        self.inner.fingerprints.get(key)
    }

    /// Record a compiler fingerprint in the daemon cache.
    pub fn insert_fingerprint(&self, key: CompilerFingerprintKey, fingerprint: Vec<u8>) {
        self.inner.fingerprints.insert(key, fingerprint);
    }

    #[cfg(target_os = "macos")]
    fn get_xcrun_resolution(&self, key: &XcrunCacheKey) -> Option<XcrunResolution> {
        self.inner
            .xcrun_resolutions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    #[cfg(target_os = "macos")]
    fn insert_xcrun_resolution(&self, key: XcrunCacheKey, resolution: XcrunResolution) {
        let mut map = self
            .inner
            .xcrun_resolutions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= MAX_CACHED_FINGERPRINTS && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, resolution);
    }

    fn get_file_hash(&self, path: &Path) -> Option<FileHashMemo> {
        self.inner
            .file_hashes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
            .cloned()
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

fn now_unix_nanos() -> i64 {
    i64::try_from(system_time_nanos(SystemTime::now())).unwrap_or(i64::MAX)
}

/// Whether `meta` shows a modification or metadata change at or after
/// `threshold_ns` (Unix `mtime` or `ctime`; Windows `modified` or `created`),
/// or if timestamps cannot be read.
fn file_modified_at_or_after(meta: &std::fs::Metadata, threshold_ns: i64) -> bool {
    let threshold = i128::from(threshold_ns);
    let Ok(modified) = meta.modified() else {
        return true;
    };
    if system_time_nanos(modified) >= threshold {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
        ctime_ns >= threshold
    }
    #[cfg(windows)]
    {
        let Ok(created) = meta.created() else {
            return true;
        };
        system_time_nanos(created) >= threshold
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Whether a file's timestamps are settled old enough for the daemon to trust
/// its in-memory `(stat) -> (sha256, has_time_macro)` memo. Checks BOTH `mtime`
/// and `ctime` on Unix; conservatively returns `false` on Windows because
/// `std::fs::Metadata` carries no volume-unique file identity.
fn is_settled_mtime(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let now_ns = system_time_nanos(SystemTime::now());
        let min_age_ns = i128::try_from(FILE_MEMO_MIN_AGE.as_nanos()).unwrap_or(i128::MAX);
        let Ok(mtime) = meta.modified() else {
            return false;
        };
        let mtime_ns = system_time_nanos(mtime);
        let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
        now_ns.saturating_sub(mtime_ns) >= min_age_ns
            && now_ns.saturating_sub(ctime_ns) >= min_age_ns
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

fn fingerprint_env_hash(
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"stow-cc-fp-env-v2");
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
    hasher.finalize().into()
}

#[cfg(target_os = "macos")]
fn is_apple_xcrun_shim(canonical_path: &Path) -> bool {
    canonical_path.parent() == Some(Path::new("/usr/bin"))
}

#[cfg(target_os = "macos")]
fn configure_xcrun_env(
    cmd: &mut std::process::Command,
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
) {
    const XCRUN_VARS: &[&str] = &[
        "DEVELOPER_DIR",
        "TOOLCHAINS",
        "SDKROOT",
        "APPLE_SDK_PLATFORM",
        "APPLE_SDK_VERSION_OVERRIDE",
    ];
    for &var in XCRUN_VARS {
        cmd.env_remove(var);
    }
    for (k, v) in ambient_env {
        if XCRUN_VARS.iter().any(|&name| env_name_matches(k, name)) {
            cmd.env(k, v);
        }
    }
    for (k, v) in compiler_env {
        if XCRUN_VARS.iter().any(|&name| env_name_matches(k, name)) {
            cmd.env(k, v);
        }
    }
}

#[cfg(target_os = "macos")]
fn probe_xcrun_shim_blocking(
    invoked_path: &Path,
    canonical_invoked: &Path,
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> XcrunResolution {
    let tool_name = invoked_path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("cc");
    let mut find_cmd = std::process::Command::new("/usr/bin/xcrun");
    find_cmd.arg("--find").arg(tool_name);
    configure_xcrun_env(&mut find_cmd, compiler_env, ambient_env);
    let real_path = exec_write_gate
        .output_command(&mut find_cmd)
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .and_then(|found| std::fs::canonicalize(&found).ok().or(Some(found)))
        .unwrap_or_else(|| canonical_invoked.to_path_buf());

    let mut sdk_cmd = std::process::Command::new("/usr/bin/xcrun");
    sdk_cmd.arg("--show-sdk-path");
    configure_xcrun_env(&mut sdk_cmd, compiler_env, ambient_env);
    let apple_sdk_path = exec_write_gate
        .output_command(&mut sdk_cmd)
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .map(|sdk| std::fs::canonicalize(&sdk).unwrap_or(sdk));

    XcrunResolution {
        real_path,
        apple_sdk_path,
    }
}

fn resolve_real_compiler_binary(
    invoked_path: &Path,
    sorted_env_hash: [u8; 32],
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    cc_cache: Option<&CcDaemonCache>,
) -> Option<(PathBuf, Option<PathBuf>)> {
    let canonical_invoked = std::fs::canonicalize(invoked_path).ok()?;
    #[cfg(target_os = "macos")]
    {
        if is_apple_xcrun_shim(&canonical_invoked) {
            let cache_key = XcrunCacheKey {
                invoked_path: invoked_path.to_path_buf(),
                sorted_env_hash,
                xcode_select_link: std::fs::read_link("/var/db/xcode_select_link").ok(),
                has_clt: std::fs::metadata("/Library/Developer/CommandLineTools").is_ok(),
                has_xcode: std::fs::metadata("/Applications/Xcode.app/Contents/Developer").is_ok(),
            };
            if let Some(cached) = cc_cache.and_then(|cache| cache.get_xcrun_resolution(&cache_key))
            {
                return Some((cached.real_path, cached.apple_sdk_path));
            }
            let fallback_gate = crate::wrapper_shim::ExecWriteGate::default();
            let gate = cc_cache.map_or(&fallback_gate, CcDaemonCache::exec_write_gate);
            let resolution = probe_xcrun_shim_blocking(
                invoked_path,
                &canonical_invoked,
                compiler_env,
                ambient_env,
                gate,
            );
            if let Some(cache) = cc_cache {
                cache.insert_xcrun_resolution(cache_key, resolution.clone());
            }
            return Some((resolution.real_path, resolution.apple_sdk_path));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (sorted_env_hash, compiler_env, ambient_env, cc_cache);
    Some((canonical_invoked, None))
}

/// Resolve `compiler` against `compiler_env`'s `PATH` (if overridden) or
/// `path_env` in `cwd`, stat its canonical binary (resolving macOS `/usr/bin/*`
/// xcrun shims to the real toolchain binary), and build its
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
    resolve_compiler_fingerprint_key_in_cache(
        None,
        compiler,
        compiler_env,
        ambient_env,
        path_env,
        cwd,
    )
}

/// Like [`resolve_compiler_fingerprint_key`], reusing `cc_cache`'s in-memory
/// macOS `xcrun` lookup cache when provided.
#[must_use]
pub fn resolve_compiler_fingerprint_key_in_cache(
    cc_cache: Option<&CcDaemonCache>,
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
    let sorted_env_hash = fingerprint_env_hash(compiler_env, ambient_env);
    let (real_path, apple_sdk_path) = resolve_real_compiler_binary(
        &invoked_path,
        sorted_env_hash,
        compiler_env,
        ambient_env,
        cc_cache,
    )?;
    let binary_digest = cc_cache
        .map_or_else(
            || crate::toolchain::blake3_file_uncached(&real_path),
            |cache| cache.inner.compilers.hashes.hash_file(&real_path),
        )
        .ok()?;
    Some(CompilerFingerprintKey {
        invoked_path,
        real_path,
        apple_sdk_path,
        binary_digest,
        sorted_env_hash,
    })
}

/// Whether raw C/C++ source or header bytes reference `__DATE__`, `__TIME__`,
/// or `__TIMESTAMP__`, splicing line continuations (`\` + optional horizontal
/// whitespace + `\n`) first so split spellings like `__TI\\\nME__` are caught.
fn contains_time_macro(bytes: &[u8]) -> bool {
    const TOKENS: &[&[u8]] = &[b"__DATE__", b"__TIME__", b"__TIMESTAMP__"];
    let owned;
    let haystack = if bytes.contains(&b'\\') {
        owned = splice_line_continuations(bytes);
        owned.as_slice()
    } else {
        bytes
    };
    let mut i = 0;
    while i + 8 <= haystack.len() {
        let Some(rel) = haystack[i..].iter().position(|&byte| byte == b'_') else {
            return false;
        };
        i += rel;
        if haystack.get(i + 1) == Some(&b'_') {
            let tail = &haystack[i..];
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
    Some(file_snapshot(path, cache, None)?.hash)
}

/// Resolve search paths separately for each invocation. Only the lexical
/// directives depend solely on the hashed bytes and the input language.
fn manifest_input(
    path: &Path,
    cache: &CcDaemonCache,
    start: i64,
    language: &InputLanguage,
) -> Option<(HashedFile, Arc<[ScannedInclude]>)> {
    let memo = file_snapshot(path, cache, Some((start, language)))?;
    let (_, directives) = memo.scan?;
    Some((memo.hash, directives))
}

fn file_snapshot(
    path: &Path,
    cache: &CcDaemonCache,
    recording: Option<(i64, &InputLanguage)>,
) -> Option<FileHashMemo> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    if let Some((threshold, _)) = recording
        && file_modified_at_or_after(&meta, threshold)
    {
        return None;
    }
    let stamp = FileStatStamp::from_metadata(&meta)?;
    if is_settled_mtime(&meta)
        && let Some(memo) = cache.get_file_hash(path)
        && memo.stamp == stamp
        && recording.is_none_or(|(_, language)| {
            memo.scan
                .as_ref()
                .is_some_and(|(cached, _)| cached == language)
        })
    {
        return Some(memo);
    }

    let mut file = open_regular_for_hash(path).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() || FileStatStamp::from_metadata(&fd_meta)? != stamp {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(fd_meta.len()).unwrap_or(0));
    std::io::Read::read_to_end(&mut file, &mut bytes).ok()?;
    if stamp.size != u64::try_from(bytes.len()).ok()?
        || FileStatStamp::from_metadata(&file.metadata().ok()?)? != stamp
    {
        return None;
    }
    let hash = HashedFile {
        size: stamp.size,
        sha256: Sha256::digest(&bytes).into(),
        has_time_macro: contains_time_macro(&bytes),
    };
    let scan = if let Some((_, language)) = recording {
        if hash.has_time_macro {
            return None;
        }
        let ScanFileIncludes::Static(directives) = scan_file_includes(&bytes, language) else {
            return None;
        };
        Some((language.clone(), Arc::from(directives)))
    } else {
        None
    };
    let memo = FileHashMemo { stamp, hash, scan };
    if is_settled_mtime(&meta) {
        cache.insert_file_hash(path.to_path_buf(), memo.clone());
    }
    Some(memo)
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
    // An older manifest can refer to an object stored by an unbound report.
    hasher.update(b"stow-cc-direct-v4");
    if codegen_input_paths(&parsed.compile_hash_args)
        .next()
        .is_some()
    {
        hasher.update(b"codegen-files");
    }
    hash_bytes(&mut hasher, compiler_fingerprint);
    hasher.update(b"input-language");
    hash_str(&mut hasher, parsed.input_language.tag());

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
    /// Timestamp captured before preprocessing started; any source or header
    /// modified at or after this instant blocks direct-manifest recording.
    pub start_of_compilation_ns: i64,
}

/// Per-connection C/C++ state held by the daemon between `CcPlan`,
/// `CcPreprocessed`, and `CcCompiled`.
#[derive(Debug)]
pub struct CcFlight {
    codegen_inputs: Vec<(PathBuf, [u8; 32])>,
    response_files: Vec<(PathBuf, [u8; 32])>,
    planned_at_ns: i64,
    pub driver: CompilerSelection,
    pub compiler_fingerprint: Option<Vec<u8>>,
    pub parsed: ParsedCcInvocation,
    pub ambient_env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
    pub out_dir: Option<OsString>,
    pub out_dir_prefixes: Vec<String>,
    pub start_of_compilation_ns: Option<i64>,
    pub source_sha256: Option<[u8; 32]>,
    pub included_paths: Vec<PathBuf>,
    pub bucket_portable: bool,
    pub pending_manifest: Option<PendingDirectManifest>,
}

impl CompilerFingerprintKey {
    fn unchanged_since(&self, start: i64) -> bool {
        // Replacing the driver and restoring it before the report leaves
        // the original digest but changes the file's metadata.
        let unchanged = |meta: std::fs::Metadata| !file_modified_at_or_after(&meta, start);
        self.real_path.metadata().is_ok_and(unchanged)
            && (self.invoked_path == self.real_path
                || self.invoked_path.symlink_metadata().is_ok_and(unchanged))
    }
}

/// The compiler chosen by the original program name and search path.
/// Keep this per invocation. Only the content identity belongs in the memo.
#[derive(Debug, Clone)]
pub struct CompilerSelection {
    compiler: OsString,
    pub env: Vec<(OsString, OsString)>,
    path_env: Option<OsString>,
    cache: CcDaemonCache,
    pub key: CompilerFingerprintKey,
    selected_at_ns: i64,
}

impl CompilerSelection {
    pub(crate) fn resolve(
        cache: &CcDaemonCache,
        compiler: &OsStr,
        env: Vec<(OsString, OsString)>,
        ambient: &[(OsString, OsString)],
        path: Option<&OsStr>,
        cwd: &Path,
    ) -> Option<Self> {
        let selected_at_ns = now_unix_nanos();
        let key = resolve_compiler_fingerprint_key_in_cache(
            Some(cache),
            compiler,
            &env,
            ambient,
            path,
            cwd,
        )?;
        Some(Self {
            compiler: compiler.to_owned(),
            env,
            path_env: path.map(OsStr::to_owned),
            cache: cache.clone(),
            key,
            selected_at_ns,
        })
    }

    /// Repeat the search even if the originally selected file still exists.
    pub(crate) fn matches(&self, ambient: &[(OsString, OsString)], cwd: &Path) -> bool {
        let current = resolve_compiler_fingerprint_key_in_cache(
            Some(&self.cache),
            &self.compiler,
            &self.env,
            ambient,
            self.path_env.as_deref(),
            cwd,
        );
        current.as_ref() == Some(&self.key) && self.key.unchanged_since(self.selected_at_ns)
    }

    pub(crate) fn probe(
        &self,
        ambient: &[(OsString, OsString)],
        cwd: &Path,
    ) -> stow_types::error::Result<Vec<u8>> {
        self.cache
            .inner
            .fingerprints
            .probe(Some(self.key.clone()), || {
                let fp = probe_compiler_fingerprint_blocking(
                    &self.key,
                    &self.compiler,
                    &self.env,
                    ambient,
                    cwd,
                    self.cache.exec_write_gate(),
                )?;
                if !self.matches(ambient, cwd) {
                    return Err(stow_types::stow_error!(
                        "C/C++ compiler changed during probe"
                    ));
                }
                Ok(fp)
            })
    }
}

impl CcFlight {
    fn invocation_matches(&self) -> bool {
        self.driver.matches(&self.ambient_env, &self.cwd)
            && self.response_files.iter().all(|(path, digest)| {
                path.metadata()
                    .is_ok_and(|meta| !file_modified_at_or_after(&meta, self.planned_at_ns))
                    && read_regular_file_bytes(path)
                        .is_some_and(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)) == *digest)
            })
            && codegen_inputs(&self.parsed, &self.cwd).as_ref() == Some(&self.codegen_inputs)
    }

    /// The client reports the absolute name derived from its own cwd.
    pub fn matches_output(&self, reported: &Path) -> bool {
        std::path::absolute(self.cwd.join(&self.parsed.output_path))
            .is_ok_and(|expected| expected == reported)
    }

    /// A driver replacement must not relabel a probe or a downloaded hit.
    pub async fn recheck_invocation(self: Box<Self>) -> Option<Box<Self>> {
        smol::unblock(move || self.invocation_matches().then_some(self)).await
    }

    /// Bind the preprocessed key supplied by the compiler client to the
    /// additional files read only during code generation.
    pub fn bind_codegen_inputs(&self, key: &mut String) {
        if self.codegen_inputs.is_empty() {
            return;
        }
        let mut hash = Sha256::new();
        hash.update(b"stow-cc-codegen-inputs-v1");
        hash.update(key.as_bytes());
        for (_, digest) in &self.codegen_inputs {
            hash.update(digest);
        }
        *key = hex::encode(hash.finalize());
    }

    pub fn codegen_paths(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.codegen_inputs.iter().map(|(path, _)| path.clone())
    }
}

fn codegen_inputs(parsed: &ParsedCcInvocation, cwd: &Path) -> Option<Vec<(PathBuf, [u8; 32])>> {
    codegen_input_paths(&parsed.compile_hash_args)
        .map(|path| {
            let abs = clean_join(cwd, &path);
            let bytes = read_regular_file_bytes(&abs)?;
            Some((abs, Sha256::digest(bytes).into()))
        })
        .collect()
}

/// Verify that the source file and every included header from `flight` remained
/// unmodified across the `-E` -> `-c` compilation window. Returns `false` if
/// any input was modified at or after `start_of_compilation_ns`, disappeared,
/// or if the source file's SHA-256 changed.
#[must_use]
pub fn inputs_stable_after_compile(flight: &CcFlight) -> bool {
    let (Some(start_ns), Some(expected_sha256)) =
        (flight.start_of_compilation_ns, flight.source_sha256)
    else {
        return false;
    };
    if !flight.invocation_matches() {
        return false;
    }
    let source_abs = clean_join(&flight.cwd, &flight.parsed.source_path);
    let Ok(mut source_file) = open_regular_for_hash(&source_abs) else {
        return false;
    };
    let Ok(source_meta) = source_file.metadata() else {
        return false;
    };
    if !source_meta.is_file() || file_modified_at_or_after(&source_meta, start_ns) {
        return false;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(source_meta.len()).unwrap_or(0));
    if std::io::Read::read_to_end(&mut source_file, &mut bytes).is_err() {
        return false;
    }
    let actual_sha256: [u8; 32] = Sha256::digest(&bytes).into();
    if actual_sha256 != expected_sha256 {
        return false;
    }
    for raw_header in &flight.included_paths {
        let header_abs = clean_join(&flight.cwd, raw_header);
        if header_abs == source_abs {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&header_abs) else {
            return false;
        };
        if !meta.is_file() || file_modified_at_or_after(&meta, start_ns) {
            return false;
        }
    }
    true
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
    /// Direct mode missed or was ineligible; wrapper must run `cc -E` (or raw
    /// source hashing for non-preprocessed inputs) and probe compiler
    /// fingerprint only if `flight.compiler_fingerprint` is `None`.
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
    if has_passthrough_env(&compiler_env, &ambient_env) {
        return DaemonCcPlan::Passthrough;
    }
    let planned_at_ns = now_unix_nanos();
    let mut response_files = Vec::new();
    let Ok(expanded) = expand_response_args_in(args, &cwd, |path, bytes| {
        response_files.push((path.to_owned(), Sha256::digest(bytes).into()));
    }) else {
        return DaemonCcPlan::Passthrough;
    };
    let Ok(Some(mut parsed)) = ParsedCcInvocation::parse_for_compiler(compiler, &expanded) else {
        return DaemonCcPlan::Passthrough;
    };
    if has_direct_disable_env(&compiler_env, &ambient_env) {
        parsed.direct_eligible = false;
    }
    let Some(driver) = CompilerSelection::resolve(
        cc_cache,
        compiler,
        compiler_env,
        &ambient_env,
        path_env,
        &cwd,
    ) else {
        return DaemonCcPlan::Passthrough;
    };
    let cached_fp = cc_cache.get_fingerprint(&driver.key);
    let out_dir_prefixes = out_dir_prefixes_from(out_dir.as_deref());

    let direct_match = if let Some(ref fp) = cached_fp
        && parsed.direct_eligible
    {
        try_direct_lookup_blocking(
            config,
            cc_cache,
            fp,
            &driver.env,
            &ambient_env,
            &parsed,
            &cwd,
            out_dir.as_deref(),
            &out_dir_prefixes,
        )
    } else {
        None
    };

    let Some(codegen_inputs) = codegen_inputs(&parsed, &cwd) else {
        return DaemonCcPlan::Passthrough;
    };
    let flight = Box::new(CcFlight {
        codegen_inputs,
        response_files,
        planned_at_ns,
        driver,
        compiler_fingerprint: cached_fp,
        parsed,
        ambient_env,
        cwd,
        out_dir,
        out_dir_prefixes,
        start_of_compilation_ns: None,
        source_sha256: None,
        included_paths: Vec::new(),
        bucket_portable: false,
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

/// If `bytes[pos..]` starts with `\` followed by zero or more horizontal
/// whitespace bytes (` `, `\t`, `\r`, `\x0b`, `\x0c`) and `\n`, return the
/// total byte length of the continuation sequence.
fn line_continuation_len(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'\\') {
        return None;
    }
    let mut j = pos + 1;
    while j < bytes.len() && is_hspace(bytes[j]) {
        j += 1;
    }
    (bytes.get(j) == Some(&b'\n')).then_some(j + 1 - pos)
}

/// Translation phase 2: splice backslash-newline (`\` + optional horizontal
/// whitespace + `\n`) line continuations.
fn splice_line_continuations(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = line_continuation_len(bytes, i) {
            i += len;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Peek the next logical byte at or after `pos`, skipping any line
/// continuations (`\` + optional horizontal whitespace + `\n`). Returns
/// `(byte, next_pos_after_byte)`.
fn peek_logical_byte(bytes: &[u8], mut pos: usize) -> Option<(u8, usize)> {
    while pos < bytes.len() {
        if let Some(len) = line_continuation_len(bytes, pos) {
            pos += len;
            continue;
        }
        return Some((bytes[pos], pos + 1));
    }
    None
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
/// return the byte index immediately past the closing quote. Operates on raw
/// unspliced bytes so `\\\n` inside raw string bodies is never spliced.
fn try_skip_raw_string_literal(bytes: &[u8], r_pos: usize, prefix_bytes: &[u8]) -> Option<usize> {
    if bytes.get(r_pos) != Some(&b'R') || bytes.get(r_pos + 1) != Some(&b'"') {
        return None;
    }
    if !matches!(
        preceding_ident(prefix_bytes, prefix_bytes.len()),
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

/// Whether `bytes` contains an assembly directive token such as `.incbin` or
/// `.include` (case-insensitive ASCII, bounded away from adjacent identifier
/// characters).
fn bytes_contains_asm_directive(bytes: &[u8], directive_lower: &[u8]) -> bool {
    let owned;
    let haystack = if bytes.contains(&b'\\') {
        owned = splice_line_continuations(bytes);
        owned.as_slice()
    } else {
        bytes
    };
    let len = directive_lower.len();
    if haystack.len() < len {
        return false;
    }
    let mut i = 0;
    while i + len <= haystack.len() {
        let Some(rel) = haystack[i..].iter().position(|&byte| byte == b'.') else {
            return false;
        };
        i += rel;
        if i + len > haystack.len() {
            return false;
        }
        let prev_ok = i == 0 || !is_ident_continue(haystack[i - 1]);
        let next_ok = haystack
            .get(i + len)
            .is_none_or(|&byte| !is_ident_continue(byte));
        if prev_ok && next_ok && haystack[i..i + len].eq_ignore_ascii_case(directive_lower) {
            return true;
        }
        i += 1;
    }
    false
}

fn bytes_contains_incbin(bytes: &[u8]) -> bool {
    bytes_contains_asm_directive(bytes, b".incbin")
}

// Inline assembly is assembled after preprocessing. Its file reads
// never enter the preprocessor's dependency list.
fn may_assemble(bytes: &[u8], language: &InputLanguage) -> bool {
    language.is_assembly()
        || bytes
            .split(|&b| !is_ident_continue(b))
            .any(|word| matches!(word, b"asm" | b"__asm" | b"__asm__"))
}

fn bytes_contains_asm_include(bytes: &[u8]) -> bool {
    bytes_contains_asm_directive(bytes, b".include")
}

/// Comment-stripped source bytes plus metadata about raw string literals
/// collapsed during scanning.
struct StrippedSource {
    bytes: Vec<u8>,
    saw_raw_incbin: bool,
    saw_raw_asm_include: bool,
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if let Some(len) = line_continuation_len(bytes, i) {
            i += len;
            continue;
        }
        if bytes[i] == b'\n' {
            break;
        }
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize, out: &mut Vec<u8>) -> usize {
    while i < bytes.len() {
        if let Some(len) = line_continuation_len(bytes, i) {
            i += len;
            continue;
        }
        if bytes[i] == b'*'
            && let Some((b'/', after_slash)) = peek_logical_byte(bytes, i + 1)
        {
            i = after_slash;
            break;
        }
        if bytes[i] == b'\n' {
            out.push(b'\n');
        }
        i += 1;
    }
    out.push(b' ');
    i
}

fn copy_quoted_literal(bytes: &[u8], mut i: usize, quote: u8, out: &mut Vec<u8>) -> usize {
    out.push(quote);
    i += 1;
    while i < bytes.len() {
        if let Some(len) = line_continuation_len(bytes, i) {
            i += len;
            continue;
        }
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
            out.push(bytes[i]);
            out.push(bytes[i + 1]);
            i += 2;
        } else if bytes[i] == quote {
            out.push(quote);
            i += 1;
            break;
        } else if bytes[i] == b'\n' {
            break;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    i
}

/// Strip `//` and `/* ... */` comments while:
/// - splicing `\` + optional horizontal whitespace + `\n` line continuations
///   outside C++ raw string literals,
/// - preserving newlines inside multi-line `/* ... \n ... */` block comments
///   so directives following a multi-line comment remain at line start,
/// - recognizing C++ raw string literals on unspliced bytes and collapsing
///   their bodies to `""` (recording in [`StrippedSource`] whether any
///   collapsed raw string contained `.incbin` or `.include`).
fn strip_comments_and_continuations_with_meta(bytes: &[u8]) -> StrippedSource {
    let mut out = Vec::with_capacity(bytes.len());
    let mut saw_raw_incbin = false;
    let mut saw_raw_asm_include = false;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = line_continuation_len(bytes, i) {
            i += len;
            continue;
        }
        match bytes[i] {
            b'/' => {
                if let Some((next, after_next)) = peek_logical_byte(bytes, i + 1) {
                    if next == b'/' {
                        i = skip_line_comment(bytes, after_next);
                        continue;
                    }
                    if next == b'*' {
                        i = skip_block_comment(bytes, after_next, &mut out);
                        continue;
                    }
                }
                out.push(b'/');
                i += 1;
            }
            b'R' if bytes.get(i + 1) == Some(&b'"') => {
                if let Some(end) = try_skip_raw_string_literal(bytes, i, &out) {
                    if bytes_contains_incbin(&bytes[i..end]) {
                        saw_raw_incbin = true;
                    }
                    if bytes_contains_asm_include(&bytes[i..end]) {
                        saw_raw_asm_include = true;
                    }
                    out.extend_from_slice(b"\"\"");
                    i = end;
                } else {
                    out.push(b'R');
                    i += 1;
                }
            }
            b'"' => i = copy_quoted_literal(bytes, i, b'"', &mut out),
            b'\'' if is_char_literal_start(&out, out.len()) => {
                i = copy_quoted_literal(bytes, i, b'\'', &mut out);
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    StrippedSource {
        bytes: out,
        saw_raw_incbin,
        saw_raw_asm_include,
    }
}

#[cfg(test)]
fn strip_comments_and_continuations(bytes: &[u8]) -> Vec<u8> {
    strip_comments_and_continuations_with_meta(bytes).bytes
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
    /// Found a computed/macro include, `#embed`, `__has_embed`, `.incbin`,
    /// macro alias to `__has_include*`/`__has_embed`, or malformed include
    /// operand; direct-mode recording must bail out safely.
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

fn body_mentions_include_or_embed_operator(slice: &[u8]) -> bool {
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
            if matches!(
                &slice[start..i],
                b"__has_include" | b"__has_include_next" | b"__has_embed"
            ) {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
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
            let ident = &slice[start..i];
            if ident == b"__has_embed" {
                let j = skip_hspace(slice, i);
                if slice.get(j) == Some(&b'(') {
                    return false;
                }
                continue;
            }
            let kind = match ident {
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
        b"embed" => false,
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
            !body_mentions_include_or_embed_operator(&line[pos..])
        }
        _ => true,
    }
}

/// Scan raw C/C++/assembly source or header bytes for `#include`,
/// `#include_next`, `__has_include`, and `__has_include_next` references,
/// stripping comments and splicing line continuations first. Bails to
/// [`ScanFileIncludes::Computed`] on `#embed`, `__has_embed`, `.incbin`,
/// standalone or inline assembler `.include`, computed
/// includes, or macro definitions mentioning
/// `__has_include`/`__has_include_next`/`__has_embed`.
fn scan_file_includes(bytes: &[u8], input_language: &InputLanguage) -> ScanFileIncludes {
    let stripped = strip_comments_and_continuations_with_meta(bytes);
    if stripped.saw_raw_incbin
        || bytes_contains_incbin(&stripped.bytes)
        || ((stripped.saw_raw_asm_include || bytes_contains_asm_include(&stripped.bytes))
            && may_assemble(&stripped.bytes, input_language))
    {
        return ScanFileIncludes::Computed;
    }
    let mut includes = Vec::new();
    for line in stripped.bytes.split(|&byte| byte == b'\n') {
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
///
/// Mirrors GCC/Clang's real include precedence:
/// `-iquote` (quoted only) -> `-I`/`-F` -> `-iwithprefixbefore` -> `CPATH` ->
/// `-isystem`/`-iframework` -> `C_INCLUDE_PATH`/`CPLUS_INCLUDE_PATH`/
/// `OBJC_INCLUDE_PATH`/`OBJCPLUS_INCLUDE_PATH`/`INCLUDE` -> `-iwithprefix` ->
/// `-idirafter`.
#[derive(Debug)]
struct HeaderSearchChain {
    iquote_dirs: Vec<PathBuf>,
    user_angled: Vec<SearchEntry>,
    withprefixbefore_dirs: Vec<PathBuf>,
    cpath_dirs: Vec<PathBuf>,
    system_angled: Vec<SearchEntry>,
    env_dirs: Vec<PathBuf>,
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
        if has_tunneled_search_flags(&parsed.compile_hash_args)
            || has_direct_disable_env(compiler_env, ambient_env)
        {
            return None;
        }
        let mut chain = Self {
            iquote_dirs: Vec::new(),
            user_angled: Vec::new(),
            withprefixbefore_dirs: Vec::new(),
            cpath_dirs: Vec::new(),
            system_angled: Vec::new(),
            env_dirs: Vec::new(),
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
                if name == "CPATH" {
                    self.cpath_dirs.push(dir);
                } else {
                    self.env_dirs.push(dir);
                }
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
            .chain(self.cpath_dirs.iter())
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
        for dir in self
            .env_dirs
            .iter()
            .chain(self.withprefix_dirs.iter())
            .chain(self.dirafter_dirs.iter())
        {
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
    scans: &[(PathBuf, Arc<[ScannedInclude]>)],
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

    for (file_abs, directives) in scans {
        let includer_dirs: Vec<&Path> = file_abs.parent().into_iter().collect();
        for directive in directives.iter() {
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
    source_scan: Arc<[ScannedInclude]>,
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
    let mut scans = vec![(source_abs.to_path_buf(), source_scan)];
    let mut included_index = IncludedFileIndex::new();
    included_index.insert(source_abs);

    for raw_path in &pending.included_paths {
        let abs = clean_join(&pending.cwd, raw_path);
        if abs == source_abs || !seen_paths.insert(abs.clone()) {
            continue;
        }
        let (hashed, directives) = manifest_input(
            &abs,
            cc_cache,
            pending.start_of_compilation_ns,
            &pending.parsed.input_language,
        )?;
        let abs_str = abs.to_str()?;
        let normalized = normalize_out_dir_path(abs_str, &pending.out_dir_prefixes);
        includes.push(ManifestInclude {
            path: normalized.into_owned(),
            size: hashed.size,
            sha256: hex::encode(hashed.sha256),
        });
        included_index.insert(&abs);
        scans.push((abs, directives));
    }

    let absent_includes =
        collect_absent_includes(&chain, pending, source_abs, &scans, &included_index)?;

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
    if !pending.parsed.direct_eligible
        || !is_cache_key(&pending.cache_key)
        || has_direct_disable_env(&pending.compiler_env, &pending.ambient_env)
    {
        return Ok(());
    }
    let source_abs = clean_join(&pending.cwd, &pending.parsed.source_path);
    let Some((source_hashed, source_scan)) = manifest_input(
        &source_abs,
        cc_cache,
        pending.start_of_compilation_ns,
        &pending.parsed.input_language,
    ) else {
        return Ok(());
    };
    let Some(new_entry) = build_direct_manifest_entry(cc_cache, pending, &source_abs, source_scan)
    else {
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

/// Output of the wrapper's slow-path preprocessing (`cc -E` or direct raw
/// source hashing for non-preprocessed inputs, plus compiler fingerprinting
/// only when the daemon did not already hold a cached compiler fingerprint).
#[derive(Debug)]
pub struct PreprocessedForDaemon {
    pub cache_key: String,
    pub output_path: PathBuf,
    pub learned_fingerprint: Option<Vec<u8>>,
    pub direct: Option<CcDirectPreprocessData>,
    pub included_paths: Vec<PathBuf>,
    pub start_of_compilation_ns: i64,
    pub source_sha256: [u8; 32],
    pub bucket_portable: bool,
}

struct PreparedKeyInput {
    fingerprint: Vec<u8>,
    learned_fingerprint: Option<Vec<u8>>,
    key_input: Vec<u8>,
    included_paths: Vec<PathBuf>,
    embeds_out_dir: bool,
    direct: Option<CcDirectPreprocessData>,
}

#[allow(clippy::too_many_arguments)]
async fn prepare_preprocessed_key_input(
    compiler: &ResolvedCompiler,
    ambient_env: &[(OsString, OsString)],
    path_env: Option<&OsStr>,
    parsed: &ParsedCcInvocation,
    working_dir: &Path,
    source_len: u64,
    out_dir_prefixes: &[String],
    cached_fingerprint: Option<Vec<u8>>,
) -> stow_types::error::Result<Option<PreparedKeyInput>> {
    if let Some(depfile) = parsed.depfile.as_ref() {
        let dep_abs = clean_join(working_dir, &depfile.path);
        if let Some(parent) = dep_abs.parent()
            && !parent.as_os_str().is_empty()
        {
            // clang creates the depfile's parent directory while gcc errors on a
            // missing one; stow follows clang.
            async_fs::create_dir_all(parent)
                .await
                .wrap_err_with(|| format!("create C depfile directory {}", parent.display()))?;
        }
    }
    let (fingerprint, learned_fingerprint, preprocessed) = if let Some(fp) = cached_fingerprint {
        let preprocessed = preprocess_source(compiler, ambient_env, parsed, working_dir).await?;
        (fp, None, preprocessed)
    } else {
        let (fp, preprocessed) = futures_util::future::try_join(
            compiler_fingerprint(compiler, ambient_env, path_env, working_dir),
            preprocess_source(compiler, ambient_env, parsed, working_dir),
        )
        .await?;
        (fp.clone(), Some(fp), preprocessed)
    };

    // Fail-safe: `cc -E` exiting 0 with 0 bytes on a non-empty source file
    // indicates an unhandled input kind that would otherwise collide on
    // `cache_key(b"")`.
    if preprocessed.is_empty() && source_len > 0 {
        tracing::warn!(
            source = %parsed.source_path.display(),
            "C preprocessor returned empty output for non-empty source; bypassing cache"
        );
        return Ok(None);
    }
    // -E discards columns in headers and macro expansions. A source
    // digest alone cannot recover those locations.
    if preprocessed
        .split(|&b| !is_ident_continue(b))
        .any(|word| matches!(word, b"__builtin_COLUMN" | b"__builtin_source_location"))
        || bytes_contains_incbin(&preprocessed)
    {
        return Ok(None);
    }
    if bytes_contains_asm_include(&preprocessed)
        && may_assemble(&preprocessed, &parsed.input_language)
    {
        return Ok(None);
    }

    let (included_paths, embeds_out_dir) =
        extract_direct_preprocess_info(&preprocessed, out_dir_prefixes);
    let direct = if parsed.direct_eligible {
        let depfile_bytes = match parsed.depfile.as_ref() {
            Some(depfile) => {
                let dep_abs = clean_join(working_dir, &depfile.path);
                match async_fs::read(&dep_abs).await {
                    Ok(bytes) if bytes.len() <= MAX_DIRECT_DEPFILE_BYTES => Some(bytes),
                    _ => None,
                }
            }
            None => None,
        };
        Some(CcDirectPreprocessData::new(embeds_out_dir, depfile_bytes))
    } else {
        None
    };

    Ok(Some(PreparedKeyInput {
        fingerprint,
        learned_fingerprint,
        key_input: preprocessed,
        included_paths,
        embeds_out_dir,
        direct,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn prepare_raw_key_input(
    compiler: &ResolvedCompiler,
    ambient_env: &[(OsString, OsString)],
    path_env: Option<&OsStr>,
    parsed: &ParsedCcInvocation,
    working_dir: &Path,
    raw_source: Vec<u8>,
    out_dir_prefixes: &[String],
    cached_fingerprint: Option<Vec<u8>>,
) -> stow_types::error::Result<Option<PreparedKeyInput>> {
    // Non-preprocessed input (`.i`, `.ii`, `.mi`, `.mii`, `.s`, `-x assembler`,
    // `-x *-cpp-output`): never run `cc -E`; hash raw bytes + language tag.
    if bytes_contains_incbin(&raw_source) {
        return Ok(None);
    }
    if bytes_contains_asm_include(&raw_source) && may_assemble(&raw_source, &parsed.input_language)
    {
        return Ok(None);
    }
    let (fingerprint, learned_fingerprint) = if let Some(fp) = cached_fingerprint {
        (fp, None)
    } else {
        let fp = compiler_fingerprint(compiler, ambient_env, path_env, working_dir).await?;
        (fp.clone(), Some(fp))
    };
    let embeds_out_dir = has_out_dir_in_non_marker_lines(&raw_source, out_dir_prefixes);
    Ok(Some(PreparedKeyInput {
        fingerprint,
        learned_fingerprint,
        key_input: raw_source,
        included_paths: Vec::new(),
        embeds_out_dir,
        direct: None,
    }))
}

/// Run preprocessing in the wrapper after [`Answer::CcPreprocess`].
///
/// When `cached_fingerprint` is `Some`, compiler fingerprinting is skipped
/// completely. When `None`, compiler fingerprinting and `cc -E` run
/// concurrently so the first compile on a fresh daemon pays only the slower of
/// the two. Non-preprocessed inputs (`.i`, `.ii`, `.mi`, `.mii`, `.s`,
/// `-x assembler`, `-x *-cpp-output`) never run `cc -E` and instead hash the
/// raw source bytes with their explicit language tag.
#[allow(clippy::too_many_arguments)]
pub async fn preprocess_for_daemon(
    compiler: &ResolvedCompiler,
    ambient_env: &[(OsString, OsString)],
    path_env: Option<&OsStr>,
    compiler_args: &[OsString],
    working_dir: &Path,
    out_dir: Option<&OsStr>,
    cached_fingerprint: Option<Vec<u8>>,
) -> stow_types::error::Result<Option<PreprocessedForDaemon>> {
    if has_passthrough_env(&compiler.env, ambient_env) {
        return Ok(None);
    }
    let start_of_compilation_ns = now_unix_nanos();
    let expanded_args = expand_response_args_in(compiler_args, working_dir, |_, _| {})?;
    let Some(mut parsed) =
        ParsedCcInvocation::parse_for_compiler(&compiler.program, &expanded_args)?
    else {
        return Ok(None);
    };
    if has_direct_disable_env(&compiler.env, ambient_env) {
        parsed.direct_eligible = false;
    }

    let source_abs = clean_join(working_dir, &parsed.source_path);
    let source_abs_for_read = source_abs.clone();
    let Some(raw_source) =
        smol::unblock(move || read_regular_file_bytes(&source_abs_for_read)).await
    else {
        return Ok(None);
    };
    let source_len = raw_source.len() as u64;
    let source_sha256: [u8; 32] = Sha256::digest(&raw_source).into();
    let out_dir_prefixes = out_dir_prefixes_from(out_dir);

    let prepared = if parsed.input_language.needs_preprocess() {
        prepare_preprocessed_key_input(
            compiler,
            ambient_env,
            path_env,
            &parsed,
            working_dir,
            source_len,
            &out_dir_prefixes,
            cached_fingerprint,
        )
        .await?
    } else {
        prepare_raw_key_input(
            compiler,
            ambient_env,
            path_env,
            &parsed,
            working_dir,
            raw_source,
            &out_dir_prefixes,
            cached_fingerprint,
        )
        .await?
    };
    let Some(PreparedKeyInput {
        fingerprint,
        learned_fingerprint,
        key_input,
        included_paths,
        embeds_out_dir,
        direct,
    }) = prepared
    else {
        return Ok(None);
    };

    let cache_key = cache_key(
        &fingerprint,
        &compiler.env,
        ambient_env,
        &parsed,
        working_dir,
        &key_input,
        &source_sha256,
        &out_dir_prefixes,
        embeds_out_dir,
    );

    let references_out_dir_in_inputs = !out_dir_prefixes.is_empty()
        && (path_under_out_dir(working_dir, &out_dir_prefixes)
            || path_under_out_dir(&source_abs, &out_dir_prefixes)
            || included_paths.iter().any(|path| {
                let abs = clean_join(working_dir, path);
                path_under_out_dir(&abs, &out_dir_prefixes)
            }));
    let bucket_portable = is_bucket_portable(
        &parsed,
        working_dir,
        &out_dir_prefixes,
        embeds_out_dir,
        references_out_dir_in_inputs,
    );

    Ok(Some(PreprocessedForDaemon {
        cache_key,
        output_path: parsed.output_path,
        learned_fingerprint,
        direct,
        included_paths,
        start_of_compilation_ns,
        source_sha256,
        bucket_portable,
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
/// fingerprinting and preprocessing (or raw source hashing for
/// non-preprocessed inputs) and nothing touches the state database or the
/// cache directory.
#[cfg(test)]
pub async fn plan_compile(
    compiler: &ResolvedCompiler,
    compiler_args: &[OsString],
) -> stow_types::error::Result<CcPlan> {
    let working_dir = std::env::current_dir().wrap_err("read the compiler working directory")?;
    let out_dir = std::env::var_os("OUT_DIR");
    let path_env = std::env::var_os("PATH");
    let ambient_env = collect_compiler_ambient_env();
    match preprocess_for_daemon(
        compiler,
        &ambient_env,
        path_env.as_deref(),
        compiler_args,
        &working_dir,
        out_dir.as_deref(),
        None,
    )
    .await?
    {
        Some(prepared) => Ok(CcPlan::Keyed {
            cache_key: prepared.cache_key,
            output_path: prepared.output_path,
        }),
        None => Ok(CcPlan::Passthrough),
    }
}

/// A locally cached C/C++ object paired with the compiler diagnostics recorded
/// alongside it.
#[derive(Debug, Clone)]
pub struct CachedCcObject {
    pub object_path: PathBuf,
    pub diagnostics: CcDiagnostics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCcDiagnostics {
    version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    stdout_b64: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    stderr_b64: String,
}

/// Sidecar path storing persisted compiler diagnostics for `cache_key` inside
/// `cc_dir` (`local/cc/<cache_key>.diag.json`).
#[must_use]
pub fn cc_diagnostics_path(cc_dir: &Path, cache_key: &str) -> PathBuf {
    cc_dir.join(format!("{cache_key}.diag.json"))
}

/// Sidecar path storing persisted compiler diagnostics for `cache_key` under
/// `config`.
#[must_use]
pub fn cached_diagnostics_path(config: &StowConfig, cache_key: &str) -> PathBuf {
    cc_diagnostics_path(&config.cc_cache_dir(), cache_key)
}

/// Atomically persist compiler diagnostics at `diag_path` via temp file +
/// no-clobber rename (first writer wins, matching object publication).
///
/// # Errors
/// Fails when the sidecar cannot be encoded, written, or moved into place.
pub fn write_cc_diagnostics_blocking(
    diag_path: &Path,
    diagnostics: &CcDiagnostics,
) -> stow_types::error::Result<()> {
    let parent = diag_path.parent().ok_or_else(|| {
        stow_types::stow_error!("C diagnostics path {} has no parent", diag_path.display())
    })?;
    std::fs::create_dir_all(parent)
        .wrap_err_with(|| format!("create C cache directory {}", parent.display()))?;
    let stored = StoredCcDiagnostics {
        version: CC_DIAGNOSTICS_SCHEMA_VERSION,
        stdout_b64: base64::engine::general_purpose::STANDARD.encode(&diagnostics.stdout),
        stderr_b64: base64::engine::general_purpose::STANDARD.encode(&diagnostics.stderr),
    };
    let payload = serde_json::to_vec(&stored).wrap_err("encode C/C++ diagnostics sidecar")?;
    let mut temp = tempfile::Builder::new()
        .prefix(".diag-")
        .suffix(".json")
        .tempfile_in(parent)
        .wrap_err_with(|| {
            format!(
                "create temporary C/C++ diagnostics sidecar in {}",
                parent.display()
            )
        })?;
    std::io::Write::write_all(&mut temp, &payload)
        .wrap_err("write temporary C/C++ diagnostics sidecar")?;
    match temp.persist_noclobber(diag_path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(
            stow_types::error::Error::from(error.error).wrap_err(format!(
                "persist C/C++ diagnostics sidecar {}",
                diag_path.display()
            )),
        ),
    }
}

/// Load persisted compiler diagnostics from `diag_path`, returning `Ok(None)`
/// if missing, malformed, or at an unsupported schema version.
///
/// # Errors
/// Returns an error only on unexpected filesystem read failures other than
/// `NotFound`.
pub fn read_cc_diagnostics_blocking(
    diag_path: &Path,
) -> stow_types::error::Result<Option<CcDiagnostics>> {
    let bytes = match std::fs::read(diag_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).wrap_err_with(|| {
                format!("read C/C++ diagnostics sidecar {}", diag_path.display())
            });
        }
    };
    let Ok(stored) = serde_json::from_slice::<StoredCcDiagnostics>(&bytes) else {
        return Ok(None);
    };
    if stored.version != CC_DIAGNOSTICS_SCHEMA_VERSION {
        return Ok(None);
    }
    let Ok(stdout) = base64::engine::general_purpose::STANDARD.decode(&stored.stdout_b64) else {
        return Ok(None);
    };
    let Ok(stderr) = base64::engine::general_purpose::STANDARD.decode(&stored.stderr_b64) else {
        return Ok(None);
    };
    Ok(Some(CcDiagnostics { stdout, stderr }))
}

/// The stored object and diagnostics at `cache_key`, if both exist and pass
/// schema validation. Makes sure the object directory exists so a later store
/// has somewhere to stage.
pub async fn locate_cached_object(
    config: &StowConfig,
    cache_key: &str,
) -> stow_types::error::Result<Option<CachedCcObject>> {
    let cache_path = cc_cache_path(config, cache_key);
    let diag_path = cached_diagnostics_path(config, cache_key);
    if let Some(parent) = cache_path.parent() {
        async_fs::create_dir_all(parent)
            .await
            .wrap_err_with(|| format!("create C cache directory {}", parent.display()))?;
    }
    if !cache_path.exists() {
        return Ok(None);
    }
    let diagnostics = smol::unblock(move || read_cc_diagnostics_blocking(&diag_path)).await?;
    Ok(diagnostics.map(|diagnostics| CachedCcObject {
        object_path: cache_path,
        diagnostics,
    }))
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
    expand_response_args_in(args, Path::new(""), |_, _| {})
}

fn expand_response_args_in(
    args: &[OsString],
    cwd: &Path,
    mut record: impl FnMut(&Path, &[u8]),
) -> stow_types::error::Result<Vec<OsString>> {
    let mut expanded = Vec::with_capacity(args.len());
    for arg in args {
        expand_response_arg(arg, cwd, 0, &mut expanded, &mut record)?;
    }
    Ok(expanded)
}

/// Decode raw response-file bytes, supporting UTF-16LE BOM, UTF-16BE BOM,
/// UTF-8 BOM, and plain UTF-8.
fn decode_response_file_bytes(bytes: &[u8]) -> stow_types::error::Result<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if !rest.len().is_multiple_of(2) {
            return Err(stow_types::stow_error!(
                "UTF-16LE response file has odd byte length"
            ));
        }
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16(&units)
            .map_err(|error| stow_types::stow_error!("invalid UTF-16LE response file: {error}"));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        if !rest.len().is_multiple_of(2) {
            return Err(stow_types::stow_error!(
                "UTF-16BE response file has odd byte length"
            ));
        }
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16(&units)
            .map_err(|error| stow_types::stow_error!("invalid UTF-16BE response file: {error}"));
    }
    let utf8_bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(utf8_bytes.to_vec())
        .map_err(|error| stow_types::stow_error!("invalid UTF-8 response file: {error}"))
}

/// Tokenize a GCC/Clang `@response` file.
///
/// Unlike POSIX shell splitting, `#` is never a comment delimiter and
/// backslashes only escape quote/whitespace/backslash metacharacters (leaving
/// ordinary Windows path separators like `C:\Users\src\foo.c` intact).
fn tokenize_response_file(input: &str) -> stow_types::error::Result<Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Quote {
        None,
        Single,
        Double,
    }

    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote = Quote::None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Quote::None => {
                if ch.is_ascii_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else if ch == '\'' {
                    in_token = true;
                    quote = Quote::Single;
                } else if ch == '"' {
                    in_token = true;
                    quote = Quote::Double;
                } else if ch == '\\' {
                    in_token = true;
                    if let Some(&next) = chars.peek() {
                        if matches!(next, ' ' | '\t' | '"' | '\'' | '\\') {
                            current.push(next);
                            chars.next();
                        } else {
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                } else {
                    in_token = true;
                    current.push(ch);
                }
            }
            Quote::Single => {
                if ch == '\'' {
                    quote = Quote::None;
                } else {
                    current.push(ch);
                }
            }
            Quote::Double => {
                if ch == '"' {
                    quote = Quote::None;
                } else if ch == '\\' {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\') {
                            current.push(next);
                            chars.next();
                        } else {
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                } else {
                    current.push(ch);
                }
            }
        }
    }

    if quote != Quote::None {
        return Err(stow_types::stow_error!(
            "unterminated quote in C compiler response file"
        ));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn expand_response_arg(
    arg: &OsString,
    cwd: &Path,
    depth: usize,
    output: &mut Vec<OsString>,
    record: &mut impl FnMut(&Path, &[u8]),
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
    let raw_bytes = std::fs::read(&resolved)
        .wrap_err_with(|| format!("read C compiler response file {}", resolved.display()))?;
    record(&resolved, &raw_bytes);
    let contents = decode_response_file_bytes(&raw_bytes)
        .wrap_err_with(|| format!("decode C compiler response file {}", resolved.display()))?;
    let tokens = tokenize_response_file(&contents)
        .wrap_err_with(|| format!("parse C compiler response file {}", resolved.display()))?;
    for token in tokens {
        let nested = OsString::from(token);
        expand_response_arg(&nested, cwd, depth + 1, output, record)?;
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
    diagnostics: CcDiagnostics,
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
    diagnostics: CcDiagnostics,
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
    Ok(StagedCcObject {
        cache_key,
        staged,
        diagnostics,
    })
}

/// Publish a staged object and its diagnostics sidecar at its key, add it to
/// the shared LRU and run the post-store eviction pass.
///
/// # Errors
/// A sidecar write or rename that fails, or the state database.
pub async fn publish_staged_object(
    config: &StowConfig,
    staged: StagedCcObject,
) -> stow_types::error::Result<()> {
    let StagedCcObject {
        cache_key,
        staged,
        diagnostics,
    } = staged;
    let cache_path = staged.cache_path.clone();
    let diag_path = cached_diagnostics_path(config, &cache_key);
    // Write diagnostics sidecar before moving `.o` into place so any reader
    // that observes `.o` also observes its diagnostics sidecar.
    smol::unblock(move || {
        write_cc_diagnostics_blocking(&diag_path, &diagnostics)?;
        staged.publish()
    })
    .await?;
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
        bucket_portable: bool,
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
            bucket_portable,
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
            if bucket_portable {
                crate::bucket_cache::enqueue_cc_upload(config, &cache_key);
            }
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
/// (stow#1444). Stamps the materialized output's mtime to `now` on BOTH
/// newly placed and kept outputs so `make`/`ninja`/`cmake` incremental
/// builds never observe a stale reflink timestamp. `None` when the output
/// already held the bytes.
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
            let file = crate::inject::open_to_read_and_stamp(&path)
                .wrap_err_with(|| format!("open staged C/C++ object {}", path.display()))?;
            crate::inject::stamp_materialized_mtime(&file, &path)?;
            drop(file);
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
    match served {
        crate::inject::Served::Kept(found) => {
            crate::inject::stamp_materialized_mtime(&found, output_path)?;
            Ok(None)
        }
        crate::inject::Served::Placed(placement) => {
            if placement == Placement::Copied {
                tracing::debug!(
                    source = %cache_path.display(),
                    destination = %output_path.display(),
                    "filesystem cannot clone; copied C/C++ object bytes"
                );
            }
            Ok(Some(placement))
        }
    }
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
    let db = config
        .state_db
        .tier_pools(&config.cache_dir, CacheTier::Local)
        .await?;
    let stamp: Option<i64> =
        sqlx::query_scalar("SELECT last_accessed_ms FROM cc_cache_entries WHERE cache_key = ?")
            .bind(cache_key)
            .fetch_optional(&db.read)
            .await?;
    let now = now_millis();
    if let Some(stamp) = stamp {
        if now.saturating_sub(recorded_millis(stamp)) > LRU_STAMP_INTERVAL_MS {
            touch_cc_cache_entry(&db.write, cache_key, now).await?;
        }
    } else {
        let size_bytes = async_fs::metadata(cache_path)
            .await
            .wrap_err_with(|| format!("stat C/C++ object {}", cache_path.display()))?
            .len();
        upsert_cc_cache_entry(&db.write, cache_key, size_bytes, now).await?;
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
             size_bytes = excluded.size_bytes, shared_bytes = 0, shared_measured_ms = 0, \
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

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_compiler_fingerprint(
    role: DriverRole,
    driver_name: &str,
    version_stdout: &[u8],
    dumpmachine: Option<&[u8]>,
    binary_digest: &[u8; 32],
    apple_sdk_path: Option<&Path>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        64 + driver_name.len() + version_stdout.len() + dumpmachine.map_or(0, <[u8]>::len),
    );
    out.extend_from_slice(b"stow-cc-fp-v2");
    push_len_prefixed(&mut out, role.tag().as_bytes());
    push_len_prefixed(&mut out, driver_name.as_bytes());
    push_len_prefixed(&mut out, version_stdout);
    match dumpmachine {
        Some(triple) => {
            out.push(1);
            push_len_prefixed(&mut out, triple);
        }
        None => out.push(0),
    }
    // Preserve the digest-present tag in stow-cc-fp-v2.
    out.push(1);
    out.extend_from_slice(binary_digest);
    match apple_sdk_path {
        Some(sdk) => {
            out.push(1);
            let encoded = os_bytes::encode(sdk.as_os_str());
            push_len_prefixed(&mut out, &encoded);
        }
        None => out.push(0),
    }
    out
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

/// Synchronously probe the canonical compiler fingerprint (driver role &
/// basename, `--version`, `-dumpmachine` when supported, real compiler binary
/// BLAKE3 digest, and macOS SDK path for Apple xcrun shims) so `build_script_cache`
/// and C/C++ caching share one consistent [`CcDaemonCache`] fingerprint format.
///
/// # Errors
/// Fails when `--version` fails or the real compiler binary cannot be read.
pub fn probe_compiler_fingerprint_blocking(
    key: &CompilerFingerprintKey,
    compiler: &OsStr,
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    cwd: &Path,
    exec_write_gate: &crate::wrapper_shim::ExecWriteGate,
) -> stow_types::error::Result<Vec<u8>> {
    let (role, driver_name) = driver_identity(compiler);
    let is_msvc_cl = role == DriverRole::Msvc && !driver_name.contains("clang-cl");
    let (version_bytes, dumpmachine) = if is_msvc_cl {
        // MSVC `cl.exe` rejects `--version` and emits its version banner on
        // stderr when invoked without source arguments.
        let mut banner_cmd = std::process::Command::new(key.invoked_path());
        banner_cmd
            .env_clear()
            .envs(ambient_env.iter().cloned())
            .envs(compiler_env.iter().cloned())
            .current_dir(cwd);
        let banner = exec_write_gate
            .output_command(&mut banner_cmd)
            .wrap_err("spawn MSVC cl.exe banner probe")?;
        let mut combined = banner.stdout;
        combined.extend_from_slice(&banner.stderr);
        if combined.is_empty() && !banner.status.success() {
            return Err(stow_types::stow_error!(
                "MSVC cl.exe version probe failed with status {}",
                banner.status
            ));
        }
        (combined, None)
    } else {
        let mut version_cmd = std::process::Command::new(key.invoked_path());
        version_cmd
            .arg("--version")
            .env_clear()
            .envs(ambient_env.iter().cloned())
            .envs(compiler_env.iter().cloned())
            .current_dir(cwd);
        let version_output = exec_write_gate
            .output_command(&mut version_cmd)
            .wrap_err("spawn compiler --version")?;
        if !version_output.status.success() {
            return Err(stow_types::stow_error!(
                "compiler --version failed: {}",
                String::from_utf8_lossy(&version_output.stderr)
            ));
        }
        let mut dm_cmd = std::process::Command::new(key.invoked_path());
        dm_cmd
            .arg("-dumpmachine")
            .env_clear()
            .envs(ambient_env.iter().cloned())
            .envs(compiler_env.iter().cloned())
            .current_dir(cwd);
        let dumpmachine = exec_write_gate
            .output_command(&mut dm_cmd)
            .ok()
            .filter(|out| out.status.success())
            .map(|out| trim_ascii_bytes(&out.stdout).to_vec())
            .filter(|bytes| !bytes.is_empty());
        (version_output.stdout, dumpmachine)
    };
    Ok(encode_compiler_fingerprint(
        role,
        &driver_name,
        &version_bytes,
        dumpmachine.as_deref(),
        &key.binary_digest,
        key.apple_sdk_path.as_deref(),
    ))
}

async fn compiler_fingerprint(
    compiler: &ResolvedCompiler,
    ambient_env: &[(OsString, OsString)],
    path_env: Option<&OsStr>,
    working_dir: &Path,
) -> stow_types::error::Result<Vec<u8>> {
    let (role, driver_name) = driver_identity(&compiler.program);

    let version_fut = async {
        let output = Command::new(&compiler.program)
            .arg("--version")
            .envs(ambient_env.iter().cloned())
            .envs(compiler.env.iter().cloned())
            .current_dir(working_dir)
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
    };

    let dumpmachine_fut = async {
        Command::new(&compiler.program)
            .arg("-dumpmachine")
            .envs(ambient_env.iter().cloned())
            .envs(compiler.env.iter().cloned())
            .current_dir(working_dir)
            .output()
            .await
            .ok()
            .filter(|out| out.status.success())
            .map(|out| trim_ascii_bytes(&out.stdout).to_vec())
            .filter(|bytes| !bytes.is_empty())
    };

    let program_owned = compiler.program.clone();
    let compiler_env_owned = compiler.env.clone();
    let ambient_env_owned = ambient_env.to_vec();
    let path_env_owned = path_env.map(OsStr::to_os_string);
    let cwd_owned = working_dir.to_path_buf();
    let binary_fut = smol::unblock(move || {
        resolve_compiler_fingerprint_key(
            &program_owned,
            &compiler_env_owned,
            &ambient_env_owned,
            path_env_owned.as_deref(),
            &cwd_owned,
        )
        .ok_or_else(|| stow_types::stow_error!("cannot verify C/C++ compiler {program_owned:?}"))
    });

    let (version_res, dumpmachine, binary_res) =
        futures_util::future::join3(version_fut, dumpmachine_fut, binary_fut).await;
    let version_stdout = version_res?;
    let key = binary_res?;

    Ok(encode_compiler_fingerprint(
        role,
        &driver_name,
        &version_stdout,
        dumpmachine.as_deref(),
        &key.binary_digest,
        key.apple_sdk_path.as_deref(),
    ))
}

async fn preprocess_source(
    compiler: &ResolvedCompiler,
    ambient_env: &[(OsString, OsString)],
    parsed: &ParsedCcInvocation,
    working_dir: &Path,
) -> stow_types::error::Result<Vec<u8>> {
    let mut command = Command::new(&compiler.program);
    command
        .args(&parsed.preprocess_args)
        .envs(ambient_env.iter().cloned())
        .envs(compiler.env.iter().cloned())
        .current_dir(working_dir);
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

const fn is_c_ident_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

/// Whether `bytes` contains a C/C++ builtin identifier (`__builtin_FILE` or
/// `__builtin_source_location`) that resolves a source path from preprocessor
/// line markers during codegen rather than during `cc -E`.
///
/// Bounded away from `[A-Za-z0-9_$]` so basename-only `__builtin_FILE_NAME`
/// and unrelated identifiers are not matched.
fn bytes_contains_path_embedding_builtin(bytes: &[u8]) -> bool {
    const BUILTINS: &[&[u8]] = &[b"__builtin_FILE", b"__builtin_source_location"];
    const PREFIX: &[u8] = b"__builtin_";
    const MIN_LEN: usize = b"__builtin_FILE".len();

    let mut i = 0;
    while i + MIN_LEN <= bytes.len() {
        let Some(rel) = bytes[i..].iter().position(|&byte| byte == b'_') else {
            return false;
        };
        i += rel;
        if i + MIN_LEN > bytes.len() {
            return false;
        }
        let prev_ok = i == 0 || !is_c_ident_char(bytes[i - 1]);
        if prev_ok && bytes[i..].starts_with(PREFIX) {
            for &builtin in BUILTINS {
                let end = i + builtin.len();
                if bytes[i..].starts_with(builtin)
                    && bytes.get(end).is_none_or(|&byte| !is_c_ident_char(byte))
                {
                    return true;
                }
            }
            i += PREFIX.len();
            continue;
        }
        i += 1;
    }
    false
}

fn line_embeds_out_dir(line: &[u8], out_dir_prefixes: &[String]) -> bool {
    out_dir_prefixes
        .iter()
        .any(|prefix| bytes_contains_subslice(line, prefix.as_bytes()))
        || bytes_contains_path_embedding_builtin(line)
}

fn has_path_embedding_builtin_in_non_marker_lines(bytes: &[u8]) -> bool {
    bytes
        .split_inclusive(|&byte| byte == b'\n')
        .filter(|line| parse_line_marker(line).is_none())
        .any(bytes_contains_path_embedding_builtin)
}

/// Extract included file paths from `# <line> "<path>"` markers in `cc -E`
/// output (preferring GNU flag-`1` enter-file markers so synthetic user
/// `#line "foo.y"` directives are ignored) and detect whether any non-marker
/// line embeds an `OUT_DIR` prefix (directly, e.g. via `__FILE__`, or
/// indirectly via `__builtin_FILE()` / `__builtin_source_location()`, which
/// bake line-marker paths during codegen).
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
            embeds_out_dir = line_embeds_out_dir(line, out_dir_prefixes);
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

fn has_out_dir_in_non_marker_lines(bytes: &[u8], out_dir_prefixes: &[String]) -> bool {
    if out_dir_prefixes.is_empty() {
        return false;
    }
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        if parse_line_marker(line).is_some() {
            continue;
        }
        if line_embeds_out_dir(line, out_dir_prefixes) {
            return true;
        }
    }
    false
}

fn normalize_slash_path(path: &str) -> String {
    path.strip_prefix(r"\\?\")
        .unwrap_or(path)
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_owned()
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn path_under_out_dir(path: &Path, out_dir_prefixes: &[String]) -> bool {
    if out_dir_prefixes.is_empty() {
        return false;
    }
    let check = |candidate: &Path| {
        let norm = normalize_slash_path(&candidate.to_string_lossy());
        out_dir_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(&norm, &normalize_slash_path(prefix)))
    };
    check(path) || std::fs::canonicalize(path).is_ok_and(|canonical| check(&canonical))
}

fn collect_debug_prefix_maps(compile_hash_args: &[OsString]) -> Vec<(String, String)> {
    let mut maps = Vec::new();
    for arg in compile_hash_args {
        let Some(text) = arg.to_str() else {
            continue;
        };
        let rest = text
            .strip_prefix("-fdebug-prefix-map=")
            .or_else(|| text.strip_prefix("-ffile-prefix-map="));
        if let Some(mapping) = rest
            && let Some((old, new)) = mapping.split_once('=')
        {
            let old_norm = normalize_slash_path(old);
            let new_norm = normalize_slash_path(new);
            if !old_norm.is_empty() {
                maps.push((old_norm, new_norm));
            }
        }
    }
    maps
}

fn path_covered_by_debug_prefix_maps(path: &Path, maps: &[(String, String)]) -> bool {
    let check = |candidate: &Path| {
        let norm = normalize_slash_path(&candidate.to_string_lossy());
        maps.iter()
            .any(|(old, new)| path_matches_prefix(&norm, old) && !new.contains(&norm))
    };
    check(path) || std::fs::canonicalize(path).is_ok_and(|canonical| check(&canonical))
}

fn has_remapped_debug_compilation_dir(
    cwd: &Path,
    out_dir_prefixes: &[String],
    compile_hash_args: &[OsString],
) -> bool {
    let cwd_norm = normalize_slash_path(&cwd.to_string_lossy());
    let mut iter = compile_hash_args.iter();
    while let Some(arg) = iter.next() {
        let Some(text) = arg.to_str() else {
            continue;
        };
        let dir = text.strip_prefix("-fdebug-compilation-dir=").or_else(|| {
            if text == "-Xclang" {
                match iter.next().and_then(|v| v.to_str()) {
                    Some(v) if v.starts_with("-fdebug-compilation-dir=") => {
                        v.strip_prefix("-fdebug-compilation-dir=")
                    }
                    Some("-fdebug-compilation-dir") => {
                        let _ = iter.next(); // expecting "-Xclang"
                        iter.next().and_then(|v| v.to_str())
                    }
                    _ => None,
                }
            } else {
                None
            }
        });
        if let Some(dir) = dir {
            let dir_norm = normalize_slash_path(dir);
            if !dir_norm.is_empty()
                && !path_matches_prefix(&dir_norm, &cwd_norm)
                && !out_dir_prefixes
                    .iter()
                    .any(|p| path_matches_prefix(&dir_norm, &normalize_slash_path(p)))
            {
                return true;
            }
        }
    }
    false
}

/// Whether a compiled C/C++ object is portable across machines and safe to
/// upload to a shared remote bucket:
/// - rejects host-tuned builds (`-march=native`, `-mcpu=native`, `-mtune=native`),
/// - rejects objects whose preprocessed/raw code embeds `OUT_DIR` (e.g.
///   `__FILE__`, `__builtin_FILE()`, or `__builtin_source_location()`),
/// - rejects objects with debug info (`-g`) whose `cwd` or referenced `OUT_DIR`
///   is not remapped via `-fdebug-prefix-map` / `-ffile-prefix-map` /
///   `-fdebug-compilation-dir`.
#[must_use]
pub fn is_bucket_portable(
    parsed: &ParsedCcInvocation,
    cwd: &Path,
    out_dir_prefixes: &[String],
    embeds_out_dir: bool,
    references_out_dir_in_inputs: bool,
) -> bool {
    if parsed.uses_native_cpu || embeds_out_dir {
        return false;
    }
    if parsed.records_working_dir {
        let maps = collect_debug_prefix_maps(&parsed.compile_hash_args);
        let cwd_remapped = path_covered_by_debug_prefix_maps(cwd, &maps)
            || has_remapped_debug_compilation_dir(cwd, out_dir_prefixes, &parsed.compile_hash_args);
        if !cwd_remapped {
            return false;
        }
        if references_out_dir_in_inputs
            && !out_dir_prefixes
                .iter()
                .any(|prefix| path_covered_by_debug_prefix_maps(Path::new(prefix), &maps))
        {
            return false;
        }
    }
    true
}

/// The key covers everything that shapes the object: compiler fingerprint,
/// input language tag, effective codegen-affecting environment (deployment
/// targets, SDK/driver overrides, `SOURCE_DATE_EPOCH`, etc., excluding pure
/// include/toolchain search paths), compile flags, optional working directory,
/// and preprocessed source (or raw source bytes for non-preprocessed inputs).
/// Preprocessed input keeps its line markers (`# <line> "<file>"`): they carry
/// the source and header paths and the line numbers `__builtin_LINE()`,
/// `__builtin_FILE()`, `__builtin_source_location()` and the `.file` / debug
/// line tables are compiled from, none of which survive `-P`. Ephemeral Cargo
/// `OUT_DIR` prefixes inside codegen env values, `compile_hash_args`,
/// `working_dir`, and preprocessor line markers normalize to
/// [`STOW_OUT_DIR_PLACEHOLDER`] so identical C compiles share objects across
/// target directories and worktrees (stow#1739), except when `embeds_out_dir`
/// is set (for example via `__FILE__`, `__builtin_FILE()`, or
/// `__builtin_source_location()`), in which case `OUT_DIR` prefixes are hashed
/// verbatim so objects baking different `OUT_DIR` paths never collide. The
/// working directory enters only when the object records it.
#[allow(clippy::too_many_arguments)]
fn cache_key(
    compiler_fingerprint: &[u8],
    compiler_env: &[(OsString, OsString)],
    ambient_env: &[(OsString, OsString)],
    parsed: &ParsedCcInvocation,
    working_dir: &Path,
    key_input: &[u8],
    source_sha256: &[u8; 32],
    out_dir_prefixes: &[String],
    embeds_out_dir: bool,
) -> String {
    let norm_prefixes: &[String] = if embeds_out_dir {
        &[]
    } else {
        out_dir_prefixes
    };
    let mut hasher = Sha256::new();
    // Earlier misses accepted objects without a matching compile plan.
    hasher.update(b"stow-cc-v7");
    hasher.update(source_sha256);
    hash_bytes(&mut hasher, compiler_fingerprint);
    hasher.update(b"input-language");
    hash_str(&mut hasher, parsed.input_language.tag());

    hasher.update(b"codegen-env");
    let codegen_env = effective_codegen_env(compiler_env, ambient_env);
    hasher.update((codegen_env.len() as u64).to_le_bytes());
    for (key, value) in codegen_env {
        hash_os(&mut hasher, &key);
        if let Some(text) = value.to_str() {
            let normalized = normalize_out_dir_arg(text, norm_prefixes);
            hash_str(&mut hasher, &normalized);
        } else {
            hash_os(&mut hasher, &value);
        }
    }

    hasher.update(b"compile-args");
    for arg in &parsed.compile_hash_args {
        let encoded = arg.to_string_lossy();
        let normalized = normalize_out_dir_arg(&encoded, norm_prefixes);
        hash_str(&mut hasher, &normalized);
    }
    if parsed.records_working_dir {
        hasher.update(b"cwd");
        let encoded = working_dir.to_string_lossy();
        let normalized = normalize_out_dir_path(&encoded, norm_prefixes);
        hash_str(&mut hasher, &normalized);
    }
    if parsed.input_language.needs_preprocess() {
        hasher.update(b"preprocessed");
        hash_preprocessed_normalized(&mut hasher, key_input, norm_prefixes);
    } else {
        hasher.update(b"raw-source");
        hash_bytes(&mut hasher, key_input);
        if has_path_embedding_builtin_in_non_marker_lines(key_input) {
            hasher.update(b"raw-source-path");
            hash_os(&mut hasher, parsed.source_path.as_os_str());
        }
    }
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

fn uses_native_cpu_flag(arg: &str) -> bool {
    matches!(arg, "-march=native" | "-mcpu=native" | "-mtune=native")
}

fn is_msvc_attached_flag(arg: &str) -> bool {
    const PREFIXES: &[&str] = &["-Fo", "-Fd", "-FI", "-Fe", "-Fm", "-Fp", "-FR", "-Fr"];
    PREFIXES.iter().any(|prefix| arg.starts_with(prefix))
}

/// Whether an assembler option passed via `-Wa,...` or `-Xassembler` is a GNU
/// `as` assembly listing flag (`-a[cdghilmns]*[=file]`). Excludes unrelated
/// `-a*` flags such as Apple `as`'s `-arch`.
fn is_asm_listing_flag(opt: &str) -> bool {
    let Some(rest) = opt.strip_prefix("-a") else {
        return false;
    };
    let flags = rest.split_once('=').map_or(rest, |(prefix, _)| prefix);
    flags.bytes().all(|byte| {
        matches!(
            byte,
            b'c' | b'd' | b'g' | b'h' | b'i' | b'l' | b'm' | b'n' | b's'
        )
    })
}

/// Whether an assembler option passed via `-Wa,...` or `-Xassembler` emits a
/// side output (assembly listing or assembler depfile) or redirects the
/// assembler output file.
fn is_passthrough_assembler_flag(opt: &str) -> bool {
    is_asm_listing_flag(opt)
        || matches!(opt, "-MD" | "--MD" | "-o")
        || opt.starts_with("--MD=")
        || opt.starts_with("-MD=")
}

fn codegen_input_paths(args: &[OsString]) -> impl Iterator<Item = PathBuf> + '_ {
    args.iter().filter_map(|arg| {
        let (flag, file) = arg.to_str()?.split_once('=')?;
        matches!(
            flag,
            "-fsanitize-ignorelist"
                | "-fsanitize-blacklist"
                | "-fsanitize-system-ignorelist"
                | "-fsanitize-coverage-allowlist"
                | "-fsanitize-coverage-ignorelist"
                | "-fprofile-list"
                | "-fprofile-remapping-file"
                | "-fprofile-instr-use"
                | "-fpass-plugin"
                | "-fspecial-case-list"
                | "-fxray-always-instrument"
                | "-fxray-never-instrument"
                | "-fxray-attr-list"
        )
        .then(|| PathBuf::from(file))
    })
}

const PASSTHROUGH_EXACT_FLAGS: &[&str] = &[
    "-P",
    "-gsplit-dwarf",
    "--coverage",
    "-ftest-coverage",
    "-fprofile-arcs",
    "-fcoverage-mapping",
    "-fbranch-probabilities",
    "-fcs-profile-generate",
    "-fstack-usage",
    "-fcallgraph-info",
    "-fsave-optimization-record",
    "-save-temps",
    "--save-temps",
    "-save-stats",
    "--save-stats",
    "-aux-info",
    "--serialize-diagnostics",
    "-serialize-diagnostics",
    "-fmodules",
    "-fmodules-ts",
    "-fcxx-modules",
    "-fimplicit-modules",
    "-fmodule-output",
    "-fdeps-file",
    "-gen-cdb-fragment-path",
    "-include-pch",
    "-include-pth",
    "-fsyntax-only",
    "-###",
    "-E",
    "-S",
    "-ftime-report",
    "-H",
    "-showIncludes",
    "/showIncludes",
    "-MTd",
    "-MDd",
    "-",
];

const PASSTHROUGH_FLAG_PREFIXES: &[&str] = &[
    "-gsplit-dwarf=",
    "-fprofile-generate",
    "-fprofile-instr-generate",
    "-fcs-profile-generate=",
    "-fprofile-note=",
    "-fprofile-use",
    "-fprofile-sample-use",
    "-fauto-profile",
    "-fcallgraph-info=",
    "-fsave-optimization-record=",
    "-foptimization-record-file=",
    "-fopt-info=",
    "-fdiagnostics-add-output=",
    "-fdiagnostics-set-output=",
    "--serialize-diagnostics=",
    "-serialize-diagnostics=",
    "-save-temps=",
    "--save-temps=",
    "-save-stats=",
    "--save-stats=",
    "-aux-info=",
    "-fmodule-file",
    "-fmodule-output=",
    "-fprebuilt-module-path",
    "-fdeps-file=",
    "-fdeps-format=",
    "-gen-cdb-fragment-path=",
    "-include-pch=",
    "-include-pth=",
    "-fpch-",
    "-fdump-",
    "-ftime-trace",
    "-fplugin",
];

fn is_passthrough_flag(arg: &str) -> bool {
    PASSTHROUGH_EXACT_FLAGS.contains(&arg)
        || PASSTHROUGH_FLAG_PREFIXES
            .iter()
            .any(|prefix| arg.starts_with(prefix))
        || (arg.starts_with("-fopt-info-") && arg.contains('='))
        || (arg.starts_with("-fdiagnostics-format=") && arg.ends_with("-file"))
        || arg
            .strip_prefix("-Wa,")
            .is_some_and(|rest| rest.split(',').any(is_passthrough_assembler_flag))
        || arg
            .strip_prefix("-Wp,")
            .is_some_and(|rest| rest.split(',').any(|opt| matches!(opt, "-P" | "-H")))
        || is_msvc_attached_flag(arg)
}

fn is_passthrough_xclang_flag(v: &str) -> bool {
    const EXACT: &[&str] = &[
        "-include-pch",
        "-include-pth",
        "-load",
        "-add-plugin",
        "-plugin",
        "-ftime-trace",
        "-emit-pch",
        "-stack-usage-file",
        "-opt-record-file",
        "-serialize-diagnostic-file",
        "-diagnostic-log-file",
        "-stats-file",
    ];
    const PREFIXES: &[&str] = &[
        "-ftime-trace=",
        "-stack-usage-file=",
        "-opt-record-file=",
        "-serialize-diagnostic-file=",
        "-diagnostic-log-file=",
        "-stats-file=",
    ];
    EXACT.contains(&v) || PREFIXES.iter().any(|prefix| v.starts_with(prefix))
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
    if arg.starts_with("-include-pch")
        || arg.starts_with("-include-pth")
        || arg.starts_with("-isystem-after")
        || arg.starts_with("-iwithsysroot")
        || arg.starts_with("-iframeworkwithsysroot")
        || is_msvc_attached_flag(arg)
    {
        return None;
    }
    PREPROCESS_ONLY_FLAGS_WITH_VALUE.iter().find_map(|&prefix| {
        (arg.len() > prefix.len() && arg.starts_with(prefix))
            .then(|| (prefix, &arg[prefix.len()..]))
    })
}

struct CcArgParser {
    source_path: Option<PathBuf>,
    output_path: Option<PathBuf>,
    current_x_lang: Option<String>,
    source_x_lang: Option<String>,
    depfile_options: DepfileOptions,
    preprocess_args: Vec<OsString>,
    compile_hash_args: Vec<OsString>,
    direct_preprocess_args: Vec<DirectPreprocessArg>,
    direct_eligible: bool,
    seen_compile_flag: bool,
    uses_native_cpu: bool,
}

impl CcArgParser {
    fn new() -> Self {
        Self {
            source_path: None,
            output_path: None,
            current_x_lang: None,
            source_x_lang: None,
            depfile_options: DepfileOptions::default(),
            preprocess_args: Vec::new(),
            compile_hash_args: Vec::new(),
            direct_preprocess_args: Vec::new(),
            direct_eligible: true,
            seen_compile_flag: false,
            uses_native_cpu: false,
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

    fn apply_x_lang(&mut self, lang: &str) {
        self.current_x_lang = if lang == "none" {
            None
        } else {
            Some(lang.to_owned())
        };
    }

    fn consume_compile_flag_with_value(
        &mut self,
        flag: &str,
        arg: &OsString,
        value: &OsString,
    ) -> bool {
        if flag == "-x" {
            let Some(lang) = value.to_str() else {
                return false;
            };
            self.apply_x_lang(lang);
        } else if (flag == "-Xclang" && value.to_str().is_some_and(is_passthrough_xclang_flag))
            || (flag == "-Xassembler" && value.to_str().is_some_and(is_passthrough_assembler_flag))
            || (flag == "-Xpreprocessor"
                && value.to_str().is_some_and(|v| matches!(v, "-P" | "-H")))
        {
            return false;
        } else if (flag == "-Xpreprocessor" && value.to_str().is_some_and(|v| v.starts_with("-M")))
            || matches!(
                flag,
                "-working-directory"
                    | "-ivfsoverlay"
                    | "-specs"
                    | "-imultilib"
                    | "-isystem-after"
                    | "-iwithsysroot"
                    | "-iframeworkwithsysroot"
            )
        {
            self.direct_eligible = false;
        }
        self.preprocess_args.push(arg.clone());
        self.preprocess_args.push(value.clone());
        self.compile_hash_args.push(arg.clone());
        self.compile_hash_args.push(value.clone());
        true
    }

    fn consume_arg(
        &mut self,
        arg: &OsString,
        iter: &mut std::slice::Iter<'_, OsString>,
    ) -> stow_types::error::Result<bool> {
        let Some(arg_str) = arg.to_str() else {
            return Ok(false);
        };
        if is_passthrough_flag(arg_str) {
            return Ok(false);
        }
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
                if !self.consume_compile_flag_with_value(flag, arg, value) {
                    return Ok(false);
                }
            }
            value if value.starts_with("-x") && value.len() > 2 => {
                self.apply_x_lang(&value[2..]);
                self.preprocess_args.push(arg.clone());
                self.compile_hash_args.push(arg.clone());
            }
            value
                if value.starts_with("-o") && value.len() > 2 && !value.starts_with("-objcmt") =>
            {
                self.output_path = Some(PathBuf::from(&value[2..]));
            }
            value if split_preprocess_only_attached_flag(value).is_some() => {
                let (flag, attached) =
                    split_preprocess_only_attached_flag(value).expect("matched prefix");
                self.preprocess_args.push(arg.clone());
                self.record_preprocess_flag(flag, OsString::from(attached));
            }
            value if value.starts_with('-') => {
                if uses_native_cpu_flag(value) {
                    self.uses_native_cpu = true;
                }
                if (value.starts_with("-Wp,")
                    && (value.starts_with("-Wp,-M") || value.contains(",-M")))
                    || value.starts_with("-working-directory=")
                    || value.starts_with("-ivfsoverlay=")
                    || value.starts_with("-specs=")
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
                self.source_x_lang = self.current_x_lang.clone();
                self.preprocess_args.push(arg.clone());
            }
        }
        Ok(true)
    }
}

impl ParsedCcInvocation {
    /// Parse a GCC/Clang compile invocation for `compiler`, passing through
    /// MSVC-style drivers (`cl.exe`, `clang-cl`) before inspecting GCC flags.
    pub fn parse_for_compiler(
        compiler: &OsStr,
        args: &[OsString],
    ) -> stow_types::error::Result<Option<Self>> {
        if is_msvc_style_driver(compiler) {
            return Ok(None);
        }
        Self::parse(args)
    }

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
        let input_language = if let Some(lang) = parser.source_x_lang.as_deref() {
            let Some(resolved) = InputLanguage::from_x_flag(lang) else {
                return Ok(None);
            };
            resolved
        } else {
            let Some(resolved) = InputLanguage::from_source_path(&source_path) else {
                return Ok(None);
            };
            resolved
        };
        let depfile = parser.depfile_options.build(&output_path);
        if input_language.needs_preprocess() {
            // No `-P`: the line markers stay in the preprocessed text the key hashes.
            parser.preprocess_args.push(OsString::from("-E"));
        } else {
            if depfile.is_some() {
                return Ok(None);
            }
            parser.direct_eligible = false;
        }
        let records_working_dir = debug_info_enabled(&parser.compile_hash_args);

        Ok(Some(Self {
            source_path,
            output_path,
            input_language,
            depfile,
            preprocess_args: parser.preprocess_args,
            compile_hash_args: parser.compile_hash_args,
            direct_preprocess_args: parser.direct_preprocess_args,
            direct_eligible: parser.direct_eligible,
            records_working_dir,
            uses_native_cpu: parser.uses_native_cpu,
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
    use std::time::Duration;

    use super::{DepfileMode, DepfileTarget, ParsedCcInvocation};
    use crate::config::{StowConfig, VerifyMode};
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
        let staged =
            super::stage_opened_object(cache_path, source, output, super::CcDiagnostics::default())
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
            exec_write_gate: crate::wrapper_shim::ExecWriteGate::default(),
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
                &[0; 32],
                &[],
                false,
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
            let (_, embeds_out_dir) =
                super::extract_direct_preprocess_info(preprocessed.as_bytes(), &prefixes);
            super::cache_key(
                b"cc 1",
                &[],
                &[],
                &parsed,
                &cwd,
                preprocessed.as_bytes(),
                &[0; 32],
                &prefixes,
                embeds_out_dir,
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
            let fingerprint =
                super::compiler_fingerprint(&cc, &[], std::env::var_os("PATH").as_deref(), &work)
                    .await
                    .expect("fingerprint");
            let preprocessed = super::preprocess_source(&cc, &[], &parsed, &work)
                .await
                .expect("preprocess");
            let prefixes = super::out_dir_prefixes_from(Some(root.as_os_str()));
            let (_, embeds_out_dir) =
                super::extract_direct_preprocess_info(&preprocessed, &prefixes);
            assert!(!embeds_out_dir);
            keys.push(super::cache_key(
                &fingerprint,
                &cc.env,
                &[],
                &parsed,
                &work,
                &preprocessed,
                &[0; 32],
                &prefixes,
                embeds_out_dir,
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
        let cached = super::locate_cached_object(&config, &cache_key)
            .await
            .expect("look the key up")
            .expect("the second compile must be a cache hit");
        super::serve_cached_object(&cached.object_path, &output_path)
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

    #[tokio::test]
    async fn fresh_cc_hit_does_not_wait_for_writer() {
        let tempdir = tempfile::tempdir().unwrap();
        let config = test_config(tempdir.path().join("stow-cache"));
        let pool = config.tier_db_pool(CacheTier::Local).await.unwrap();
        super::upsert_cc_cache_entry(&pool, "fresh", 1, super::now_millis())
            .await
            .unwrap();
        let _busy = pool.acquire().await.unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            super::record_cc_hit(&config, "fresh", &config.cc_cache_dir().join("fresh.o")),
        )
        .await
        .expect("a fresh hit waited for the writer")
        .unwrap();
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
    fn sanitizer_lists_are_codegen_inputs_even_without_headers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list.txt");
        let args = [
            "-fsanitize=address",
            "-fsanitize-ignorelist=list.txt",
            "-c",
            "a.c",
            "-o",
            "a.o",
        ]
        .map(std::ffi::OsString::from);
        let parsed =
            super::ParsedCcInvocation::parse_for_compiler(std::ffi::OsStr::new("clang"), &args)
                .unwrap()
                .unwrap();
        assert!(super::codegen_inputs(&parsed, dir.path()).is_none());
        std::fs::write(&path, "fun:read_header").unwrap();
        let first = super::codegen_inputs(&parsed, dir.path()).unwrap();
        std::fs::write(&path, "fun:other").unwrap();
        assert_ne!(first, super::codegen_inputs(&parsed, dir.path()).unwrap());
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
        // Fresh and settled files both key the same bytes, including
        // when a build script and the daemon share the driver probe.
        let cache = super::CcDaemonCache::default();
        let cached = super::resolve_compiler_fingerprint_key_in_cache(
            Some(&cache),
            cc.as_os_str(),
            &[],
            &[],
            None,
            dir.path(),
        )
        .expect("daemon key");
        assert_eq!(cached, key1);
        assert_eq!(
            cached.binary_digest,
            *blake3::hash(&std::fs::read(&cc).unwrap()).as_bytes()
        );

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

        // A tool installer can preserve the original modification time.
        let modified = cc.metadata().unwrap().modified().unwrap();
        let mut replacement = std::fs::File::create(&cc).unwrap();
        std::io::Write::write_all(&mut replacement, b"#!/bin/sh\necho v2\n").unwrap();
        replacement.set_modified(modified).unwrap();
        drop(replacement);
        let replaced =
            super::resolve_compiler_fingerprint_key(cc.as_os_str(), &[], &[], None, dir.path())
                .expect("resolve changed compiler");
        assert_ne!(key1, replaced);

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
                std::env::var_os("PATH").as_deref(),
                compile_args,
                &cwd,
                out_dir.as_deref(),
                flight.compiler_fingerprint.clone(),
            )
            .await
            .expect("preprocess")
            .expect("cacheable");
            let fp = if let Some(learned) = prep.learned_fingerprint {
                self.cc_cache
                    .insert_fingerprint(flight.driver.key.clone(), learned.clone());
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
            if let Some(direct) = prep.direct {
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
                        included_paths: prep.included_paths,
                        embeds_out_dir: direct.embeds_out_dir,
                        depfile_bytes: direct.depfile_bytes,
                        start_of_compilation_ns: prep.start_of_compilation_ns,
                    },
                )
                .await
                .expect("record direct manifest");
            }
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
        assert_eq!(
            cold_count, 4,
            "cold compile runs --version, -dumpmachine, -E, and -c"
        );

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
        super::serve_cached_object(&cached.object_path, &object)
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
        // still skips `--version` and `-dumpmachine` via the daemon-cached fingerprint.
        std::fs::write(&header, "#define VALUE 99\n").expect("modify value.h");
        let super::DaemonCcPlan::NeedPreprocess { flight } = fx.plan(&compile_args) else {
            panic!("modified header must invalidate direct hit");
        };
        assert!(flight.compiler_fingerprint.is_some());
        let resolved_cc = super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string());
        let prep = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            std::env::var_os("PATH").as_deref(),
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
        assert!(
            new_calls[0].contains("-E")
                && !new_calls[0].contains("--version")
                && !new_calls[0].contains("-dumpmachine")
        );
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
                &[0; 32],
                &[],
                false,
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
    fn manifest_hash_and_directives_share_one_snapshot() {
        use super::{CcDaemonCache, InputLanguage, manifest_input};
        use sha2::{Digest as _, Sha256};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("input.h");
        let cache = CcDaemonCache::default();
        let before = b"#include <first.h>\n.include other\n";
        std::fs::write(&path, before).unwrap();
        let scan = |language| manifest_input(&path, &cache, i64::MAX, &language);
        let (hash, directives) = scan(InputLanguage::C).unwrap();
        assert_eq!(hash.sha256, <[u8; 32]>::from(Sha256::digest(before)));
        assert_eq!(directives[0].path, "first.h");
        assert!(scan(InputLanguage::AssemblerWithCpp).is_none());
        std::fs::write(&path, b"#include <second.h>\n").unwrap();
        let (changed, next) = scan(InputLanguage::C).unwrap();
        assert_ne!(hash.sha256, changed.sha256);
        assert_eq!(next[0].path, "second.h");
        assert_eq!(directives[0].path, "first.h");
    }

    #[cfg(unix)]
    #[test]
    fn settled_manifest_scans_share_only_matching_language_and_stamp() {
        use super::{CcDaemonCache, InputLanguage, manifest_input};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("input.h");
        let cache = CcDaemonCache::default();
        std::fs::write(&path, b"#include <first.h>\n.include other\n").unwrap();
        std::thread::sleep(super::FILE_MEMO_MIN_AGE);
        let scan = |language| manifest_input(&path, &cache, i64::MAX, &language);
        let (_, first) = scan(InputLanguage::C).unwrap();
        let (_, again) = scan(InputLanguage::C).unwrap();
        assert!(std::sync::Arc::ptr_eq(&first, &again));
        assert!(scan(InputLanguage::AssemblerWithCpp).is_none());
        assert!(manifest_input(&path, &cache, 0, &InputLanguage::C).is_none());
        std::fs::write(&path, b"#include NAME\n").unwrap();
        assert!(scan(InputLanguage::C).is_none());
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
            super::scan_file_includes(normal.as_bytes(), &super::InputLanguage::Cxx),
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
            super::scan_file_includes(b"#include MY_HEADER\n", &super::InputLanguage::C),
            super::ScanFileIncludes::Computed
        );
        assert_eq!(
            super::scan_file_includes(
                b"#if __has_include(MY_HEADER)\n#endif\n",
                &super::InputLanguage::C
            ),
            super::ScanFileIncludes::Computed
        );
        assert_eq!(
            super::scan_file_includes(
                b"#define CHECK(x) __has_include(x)\n",
                &super::InputLanguage::C
            ),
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

    /// Real `cc` vs `c++` must never collide even when `--version` stdout is
    /// byte-for-byte identical (as on Apple Clang), and on macOS `/usr/bin/cc`
    /// resolves through `xcrun --find` to the real toolchain binary.
    #[cfg(unix)]
    #[tokio::test]
    async fn real_cc_and_cxx_produce_distinct_fingerprints_and_cache_keys() {
        for bin in ["cc", "c++"] {
            if let Err(error) = async_process::Command::new(bin)
                .arg("--version")
                .output()
                .await
            {
                if error.kind() == std::io::ErrorKind::NotFound {
                    return;
                }
                panic!("spawn {bin} --version: {error}");
            }
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("same.c");
        let obj = dir.path().join("same.o");
        std::fs::write(&src, "int answer(void) { return 42; }\n").expect("write same.c");

        let path_env = std::env::var_os("PATH");
        let cc_key = super::resolve_compiler_fingerprint_key(
            std::ffi::OsStr::new("cc"),
            &[],
            &[],
            path_env.as_deref(),
            dir.path(),
        )
        .expect("resolve cc key");
        let cxx_key = super::resolve_compiler_fingerprint_key(
            std::ffi::OsStr::new("c++"),
            &[],
            &[],
            path_env.as_deref(),
            dir.path(),
        )
        .expect("resolve c++ key");
        assert_ne!(
            cc_key, cxx_key,
            "cc and c++ must have distinct fingerprint keys"
        );

        #[cfg(target_os = "macos")]
        if cc_key.invoked_path() == std::path::Path::new("/usr/bin/cc") {
            assert_ne!(
                cc_key.real_path(),
                std::path::Path::new("/usr/bin/cc"),
                "macOS /usr/bin/cc xcrun shim must resolve to the real toolchain binary"
            );
            assert!(
                cc_key.apple_sdk_path.is_some(),
                "macOS xcrun shim resolution should record the SDK path"
            );
        }

        let cc = super::ResolvedCompiler::explicit(OsString::from("cc"));
        let cxx = super::ResolvedCompiler::explicit(OsString::from("c++"));
        let cc_fp = super::compiler_fingerprint(&cc, &[], path_env.as_deref(), dir.path())
            .await
            .expect("cc fingerprint");
        // A version banner alone is insufficient when the build's search
        // path does not identify which executable produced it.
        let err = super::compiler_fingerprint(&cc, &[], Some(dir.path().as_os_str()), dir.path())
            .await
            .expect_err("missing driver on the supplied search path");
        assert!(err.to_string().contains("cannot verify C/C++ compiler"));
        let cxx_fp = super::compiler_fingerprint(&cxx, &[], path_env.as_deref(), dir.path())
            .await
            .expect("c++ fingerprint");
        assert_ne!(
            cc_fp, cxx_fp,
            "cc and c++ must produce distinct compiler fingerprints even with identical --version"
        );

        let compile_args = vec![
            OsString::from("-c"),
            src.into_os_string(),
            OsString::from("-o"),
            obj.into_os_string(),
        ];
        let (key_c, _) = plan(&cc, &compile_args).await;
        let (key_cxx, _) = plan(&cxx, &compile_args).await;
        assert_ne!(
            key_c, key_cxx,
            "cc and c++ compiles of the same file must never share a cache key"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn compiler_fingerprint_distinguishes_dumpmachine_and_binary_content() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let write_script = |name: &str, body: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, body).expect("write script");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod script");
            path
        };

        // Two compilers with identical `--version` and same basename (in separate
        // dirs) differing only in `-dumpmachine`.
        let dir_x86 = dir.path().join("x86");
        let dir_arm = dir.path().join("arm");
        let dir_patch = dir.path().join("patch");
        std::fs::create_dir_all(&dir_x86).expect("mkdir x86");
        std::fs::create_dir_all(&dir_arm).expect("mkdir arm");
        std::fs::create_dir_all(&dir_patch).expect("mkdir patch");

        let cc_x86 = write_script(
            "x86/mycc",
            "#!/bin/sh\nif [ \"$1\" = \"-dumpmachine\" ]; then echo x86_64-linux-gnu; else echo 'mycc 1.0'; fi\n",
        );
        let cc_arm = write_script(
            "arm/mycc",
            "#!/bin/sh\nif [ \"$1\" = \"-dumpmachine\" ]; then echo aarch64-linux-gnu; else echo 'mycc 1.0'; fi\n",
        );
        let cc_patch = write_script(
            "patch/mycc",
            "#!/bin/sh\n# patched build\nif [ \"$1\" = \"-dumpmachine\" ]; then echo x86_64-linux-gnu; else echo 'mycc 1.0'; fi\n",
        );

        let fp_x86 = super::compiler_fingerprint(
            &super::ResolvedCompiler::explicit(cc_x86.into_os_string()),
            &[],
            None,
            dir.path(),
        )
        .await
        .expect("fp x86");
        let fp_arm = super::compiler_fingerprint(
            &super::ResolvedCompiler::explicit(cc_arm.into_os_string()),
            &[],
            None,
            dir.path(),
        )
        .await
        .expect("fp arm");
        let fp_patch = super::compiler_fingerprint(
            &super::ResolvedCompiler::explicit(cc_patch.into_os_string()),
            &[],
            None,
            dir.path(),
        )
        .await
        .expect("fp patch");

        assert_ne!(
            fp_x86, fp_arm,
            "-dumpmachine target triple must distinguish fingerprints"
        );
        assert_ne!(
            fp_x86, fp_patch,
            "compiler binary content digest must distinguish patched binaries with identical --version"
        );
    }

    /// Non-preprocessed inputs (`.i`, `.ii`, `.mi`, `.mii`, `-x *-cpp-output`,
    /// `-x assembler`) must NEVER run `cc -E`, must hash raw bytes + explicit
    /// language tag without colliding, and must disable direct mode.
    #[cfg(unix)]
    #[tokio::test]
    async fn non_preprocessed_cpp_output_inputs_skip_preprocessor_and_never_collide() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let resolved_cc = super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string());
        let path_env = std::env::var_os("PATH");
        let fp = super::compiler_fingerprint(&resolved_cc, &[], path_env.as_deref(), &fx.dir)
            .await
            .expect("fp");
        let baseline_calls = fx.calls().len();

        let i_a = fx.dir.join("a.i");
        let i_b = fx.dir.join("b.i");
        std::fs::write(&i_a, "int f(void) { return 1; }\n").expect("write a.i");
        std::fs::write(&i_b, "int f(void) { return 2; }\n").expect("write b.i");

        let obj = fx.dir.join("out.o");
        let prep_cpp_out_a = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            path_env.as_deref(),
            &[
                OsString::from("-c"),
                i_a.clone().into_os_string(),
                OsString::from("-o"),
                obj.clone().into_os_string(),
            ],
            &fx.dir,
            None,
            Some(fp.clone()),
        )
        .await
        .expect("prep a.i")
        .expect("a.i cacheable");
        let prep_cpp_out_b = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            path_env.as_deref(),
            &[
                OsString::from("-c"),
                i_b.into_os_string(),
                OsString::from("-o"),
                obj.clone().into_os_string(),
            ],
            &fx.dir,
            None,
            Some(fp.clone()),
        )
        .await
        .expect("prep b.i")
        .expect("b.i cacheable");
        assert_ne!(
            prep_cpp_out_a.cache_key, prep_cpp_out_b.cache_key,
            "different .i files must never collide on empty -E output"
        );
        assert!(prep_cpp_out_a.direct.is_none());
        assert!(prep_cpp_out_b.direct.is_none());

        let mut lang_keys = std::collections::BTreeSet::new();
        for lang in [
            "cpp-output",
            "c++-cpp-output",
            "objective-c-cpp-output",
            "objective-c++-cpp-output",
            "assembler",
        ] {
            let prep = super::preprocess_for_daemon(
                &resolved_cc,
                &[],
                path_env.as_deref(),
                &[
                    OsString::from("-x"),
                    OsString::from(lang),
                    OsString::from("-c"),
                    i_a.clone().into_os_string(),
                    OsString::from("-o"),
                    obj.clone().into_os_string(),
                ],
                &fx.dir,
                None,
                Some(fp.clone()),
            )
            .await
            .expect("prep -x")
            .expect("cacheable");
            assert!(prep.direct.is_none(), "{lang} must disable direct mode");
            assert!(
                lang_keys.insert(prep.cache_key),
                "language {lang} collided with another non-preprocessed language"
            );
        }
        assert_eq!(
            fx.calls().len(),
            baseline_calls,
            "non-preprocessed inputs must spawn ZERO -E invocations: {:?}",
            &fx.calls()[baseline_calls..]
        );
    }

    /// Plain `.s` skips `-E`, bypasses `.incbin`/`.include`, and only runs `-E`
    /// when `-x assembler-with-cpp` is passed explicitly.
    #[cfg(unix)]
    #[tokio::test]
    async fn assembly_inputs_skip_preprocessor_unless_assembler_with_cpp_and_bypass_incbin() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let resolved_cc = super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string());
        let path_env = std::env::var_os("PATH");
        let fp = super::compiler_fingerprint(&resolved_cc, &[], path_env.as_deref(), &fx.dir)
            .await
            .expect("fp");
        let baseline_calls = fx.calls().len();
        let obj = fx.dir.join("out.o");

        let s_a = fx.dir.join("a.s");
        let s_b = fx.dir.join("b.s");
        std::fs::write(&s_a, ".text\n.globl _a\n_a:\nret\n").expect("write a.s");
        std::fs::write(&s_b, ".text\n.globl _b\n_b:\nret\n").expect("write b.s");
        let prep_asm_a = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            path_env.as_deref(),
            &[
                OsString::from("-c"),
                s_a.clone().into_os_string(),
                OsString::from("-o"),
                obj.clone().into_os_string(),
            ],
            &fx.dir,
            None,
            Some(fp.clone()),
        )
        .await
        .expect("prep a.s")
        .expect("a.s cacheable");
        let prep_asm_b = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            path_env.as_deref(),
            &[
                OsString::from("-c"),
                s_b.into_os_string(),
                OsString::from("-o"),
                obj.clone().into_os_string(),
            ],
            &fx.dir,
            None,
            Some(fp.clone()),
        )
        .await
        .expect("prep b.s")
        .expect("b.s cacheable");
        assert_ne!(prep_asm_a.cache_key, prep_asm_b.cache_key);
        assert_eq!(fx.calls().len(), baseline_calls);

        for (name, body) in [
            ("incbin.s", ".data\n.incbin \"blob.bin\"\n"),
            ("inc.s", ".include \"defs.inc\"\n"),
        ] {
            let path = fx.dir.join(name);
            std::fs::write(&path, body).expect("write asm");
            assert!(
                super::preprocess_for_daemon(
                    &resolved_cc,
                    &[],
                    path_env.as_deref(),
                    &[
                        OsString::from("-c"),
                        path.into_os_string(),
                        OsString::from("-o"),
                        obj.clone().into_os_string(),
                    ],
                    &fx.dir,
                    None,
                    Some(fp.clone()),
                )
                .await
                .expect("prep asm bypass")
                .is_none(),
                "{name} must passthrough"
            );
        }

        let prep_s_cpp = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            path_env.as_deref(),
            &[
                OsString::from("-x"),
                OsString::from("assembler-with-cpp"),
                OsString::from("-c"),
                s_a.into_os_string(),
                OsString::from("-o"),
                obj.into_os_string(),
            ],
            &fx.dir,
            None,
            Some(fp),
        )
        .await
        .expect("prep -x assembler-with-cpp")
        .expect("cacheable");
        assert_eq!(fx.calls().len(), baseline_calls + 1);
        assert!(fx.calls()[baseline_calls].contains("-E"));
        assert_ne!(prep_s_cpp.cache_key, prep_asm_a.cache_key);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn empty_preprocessor_stdout_or_incbin_in_preprocessed_output_bypasses_cache() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let empty_e_cc = dir.path().join("empty-e-cc");
        std::fs::write(
            &empty_e_cc,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'fake 1'; exit 0; fi\nexit 0\n",
        )
        .expect("write empty-e-cc");
        std::fs::set_permissions(&empty_e_cc, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");

        let src = dir.path().join("nonempty.c");
        let obj = dir.path().join("nonempty.o");
        std::fs::write(&src, "int f(void) { return 1; }\n").expect("write nonempty.c");

        let res = super::preprocess_for_daemon(
            &super::ResolvedCompiler::explicit(empty_e_cc.into_os_string()),
            &[],
            None,
            &[
                OsString::from("-c"),
                src.into_os_string(),
                OsString::from("-o"),
                obj.clone().into_os_string(),
            ],
            dir.path(),
            None,
            Some(b"fake-fp".to_vec()),
        )
        .await
        .expect("preprocess");
        assert!(
            res.is_none(),
            "0-byte -E output on non-empty source must bypass cache"
        );

        // `.incbin` inside C inline asm preprocessed output must also bypass cache.
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let asm_src = fx.dir.join("with_incbin.c");
        std::fs::write(&asm_src, "__asm__(\".incbin \\\"blob.bin\\\"\");\n")
            .expect("write with_incbin.c");
        let res_incbin = super::preprocess_for_daemon(
            &super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string()),
            &[],
            std::env::var_os("PATH").as_deref(),
            &[
                OsString::from("-c"),
                asm_src.into_os_string(),
                OsString::from("-o"),
                fx.dir.join("with_incbin.o").into_os_string(),
            ],
            &fx.dir,
            None,
            Some(b"fake-fp".to_vec()),
        )
        .await
        .expect("preprocess incbin.c");
        assert!(
            res_incbin.is_none(),
            ".incbin in preprocessed output must bypass cache"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_manifest_and_compile_stability_reject_header_mtime_toctou() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let header = fx.dir.join("hdr.h");
        let source = fx.dir.join("src.c");
        let object = fx.dir.join("src.o");
        std::fs::write(&header, "#define VAL 1\n").expect("write hdr.h");
        std::fs::write(&source, "#include \"hdr.h\"\nint f(void) { return VAL; }\n")
            .expect("write src.c");
        tokio::time::sleep(Duration::from_millis(20)).await;

        let compile_args = vec![
            OsString::from("-c"),
            source.clone().into_os_string(),
            OsString::from("-o"),
            object.clone().into_os_string(),
        ];

        let super::DaemonCcPlan::NeedPreprocess { mut flight } = fx.plan(&compile_args) else {
            panic!("expected NeedPreprocess");
        };
        let resolved_cc = super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string());
        let prep = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            std::env::var_os("PATH").as_deref(),
            &compile_args,
            &fx.dir,
            None,
            flight.compiler_fingerprint.clone(),
        )
        .await
        .expect("prep")
        .expect("cacheable");
        let fp = prep.learned_fingerprint.clone().expect("learned fp");
        fx.cc_cache
            .insert_fingerprint(flight.driver.key.clone(), fp.clone());

        flight.start_of_compilation_ns = Some(prep.start_of_compilation_ns);
        flight.source_sha256 = Some(prep.source_sha256);
        flight.included_paths.clone_from(&prep.included_paths);

        assert!(super::inputs_stable_after_compile(&flight));

        tokio::time::sleep(Duration::from_millis(20)).await;
        std::fs::write(&header, "#define VAL 2\n").expect("modify hdr.h");
        assert!(
            !super::inputs_stable_after_compile(&flight),
            "header edit after start_of_compilation must fail stability check"
        );
        super::record_direct_manifest(
            &fx.config,
            &fx.cc_cache,
            super::PendingDirectManifest {
                cache_key: prep.cache_key.clone(),
                compiler_fingerprint: fp,
                compiler_env: Vec::new(),
                ambient_env: Vec::new(),
                parsed: flight.parsed.clone(),
                cwd: fx.dir.clone(),
                out_dir: None,
                out_dir_prefixes: Vec::new(),
                included_paths: prep.included_paths.clone(),
                embeds_out_dir: false,
                depfile_bytes: None,
                start_of_compilation_ns: prep.start_of_compilation_ns,
            },
        )
        .await
        .expect("record_direct_manifest returns Ok when refusing raced inputs");
        assert!(
            matches!(
                fx.plan(&compile_args),
                super::DaemonCcPlan::NeedPreprocess { .. }
            ),
            "raced header modification must prevent writing direct manifest"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn compile_stability_and_settled_mtime_reject_ctime_modifications() {
        use std::os::unix::fs::PermissionsExt as _;

        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let ctime_src = fx.dir.join("ctime.c");
        std::fs::write(&ctime_src, "int g(void) { return 3; }\n").expect("write ctime.c");
        let old_time = std::time::SystemTime::now() - Duration::from_secs(60);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&ctime_src)
            .expect("open ctime.c")
            .set_modified(old_time)
            .expect("backdate mtime");
        let meta = std::fs::metadata(&ctime_src).expect("stat ctime.c");
        assert!(
            !super::is_settled_mtime(&meta),
            "is_settled_mtime must check BOTH mtime and ctime"
        );

        let ctime_args = vec![
            OsString::from("-c"),
            ctime_src.clone().into_os_string(),
            OsString::from("-o"),
            fx.dir.join("ctime.o").into_os_string(),
        ];
        let super::DaemonCcPlan::NeedPreprocess {
            flight: mut ctime_flight,
        } = fx.plan(&ctime_args)
        else {
            panic!("expected NeedPreprocess");
        };
        let resolved_cc = super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string());
        let ctime_prep = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            std::env::var_os("PATH").as_deref(),
            &ctime_args,
            &fx.dir,
            None,
            None,
        )
        .await
        .expect("prep ctime")
        .expect("cacheable");
        ctime_flight.start_of_compilation_ns = Some(ctime_prep.start_of_compilation_ns);
        ctime_flight.source_sha256 = Some(ctime_prep.source_sha256);

        tokio::time::sleep(Duration::from_millis(20)).await;
        std::fs::set_permissions(&ctime_src, std::fs::Permissions::from_mode(0o640))
            .expect("chmod ctime.c");
        assert!(
            !super::inputs_stable_after_compile(&ctime_flight),
            "ctime bump at/after start_of_compilation must fail stability check"
        );
    }

    #[test]
    fn serve_cached_object_stamps_mtime_on_both_placed_and_kept_outputs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("cached.o");
        let output_path = dir.path().join("out.o");
        std::fs::write(&cache_path, b"object payload bytes").expect("write cached.o");

        let one_hour_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&cache_path)
            .expect("open cached.o")
            .set_modified(one_hour_ago)
            .expect("backdate cached.o");

        // 1. Newly placed output gets a fresh mtime (not the stale reflink mtime).
        let placement =
            super::serve_cached_object_blocking(&cache_path, &output_path).expect("serve placed");
        assert!(placement.is_some());
        let placed_mtime = std::fs::metadata(&output_path)
            .expect("stat placed")
            .modified()
            .expect("mtime");
        assert!(
            placed_mtime > one_hour_ago + Duration::from_mins(50),
            "newly placed .o must have current mtime, not stale cached mtime"
        );

        // 2. Backdate existing identical output and serve again (`Served::Kept` path):
        // mtime must STILL be bumped to now.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&output_path)
            .expect("open out.o")
            .set_modified(one_hour_ago)
            .expect("backdate out.o");
        let kept =
            super::serve_cached_object_blocking(&cache_path, &output_path).expect("serve kept");
        assert!(
            kept.is_none(),
            "identical output should take Served::Kept path"
        );
        let kept_mtime = std::fs::metadata(&output_path)
            .expect("stat kept")
            .modified()
            .expect("mtime");
        assert!(
            kept_mtime > one_hour_ago + Duration::from_mins(50),
            "kept .o must also have its mtime bumped to now"
        );
    }

    #[test]
    fn parser_rejects_passthrough_flags_and_msvc_drivers() {
        // MSVC drivers always passthrough regardless of flags.
        for driver in [
            "cl",
            "cl.exe",
            r"C:\VS\cl.exe",
            "clang-cl",
            r"C:\LLVM\clang-cl.exe",
        ] {
            assert!(
                ParsedCcInvocation::parse_for_compiler(
                    std::ffi::OsStr::new(driver),
                    &args(&["-c", "foo.c", "-o", "foo.o"]),
                )
                .expect("parse")
                .is_none(),
                "MSVC driver {driver} must passthrough"
            );
        }

        let passthrough_cases: &[&[&str]] = &[
            &["-P"],
            &["-gsplit-dwarf"],
            &["-gsplit-dwarf=single"],
            &["--coverage"],
            &["-ftest-coverage"],
            &["-fprofile-arcs"],
            &["-fprofile-generate"],
            &["-fprofile-generate=/tmp/prof"],
            &["-fprofile-instr-generate"],
            &["-fprofile-instr-generate=default.profraw"],
            &["-fcoverage-mapping"],
            &["-fprofile-use"],
            &["-fprofile-use=p.profdata"],
            &["-fprofile-sample-use=s.prof"],
            &["-fauto-profile=a.prof"],
            &["-save-temps"],
            &["-save-temps=obj"],
            &["--save-temps"],
            &["--save-temps=cwd"],
            &["-fmodules"],
            &["-fmodules-ts"],
            &["-fcxx-modules"],
            &["-fimplicit-modules"],
            &["-fmodule-file=foo.pcm"],
            &["-fprebuilt-module-path=mods"],
            &["-include-pch", "foo.pch"],
            &["-fpch-preprocess"],
            &["-fsyntax-only"],
            &["-###"],
            &["-E"],
            &["-S"],
            &["-fdump-tree-all"],
            &["-ftime-report"],
            &["-ftime-trace"],
            &["-ftime-trace=out.json"],
            &["-fplugin=plugin.so"],
            &["-H"],
            &["-showIncludes"],
            &["/showIncludes"],
            &["-MTd"],
            &["-MD", "-MTd"],
            &["-MDd"],
            &["-Fofoo.obj"],
            &["-Fdfoo.pdb"],
            &["-FIhdr.h"],
            &["-Fefoo.exe"],
            &["-Fmfoo.map"],
            &["-Fpfoo.pch"],
            &["-FRfoo.sbr"],
            &["-Frfoo.sbr"],
            &["-Xclang", "-include-pch"],
            &["-Xclang", "-load"],
        ];

        for flags in passthrough_cases {
            let mut argv = flags.to_vec();
            argv.extend(["-c", "src/foo.c", "-o", "out/foo.o"]);
            let parsed = ParsedCcInvocation::parse(&args(&argv)).expect("parse should not error");
            assert!(parsed.is_none(), "expected passthrough for flags {flags:?}");
        }
    }

    #[test]
    fn parser_passthroughs_side_output_flags_and_preserves_stderr_lookalikes() {
        let side_output_cases: &[&[&str]] = &[
            &["-fstack-usage"],
            &["-fcallgraph-info"],
            &["-fcallgraph-info=su"],
            &["-fcallgraph-info=su,da"],
            &["-fsave-optimization-record"],
            &["-fsave-optimization-record=bitstream"],
            &["-foptimization-record-file=foo.opt.yaml"],
            &["-fopt-info=opt.txt"],
            &["-fopt-info-vec-optimized=vec.txt"],
            &["-fdiagnostics-format=json-file"],
            &["-fdiagnostics-format=sarif-file"],
            &["-fdiagnostics-add-output=sarif"],
            &["-fdiagnostics-add-output=sarif:file=out.sarif"],
            &["-fdiagnostics-set-output=sarif"],
            &["--serialize-diagnostics", "foo.dia"],
            &["--serialize-diagnostics=foo.dia"],
            &["-serialize-diagnostics", "foo.dia"],
            &["-serialize-diagnostics=foo.dia"],
            &["-save-stats"],
            &["-save-stats=obj"],
            &["--save-stats"],
            &["--save-stats=cwd"],
            &["-aux-info", "proto.sy"],
            &["-aux-info=proto.sy"],
            &["-fmodule-output"],
            &["-fmodule-output=foo.pcm"],
            &["-fdeps-file", "foo.ddi"],
            &["-fdeps-file=foo.ddi"],
            &["-fdeps-format=p1689r5"],
            &["-gen-cdb-fragment-path", "cdb/"],
            &["-gen-cdb-fragment-path=cdb/"],
            &["-fprofile-note=foo.gcno"],
            &["-fcs-profile-generate"],
            &["-fcs-profile-generate=/tmp/csprof"],
            &["-fbranch-probabilities"],
            &["-Wa,-a"],
            &["-Wa,-al"],
            &["-Wa,-alh=foo.lst"],
            &["-Wa,-g,-adhln=out.lst"],
            &["-Wa,--MD,foo.d"],
            &["-Wa,-MD,foo.d"],
            &["-Wa,-o,alt.o"],
            &["-Xassembler", "-alh=foo.lst"],
            &["-Xassembler", "--MD"],
            &["-Xassembler", "-o"],
            &["-Wp,-P"],
            &["-Wp,-H"],
            &["-Xpreprocessor", "-P"],
            &["-Xpreprocessor", "-H"],
            &["-Xclang", "-ftime-trace=out.json"],
            &["-Xclang", "-stack-usage-file"],
            &["-Xclang", "-stack-usage-file=foo.su"],
            &["-Xclang", "-opt-record-file"],
            &["-Xclang", "-opt-record-file=foo.opt.yaml"],
            &["-Xclang", "-serialize-diagnostic-file"],
            &["-Xclang", "-diagnostic-log-file"],
            &["-Xclang", "-stats-file"],
        ];
        for flags in side_output_cases {
            let mut argv = flags.to_vec();
            argv.extend(["-c", "src/foo.c", "-o", "out/foo.o"]);
            let parsed = ParsedCcInvocation::parse(&args(&argv)).expect("parse should not error");
            assert!(parsed.is_none(), "expected passthrough for flags {flags:?}");
        }

        // Stderr-only diagnostic/optimization flags, non-side-output stack
        // flags, and benign `-Wa,`/`-Xassembler` flags stay cacheable.
        let cacheable_lookalikes: &[&[&str]] = &[
            &["-fopt-info"],
            &["-fopt-info-vec-optimized"],
            &["-fdiagnostics-format=text"],
            &["-fdiagnostics-format=json-stderr"],
            &["-fdiagnostics-format=sarif-stderr"],
            &["-fdiagnostics-format=clang"],
            &["-fdiagnostics-color=always"],
            &["-fstack-protector-strong"],
            &["-fstack-size-section"],
            &["-Wa,--noexecstack"],
            &["-Wa,-arch,arm64"],
            &["-Wa,-march=armv8-a"],
            &["-Xassembler", "--noexecstack"],
        ];
        for flags in cacheable_lookalikes {
            let mut argv = flags.to_vec();
            argv.extend(["-c", "src/foo.c", "-o", "out/foo.o"]);
            let parsed = ParsedCcInvocation::parse(&args(&argv)).expect("parse should not error");
            assert!(parsed.is_some(), "expected cacheable for flags {flags:?}");
        }
    }

    #[test]
    fn parser_handles_two_arg_flags_and_native_cpu() {
        for (flag, value, expect_direct) in [
            ("-isysroot", "/SDKs/MacOSX.sdk", true),
            ("--sysroot", "/sysroot", true),
            ("-B", "/usr/libexec/gcc", true),
            ("--target", "aarch64-apple-darwin", true),
            ("-mllvm", "-inline-threshold=200", true),
            ("-dumpbase", "foo.c", true),
            ("-dumpdir", "dumps/", true),
            ("-working-directory", "/alt/cwd", false),
            ("-ivfsoverlay", "vfs.yaml", false),
            ("-specs", "custom.specs", false),
            ("-imultilib", "32", false),
            ("-isystem-after", "/after/inc", false),
            ("-iwithsysroot", "/usr/local/inc", false),
            (
                "-iframeworkwithsysroot",
                "/System/Library/Frameworks",
                false,
            ),
        ] {
            let parsed = ParsedCcInvocation::parse(&args(&[
                flag,
                value,
                "-c",
                "src/foo.c",
                "-o",
                "out/foo.o",
            ]))
            .expect("parse")
            .unwrap_or_else(|| panic!("{flag} {value} should be cacheable"));
            assert_eq!(
                parsed.source_path,
                PathBuf::from("src/foo.c"),
                "{flag}'s value {value} must not be misparsed as source_path"
            );
            assert_eq!(parsed.output_path, PathBuf::from("out/foo.o"));
            assert_eq!(
                parsed.direct_eligible, expect_direct,
                "direct_eligible mismatch for {flag}"
            );
        }

        // `-march=native` / `-mcpu=native` / `-mtune=native` remain locally cacheable
        // while setting `uses_native_cpu = true`.
        for flag in ["-march=native", "-mcpu=native", "-mtune=native"] {
            let parsed = ParsedCcInvocation::parse(&args(&[
                "-O2",
                flag,
                "-c",
                "src/foo.c",
                "-o",
                "out/foo.o",
            ]))
            .expect("parse")
            .unwrap_or_else(|| panic!("{flag} must stay locally cacheable"));
            assert!(parsed.uses_native_cpu, "{flag} must set uses_native_cpu");
        }
    }

    #[test]
    fn parser_handles_objcmt_and_attached_preprocess_exclusions() {
        // `-objcmt-*` must NEVER be misparsed as `-o bjcmt-*`.
        assert!(
            ParsedCcInvocation::parse(&args(&["-objcmt-migrate-literals", "-c", "src/foo.m"]))
                .expect("parse")
                .is_none(),
            "-objcmt-* without -o must not fabricate an output path"
        );
        let objcmt = ParsedCcInvocation::parse(&args(&[
            "-objcmt-migrate-literals",
            "-c",
            "src/foo.m",
            "-o",
            "out/foo.o",
        ]))
        .expect("parse")
        .expect("cacheable");
        assert_eq!(objcmt.output_path, PathBuf::from("out/foo.o"));
        assert!(
            objcmt
                .compile_hash_args
                .iter()
                .any(|a| a == "-objcmt-migrate-literals")
        );

        // `split_preprocess_only_attached_flag` exclusions.
        for non_attached in [
            "-include-pch",
            "-isystem-after",
            "-iwithsysroot",
            "-iframeworkwithsysroot",
            "-Fofoo.obj",
            "-Fdfoo.pdb",
            "-FIhdr.h",
            "-Fefoo.exe",
            "-Fmfoo.map",
            "-Fpfoo.pch",
            "-FRfoo.sbr",
            "-Frfoo.sbr",
        ] {
            assert_eq!(
                super::split_preprocess_only_attached_flag(non_attached),
                None,
                "{non_attached} must not be split as an attached preprocess flag"
            );
        }
        assert_eq!(
            super::split_preprocess_only_attached_flag("-F/Library/Frameworks"),
            Some(("-F", "/Library/Frameworks"))
        );
        assert_eq!(
            super::split_preprocess_only_attached_flag("-includecfg.h"),
            Some(("-include", "cfg.h"))
        );
    }

    /// Real compiler test for `HeaderSearchChain` order:
    /// 1. `-isystem` is searched BEFORE `C_INCLUDE_PATH` (adding header in `-isystem`
    ///    shadows header in `C_INCLUDE_PATH` and invalidates direct mode).
    /// 2. `CPATH` is searched BEFORE `-isystem` (adding header in `CPATH`
    ///    shadows header in `-isystem` and invalidates direct mode).
    #[cfg(unix)]
    #[tokio::test]
    async fn header_search_chain_orders_isystem_before_c_include_path_and_cpath_before_isystem() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };

        // Case 1: `-isystem` vs `C_INCLUDE_PATH`
        let sys_dir = fx.dir.join("sys1");
        let cinc_dir = fx.dir.join("cinc1");
        let build = fx.dir.join("build1");
        std::fs::create_dir_all(&sys_dir).expect("mkdir sys1");
        std::fs::create_dir_all(&cinc_dir).expect("mkdir cinc1");
        std::fs::create_dir_all(&build).expect("mkdir build1");

        std::fs::write(cinc_dir.join("v.h"), "#define V 1\n").expect("write cinc1/v.h");
        let src1 = fx.dir.join("s1.c");
        std::fs::write(&src1, "#include <v.h>\nint f(void) { return V; }\n").expect("write s1.c");
        let obj1 = build.join("s1.o");
        let args1 = vec![
            OsString::from("-isystem"),
            sys_dir.clone().into_os_string(),
            OsString::from("-c"),
            src1.into_os_string(),
            OsString::from("-o"),
            obj1.clone().into_os_string(),
        ];
        let env1 = vec![(OsString::from("C_INCLUDE_PATH"), cinc_dir.into_os_string())];
        let key1_before = fx
            .compile_and_store_miss_with_env(
                &args1,
                &obj1,
                Vec::new(),
                env1.clone(),
                fx.dir.clone(),
                None,
            )
            .await;
        assert!(matches!(
            fx.plan_with_env(&args1, Vec::new(), env1.clone(), fx.dir.clone(), None),
            super::DaemonCcPlan::DirectCandidate { .. }
        ));
        std::fs::write(sys_dir.join("v.h"), "#define V 2\n").expect("write sys1/v.h");
        assert!(
            matches!(
                fx.plan_with_env(&args1, Vec::new(), env1.clone(), fx.dir.clone(), None),
                super::DaemonCcPlan::NeedPreprocess { .. }
            ),
            "creating v.h in -isystem must invalidate direct hit served from C_INCLUDE_PATH"
        );
        let key1_after = fx
            .compile_and_store_miss_with_env(&args1, &obj1, Vec::new(), env1, fx.dir.clone(), None)
            .await;
        assert_ne!(key1_before, key1_after);

        // Case 2: `CPATH` vs `-isystem`
        let cpath_dir = fx.dir.join("cpath2");
        let sys_dir2 = fx.dir.join("sys2");
        std::fs::create_dir_all(&cpath_dir).expect("mkdir cpath2");
        std::fs::create_dir_all(&sys_dir2).expect("mkdir sys2");
        std::fs::write(sys_dir2.join("w.h"), "#define W 10\n").expect("write sys2/w.h");
        let src2 = fx.dir.join("s2.c");
        std::fs::write(&src2, "#include <w.h>\nint g(void) { return W; }\n").expect("write s2.c");
        let obj2 = build.join("s2.o");
        let args2 = vec![
            OsString::from("-isystem"),
            sys_dir2.into_os_string(),
            OsString::from("-c"),
            src2.into_os_string(),
            OsString::from("-o"),
            obj2.clone().into_os_string(),
        ];
        let env2 = vec![(OsString::from("CPATH"), cpath_dir.clone().into_os_string())];
        let key2_before = fx
            .compile_and_store_miss_with_env(
                &args2,
                &obj2,
                Vec::new(),
                env2.clone(),
                fx.dir.clone(),
                None,
            )
            .await;
        assert!(matches!(
            fx.plan_with_env(&args2, Vec::new(), env2.clone(), fx.dir.clone(), None),
            super::DaemonCcPlan::DirectCandidate { .. }
        ));
        std::fs::write(cpath_dir.join("w.h"), "#define W 20\n").expect("write cpath2/w.h");
        assert!(
            matches!(
                fx.plan_with_env(&args2, Vec::new(), env2.clone(), fx.dir.clone(), None),
                super::DaemonCcPlan::NeedPreprocess { .. }
            ),
            "creating w.h in CPATH must invalidate direct hit served from -isystem"
        );
        let key2_after = fx
            .compile_and_store_miss_with_env(&args2, &obj2, Vec::new(), env2, fx.dir.clone(), None)
            .await;
        assert_ne!(key2_before, key2_after);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn env_vars_disable_direct_mode_force_passthrough_and_affect_keys() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let src = fx.dir.join("envtest.c");
        let obj = fx.dir.join("envtest.o");
        std::fs::write(&src, "int e(void) { return 1; }\n").expect("write envtest.c");
        let compile_args = vec![
            OsString::from("-c"),
            src.into_os_string(),
            OsString::from("-o"),
            obj.into_os_string(),
        ];

        for var in [
            "DEPENDENCIES_OUTPUT",
            "SUNPRO_DEPENDENCIES",
            "CC_PRINT_HEADERS",
            "CC_PRINT_HEADERS_FORMAT",
            "CC_PRINT_HEADERS_FILTERING",
        ] {
            let env = vec![(OsString::from(var), OsString::from("1"))];
            assert!(
                matches!(
                    fx.plan_with_env(&compile_args, Vec::new(), env, fx.dir.clone(), None),
                    super::DaemonCcPlan::Passthrough
                ),
                "{var} must force passthrough"
            );
        }

        for var in [
            "CCC_OVERRIDE_OPTIONS",
            "CL",
            "_CL_",
            "CLANG_CONFIG_FILE_USER_DIR",
            "CLANG_CONFIG_FILE_SYSTEM_DIR",
        ] {
            let env = vec![(OsString::from(var), OsString::from("/tmp/cfg"))];
            let super::DaemonCcPlan::NeedPreprocess { flight } =
                fx.plan_with_env(&compile_args, Vec::new(), env, fx.dir.clone(), None)
            else {
                panic!("{var} should plan NeedPreprocess with direct mode disabled");
            };
            assert!(
                !flight.parsed.direct_eligible,
                "{var} must disable direct mode"
            );
        }

        // CLANG_CONFIG_FILE_* enter both CompilerFingerprintKey and cache_key.
        let parsed = ParsedCcInvocation::parse(&compile_args)
            .expect("parse")
            .expect("cacheable");
        for var in ["CLANG_CONFIG_FILE_USER_DIR", "CLANG_CONFIG_FILE_SYSTEM_DIR"] {
            let fp1 = super::resolve_compiler_fingerprint_key(
                fx.fake_cc.as_os_str(),
                &[],
                &[(OsString::from(var), OsString::from("/cfg/a"))],
                None,
                &fx.dir,
            )
            .expect("fp1");
            let fp2 = super::resolve_compiler_fingerprint_key(
                fx.fake_cc.as_os_str(),
                &[],
                &[(OsString::from(var), OsString::from("/cfg/b"))],
                None,
                &fx.dir,
            )
            .expect("fp2");
            assert_ne!(fp1, fp2, "{var} must distinguish CompilerFingerprintKey");

            let k1 = super::cache_key(
                b"fp",
                &[],
                &[(OsString::from(var), OsString::from("/cfg/a"))],
                &parsed,
                &fx.dir,
                b"int e(void) { return 1; }\n",
                &[0; 32],
                &[],
                false,
            );
            let k2 = super::cache_key(
                b"fp",
                &[],
                &[(OsString::from(var), OsString::from("/cfg/b"))],
                &parsed,
                &fx.dir,
                b"int e(void) { return 1; }\n",
                &[0; 32],
                &[],
                false,
            );
            assert_ne!(k1, k2, "{var} must distinguish cache_key");
        }
    }

    #[test]
    fn include_scanner_handles_embed_incbin_multiline_comments_raw_strings_and_macro_aliases() {
        // `#embed`, `__has_embed`, `.incbin` (including inside raw strings), and
        // macro aliases to `__has_include*`/`__has_embed` all bail to Computed.
        for computed_case in [
            b"#embed \"blob.bin\"\n".as_slice(),
            b"#if __has_embed(\"blob.bin\")\n#endif\n".as_slice(),
            b"__asm__(\".incbin \\\"blob.bin\\\"\");\n".as_slice(),
            b"asm(R\"(.incbin \"blob.bin\")\");\n".as_slice(),
            b"__asm__(\".include \\\"defs.inc\\\"\");\n".as_slice(),
            b"asm(R\"(.include \"defs.inc\")\");\n".as_slice(),
            b"#define HAS_INC __has_include\n".as_slice(),
            b"#define HAS_NEXT __has_include_next\n".as_slice(),
            b"#define HAS_EMB __has_embed\n".as_slice(),
        ] {
            assert_eq!(
                super::scan_file_includes(computed_case, &super::InputLanguage::Cxx),
                super::ScanFileIncludes::Computed,
                "expected Computed for {:?}",
                String::from_utf8_lossy(computed_case)
            );
        }

        // Assembler `.include` bails out for `AssemblerWithCpp` (direct mode
        // must never record a manifest for `.S` files referencing `.include`),
        // while C/C++ struct member / designated initializer `.include` stays static.
        assert_eq!(
            super::scan_file_includes(
                b".include \"defs.inc\"\n",
                &super::InputLanguage::AssemblerWithCpp
            ),
            super::ScanFileIncludes::Computed
        );
        assert_eq!(
            super::scan_file_includes(
                b"struct Cfg { int include; };\nstruct Cfg c = { .include = 1 };\nint f(void) { c.include = 2; return c.include; }\n",
                &super::InputLanguage::C
            ),
            super::ScanFileIncludes::Static(Vec::new())
        );

        // Multi-line block comment preserves newlines so a following directive on
        // the closing line remains at line start.
        let after_block = b"int x; /* start\nend */ #include \"after_block.h\"\n";
        let stripped = super::strip_comments_and_continuations(after_block);
        assert!(
            stripped.contains(&b'\n'),
            "multi-line block comment must preserve newline"
        );
        assert_eq!(
            super::scan_file_includes(after_block, &super::InputLanguage::C),
            super::ScanFileIncludes::Static(vec![super::ScannedInclude {
                kind: super::IncludeDirectiveKind::Normal,
                style: super::IncludeStyle::Quoted,
                probe_only: false,
                path: "after_block.h".to_owned(),
            }])
        );

        // C++ raw string must NOT splice `\\\n` inside its body (so `)\\\n"` does
        // not prematurely terminate the raw string).
        let raw_with_continuation = concat!(
            "const char *r = R\"(foo)\\\n",
            "\"\n",
            "#include \"inside_raw.h\"\n",
            ")\";\n",
            "#include \"outside_raw.h\"\n",
        );
        assert_eq!(
            super::scan_file_includes(raw_with_continuation.as_bytes(), &super::InputLanguage::Cxx),
            super::ScanFileIncludes::Static(vec![super::ScannedInclude {
                kind: super::IncludeDirectiveKind::Normal,
                style: super::IncludeStyle::Quoted,
                probe_only: false,
                path: "outside_raw.h".to_owned(),
            }])
        );

        // `\` + horizontal whitespace + `\n` line continuation is spliced cleanly.
        let spaced_cont = b"#\\   \t \ninclude \"spaced.h\"\n";
        assert_eq!(
            super::scan_file_includes(spaced_cont, &super::InputLanguage::C),
            super::ScanFileIncludes::Static(vec![super::ScannedInclude {
                kind: super::IncludeDirectiveKind::Normal,
                style: super::IncludeStyle::Quoted,
                probe_only: false,
                path: "spaced.h".to_owned(),
            }])
        );
    }

    #[test]
    fn contains_time_macro_detects_line_continued_spellings() {
        assert!(super::contains_time_macro(b"const char *t = __TI\\\nME__;"));
        assert!(super::contains_time_macro(
            b"const char *d = __DA\\   \t \nTE__;"
        ));
        assert!(super::contains_time_macro(
            b"const char *ts = __TIME\\\r\nSTAMP__;"
        ));
    }

    #[test]
    fn response_file_tokenizer_handles_hashes_windows_backslashes_quotes_and_utf16le() {
        let dir = tempfile::tempdir().expect("tempdir");

        // `#` is never a comment, and Windows paths with backslashes are preserved.
        let rsp = dir.path().join("win_and_hash.rsp");
        std::fs::write(
            &rsp,
            concat!(
                "-I/tmp/#build/inc #not_a_comment -DFOO=#bar\n",
                "-IC:\\Users\\alice\\include \"-IC:\\Program Files\\SDK\\inc\"\n",
                "-I C:\\trailing\\\n",
                "-c path\\ with\\ spaces.c \"-DMSG=\\\"hi\\\"\" 'a # b\\c' -o out.o\n",
            ),
        )
        .expect("write rsp");
        let expanded =
            super::expand_response_args(&[OsString::from(format!("@{}", rsp.display()))])
                .expect("expand rsp");
        assert_eq!(
            expanded,
            args(&[
                "-I/tmp/#build/inc",
                "#not_a_comment",
                "-DFOO=#bar",
                r"-IC:\Users\alice\include",
                r"-IC:\Program Files\SDK\inc",
                "-I",
                r"C:\trailing\",
                "-c",
                "path with spaces.c",
                r#"-DMSG="hi""#,
                r"a # b\c",
                "-o",
                "out.o",
            ])
        );

        // UTF-16LE BOM response file decodes cleanly.
        let utf16_rsp = dir.path().join("utf16le.rsp");
        let text = "-O2 -I/tmp/#utf16 -c src.c -o src.o";
        let mut raw = vec![0xFFu8, 0xFEu8];
        for unit in text.encode_utf16() {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&utf16_rsp, raw).expect("write utf16le rsp");
        let expanded_utf16 =
            super::expand_response_args(&[OsString::from(format!("@{}", utf16_rsp.display()))])
                .expect("expand utf16le rsp");
        assert_eq!(
            expanded_utf16,
            args(&["-O2", "-I/tmp/#utf16", "-c", "src.c", "-o", "src.o"])
        );
    }

    #[test]
    fn bucket_portability_gates_native_cpu_embeds_out_dir_and_unremapped_debug_info() {
        let cwd = std::path::Path::new("/work/proj");
        let out_prefixes = vec!["/work/target/out".to_owned()];
        let portable = |argv: &[&str], embeds_out_dir: bool, refs_out_dir: bool| {
            let parsed = ParsedCcInvocation::parse(&args(argv))
                .expect("parse")
                .expect("cacheable");
            super::is_bucket_portable(&parsed, cwd, &out_prefixes, embeds_out_dir, refs_out_dir)
        };

        assert!(portable(&["-O2", "-c", "a.c", "-o", "a.o"], false, false));
        for flag in ["-march=native", "-mcpu=native", "-mtune=native"] {
            assert!(
                !portable(&["-O2", flag, "-c", "a.c", "-o", "a.o"], false, false),
                "{flag} must block bucket portability"
            );
        }
        assert!(!portable(&["-O2", "-c", "a.c", "-o", "a.o"], true, true));
        assert!(!portable(
            &["-g", "-O2", "-c", "a.c", "-o", "a.o"],
            false,
            false
        ));
        assert!(portable(
            &["-g", "-g0", "-c", "a.c", "-o", "a.o"],
            false,
            false
        ));
        assert!(portable(
            &[
                "-g",
                "-fdebug-prefix-map=/work/proj=/src",
                "-c",
                "a.c",
                "-o",
                "a.o"
            ],
            false,
            false,
        ));
        assert!(!portable(
            &[
                "-g",
                "-fdebug-prefix-map=/work/proj=/src",
                "-c",
                "a.c",
                "-o",
                "a.o"
            ],
            false,
            true,
        ));
        assert!(portable(
            &[
                "-g",
                "-ffile-prefix-map=/work/proj=/src",
                "-fdebug-prefix-map=/work/target/out=/out",
                "-c",
                "a.c",
                "-o",
                "a.o",
            ],
            false,
            true,
        ));
        assert!(portable(
            &[
                "-g",
                "-fdebug-compilation-dir=/src",
                "-c",
                "a.c",
                "-o",
                "a.o"
            ],
            false,
            false,
        ));
    }

    /// Preprocessed `.S` / `-x assembler-with-cpp` outputs containing GAS
    /// `.include` directives must bypass caching (whether literal or expanded
    /// from a C macro), while C/C++ code referencing `.include` as a struct
    /// member or designated initializer must remain cacheable (stow#1925).
    #[cfg(unix)]
    #[tokio::test]
    async fn preprocessed_assembler_with_cpp_bypasses_asm_include_while_c_struct_field_caches() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let resolved_cc = super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string());
        let path_env = std::env::var_os("PATH");
        let fp = super::compiler_fingerprint(&resolved_cc, &[], path_env.as_deref(), &fx.dir)
            .await
            .expect("fp");
        let obj = fx.dir.join("out.o");

        for (file, body, extra) in [
            (
                "inline.c",
                "__asm__(\".include \\\"defs.inc\\\"\");\n",
                &[][..],
            ),
            (
                "inline.i",
                "__asm__(\".include \\\"defs.inc\\\"\");\n",
                &[][..],
            ),
            ("column.c", "int col = __builtin_COLUMN();\n", &[][..]),
            ("literal.S", ".text\n.include \"defs.inc\"\n", &[][..]),
            (
                "macro_inc.S",
                "#define LOAD_DEFS .include \"defs.inc\"\n.text\nLOAD_DEFS\n",
                &[][..],
            ),
            (
                "explicit_x.s",
                ".text\n.include \"defs.inc\"\n",
                &["-x", "assembler-with-cpp"][..],
            ),
        ] {
            let src = fx.dir.join(file);
            std::fs::write(&src, body).expect("write asm source");
            let mut argv: Vec<OsString> = extra.iter().map(OsString::from).collect();
            argv.extend([
                OsString::from("-c"),
                src.into_os_string(),
                OsString::from("-o"),
                obj.clone().into_os_string(),
            ]);
            let res = super::preprocess_for_daemon(
                &resolved_cc,
                &[],
                path_env.as_deref(),
                &argv,
                &fx.dir,
                None,
                Some(fp.clone()),
            )
            .await
            .expect("preprocess asm");
            assert!(res.is_none(), "{file} with .include must bypass cache");
        }

        // Ordinary C code containing `.include` as both a designated
        // initializer and struct field must NOT be falsely rejected.
        let c_src = fx.dir.join("struct_field.c");
        std::fs::write(
            &c_src,
            "struct Cfg { int include; };\n\
             int get_inc(void) {\n\
                 struct Cfg cfg = { .include = 1 };\n\
                 cfg.include = 2;\n\
                 return cfg.include;\n\
             }\n",
        )
        .expect("write struct_field.c");
        let res_c = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            path_env.as_deref(),
            &[
                OsString::from("-c"),
                c_src.into_os_string(),
                OsString::from("-o"),
                obj.into_os_string(),
            ],
            &fx.dir,
            None,
            Some(fp),
        )
        .await
        .expect("preprocess struct_field.c");
        assert!(
            res_c.is_some(),
            "C source with .include struct field / designated initializer must remain cacheable"
        );
    }

    #[test]
    fn bytes_contains_path_embedding_builtin_checks_identifier_boundaries() {
        for positive in [
            b"return __builtin_FILE();".as_slice(),
            b"return __builtin_source_location();".as_slice(),
            b"(__builtin_FILE)".as_slice(),
            b"__builtin_FILE".as_slice(),
            b"const char *a = __builtin_FILE_NAME(); const char *b = __builtin_FILE();".as_slice(),
        ] {
            assert!(
                super::bytes_contains_path_embedding_builtin(positive),
                "expected match for {:?}",
                String::from_utf8_lossy(positive)
            );
        }
        for negative in [
            b"return __builtin_FILE_NAME();".as_slice(),
            b"return my__builtin_FILE();".as_slice(),
            b"return $__builtin_FILE();".as_slice(),
            b"return __builtin_FILE$();".as_slice(),
            b"return __builtin_FILE2();".as_slice(),
            b"return __builtin_source_location_extra();".as_slice(),
            b"return __builtin_LINE();".as_slice(),
        ] {
            assert!(
                !super::bytes_contains_path_embedding_builtin(negative),
                "unexpected match for {:?}",
                String::from_utf8_lossy(negative)
            );
        }
    }

    /// `__builtin_FILE()` and `__builtin_source_location()` resolve source
    /// paths from preprocessor line markers during codegen rather than during
    /// `cc -E`. When `OUT_DIR` is active they must set `embeds_out_dir = true`,
    /// keep `bucket_portable = false`, and prevent `OUT_DIR` normalization in
    /// `cache_key`, while sources without those builtins (or using basename-only
    /// `__builtin_FILE_NAME()`) still normalize across `OUT_DIR`s (stow#1925).
    #[test]
    fn path_embedding_builtins_under_out_dir_prevent_normalization_and_bucket_portability() {
        let out_a = "/tmp/out-a";
        let out_b = "/tmp/out-b";

        let eval_preprocessed = |out_dir: &str, ext: &str, body: &str| {
            let src = format!("{out_dir}/gen.{ext}");
            let parsed = ParsedCcInvocation::parse(&args(&[
                "-O2",
                "-c",
                &src,
                "-o",
                &format!("{out_dir}/gen.o"),
            ]))
            .expect("parse")
            .expect("cacheable");
            let prefixes = super::out_dir_prefixes_from(Some(std::ffi::OsStr::new(out_dir)));
            let preprocessed = format!("# 1 \"{src}\"\n{body}\n");
            let (_, embeds_out_dir) =
                super::extract_direct_preprocess_info(preprocessed.as_bytes(), &prefixes);
            let portable = super::is_bucket_portable(
                &parsed,
                std::path::Path::new("/work"),
                &prefixes,
                embeds_out_dir,
                true,
            );
            let key = super::cache_key(
                b"cc 1",
                &[],
                &[],
                &parsed,
                std::path::Path::new("/work"),
                preprocessed.as_bytes(),
                &[0; 32],
                &prefixes,
                embeds_out_dir,
            );
            (embeds_out_dir, portable, key)
        };

        for (ext, body, label) in [
            (
                "c",
                "const char *where(void) { return __builtin_FILE(); }",
                "__builtin_FILE()",
            ),
            (
                "cpp",
                "const void *loc() { return __builtin_source_location(); }",
                "__builtin_source_location()",
            ),
        ] {
            let (embeds_a, portable_a, key_a) = eval_preprocessed(out_a, ext, body);
            let (embeds_b, portable_b, key_b) = eval_preprocessed(out_b, ext, body);
            assert!(embeds_a && embeds_b, "{label} must set embeds_out_dir");
            assert!(
                !portable_a && !portable_b,
                "{label} must block bucket portability"
            );
            assert_ne!(
                key_a, key_b,
                "{label} under distinct OUT_DIRs must produce distinct keys"
            );
        }

        for body in [
            "int answer(void) { return 42; }",
            "const char *base(void) { return __builtin_FILE_NAME(); }",
        ] {
            let (embeds_a, portable_a, key_a) = eval_preprocessed(out_a, "c", body);
            let (embeds_b, portable_b, key_b) = eval_preprocessed(out_b, "c", body);
            assert!(
                !embeds_a && !embeds_b,
                "unexpected embeds_out_dir for {body}"
            );
            assert!(portable_a && portable_b, "expected portable for {body}");
            assert_eq!(
                key_a, key_b,
                "expected identical keys across OUT_DIRs for {body}"
            );
        }
    }

    #[test]
    fn raw_cpp_output_with_path_embedding_builtins_prevents_bucket_portability_and_key_collision() {
        let out_a = "/tmp/out-a";
        let out_b = "/tmp/out-b";
        for (ext, body) in [
            (
                "i",
                "const char *where(void) { return __builtin_FILE(); }\n",
            ),
            (
                "ii",
                "const void *loc() { return __builtin_source_location(); }\n",
            ),
        ] {
            let eval_raw = |out_dir: &str| {
                let src = format!("{out_dir}/gen.{ext}");
                let parsed = ParsedCcInvocation::parse(&args(&[
                    "-O2",
                    "-c",
                    &src,
                    "-o",
                    &format!("{out_dir}/gen.o"),
                ]))
                .expect("parse")
                .expect("cacheable");
                let prefixes = super::out_dir_prefixes_from(Some(std::ffi::OsStr::new(out_dir)));
                let embeds_out_dir =
                    super::has_out_dir_in_non_marker_lines(body.as_bytes(), &prefixes);
                let portable = super::is_bucket_portable(
                    &parsed,
                    std::path::Path::new("/work"),
                    &prefixes,
                    embeds_out_dir,
                    true,
                );
                let key = super::cache_key(
                    b"cc 1",
                    &[],
                    &[],
                    &parsed,
                    std::path::Path::new("/work"),
                    body.as_bytes(),
                    &[0; 32],
                    &prefixes,
                    embeds_out_dir,
                );
                (embeds_out_dir, portable, key)
            };
            let (embeds_a, portable_a, key_a) = eval_raw(out_a);
            let (embeds_b, portable_b, key_b) = eval_raw(out_b);
            assert!(embeds_a && embeds_b);
            assert!(!portable_a && !portable_b);
            assert_ne!(
                key_a, key_b,
                "raw .{ext} with path-embedding builtin must not collide across OUT_DIRs"
            );
        }
    }

    /// End-to-end check with the host compiler: `__builtin_FILE()` inside
    /// `OUT_DIR` produces distinct keys, marks `bucket_portable = false`, and
    /// sets `requires_exact_out_dir` in direct mode so another `OUT_DIR` never
    /// hits the cached object while the same `OUT_DIR` still hits directly.
    #[cfg(unix)]
    #[tokio::test]
    async fn real_cc_builtin_file_under_out_dir_pins_exact_out_dir_in_direct_mode() {
        let Some(fx) = CountingCcFixture::new().await else {
            return;
        };
        let out_a = fx.dir.join("out-a");
        let out_b = fx.dir.join("out-b");
        std::fs::create_dir_all(&out_a).expect("mkdir out-a");
        std::fs::create_dir_all(&out_b).expect("mkdir out-b");

        let body = "const char *where(void) { return __builtin_FILE(); }\n";
        let src_a = out_a.join("gen.c");
        let src_b = out_b.join("gen.c");
        std::fs::write(&src_a, body).expect("write out-a/gen.c");
        std::fs::write(&src_b, body).expect("write out-b/gen.c");

        let obj_a = out_a.join("gen.o");
        let obj_b = out_b.join("gen.o");
        let args_a = vec![
            OsString::from("-O2"),
            OsString::from("-c"),
            src_a.into_os_string(),
            OsString::from("-o"),
            obj_a.clone().into_os_string(),
        ];
        let args_b = vec![
            OsString::from("-O2"),
            OsString::from("-c"),
            src_b.into_os_string(),
            OsString::from("-o"),
            obj_b.clone().into_os_string(),
        ];

        let resolved_cc = super::ResolvedCompiler::explicit(fx.fake_cc.clone().into_os_string());
        let prep_a = super::preprocess_for_daemon(
            &resolved_cc,
            &[],
            std::env::var_os("PATH").as_deref(),
            &args_a,
            &fx.dir,
            Some(out_a.as_os_str()),
            None,
        )
        .await
        .expect("prep out-a")
        .expect("cacheable");
        assert!(
            !prep_a.bucket_portable,
            "__builtin_FILE() under OUT_DIR must not be bucket-portable"
        );
        assert!(
            prep_a.direct.as_ref().is_some_and(|d| d.embeds_out_dir),
            "direct preprocess data must record embeds_out_dir = true"
        );

        let key_a = fx
            .compile_and_store_miss_with_env(
                &args_a,
                &obj_a,
                Vec::new(),
                Vec::new(),
                fx.dir.clone(),
                Some(out_a.clone().into_os_string()),
            )
            .await;

        // Same OUT_DIR hits direct mode.
        assert!(
            matches!(
                fx.plan_with_env(
                    &args_a,
                    Vec::new(),
                    Vec::new(),
                    fx.dir.clone(),
                    Some(out_a.into_os_string()),
                ),
                super::DaemonCcPlan::DirectCandidate { ref matched, .. } if matched.cache_key == key_a
            ),
            "repeat compile in same OUT_DIR must still hit direct mode"
        );

        // Distinct OUT_DIR must miss direct mode (`requires_exact_out_dir`) and
        // compute a distinct object cache key.
        assert!(
            matches!(
                fx.plan_with_env(
                    &args_b,
                    Vec::new(),
                    Vec::new(),
                    fx.dir.clone(),
                    Some(out_b.clone().into_os_string()),
                ),
                super::DaemonCcPlan::NeedPreprocess { .. }
            ),
            "distinct OUT_DIR must not hit direct manifest pinned by requires_exact_out_dir"
        );
        let key_b = fx
            .compile_and_store_miss_with_env(
                &args_b,
                &obj_b,
                Vec::new(),
                Vec::new(),
                fx.dir.clone(),
                Some(out_b.into_os_string()),
            )
            .await;
        assert_ne!(
            key_a, key_b,
            "distinct OUT_DIRs with __builtin_FILE() must produce distinct object keys"
        );
    }
}
