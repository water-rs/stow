//! The wire between the rustc facade and the build's session.
//!
//! One length-prefixed JSON frame per message, both directions. The
//! wrapper asks what to do with one rustc invocation and, when it is told
//! to compile, reports the result so the session can finish the work
//! that only exists after a real compile (stable aliases, output
//! bookkeeping). The session answers the report with a receipt that
//! precedes that work, so the facade exits with rustc.

use std::ffi::OsString;

use serde::{Deserialize, Serialize};

use super::session::os_bytes;

/// What the facade sends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Request {
    /// One rustc invocation, before anything has run.
    Plan(Plan),
    /// Compiler evidence for [`Answer::DepInfoProbe`].
    DepInfoProbed(DepInfoProbed),
    /// The wrapper has reaped the compiler. The daemon can now restore
    /// a verified hit without racing a write to Cargo's output directory.
    CompilerStopped,
    /// The result of a compile the session asked for. Answered with
    /// [`Answer::Received`] before the session's bookkeeping, which the
    /// facade never waits for (stow#1431).
    Compiled(Compiled),
    /// The C compiler wrapper asking whether the object cache holds the
    /// object a keyed invocation would produce. Answered with
    /// [`Answer::CcHit`] or [`Answer::CcMiss`]; a hit's records are
    /// written after the answer.
    CcLookup(CcLookup),
    /// The C compiler wrapper reporting a miss after [`Request::CcPreprocessed`]
    /// on this connection. A key-only lookup carries no plan to validate.
    CcCompiled(CcCompiled),
    /// Whether the build's C/C++ object cache is on. Asked before the
    /// wrapper spends the compiler on a cache key. Answered with
    /// [`Answer::CcPolicy`].
    CcPolicy,
    /// One C/C++ compile invocation the wrapper asks the daemon to decide via
    /// cached compiler fingerprint and direct-mode header manifests. Answered
    /// with [`Answer::CcDirectHit`], [`Answer::CcPreprocess`], or
    /// [`Answer::CcPassthrough`].
    CcPlan(CcPlanRequest),
    /// The result of preprocessing a C/C++ compile after
    /// [`Answer::CcPreprocess`]. Answered with [`Answer::CcHit`] or
    /// [`Answer::CcMiss`].
    CcPreprocessed(CcPreprocessedRequest),
    /// One crates.io build-script execution the thin-client launcher asks the
    /// daemon to serve from cache or execute inside a confined sandbox.
    /// Answered with [`Answer::BuildScriptHit`] or
    /// [`Answer::BuildScriptPassthrough`].
    BuildScriptPlan(BuildScriptPlanRequest),
    /// The environment the wrapper runs in, sent once because the daemon
    /// asked for it with [`Answer::Describe`]. The daemon opens the build's
    /// session from it and then answers the request it was holding.
    Describe(BuildEnvironment),
}

/// The environment and working directory of the process that sends them:
/// what the daemon opens a build's session from when no driver told it the
/// build.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildEnvironment {
    /// Every variable, as name and value, OS-encoded like the argv.
    pub environ: Vec<(Vec<u8>, Vec<u8>)>,
    /// The working directory, OS-encoded like the argv.
    pub cwd: Vec<u8>,
}

impl BuildEnvironment {
    /// The environment of this process.
    ///
    /// # Errors
    ///
    /// The working directory cannot be read.
    pub fn current() -> Result<Self, String> {
        let cwd = std::env::current_dir()
            .map_err(|error| format!("read the working directory: {error}"))?;
        Ok(Self {
            environ: std::env::vars_os()
                .map(|(name, value)| (os_bytes::encode(&name), os_bytes::encode(&value)))
                .collect(),
            cwd: os_bytes::encode(cwd.as_os_str()),
        })
    }

    /// The decoded variables and working directory.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn decode(&self) -> Result<(Vec<(OsString, OsString)>, std::path::PathBuf), String> {
        let environ = self
            .environ
            .iter()
            .map(|(name, value)| Ok((os_bytes::decode(name)?, os_bytes::decode(value)?)))
            .collect::<Result<_, String>>()?;
        Ok((environ, os_bytes::decode(&self.cwd)?.into()))
    }
}

impl Request {
    /// Parse the JSON body of one request frame — the deserialize half
    /// of [`read_frame`], for a peer reading frames on a blocking
    /// transport.
    ///
    /// # Errors
    ///
    /// Malformed JSON.
    pub fn from_frame_body(body: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(body).map_err(|error| format!("decode frame: {error}"))
    }
}

/// The per-invocation environment the deciding process cannot read for
/// itself.
///
/// The daemon's environment is not the invocation's, so the facade carries the values the
/// classification needs (stow#1006).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvocationEnv {
    /// A daemon-only snapshot. The compiler facade cannot supply a digest.
    #[serde(skip)]
    pub(crate) custom_target: Option<std::sync::Arc<crate::ResolvedCacheTarget>>,
    /// The invocation's `CARGO_PRIMARY_PACKAGE` fact — set on the units of
    /// the crate cargo is building, which are never cached.
    pub primary_package: bool,
    /// Whether Cargo set `CARGO_BIN_NAME` on this invocation — set on
    /// `[[bin]]` and `[[example]]` units and never on `custom-build`
    /// units, so a binary named `build_script_*` is not mistaken for a
    /// build script.
    pub cargo_bin_name: bool,
    /// The invocation's `CARGO_MANIFEST_DIR` — cargo sets it on every
    /// rustc call — OS-encoded like the argv. The git-source detection
    /// reads the manifest path inside the checkout from it rather than
    /// probing ancestor directories for a `Cargo.toml`.
    pub manifest_dir: Option<Vec<u8>>,
    /// The invocation's `OUT_DIR` — set on the units of a crate with a
    /// build script — OS-encoded like the argv. The output file beside it
    /// says which `--cfg` and link arguments the build script, rather than
    /// the consumer, put on the command line (stow#1047).
    pub out_dir: Option<Vec<u8>>,
    /// The invocation's working directory — what a relative spelling in
    /// its argv or environment resolves against — OS-encoded like the
    /// argv. Cargo runs rustc in the workspace root or the package
    /// directory, which is not the directory the deciding process runs in.
    pub cwd: Option<Vec<u8>>,
    /// Environment variables of this rustc invocation, stored as JSON strings
    /// (`None` value when a UTF-8 variable holds non-UTF-8 bytes) so `Plan`
    /// frames stay compact while validating `# env-dep:` records (`stow#1857`).
    ///
    /// `None` represents an omitted or unavailable environment snapshot: when
    /// absent, [`Self::matches_env_deps`] refuses serving entries with
    /// non-empty `env_deps` and [`Self::has_non_canonical_platform_env`] fails
    /// closed (`stow#1922`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vars: Option<Vec<(String, Option<String>)>>,
}

impl Default for InvocationEnv {
    fn default() -> Self {
        Self {
            custom_target: None,
            primary_package: false,
            cargo_bin_name: false,
            manifest_dir: None,
            out_dir: None,
            cwd: None,
            vars: Some(Vec::new()),
        }
    }
}

/// Rustc-consumed platform environment variables that affect compilation or
/// diagnostics and therefore participate in local/bucket fingerprints and
/// public-cache gating (`stow#1878`, `stow#1879`).
pub const RUSTC_PLATFORM_ENV_VARS: [&str; 5] = [
    stow_types::node_profile::DeploymentTargets::NAMES[0],
    stow_types::node_profile::DeploymentTargets::NAMES[1],
    "SDKROOT",
    "RUSTC_BOOTSTRAP",
    "SOURCE_DATE_EPOCH",
];

impl InvocationEnv {
    /// The values this process's invocation carries — only ever called in
    /// the facade, which IS the invocation process.
    #[must_use]
    pub fn current() -> Self {
        let vars = std::env::vars_os()
            .filter_map(|(name, value)| {
                let name = name.into_string().ok()?;
                Some((name, value.into_string().ok()))
            })
            .collect();
        Self {
            custom_target: None,
            primary_package: std::env::var_os("CARGO_PRIMARY_PACKAGE").is_some(),
            cargo_bin_name: std::env::var_os("CARGO_BIN_NAME").is_some(),
            manifest_dir: std::env::var_os("CARGO_MANIFEST_DIR")
                .map(|value| os_bytes::encode(&value)),
            out_dir: std::env::var_os("OUT_DIR").map(|value| os_bytes::encode(&value)),
            cwd: std::env::current_dir()
                .ok()
                .map(|dir| os_bytes::encode(dir.as_os_str())),
            vars: Some(vars),
        }
    }

    /// Whether this invocation carried an explicit environment-variable
    /// snapshot (`stow#1922`).
    #[must_use]
    pub const fn has_env_snapshot(&self) -> bool {
        self.vars.is_some()
    }

    /// The captured environment snapshot, or `None` when omitted.
    #[must_use]
    pub fn vars_slice(&self) -> Option<&[(String, Option<String>)]> {
        self.vars.as_deref()
    }

    /// Look up an environment variable on this invocation under host
    /// environment-name rules (`stow_types::env_name::eq`):
    /// - `None`: variable is unset (or snapshot omitted)
    /// - `Some(Some(value))`: variable is set to valid UTF-8 `value`
    /// - `Some(None)`: variable is set to non-UTF-8 bytes (or failed to decode)
    #[must_use]
    pub fn lookup_var(&self, name: &str) -> Option<Option<String>> {
        if let Some(vars) = self.vars.as_deref() {
            for (existing, value) in vars {
                if stow_types::env_name::eq(existing, name) {
                    return Some(value.clone());
                }
            }
        }
        // Fallback for synthetic test `InvocationEnv`s that populate only
        // `manifest_dir` or `out_dir` without duplicating them in `vars`.
        let fallback = if stow_types::env_name::eq(name, stow_types::rustc::MANIFEST_DIR_ENV) {
            self.manifest_dir.as_deref()
        } else if stow_types::env_name::eq(name, "OUT_DIR") {
            self.out_dir.as_deref()
        } else {
            None
        };
        fallback.map(|bytes| {
            os_bytes::decode(bytes)
                .ok()
                .and_then(|value| value.into_string().ok())
        })
    }

    /// Whether this invocation's environment satisfies every `# env-dep:`
    /// recorded when a cached artifact was compiled.
    ///
    /// Values rooted under the invocation's `OUT_DIR` are normalized to
    /// `$OUT_DIR/...` via [`stow_types::rustc::normalize_out_dir_env_value`] so
    /// build-script-emitted paths inside `OUT_DIR` (e.g. `mime_guess`'s
    /// `MIME_TYPES_GENERATED_PATH`) match across build directories and between
    /// CI and local machines. When the invocation omitted its environment
    /// snapshot (`vars: None`), any non-empty `env_deps` list fails closed
    /// (`stow#1922`).
    #[must_use]
    pub fn matches_env_deps(&self, env_deps: &[stow_types::rustc::EnvDep]) -> bool {
        if env_deps.is_empty() {
            return true;
        }
        if !self.has_env_snapshot() {
            return false;
        }
        let out_dir = self.out_dir().ok().flatten().or_else(|| {
            self.lookup_var("OUT_DIR")
                .flatten()
                .map(std::path::PathBuf::from)
        });
        env_deps
            .iter()
            .all(|dep| match (&dep.value, self.lookup_var(&dep.name)) {
                (None, None) => true,
                (Some(expected), Some(Some(actual))) => {
                    actual == *expected
                        || stow_types::rustc::normalize_out_dir_env_value(
                            &actual,
                            out_dir.as_deref(),
                        ) == *expected
                }
                _ => false,
            })
    }

    /// Explicit deployment versions are safe only for the corresponding
    /// configured node. Missing snapshots and other overrides stay local.
    #[must_use]
    pub fn has_non_canonical_platform_env(
        &self,
        expected: &stow_types::node_profile::DeploymentTargets,
    ) -> bool {
        if !self.has_env_snapshot() {
            return true;
        }
        let deployment =
            stow_types::node_profile::DeploymentTargets::read(|name| self.lookup_var(name));
        if deployment.as_ref().ok() != Some(expected) {
            return true;
        }
        RUSTC_PLATFORM_ENV_VARS
            .iter()
            .filter(|name| !stow_types::node_profile::DeploymentTargets::NAMES.contains(name))
            .any(|name| match self.lookup_var(name) {
                None => false,
                Some(Some(value)) => !value.is_empty(),
                Some(None) => true,
            })
    }

    /// Return a copy with `(name, value)` added or replaced in `vars`.
    #[cfg(test)]
    #[must_use]
    pub fn with_var(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let value = value.into();
        let vars = self.vars.get_or_insert_with(Vec::new);
        vars.retain(|(existing, _)| !stow_types::env_name::eq(existing, &name));
        vars.push((name, Some(value)));
        self
    }

    /// Return a copy with `(name, None)` (representing a non-UTF-8 value)
    /// added or replaced in `vars`.
    #[cfg(test)]
    #[must_use]
    pub fn with_non_utf8_var(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        let vars = self.vars.get_or_insert_with(Vec::new);
        vars.retain(|(existing, _)| !stow_types::env_name::eq(existing, &name));
        vars.push((name, None));
        self
    }

    /// An environment with no variables set, running in `cwd`.
    #[must_use]
    pub fn in_dir(cwd: &std::path::Path) -> Self {
        Self {
            cwd: Some(os_bytes::encode(cwd.as_os_str())),
            ..Self::default()
        }
    }

    /// An environment with no variables set, running in the test's own
    /// working directory.
    ///
    /// # Panics
    ///
    /// The working directory cannot be read.
    #[cfg(test)]
    #[must_use]
    pub fn for_tests() -> Self {
        Self::in_dir(&std::env::current_dir().expect("the test's working directory"))
    }

    /// The decoded working directory.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn cwd(&self) -> Result<Option<std::path::PathBuf>, String> {
        self.cwd
            .as_ref()
            .map(|bytes| os_bytes::decode(bytes).map(std::path::PathBuf::from))
            .transpose()
    }

    /// The decoded `CARGO_MANIFEST_DIR`.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn manifest_dir(&self) -> Result<Option<std::path::PathBuf>, String> {
        self.manifest_dir
            .as_ref()
            .map(|bytes| os_bytes::decode(bytes).map(std::path::PathBuf::from))
            .transpose()
    }

    /// The decoded `OUT_DIR`.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn out_dir(&self) -> Result<Option<std::path::PathBuf>, String> {
        self.out_dir
            .as_ref()
            .map(|bytes| os_bytes::decode(bytes).map(std::path::PathBuf::from))
            .transpose()
    }
}

/// One rustc invocation as the facade received it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    /// The real rustc cargo asked for.
    pub executable: Vec<u8>,
    /// Everything after the executable, in order.
    pub args: Vec<Vec<u8>>,
    /// The invocation's environment the daemon cannot see.
    pub env: InvocationEnv,
}

/// The two outputs of the same verified invocation needed for a lookup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Expansion {
    /// Dep-info file name within Cargo's output directory.
    pub dep_info: String,
    /// The compiler's evidence for this expansion.
    pub output: ExpansionOutput,
}

/// Which artifact bears the compiler's crate hash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ExpansionOutput {
    /// Rust metadata emitted alongside dep-info, before code generation.
    Metadata(String),
    /// A link-only Rust archive, including its embedded metadata.
    Archive(String),
    /// The embedded Rust metadata of a link-only dynamic library.
    Dynamic(String),
}

/// The wrapper reporting the result of a sandboxed `rustc --emit=dep-info`
/// probe requested by [`Answer::DepInfoProbe`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DepInfoProbed {
    /// Digest of the compiler output requested alongside dep-info.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expansion_sha256: Option<[u8; 32]>,
    /// Raw UTF-8 contents of the `.d` dep-info file written by the
    /// sandboxed `rustc --emit=dep-info` probe, or `None` when the probe
    /// failed or could not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dep_info: Option<String>,
    /// Concise failure description when `dep_info` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DepInfoProbed {
    /// A successful reply has exactly the evidence the daemon requested.
    /// A missing digest must never downgrade a macro probe to file-only reuse.
    pub(crate) fn checked(self, expects_expansion: bool) -> Self {
        if self.error.is_none() && self.expansion_sha256.is_some() != expects_expansion {
            return Self {
                dep_info: None,
                expansion_sha256: None,
                error: Some("unexpected macro expansion evidence in dep-info reply".into()),
            };
        }
        self
    }
}

/// Captured compiler diagnostics (`stdout` and `stderr`) from a successful
/// `rustc` / `clippy-driver` compilation.
///
/// Persisted immutably with the local cache entry and replayed verbatim on
/// cache hits (`stow#1879`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RustcDiagnostics {
    /// Captured standard output bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stdout: Vec<u8>,
    /// Captured standard error bytes (with `"$message_type":"artifact"` JSON
    /// notification lines stripped before persistence when `--json=…artifacts…`
    /// was requested).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stderr: Vec<u8>,
}

impl RustcDiagnostics {
    /// Whether both `stdout` and `stderr` are empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.stdout.is_empty() && self.stderr.is_empty()
    }
}

/// The facade reporting the compile the session asked for. The session
/// answers it with a receipt that precedes its bookkeeping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Compiled {
    /// Whether rustc exited successfully.
    pub success: bool,
    /// Independent observation for a new expansion-sensitive entry. The
    /// daemon requires both this and the digest of the stored output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeated_expansion: Option<[u8; 32]>,
    /// How long rustc ran, in milliseconds: the compile time a later local
    /// hit on this unit saves.
    pub compile_millis: u64,
    /// Captured `stdout` and `stderr` bytes emitted by `rustc` /
    /// `clippy-driver` when [`CompileCommand::capture_diagnostics`] was set.
    #[serde(default, skip_serializing_if = "RustcDiagnostics::is_empty")]
    pub diagnostics: RustcDiagnostics,
    /// Whether captured diagnostics exceeded the capture cap, meaning the
    /// daemon must not store the entry in local cache because diagnostics
    /// cannot be replayed verbatim.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub diagnostics_truncated: bool,
}

/// One keyed C/C++ compile as the wrapper computed it: the key covers
/// everything that shapes the object, so the daemon never sees the
/// command line.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcLookup {
    /// The object's cache key.
    pub cache_key: String,
}

/// Captured compiler diagnostics (`stdout` and `stderr`) emitted during a
/// successful compilation, persisted alongside the cached object and replayed
/// verbatim on cache hits.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcDiagnostics {
    /// Captured standard output bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stderr: Vec<u8>,
}

impl CcDiagnostics {
    /// Whether both `stdout` and `stderr` are empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.stdout.is_empty() && self.stderr.is_empty()
    }
}

/// The wrapper reporting a compile after a planned C/C++ miss.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcCompiled {
    /// The key the miss was for.
    pub cache_key: String,
    /// The compiler's output file, OS-encoded like the argv: the object
    /// the daemon snapshots into the cache.
    pub output_path: Vec<u8>,
    /// Whether the compiler exited successfully.
    pub success: bool,
    /// Compiler diagnostics emitted on stdout/stderr during the compile.
    #[serde(default, skip_serializing_if = "CcDiagnostics::is_empty")]
    pub diagnostics: CcDiagnostics,
    /// Whether captured diagnostics exceeded the capture cap, meaning the
    /// daemon must not store the object because diagnostics cannot be replayed
    /// verbatim.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub diagnostics_truncated: bool,
}

impl CcCompiled {
    /// Build a report for this compile.
    #[must_use]
    pub fn new(
        cache_key: String,
        output_path: &std::path::Path,
        success: bool,
        diagnostics: CcDiagnostics,
        diagnostics_truncated: bool,
    ) -> Self {
        Self {
            cache_key,
            output_path: os_bytes::encode(output_path.as_os_str()),
            success,
            diagnostics,
            diagnostics_truncated,
        }
    }

    /// The compiler's output file.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn output_path(&self) -> Result<std::path::PathBuf, String> {
        os_bytes::decode(&self.output_path).map(std::path::PathBuf::from)
    }
}

/// One C/C++ compile invocation the wrapper sends to the daemon before running
/// `--version` or `-E`.
///
/// The daemon answers with a direct hit, a preprocess instruction (carrying a
/// cached compiler fingerprint when available), or a passthrough decision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcPlanRequest {
    /// The resolved compiler executable (`ResolvedCompiler::program`), OS-encoded.
    pub compiler: Vec<u8>,
    /// Explicit toolchain environment (`ResolvedCompiler::env`), OS-encoded.
    pub compiler_env: Vec<(Vec<u8>, Vec<u8>)>,
    /// Sorted compiler-affecting ambient environment variables present in the
    /// wrapper (`SDKROOT`, `DEVELOPER_DIR`, `CPATH`, ...), OS-encoded.
    pub env: Vec<(Vec<u8>, Vec<u8>)>,
    /// The wrapper's `PATH`, OS-encoded, used to resolve bare compiler names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_env: Option<Vec<u8>>,
    /// Raw compiler arguments as the wrapper received them, OS-encoded.
    pub args: Vec<Vec<u8>>,
    /// The wrapper's working directory, OS-encoded.
    pub cwd: Vec<u8>,
    /// The wrapper's `OUT_DIR`, if set, OS-encoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_dir: Option<Vec<u8>>,
}

impl CcPlanRequest {
    /// Encode a C/C++ plan request from OS values.
    #[must_use]
    pub fn new(
        compiler: &std::ffi::OsStr,
        compiler_env: &[(OsString, OsString)],
        env: &[(OsString, OsString)],
        path_env: Option<&std::ffi::OsStr>,
        args: &[OsString],
        cwd: &std::path::Path,
        out_dir: Option<&std::ffi::OsStr>,
    ) -> Self {
        Self {
            compiler: os_bytes::encode(compiler),
            compiler_env: compiler_env
                .iter()
                .map(|(k, v)| (os_bytes::encode(k), os_bytes::encode(v)))
                .collect(),
            env: env
                .iter()
                .map(|(k, v)| (os_bytes::encode(k), os_bytes::encode(v)))
                .collect(),
            path_env: path_env.map(os_bytes::encode),
            args: args.iter().map(|arg| os_bytes::encode(arg)).collect(),
            cwd: os_bytes::encode(cwd.as_os_str()),
            out_dir: out_dir.map(os_bytes::encode),
        }
    }

    /// Decode the compiler program.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn compiler(&self) -> Result<OsString, String> {
        os_bytes::decode(&self.compiler)
    }

    /// Decode the explicit toolchain environment.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn compiler_env(&self) -> Result<Vec<(OsString, OsString)>, String> {
        self.compiler_env
            .iter()
            .map(|(k, v)| Ok((os_bytes::decode(k)?, os_bytes::decode(v)?)))
            .collect()
    }

    /// Decode the compiler-affecting ambient environment.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn env(&self) -> Result<Vec<(OsString, OsString)>, String> {
        self.env
            .iter()
            .map(|(k, v)| Ok((os_bytes::decode(k)?, os_bytes::decode(v)?)))
            .collect()
    }

    /// Decode the wrapper's `PATH`.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn path_env(&self) -> Result<Option<OsString>, String> {
        self.path_env.as_deref().map(os_bytes::decode).transpose()
    }

    /// Decode the raw compiler arguments.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn args(&self) -> Result<Vec<OsString>, String> {
        self.args.iter().map(|arg| os_bytes::decode(arg)).collect()
    }

    /// Decode the wrapper's working directory.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn cwd(&self) -> Result<std::path::PathBuf, String> {
        os_bytes::decode(&self.cwd).map(std::path::PathBuf::from)
    }

    /// Decode the wrapper's `OUT_DIR`.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn out_dir(&self) -> Result<Option<OsString>, String> {
        self.out_dir.as_deref().map(os_bytes::decode).transpose()
    }
}

/// A depfile the wrapper must materialize alongside a direct-mode hit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcDepfileWrite {
    /// Target depfile path as resolved from the invocation, OS-encoded.
    pub path: Vec<u8>,
    /// Exact depfile bytes previously emitted by `cc -E -MD/-MMD`.
    pub contents: Vec<u8>,
}

impl CcDepfileWrite {
    /// Encode a depfile write payload.
    #[must_use]
    pub fn new(path: &std::path::Path, contents: Vec<u8>) -> Self {
        Self {
            path: os_bytes::encode(path.as_os_str()),
            contents,
        }
    }

    /// Decode the depfile path.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn path(&self) -> Result<std::path::PathBuf, String> {
        os_bytes::decode(&self.path).map(std::path::PathBuf::from)
    }
}

/// Direct-mode metadata extracted from `cc -E` output so the daemon can
/// persist a direct manifest alongside the cached object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcDirectPreprocessData {
    /// Whether any non-marker line of the preprocessed output contained an
    /// `OUT_DIR` prefix (e.g. from `__FILE__` inside `OUT_DIR`).
    pub embeds_out_dir: bool,
    /// Exact depfile bytes emitted by `cc -E` when `-MD`/`-MMD` was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depfile_bytes: Option<Vec<u8>>,
}

impl CcDirectPreprocessData {
    /// Encode direct-mode preprocessing metadata.
    #[must_use]
    pub const fn new(embeds_out_dir: bool, depfile_bytes: Option<Vec<u8>>) -> Self {
        Self {
            embeds_out_dir,
            depfile_bytes,
        }
    }
}

/// The wrapper reporting the result of `cc -E` (and `--version` if needed)
/// after [`Answer::CcPreprocess`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcPreprocessedRequest {
    /// The preprocessed object's cache key.
    pub cache_key: String,
    /// Present when the wrapper had to run compiler fingerprinting because the
    /// daemon did not have the compiler fingerprint cached yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learned_fingerprint: Option<Vec<u8>>,
    /// Direct-mode metadata extracted from `cc -E`, when direct caching applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<CcDirectPreprocessData>,
    /// Included header paths extracted from `# <line> "<path>"` markers,
    /// OS-encoded. Carried for both direct-mode manifests and `-E`/`-c` TOCTOU
    /// validation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub included_paths: Vec<Vec<u8>>,
    /// Wall-clock timestamp (nanoseconds since UNIX epoch) captured immediately
    /// before reading the source / running preprocessing, used to reject
    /// TOCTOU races when recording direct manifests or storing objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_of_compilation_ns: Option<i64>,
    /// SHA-256 digest of the raw source file captured before preprocessing,
    /// re-checked after `-c` to guard against mid-compile edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<[u8; 32]>,
    /// Whether the resulting object is portable across machines and eligible
    /// for remote bucket upload.
    #[serde(default)]
    pub bucket_portable: bool,
}

impl CcPreprocessedRequest {
    /// Encode included header paths as OS bytes.
    #[must_use]
    pub fn encode_included_paths(paths: &[std::path::PathBuf]) -> Vec<Vec<u8>> {
        paths
            .iter()
            .map(|path| os_bytes::encode(path.as_os_str()))
            .collect()
    }

    /// Decode the included file paths.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn included_paths(&self) -> Result<Vec<std::path::PathBuf>, String> {
        self.included_paths
            .iter()
            .map(|path| os_bytes::decode(path).map(std::path::PathBuf::from))
            .collect()
    }
}

/// One crates.io build-script invocation the thin-client launcher sends to the
/// daemon before executing the real compiled build script.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildScriptPlanRequest {
    /// Path to the real compiled build-script binary (`<exe>.stow-real`),
    /// OS-encoded.
    pub real_executable: Vec<u8>,
    /// Arguments passed to the build script (empty for normal Cargo runs),
    /// OS-encoded.
    pub args: Vec<Vec<u8>>,
    /// Every environment variable of the build-script invocation, OS-encoded.
    pub env: Vec<(Vec<u8>, Vec<u8>)>,
    /// Working directory of the build-script invocation, OS-encoded.
    pub cwd: Vec<u8>,
}

impl BuildScriptPlanRequest {
    /// Encode a build-script plan request from OS values.
    #[must_use]
    pub fn new(
        real_executable: &std::ffi::OsStr,
        args: &[OsString],
        env: &[(OsString, OsString)],
        cwd: &std::path::Path,
    ) -> Self {
        Self {
            real_executable: os_bytes::encode(real_executable),
            args: args.iter().map(|arg| os_bytes::encode(arg)).collect(),
            env: env
                .iter()
                .map(|(k, v)| (os_bytes::encode(k), os_bytes::encode(v)))
                .collect(),
            cwd: os_bytes::encode(cwd.as_os_str()),
        }
    }

    /// Decode the real build-script executable path.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn real_executable(&self) -> Result<std::path::PathBuf, String> {
        os_bytes::decode(&self.real_executable).map(std::path::PathBuf::from)
    }

    /// Decode the build-script arguments.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn args(&self) -> Result<Vec<OsString>, String> {
        self.args.iter().map(|arg| os_bytes::decode(arg)).collect()
    }

    /// Decode the build-script environment variables.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn env(&self) -> Result<Vec<(OsString, OsString)>, String> {
        self.env
            .iter()
            .map(|(k, v)| Ok((os_bytes::decode(k)?, os_bytes::decode(v)?)))
            .collect()
    }

    /// Decode the build-script working directory.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn cwd(&self) -> Result<std::path::PathBuf, String> {
        os_bytes::decode(&self.cwd).map(std::path::PathBuf::from)
    }
}

/// The `stdout` and `stderr` bytes a served `rustc` / `clippy-driver`
/// invocation owes cargo.
///
/// Replays verbatim diagnostics with any synthesized `--json=…artifacts…` lines
/// interleaved in rustc emission order (`stow#633`, `stow#1879`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServedOutput {
    /// Raw `stdout` bytes to replay verbatim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stdout: Vec<u8>,
    /// Raw `stderr` bytes to replay verbatim (including synthesized
    /// `{"$message_type":"artifact",…}` lines when `--json=…artifacts…` was
    /// requested).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stderr: Vec<u8>,
}

/// The compile a wrapper runs, as the deciding process fixed it: the
/// executable and the full argument list, the build's own extra arguments
/// included. The wrapper adds nothing and removes nothing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompileCommand {
    /// The executable, OS-encoded like the argv.
    pub executable: Vec<u8>,
    /// Everything after the executable, in order.
    pub args: Vec<Vec<u8>>,
    /// When `true`, the wrapper pipes and forwards both `stdout` and `stderr`
    /// live while tee-capturing them up to the capture cap to return in
    /// [`Compiled::diagnostics`] / [`Compiled::diagnostics_truncated`]
    /// (`stow#1879`).
    #[serde(default)]
    pub capture_diagnostics: bool,
}

impl CompileCommand {
    /// A command running `executable` with `args`.
    #[must_use]
    pub fn new(executable: &std::ffi::OsStr, args: &[OsString]) -> Self {
        Self {
            executable: os_bytes::encode(executable),
            args: args.iter().map(|arg| os_bytes::encode(arg)).collect(),
            capture_diagnostics: false,
        }
    }

    /// The executable to run.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn executable(&self) -> Result<OsString, String> {
        os_bytes::decode(&self.executable)
    }

    /// The arguments to run it with.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn args(&self) -> Result<Vec<OsString>, String> {
        self.args.iter().map(|arg| os_bytes::decode(arg)).collect()
    }
}

/// What the session answers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Answer {
    /// The unit's outputs are in the target directory; the facade exits 0
    /// without running rustc. The payload carries the exact `stdout` and
    /// `stderr` bytes (including synthesized artifact notifications) the
    /// facade owes cargo first (`stow#633`, `stow#1879`).
    Served(ServedOutput),
    /// Nothing serves this unit. The facade runs exactly the command in
    /// the answer and then sends [`Compiled`] on the same connection,
    /// which holds the compile until it does.
    Compile(CompileCommand),
    /// A verified cache entry is ready. Wait for [`Request::CompilerStopped`]
    /// before installing it over the compiler's output files.
    StopCompiler,
    /// Let the compiler continue after lookup. If requested, verify that a
    /// successful result repeats in private before reporting it for storage.
    ContinueCompiler {
        /// Run an independent expansion before submitting the report.
        verify_expansion: bool,
    },
    /// Obtain dep-info inside the sandbox. For expansion, start the actual
    /// compiler and send the evidence as soon as its metadata is available.
    DepInfoProbe {
        /// The rustc executable to run, OS-encoded like the argv.
        executable: Vec<u8>,
        /// Expansion probes use the verified compiler arguments. A source-only
        /// probe uses the reduced dep-info arguments. Both are OS-encoded.
        expansion: Option<Expansion>,
        /// Compiler arguments for this probe.
        args: Vec<Vec<u8>>,
        /// Checked output directory, OS-encoded.
        temp_dir: Vec<u8>,
    },
    /// The report arrived and the unit's rustc is recorded as exited; the
    /// session's bookkeeping runs after this answer and the facade
    /// exits with the compile's own status without waiting for it
    /// (stow#1431).
    Received,
    /// The object cache holds the object: the wrapper clones the file at
    /// `object` (OS-encoded) to the compiler's output path, replays
    /// `diagnostics`, and exits 0.
    CcHit {
        /// The cached object's path.
        object: Vec<u8>,
        /// Captured compiler diagnostics to replay verbatim on hit.
        #[serde(default, skip_serializing_if = "CcDiagnostics::is_empty")]
        diagnostics: CcDiagnostics,
    },
    /// The object cache does not hold it: the wrapper runs the real
    /// compiler and then sends [`CcCompiled`].
    CcMiss,
    /// The answer to [`Request::CcPolicy`].
    CcPolicy {
        /// The build's C/C++ object cache is on.
        enabled: bool,
    },
    /// Direct-mode hit: the object cache already holds `object` and every
    /// included header matched. The wrapper writes any `depfile`, clones
    /// `object` to `output_path`, replays `diagnostics`, and exits 0 without
    /// spawning the compiler.
    CcDirectHit {
        /// The cached object's path, OS-encoded.
        object: Vec<u8>,
        /// The invocation's output path, OS-encoded.
        output_path: Vec<u8>,
        /// Depfile to materialize alongside the object, if requested.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        depfile: Option<CcDepfileWrite>,
        /// Captured compiler diagnostics to replay verbatim on hit.
        #[serde(default, skip_serializing_if = "CcDiagnostics::is_empty")]
        diagnostics: CcDiagnostics,
    },
    /// Direct mode missed or was ineligible: the wrapper runs `cc -E` (and
    /// `cc --version` only when `compiler_fingerprint` is `None`) and sends
    /// [`Request::CcPreprocessed`].
    CcPreprocess {
        /// Cached `cc --version` stdout when the daemon already holds it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compiler_fingerprint: Option<Vec<u8>>,
    },
    /// The C/C++ invocation is not cacheable or CC caching is disabled: run
    /// the real compiler directly.
    CcPassthrough,
    /// Cached (or sandbox-verified) crates.io build-script execution hit: the
    /// daemon has already materialized `OUT_DIR`, so the wrapper writes
    /// `stdout` and `stderr` verbatim and exits 0.
    BuildScriptHit {
        /// Expanded build-script stdout bytes for the current `OUT_DIR`.
        stdout: Vec<u8>,
        /// Expanded build-script stderr bytes for the current `OUT_DIR`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        stderr: Vec<u8>,
    },
    /// Build-script execution caching does not apply (or the confined run
    /// failed / triggered external access denials): run the real binary
    /// directly without reporting back.
    BuildScriptPassthrough,
    /// No session exists for this build yet: the wrapper answers with
    /// [`Request::Describe`] and keeps waiting for the answer to the
    /// request it sent.
    Describe,
    /// The session could not answer. The facade fails the build with
    /// this message rather than quietly compiling without the cache.
    Failed {
        /// Why the session could not answer.
        message: String,
    },
}

impl Plan {
    /// Build a plan for this invocation.
    #[must_use]
    pub fn new(executable: &std::ffi::OsStr, args: &[OsString], env: InvocationEnv) -> Self {
        Self {
            executable: os_bytes::encode(executable),
            args: args.iter().map(|arg| os_bytes::encode(arg)).collect(),
            env,
        }
    }

    /// The real rustc this invocation wraps.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn executable(&self) -> Result<OsString, String> {
        os_bytes::decode(&self.executable)
    }

    /// The wrapped arguments, in order.
    ///
    /// # Errors
    ///
    /// When the peer's encoding is not decodable on this platform.
    pub fn args(&self) -> Result<Vec<OsString>, String> {
        self.args.iter().map(|arg| os_bytes::decode(arg)).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::{Answer, DepInfoProbed, Plan, Request, ServedOutput};

    /// The messages cross a process boundary as JSON.
    fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(message: &T) -> T {
        serde_json::from_slice(&serde_json::to_vec(message).expect("encode")).expect("decode")
    }

    #[test]
    fn a_plan_round_trips() {
        let plan = Plan::new(
            std::ffi::OsStr::new("/usr/bin/rustc"),
            &[OsString::from("--crate-name"), OsString::from("serde")],
            super::InvocationEnv::for_tests(),
        );
        let decoded = round_trip(&Request::Plan(plan.clone()));
        assert_eq!(decoded, Request::Plan(plan));
        let Request::Plan(decoded) = decoded else {
            panic!("a plan decodes as a plan");
        };
        assert_eq!(decoded.executable().expect("executable"), "/usr/bin/rustc");
        assert_eq!(decoded.args().expect("args"), vec!["--crate-name", "serde"]);
    }

    /// The output bytes a served unit owes cargo ride the answer itself
    /// (`stow#633`, `stow#1879`).
    #[test]
    fn a_served_answer_round_trips_its_output() {
        let output = ServedOutput {
            stdout: b"hello\n".to_vec(),
            stderr: concat!(
                r#"{"$message_type":"artifact","artifact":"/tmp/out/libserde-abc.rmeta","emit":"metadata"}"#,
                "\n",
                r#"{"$message_type":"artifact","artifact":"/tmp/out/libserde-abc.rlib","emit":"link"}"#,
                "\n"
            )
            .as_bytes()
            .to_vec(),
        };
        assert_eq!(
            round_trip(&Answer::Served(output.clone())),
            Answer::Served(output)
        );
    }

    #[test]
    fn matches_env_deps_normalizes_out_dir_prefixed_values() {
        let recorded = vec![stow_types::rustc::EnvDep {
            name: "MIME_TYPES_GENERATED_PATH".to_owned(),
            value: Some("$OUT_DIR/mime_types_generated.rs".to_owned()),
        }];
        let other_out_dir =
            std::path::Path::new("/tmp/other-target/debug/build/mime_guess-abc/out");
        let matching_env = super::InvocationEnv::default()
            .with_var("OUT_DIR", other_out_dir.to_str().expect("utf8"))
            .with_var(
                "MIME_TYPES_GENERATED_PATH",
                other_out_dir
                    .join("mime_types_generated.rs")
                    .to_str()
                    .expect("utf8"),
            );
        assert!(matching_env.matches_env_deps(&recorded));

        let wrong_file_env = super::InvocationEnv::default()
            .with_var("OUT_DIR", other_out_dir.to_str().expect("utf8"))
            .with_var(
                "MIME_TYPES_GENERATED_PATH",
                other_out_dir.join("other.rs").to_str().expect("utf8"),
            );
        assert!(!wrong_file_env.matches_env_deps(&recorded));
    }

    #[test]
    fn probe_replies_must_match_the_requested_evidence() {
        for requires in [false, true] {
            let reply = super::DepInfoProbed {
                dep_info: Some("lib.rmeta: lib.rs".into()),
                expansion_sha256: requires.then_some([3; 32]),
                error: None,
            };
            assert_eq!(reply.clone().checked(requires), reply);
            let rejected = reply.checked(!requires);
            assert!(rejected.error.is_some());
            assert!(rejected.dep_info.is_none());
            assert!(rejected.expansion_sha256.is_none());
        }
    }

    #[test]
    fn missing_vars_snapshot_fails_closed_for_env_deps_and_platform_env() {
        let omitted: super::InvocationEnv = serde_json::from_str(
            r#"{"primary_package":false,"cargo_bin_name":false,"manifest_dir":null,"out_dir":null,"cwd":null}"#,
        )
        .expect("decode InvocationEnv without vars");
        assert!(!omitted.has_env_snapshot());
        assert!(omitted.matches_env_deps(&[]));
        assert!(
            !omitted.matches_env_deps(&[stow_types::rustc::EnvDep {
                name: "OPT_FLAG".to_owned(),
                value: None,
            }]),
            "omitted vars snapshot must never match unset option_env!() entry"
        );
        assert!(
            omitted.has_non_canonical_platform_env(
                &stow_types::node_profile::DeploymentTargets::EMPTY
            ),
            "omitted vars snapshot must fail closed on platform env check"
        );

        // An explicit empty snapshot round-trips as Some(vec![]) and DOES match unset option_env!().
        let empty_json =
            serde_json::to_string(&super::InvocationEnv::default()).expect("encode default env");
        assert!(
            empty_json.contains("\"vars\":[]"),
            "explicit empty snapshot must serialize vars field: {empty_json}"
        );
        let decoded: super::InvocationEnv =
            serde_json::from_str(&empty_json).expect("decode explicit empty env");
        assert!(decoded.has_env_snapshot());
        assert!(decoded.matches_env_deps(&[stow_types::rustc::EnvDep {
            name: "OPT_FLAG".to_owned(),
            value: None,
        }]));
        assert!(
            !decoded.has_non_canonical_platform_env(
                &stow_types::node_profile::DeploymentTargets::EMPTY
            )
        );
    }

    #[test]
    fn dep_info_probe_and_probed_round_trip() {
        let probe = Answer::DepInfoProbe {
            expansion: Some(super::Expansion {
                dep_info: "demo.d".into(),
                output: super::ExpansionOutput::Metadata("libdemo.rmeta".into()),
            }),
            executable: crate::daemon::session::os_bytes::encode(std::ffi::OsStr::new(
                "/usr/bin/rustc",
            )),
            args: vec![
                crate::daemon::session::os_bytes::encode(std::ffi::OsStr::new("--crate-name")),
                crate::daemon::session::os_bytes::encode(std::ffi::OsStr::new("demo")),
                crate::daemon::session::os_bytes::encode(std::ffi::OsStr::new("--cap-lints=allow")),
            ],
            temp_dir: crate::daemon::session::os_bytes::encode(std::ffi::OsStr::new(
                "/workspace/target/debug/deps",
            )),
        };
        assert_eq!(round_trip(&probe), probe);

        let ok_probed = Request::DepInfoProbed(DepInfoProbed {
            expansion_sha256: Some([1; 32]),
            dep_info: Some("demo.d: src/lib.rs\n".to_owned()),
            error: None,
        });
        assert_eq!(round_trip(&ok_probed), ok_probed);

        let err_probed = Request::DepInfoProbed(DepInfoProbed {
            expansion_sha256: None,
            dep_info: None,
            error: Some("probe exited with status 1".to_owned()),
        });
        assert_eq!(round_trip(&err_probed), err_probed);
    }
}
