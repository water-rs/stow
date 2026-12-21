//! Artifact classification and identity: rustc crate types, artifact kinds,
//! the semantic [`ArtifactKey`], and the bundle metadata CI records alongside
//! each uploaded artifact.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::crate_info::{CrateId, FeatureSet};
use crate::platform::{Profile, RustcVersion, Target};

/// One element of rustc's `--crate-type` list.
///
/// Serializes kebab-case (`rlib`, `proc-macro`, …). `Ord` is defined over the
/// wire string rather than declaration order so producers sorting
/// `crate_types` agree with validators comparing serialized strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RustCrateType {
    /// `lib` — a Rust library in whichever form rustc picks.
    Lib,
    /// `rlib` — a Rust static library.
    Rlib,
    /// `dylib` — a Rust dynamic library.
    Dylib,
    /// `cdylib` — a C-ABI dynamic library.
    Cdylib,
    /// `staticlib` — a C-ABI static library.
    Staticlib,
    /// `proc-macro` — a procedural macro crate.
    ProcMacro,
    /// `bin` — an executable: the only binary the cache holds is a
    /// crate's build script.
    Bin,
}

// Order by the wire string, not declaration order: producers sort
// `crate_types` lists with this `Ord` while validators compare the
// serialized strings, and the two must agree ("cdylib" < "rlib" even
// though `Rlib` is declared first).
impl Ord for RustCrateType {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for RustCrateType {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::str::FromStr for RustCrateType {
    type Err = crate::error::Error;

    fn from_str(kind: &str) -> Result<Self, Self::Err> {
        match kind {
            "lib" => Ok(Self::Lib),
            "rlib" => Ok(Self::Rlib),
            "dylib" => Ok(Self::Dylib),
            "cdylib" => Ok(Self::Cdylib),
            "staticlib" => Ok(Self::Staticlib),
            "proc-macro" => Ok(Self::ProcMacro),
            "bin" => Ok(Self::Bin),
            other => Err(crate::stow_error!("unsupported crate type `{other}`")),
        }
    }
}

impl RustCrateType {
    /// The wire string rustc uses for this crate type.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Lib => "lib",
            Self::Rlib => "rlib",
            Self::Dylib => "dylib",
            Self::Cdylib => "cdylib",
            Self::Staticlib => "staticlib",
            Self::ProcMacro => "proc-macro",
            Self::Bin => "bin",
        }
    }
}

/// The kind of artifact we're caching.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
pub enum ArtifactKind {
    /// rlib + rmeta for library crates (compiled for TARGET).
    Rlib,
    /// Dynamic library for dylib crates (compiled for TARGET).
    Dylib,
    /// Dynamic library for proc-macro crates (compiled for HOST).
    /// Contains .so (Linux), .dylib (macOS), or .dll (Windows).
    ProcMacro,
    /// C-ABI dynamic library (`lib*.so` / `lib*.dylib` / `*.dll`, local cache only).
    Cdylib,
    /// C-ABI static library (`lib*.a` / `*.lib`, local cache only).
    Staticlib,
    /// A crate's build-script executable (compiled for the HOST): an
    /// output of the crate's node, keyed by the host it runs on and the
    /// crate's build-dependencies, never by the target the crate is
    /// built for.
    BuildScript,
}

impl ArtifactKind {
    /// The lowercase wire string for this kind (`rlib`, `dylib`,
    /// `proc-macro`, `staticlib`, `build-script`).
    #[must_use]
    pub const fn as_str(&self) -> &str {
        match self {
            Self::Rlib => "rlib",
            Self::Dylib => "dylib",
            Self::ProcMacro => "proc-macro",
            Self::Cdylib => "cdylib",
            Self::Staticlib => "staticlib",
            Self::BuildScript => "build-script",
        }
    }

    /// The kind whose [`as_str`](Self::as_str) is `value` — how the
    /// `artifacts.artifact_kind` column is read back.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Rlib,
            Self::Dylib,
            Self::ProcMacro,
            Self::Cdylib,
            Self::Staticlib,
            Self::BuildScript,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == value)
    }
}

/// Semantic artifact identity — used for BUILD PLANNING and ANALYTICS only.
///
/// NOT the cache lookup key! Cache lookup uses the composite key
/// `(c_metadata, target, rustc_version)` where `c_metadata` comes from
/// cargo's `-C metadata` flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactKey {
    /// Crate name and version from crates.io.
    pub crate_id: CrateId,
    /// Feature set the artifact was built with.
    pub features: FeatureSet,
    /// Crate types rustc was asked to emit.
    pub crate_types: Vec<RustCrateType>,
    /// For Rlib: compilation target. For `ProcMacro`: HOST triple.
    pub target: Target,
    /// Toolchain the artifact was built with.
    pub rustc_version: RustcVersion,
    /// Observed from actual rustc args, not assumed.
    pub profile: Profile,
    /// Primary artifact kind.
    pub kind: ArtifactKind,
}

/// Metadata stored in OCI manifest alongside the artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMetadata {
    /// Semantic identity of the artifact.
    pub key: ArtifactKey,
    /// SHA-256 of the `.rlib` payload, hex-encoded.
    pub rlib_sha256: String,
    /// SHA-256 of the `.rmeta` payload when the artifact carries one.
    pub rmeta_sha256: Option<String>,
    /// Whether the bundle includes native (C/C++) build-script outputs.
    pub has_native_artifacts: bool,
    /// Timestamp of when the trusted build produced the artifact.
    pub built_at: String,
    /// GitHub Actions run id of the producing workflow.
    pub builder_run_id: u64,
    /// Version of stow that produced the bundle.
    pub stow_version: String,
}

/// Build script outputs for crates with C/C++ dependencies.
///
/// This is what makes `-sys` crate caching possible. All fields are
/// captured from the build script output directory in CI and replayed
/// on the client machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeArtifacts {
    /// Static libraries (.a / .lib files) produced by the build script.
    pub static_libs: Vec<NativeLib>,
    /// All `cargo:` directives from the build script output.
    /// Includes rustc-link-lib, rustc-link-search, rustc-cfg, rustc-env, etc.
    /// Excludes `rerun-if-*` directives (irrelevant for cached artifacts).
    pub cargo_directives: Vec<String>,
    /// `DEP_CRATENAME_KEY=VALUE` environment variables for downstream crates.
    pub dep_env_vars: BTreeMap<String, String>,
    /// Generated files from the build script's `OUT_DIR`.
    /// Stored as (`relative_path`, contents) pairs.
    pub out_dir_files: Vec<OutDirFile>,
    /// The build script's `OUT_DIR` as captured on the producing machine.
    /// Restore sites `out_dir_files` into the consumer's own `OUT_DIR` and
    /// rewrites directives that name this path.
    pub original_out_dir: std::path::PathBuf,
}

/// A static library produced by a build script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLib {
    /// Library name (e.g., "ring-core").
    pub name: String,
    /// SHA-256 of the library file bytes.
    pub bytes_sha256: String,
}

/// One file from the build script's `OUT_DIR`, listed by path and digest.
///
/// The bytes live in the bundle's native archive layer, not here. They used to
/// be hex-encoded inline in [`crate::bundle::ArtifactBlobConfig`], which the
/// edge writes twice per bundle and never compresses: jemalloc-sys' ~333 MB
/// `OUT_DIR` became a 1.27 GB download, against 136.8 MB for every compiled
/// output of fd's entire dependency graph put together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutDirFile {
    /// Path relative to `OUT_DIR`.
    pub relative_path: String,
    /// SHA-256 of the file's bytes, hex-encoded.
    pub sha256: String,
}

#[cfg(test)]
mod tests {
    use super::{ArtifactKind, RustCrateType};

    #[test]
    fn artifact_kind_round_trips_through_its_wire_string() {
        for kind in [
            ArtifactKind::Rlib,
            ArtifactKind::Dylib,
            ArtifactKind::ProcMacro,
            ArtifactKind::Staticlib,
            ArtifactKind::BuildScript,
        ] {
            assert_eq!(ArtifactKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(ArtifactKind::parse("proc_macro"), None);
        assert_eq!(ArtifactKind::parse("Rlib"), None);
    }

    #[test]
    fn crate_type_ordering_matches_wire_strings() {
        let mut all = [
            RustCrateType::Lib,
            RustCrateType::Rlib,
            RustCrateType::Dylib,
            RustCrateType::Cdylib,
            RustCrateType::Staticlib,
            RustCrateType::ProcMacro,
            RustCrateType::Bin,
        ];
        all.sort();
        let strings: Vec<&str> = all.iter().map(RustCrateType::as_str).collect();
        let mut sorted_strings = strings.clone();
        sorted_strings.sort_unstable();
        assert_eq!(
            strings, sorted_strings,
            "producers sort crate_types with Ord while validators compare wire strings; the orders must agree"
        );
    }
}
