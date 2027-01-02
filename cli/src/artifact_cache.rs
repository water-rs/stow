use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use semver::Version;
use sqlx::FromRow;
use stow_types::artifact::{ArtifactKind, RustCrateType};
use stow_types::bundle::{
    ArtifactBundleFile, STOW_BUILD_SCRIPT_MEDIA_TYPE, STOW_BUNDLE_MANIFEST_PATH,
    STOW_CDYLIB_MEDIA_TYPE, STOW_DYLIB_MEDIA_TYPE, STOW_PROC_MACRO_MEDIA_TYPE,
    STOW_RLIB_MEDIA_TYPE, STOW_RMETA_MEDIA_TYPE, STOW_STATICLIB_MEDIA_TYPE, SigstoreSignature,
};
use stow_types::error::Context;
use stow_types::identity::{CrateName, DependencyCompileKeyIdentity};
use stow_types::platform::Profile;
use stow_types::public_cache::{
    StableUnitIdentity, normalized_cache_profile, stable_c_metadata_for_compile_key,
};
use stow_types::rustc::{EnvDep, env_deps_are_bucket_portable};

use crate::config::StowConfig;
use crate::daemon::wrapper::{InvocationEnv, RustcDiagnostics};
use crate::fetch::{ArtifactBundle, FetchRequest, SemanticFetchRequest, bundle_file_path};
use crate::file_lock::FileLock;
use crate::inject::parsed_with_stable_identity;
use crate::rustc_args::ParsedRustcArgs;
use crate::state_db::{CacheTier, DbPools, db_int, now_millis};

const BUNDLES_DIR: &str = "bundles";
const CC_DIR: &str = "cc";
pub const BUILD_SCRIPTS_DIR: &str = "build-scripts";
const VERSION_LEASES_DIR: &str = "leases";
/// File name of optional immutable compiler diagnostics stored inside a local
/// cache entry directory (`<entry_dir>/diagnostics.json`), omitted when empty.
pub const LOCAL_DIAGNOSTICS_FILE_NAME: &str = "diagnostics.json";

/// Verified trust marker columns written atomically alongside a newly stored
/// remote bundle row so callers never pay a second SQLite transaction to stamp
/// the marker.
#[derive(Debug, Clone, Copy)]
pub struct TrustMarker<'a> {
    pub version: u8,
    pub policy: &'a str,
}
/// `<version_dir>/staging/` — beside `bundles/` and `locks/` on the same
/// filesystem, so a staged entry's rename into place stays atomic. One
/// subdirectory per storing process; `prepare_local_cache` sweeps the
/// ones a dead process left.
pub const STAGING_DIR: &str = "staging";
const ARTIFACT_CACHE_LAYOUT_VERSION: &str = "v3";
/// `oci_reference`/`oci_digest` placeholder for local entries: the columns
/// are `NOT NULL` and describe the remote a remote bundle was fetched from,
/// which a locally-built artifact by definition never had.
const LOCAL_ENTRY_SENTINEL: &str = "local";

/// Where a cached artifact bundle came from.
///
/// `remote` entries were produced by trusted CI, pushed to the OCI registry,
/// and fetched through the signed-bundle path; they may carry sigstore
/// signatures and a verified trust marker. `local` entries were captured from
/// a rustc passthrough build on this machine: they share the same
/// `compile_key` / `c_metadata` identity space but are trusted by construction
/// — never signature-verified, never marked verified, and never uploaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactProvenance {
    Remote,
    Local,
}

impl ArtifactProvenance {
    /// Parse the persisted `provenance` column. An unrecognized value means
    /// the row was not written by this build, so fail fast rather than guess.
    pub fn from_column(value: &str) -> stow_types::error::Result<Self> {
        match value {
            "remote" => Ok(Self::Remote),
            "local" => Ok(Self::Local),
            other => Err(stow_types::stow_error!(
                "artifact cache entry has unknown provenance `{other}`"
            )),
        }
    }

    /// The persisted `provenance` column value.
    pub const fn as_column(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Local => "local",
        }
    }
}

type VersionLeaseMap = std::collections::HashMap<(CacheTier, String), std::sync::Weak<FileLock>>;

/// Shared handles to live rustc-version lease locks for one cache directory.
///
/// Each concurrent build session on the same rustc version needs the shared
/// version lease held so another process switching rustc versions cannot purge
/// the active version directory. Holding one `Arc<FileLock>` per
/// `(CacheTier, rustc_version)` via weak references keeps at most one OS file
/// descriptor per active tier and rustc version across all sessions in a
/// daemon, while still releasing the flock as soon as the last session using
/// that version drops its [`RustcVersionLease`].
#[derive(Debug, Clone, Default)]
pub struct SharedVersionLeases {
    locks: std::sync::Arc<std::sync::Mutex<VersionLeaseMap>>,
}

impl SharedVersionLeases {
    #[must_use]
    pub fn is_held(&self, tier: CacheTier, rustc_version: &str) -> bool {
        self.get(tier, rustc_version).is_some()
    }

    fn get(&self, tier: CacheTier, rustc_version: &str) -> Option<std::sync::Arc<FileLock>> {
        let mut guard = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (tier, rustc_version.to_owned());
        if let Some(weak) = guard.get(&key) {
            if let Some(lock) = weak.upgrade() {
                return Some(lock);
            }
            guard.remove(&key);
        }
        None
    }

    fn insert_or_get(
        &self,
        tier: CacheTier,
        rustc_version: &str,
        lock: std::sync::Arc<FileLock>,
    ) -> std::sync::Arc<FileLock> {
        let mut guard = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (tier, rustc_version.to_owned());
        if let Some(existing) = guard.get(&key).and_then(std::sync::Weak::upgrade) {
            return existing;
        }
        guard.insert(key, std::sync::Arc::downgrade(&lock));
        lock
    }
}

#[derive(Debug)]
pub struct RustcVersionLease {
    _locks: Vec<std::sync::Arc<FileLock>>,
}

/// Everything the rustc wrapper resolved about a finished local build that
/// [`store_local_build_outputs`] needs to cache it under the same identity a
/// remote bundle would carry.
#[derive(Debug)]
pub struct LocalBuildArtifact {
    /// The compilation target triple.
    pub target: String,
    /// The rustc version that produced the outputs.
    pub rustc_version: String,
    /// The stable unit identity (`compile_key` + 16-hex `c_metadata`).
    pub identity: StableUnitIdentity,
    /// How far this artifact's identity may travel — a local-only unit
    /// records rows its dependents fold to `LocalOnly` (stow#1006).
    pub reach: stow_types::public_cache::Reach,
    /// Canonical features JSON as fed into the compile key.
    pub features_json: String,
    /// The unit's `--extern` deps resolved against `materialized_outputs`,
    /// each carrying the instance digest it was compiled against.
    pub dependencies: ResolvedDependencies,
    /// The outputs the compile produced, each with the sha256 the
    /// post-compile resolution hashed once — the local store records them
    /// verbatim instead of re-hashing the staged copy.
    pub outputs: Vec<LocalBuildOutput>,
    /// Environment-variable dependencies rustc recorded in `# env-dep:` lines
    /// of this compile's `.d` dep-info (excluding `OUT_DIR`), sorted and
    /// deduplicated (stow#1857).
    pub env_deps: Vec<EnvDep>,
    /// Full 64-hex BLAKE3 local cache fingerprint (`stow-local-rustc-v1` or
    /// `stow-local-clippy-v1`) decoupling local & bucket entries from the
    /// public GHCR `compile_key` (`stow#1879`).
    pub local_fingerprint: String,
    /// Full verbatim `rustc -vV` stdout recorded on local/bucket entries
    /// (`stow#1881`).
    pub rustc_vv: String,
    /// Highest `GLIBC_x.y[.z]` floor measured across any Linux ELF linked
    /// outputs (`proc-macro`, `dylib`, `build-script`) in this artifact
    /// (`stow#1881`).
    pub min_glibc: Option<stow_types::glibc::GlibcVersion>,
    /// Immutable compiler diagnostics (`stdout` and non-artifact `stderr`)
    /// captured during this compile and persisted alongside the entry
    /// (`stow#1879`).
    pub diagnostics: RustcDiagnostics,
    /// Whether this entry's driver and flags allow uploading to a shared remote
    /// bucket (`false` for `clippy-driver` or incomplete path remapping).
    pub bucket_eligible: bool,
    /// When `true` (e.g. triggered by `must_build_locally`), atomically replace
    /// an existing stale L1 entry for the same `cache_key` under the exclusive
    /// entry lock instead of skipping the store (`stow#1881`).
    pub replace_existing: bool,
    /// How long rustc took to build the outputs, in milliseconds: the compile
    /// time a later local hit on this entry reports as saved.
    pub compile_millis: u64,
    /// Resolved L1 `LocalEntryKey` computed during local store / dependency
    /// binding, used to isolate local stable aliases in `deps/` per entry key
    /// (`stow#1880`).
    pub resolved_entry_key: Option<LocalEntryKey>,
    /// Optional direct-mode dep-info input snapshot persisted beside the local
    /// entry so subsequent lookups avoid spawning `rustc --emit=dep-info`.
    pub dep_info_snapshot: Option<crate::dep_info::DepInfoInputSnapshot>,
}

impl LocalBuildArtifact {
    pub(crate) fn retain_original_archive(
        &mut self,
        archive: &std::sync::Arc<crate::inject::debug_files::FreshArchive>,
    ) -> stow_types::error::Result<()> {
        let output = self
            .outputs
            .iter_mut()
            .find(|o| o.media_type == archive.media_type && o.source == archive.source)
            .ok_or_else(|| {
                stow_types::stow_error!("missing projected archive {}", archive.source.display())
            })?;
        if output.sha256 != archive.installed {
            return Err(stow_types::stow_error!(
                "archive changed after debug projection: {}",
                archive.source.display()
            ));
        }
        output.sha256.clone_from(&archive.digest);
        output.projection = Some(archive.clone());
        Ok(())
    }

    /// The instance digest of this compile — the same
    /// [`outputs_instance_digest`] a cache entry's recorded outputs answer
    /// with, so a dependent's binding compares like for like.
    pub fn instance(&self) -> String {
        outputs_instance_digest(self.outputs.iter().map(|output| output.sha256.as_str()))
    }

    /// Extra-filename suffix (`-<entry_key>`) for local stable aliases in
    /// `deps/`, isolating fingerprinted and env-scoped variants sharing one
    /// `c_metadata` from clobbering each other (`stow#1880`).
    #[must_use]
    pub fn alias_extra_filename(&self) -> String {
        if let Some(key) = &self.resolved_entry_key {
            return format!("-{}", key.as_str());
        }
        if !self.local_fingerprint.is_empty() {
            let key = LocalEntryKey::for_env_deps(
                &self.identity.c_metadata,
                &self.local_fingerprint,
                &self.env_deps,
            );
            return format!("-{}", key.as_str());
        }
        self.identity.extra_filename.clone()
    }
}

/// One digest identifying exactly which bytes a unit instance is: blake3
/// under `stow.unit-instance.v1` over the unit's output files' sha256s —
/// the set `artifact_cache_outputs` records for an entry — sorted and
/// deduplicated, so neither the output ordering of a bundle manifest nor a
/// merged bundle's differently-named copy of the same bytes perturbs it
/// (stow#1044).
pub use stow_types::bundle::outputs_instance_digest;

/// One locally-compiled registry unit as one build's rustc invocations
/// observed it: the identity the compile actually used — the argv
/// `--cfg` feature set, the real platform (the host triple for host
/// units — cargo passes them no `--target`), and the `--extern` deps
/// resolved to `(crate_name, c_metadata)` pairs. Misses mint only from
/// the observations of the build that just ran, so an observed unit's
/// edges name the dep's own identity (stow#317). Observations live in
/// the build session's memory, or one line per unit in the build's
/// miss journal — they are never persisted to the state db.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ObservedUnit {
    /// Crate name as known to crates.io.
    pub crate_name: String,
    /// Crate version.
    pub crate_version: String,
    /// The `--cfg feature="…"` scan of the compile's argv — evidence of
    /// the command line, not the unit's cargo feature set: it may also
    /// carry whatever the crate's build script printed as
    /// `cargo:rustc-cfg=feature="…"`. The resolved set lives on the build's
    /// unit graph node (stow#615).
    pub features: Vec<String>,
    /// The real platform the unit compiled for.
    pub target: String,
    /// The `--target` cargo passed for the unit — `None` marks a
    /// host-side compile, which cargo never passes one to (stow#317).
    pub explicit_target: Option<String>,
    /// The profile the unit compiled with — normalized from the argv
    /// codegen flags the way the unit graph states `unit.profile`, so
    /// the two compare like for like. A native build
    /// (`consumer_target == build_host`) gives host units and target
    /// units the same recorded platform, so the profile is part of the
    /// evidence that splits them (stow#596).
    pub profile: stow_types::platform::Profile,
    /// The invocation's `--extern` deps, resolved to their stable
    /// identities.
    pub externs: Vec<DependencyCMetadataIdentity>,
}

/// The recorded identity of a dependency artifact — enough of it to name
/// the dep node a miss's `depends_on` edge points at: name, version, the
/// feature set it was registered with, and which side of the host/target
/// split it compiles for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedDepIdentity {
    /// Crate name as known to crates.io.
    pub crate_name: String,
    /// Crate version.
    pub crate_version: String,
    /// The feature set the dep's artifact was recorded at.
    pub features: Vec<String>,
    /// The unit shape the published index records for the dep's
    /// `c_metadata` — the side the dep node serves. `None` when no
    /// published row names the dep's `c_metadata` — a locally compiled
    /// artifact the index does not cover — or when its rows disagree
    /// on a side.
    pub unit_shape: Option<stow_types::public_cache::UnitShape>,
    /// Whether the dep's recorded artifact is a proc-macro — the only
    /// host-side extern a target-side unit can carry.
    pub proc_macro: bool,
}

#[derive(Debug)]
pub struct CachedArtifactBundle {
    pub bundle_digest: Option<String>,
    pub target: String,
    pub provenance: ArtifactProvenance,
    pub oci_reference: String,
    pub oci_digest: String,
    pub compile_key: String,
    pub crate_name: String,
    pub crate_version: String,
    pub c_metadata: String,
    pub features_json: String,
    pub dependency_c_metadata_json: String,
    pub dependency_compile_keys_json: String,
    /// `[{crate_name, compile_key, instance}]` — the dependency instances a
    /// local entry was compiled against; `'[]'` on remote entries, whose
    /// binding is the published instance by construction (stow#836).
    pub dependency_instances_json: String,
    /// Environment-variable dependencies rustc recorded in `# env-dep:` lines
    /// when this entry was compiled (excluding `OUT_DIR`). Validated against
    /// `InvocationEnv` before serving and written back to `.d` on hit
    /// (stow#1857).
    pub env_deps: Vec<EnvDep>,
    /// Build-script directives recorded on a published remote bundle (loaded
    /// from its `manifest.json` on `CacheTier::CratesIo`; `None` for local
    /// entries). Validated against local `OUT_DIR` directives before serving
    /// (`stow#1878`).
    pub native: Option<Box<stow_types::artifact::NativeArtifacts>>,
    /// Full 64-hex BLAKE3 local cache fingerprint recorded on local/bucket
    /// entries; empty for remote `crates-io/` bundles (`stow#1879`).
    pub local_fingerprint: String,
    /// Full verbatim `rustc -vV` recorded on local/bucket entries; empty for
    /// remote `crates-io/` bundles (`stow#1881`).
    pub rustc_vv: String,
    /// Highest `GLIBC_x.y[.z]` version needed by any Linux ELF linked output
    /// (`proc-macro`, `dylib`, `build-script`) in this entry (`stow#1881`).
    pub min_glibc: Option<stow_types::glibc::GlibcVersion>,
    /// Immutable compiler diagnostics (`stdout` and non-artifact `stderr`)
    /// persisted with this local/bucket entry (`RustcDiagnostics::default()`
    /// for remote `crates-io/` bundles) (`stow#1879`).
    pub diagnostics: RustcDiagnostics,
    /// How far this entry's identity may travel — recorded at store
    /// time, so a served local-only bundle keeps marking its outputs
    /// (and therefore its consumers) `LocalOnly` (stow#1006).
    pub reach: stow_types::public_cache::Reach,
    /// Compile time the publisher recorded for this artifact — `0` for
    /// locally produced entries, which carry no measurement.
    pub compile_millis: u64,
    /// Total bytes of the staged cache entry — what `stow stats` reports
    /// as downloaded bytes on a hit.
    pub size_bytes: u64,
    pub profile: Profile,
    pub emit: Vec<String>,
    pub kind: ArtifactKind,
    pub crate_types: Vec<RustCrateType>,
    pub outputs: Vec<ArtifactBundleFile>,
    pub sigstore_signatures: Vec<SigstoreSignature>,
    pub(crate) tier: CacheTier,
    pub(crate) entry_dir: PathBuf,
    pub(crate) rustc_version: String,
    pub(crate) cache_key: String,
    pub(crate) verified_marker_version: Option<u8>,
    pub(crate) verified_marker_policy: Option<String>,
    pub(crate) _lease_lock: FileLock,
}

impl CachedArtifactBundle {
    pub fn output_source_path(&self, file: &ArtifactBundleFile) -> PathBuf {
        self.entry_dir.join(bundle_file_path(&file.file_name))
    }

    /// The instance digest of this entry's recorded outputs — the value a
    /// dependent's `dependency_instances_json` binding and the externs'
    /// `materialized_outputs` rows compare against (stow#836).
    pub fn instance(&self) -> String {
        outputs_instance_digest(self.outputs.iter().map(|output| output.sha256.as_str()))
    }

    /// Suffix identifier used when materializing stable/closure aliases into a
    /// build's `deps/` directory:
    /// - Remote bundles use their canonical 16-hex `stable_c_metadata`.
    /// - Local bundles use their full L1 `entry_key` (`{c_metadata}-f<fp16>`
    ///   or `{c_metadata}-f<fp16>-e<env16>`) so fingerprinted and env-scoped
    ///   variants sharing one `c_metadata` never clobber each other in `deps/`
    ///   (`stow#1880`).
    pub fn stable_alias_identity(&self) -> stow_types::error::Result<String> {
        if self.provenance == ArtifactProvenance::Local
            && let Some((_, entry_key)) = self.cache_key.rsplit_once('/')
            && !entry_key.is_empty()
            && !entry_key.contains('\\')
        {
            return Ok(entry_key.to_owned());
        }
        stable_c_metadata_for_compile_key(&self.compile_key)
    }
}

/// Which cache tiers `config.cache` permits reading from, in lookup priority
/// order (`CratesIo`, `LocalCratesIo`, `Local`).
#[must_use]
pub fn enabled_lookup_tiers(config: &StowConfig) -> Vec<CacheTier> {
    let mut tiers = Vec::with_capacity(3);
    if config.cache.remote {
        tiers.push(CacheTier::CratesIo);
    }
    if config.cache.local_crates_io {
        tiers.push(CacheTier::LocalCratesIo);
    }
    if config.cache.local_crates_io || config.cache.local_git {
        tiers.push(CacheTier::Local);
    }
    tiers
}

#[tracing::instrument(name = "stow.cache.prepare_local", skip_all)]
pub async fn prepare_local_cache(
    config: &StowConfig,
    rustc_version: &str,
) -> stow_types::error::Result<RustcVersionLease> {
    let purge_root = config.artifact_cache_purge_root();
    let rustc_version = rustc_version.to_owned();
    let host_read = config.state_db_read_pool().await?;
    let host_active = sqlx::query_scalar::<_, String>(
        "SELECT value FROM metadata_values WHERE key = 'active_rustc_version'",
    )
    .fetch_optional(&host_read)
    .await?;
    if host_active.as_deref() != Some(rustc_version.as_str()) {
        let host_connection = config.state_db_pool().await?;
        sqlx::query(
            "INSERT INTO metadata_values (key, value) VALUES ('active_rustc_version', ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(&rustc_version)
        .execute(&host_connection)
        .await?;
    }

    let enabled = enabled_lookup_tiers(config);
    let mut locks = Vec::with_capacity(CacheTier::ALL.len());
    let mut stale_dirs = Vec::new();
    for tier in CacheTier::ALL {
        let tier_root = config.tier_dir(tier);
        if !enabled.contains(&tier) && !tier_root.exists() {
            continue;
        }
        let existing_read_pool = config.existing_tier_db_read_pool(tier).await?;
        let tier_active = match &existing_read_pool {
            Some(pool) => {
                sqlx::query_scalar::<_, String>(
                    "SELECT value FROM tier_metadata WHERE key = 'active_rustc_version'",
                )
                .fetch_optional(pool)
                .await?
            }
            None => None,
        };
        let active_version_matches = tier_active.as_deref() == Some(rustc_version.as_str());
        if !active_version_matches {
            config
                .release_idle_artifact_cache_staging(tier, &rustc_version)
                .await;
        }
        let existing_lease = config.version_leases.get(tier, &rustc_version);
        let tier_root_for_prepare = tier_root.clone();
        let purge_root_for_prepare = purge_root.clone();
        let rustc_version_for_prepare = rustc_version.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            prepare_tier_cache_blocking(
                tier,
                &tier_root_for_prepare,
                &purge_root_for_prepare,
                &rustc_version_for_prepare,
                active_version_matches,
                existing_lease,
            )
        })
        .await
        .wrap_err("join prepare_local_cache blocking task")??;
        if existing_read_pool.is_some()
            && (!prepared.purged_versions.is_empty() || !active_version_matches)
            && let Some(pool) = config.existing_tier_db_pool(tier).await?
        {
            for purged_version in &prepared.purged_versions {
                sqlx::query("DELETE FROM artifact_cache_entries WHERE rustc_version = ?")
                    .bind(purged_version)
                    .execute(&pool)
                    .await?;
            }
            if !active_version_matches {
                sqlx::query(
                    "INSERT INTO tier_metadata (key, value) VALUES ('active_rustc_version', ?) \
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                )
                .bind(&rustc_version)
                .execute(&pool)
                .await?;
            }
        }
        let version_lock =
            config
                .version_leases
                .insert_or_get(tier, &rustc_version, prepared.version_lock);
        locks.push(version_lock);
        stale_dirs.extend(prepared.stale_dirs);
    }
    if !stale_dirs.is_empty() {
        spawn_purge_worker(stale_dirs)?;
    }
    Ok(RustcVersionLease { _locks: locks })
}

#[tracing::instrument(name = "stow.cache.load_cached_bundle", skip_all)]
#[cfg(test)]
pub async fn load_cached_bundle(
    config: &StowConfig,
    request: &FetchRequest<'_>,
) -> stow_types::error::Result<Option<CachedArtifactBundle>> {
    let tiers = enabled_lookup_tiers(config);
    load_cached_bundle_in_tiers(config, request, &tiers).await
}

pub async fn load_cached_bundle_in_tiers(
    config: &StowConfig,
    request: &FetchRequest<'_>,
    tiers: &[CacheTier],
) -> stow_types::error::Result<Option<CachedArtifactBundle>> {
    for &tier in tiers {
        if let Some(bundle) = load_cached_bundle_in_tier(config, tier, request).await? {
            return Ok(Some(bundle));
        }
    }
    Ok(None)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct InstalledManifest {
    bundle_digest: Option<String>,
    #[serde(flatten)]
    manifest: stow_types::bundle::ArtifactBundleManifest,
}

async fn load_entry_manifest(
    tier: CacheTier,
    entry_dir: &std::path::Path,
) -> stow_types::error::Result<Option<InstalledManifest>> {
    if tier == CacheTier::CratesIo {
        let native_dir = entry_dir.to_path_buf();
        tokio::task::spawn_blocking(move || read_entry_manifest(&native_dir))
            .await
            .wrap_err("join read_entry_manifest task")?
    } else {
        Ok(None)
    }
}

async fn load_entry_diagnostics_if_needed(
    tier: CacheTier,
    entry_dir: &std::path::Path,
) -> stow_types::error::Result<RustcDiagnostics> {
    if tier == CacheTier::CratesIo {
        Ok(RustcDiagnostics::default())
    } else {
        let diag_dir = entry_dir.to_path_buf();
        tokio::task::spawn_blocking(move || read_entry_diagnostics_blocking(&diag_dir))
            .await
            .wrap_err("join read_entry_diagnostics task")?
    }
}

/// Read persisted [`RustcDiagnostics`] from `<entry_dir>/diagnostics.json`,
/// returning empty diagnostics when the file is absent.
fn read_entry_diagnostics_blocking(
    entry_dir: &Path,
) -> stow_types::error::Result<RustcDiagnostics> {
    let path = entry_dir.join(LOCAL_DIAGNOSTICS_FILE_NAME);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RustcDiagnostics::default());
        }
        Err(error) => {
            return Err(error).wrap_err_with(|| {
                format!("read local cache entry diagnostics {}", path.display())
            });
        }
    };
    serde_json::from_slice(&bytes)
        .wrap_err_with(|| format!("parse local cache entry diagnostics {}", path.display()))
}

/// Write non-empty [`RustcDiagnostics`] into `<dir>/diagnostics.json`,
/// returning the written byte count (`0` when empty and omitted).
pub fn write_entry_diagnostics_blocking(
    dir: &Path,
    diagnostics: &RustcDiagnostics,
) -> stow_types::error::Result<u64> {
    if diagnostics.is_empty() {
        return Ok(0);
    }
    let bytes =
        serde_json::to_vec(diagnostics).wrap_err("serialize local cache entry diagnostics")?;
    let path = dir.join(LOCAL_DIAGNOSTICS_FILE_NAME);
    std::fs::write(&path, &bytes)
        .wrap_err_with(|| format!("write local cache entry diagnostics {}", path.display()))?;
    Ok(bytes.len() as u64)
}

pub async fn load_cached_bundle_in_tier(
    config: &StowConfig,
    tier: CacheTier,
    request: &FetchRequest<'_>,
) -> stow_types::error::Result<Option<CachedArtifactBundle>> {
    let version_dir = config.tier_version_dir(tier, request.rustc_version);
    let entry_relative_dir = entry_relative_dir(request)?;
    let cache_key = cache_key(request);
    let rustc_version = request.rustc_version.to_owned();
    let entry_dir = version_dir.join(&entry_relative_dir);

    for attempt in 0..2u8 {
        if !entry_dir.exists() {
            return Ok(None);
        }
        let lease_lock = tokio::task::spawn_blocking({
            let version_dir = version_dir.clone();
            let cache_key = cache_key.clone();
            move || acquire_entry_shared_lock(&version_dir, &cache_key)
        })
        .await
        .wrap_err("join load_cached_bundle lock task")??;
        if !entry_dir.exists() {
            return Ok(None);
        }

        let loaded_row = load_tier_catalog_row(config, tier, &rustc_version, &cache_key).await?;

        let Some((entry, outputs, sigstore_signatures)) = loaded_row else {
            drop(lease_lock);
            let recovered_row = recover_orphan_entry_dir(
                config,
                tier,
                &version_dir,
                &entry_dir,
                &rustc_version,
                &cache_key,
            )
            .await?;
            if recovered_row && attempt == 0 {
                continue;
            }
            return Ok(None);
        };

        let Some(shape) = EntryShape::parse(&entry, &outputs, &rustc_version, &cache_key)? else {
            return Ok(None);
        };
        let now = now_millis();
        if now.saturating_sub(recorded_millis(entry.last_accessed_ms)) > LRU_STAMP_INTERVAL_MS
            && let Some(write_pool) = config.existing_tier_db_pool(tier).await?
        {
            touch_artifact_cache_entry(&write_pool, &rustc_version, &cache_key, now).await?;
        }
        let env_deps = parse_env_deps_json(&entry.env_deps_json, &rustc_version, &cache_key)?;
        let min_glibc =
            parse_min_glibc_column(entry.min_glibc.as_deref(), &rustc_version, &cache_key)?;
        let manifest = load_entry_manifest(tier, &entry_dir).await?;
        let (bundle_digest, native) =
            manifest.map_or_default(|m| (m.bundle_digest, m.manifest.config.native));
        let diagnostics = load_entry_diagnostics_if_needed(tier, &entry_dir).await?;
        return Ok(Some(CachedArtifactBundle {
            bundle_digest,
            target: entry.target,
            provenance: ArtifactProvenance::from_column(&entry.provenance)?,
            reach: stow_types::public_cache::Reach::from_int(entry.reach).ok_or_else(|| {
                stow_types::stow_error!(
                    "artifact cache entry {cache_key} for rustc {rustc_version} has unknown reach {}",
                    entry.reach
                )
            })?,
            oci_reference: entry.oci_reference,
            oci_digest: entry.oci_digest,
            compile_key: entry.compile_key,
            crate_name: entry.crate_name,
            crate_version: entry.crate_version,
            c_metadata: entry.c_metadata,
            features_json: entry.features_json,
            dependency_c_metadata_json: entry.dependency_c_metadata_json,
            dependency_compile_keys_json: entry.dependency_compile_keys_json,
            dependency_instances_json: entry.dependency_instances_json,
            env_deps,
            native: native.map(Box::new),
            local_fingerprint: entry.local_fingerprint,
            rustc_vv: entry.rustc_vv,
            min_glibc,
            diagnostics,
            compile_millis: db_int(entry.compile_millis, "artifact cache entry compile_millis")?,
            size_bytes: db_int(entry.size_bytes, "artifact cache entry size_bytes")?,
            profile: shape.profile,
            emit: shape.emit,
            kind: shape.kind,
            crate_types: shape.crate_types,
            outputs,
            sigstore_signatures,
            tier,
            entry_dir,
            rustc_version,
            cache_key,
            verified_marker_version: entry
                .verified_marker_version
                .and_then(|value| u8::try_from(value).ok()),
            verified_marker_policy: entry.verified_marker_policy,
            _lease_lock: lease_lock,
        }));
    }
    Ok(None)
}

fn parse_min_glibc_column(
    raw: Option<&str>,
    rustc_version: &str,
    cache_key: &str,
) -> stow_types::error::Result<Option<stow_types::glibc::GlibcVersion>> {
    raw.map(|text| {
        text.parse::<stow_types::glibc::GlibcVersion>()
            .map_err(|error| {
                stow_types::stow_error!(
                    "parse artifact cache min_glibc `{text}` for rustc {rustc_version} cache key {cache_key}: {error}"
                )
            })
    })
    .transpose()
}

/// The JSON-encoded unit shape columns of one artifact cache entry.
struct EntryShape {
    profile: Profile,
    emit: Vec<String>,
    kind: ArtifactKind,
    crate_types: Vec<RustCrateType>,
}

impl EntryShape {
    fn parse(
        entry: &ArtifactCacheEntryRow,
        outputs: &[ArtifactBundleFile],
        rustc_version: &str,
        cache_key: &str,
    ) -> stow_types::error::Result<Option<Self>> {
        let profile = serde_json::from_str::<Profile>(&entry.profile_json).wrap_err_with(|| {
            format!(
                "parse artifact cache profile_json for rustc {rustc_version} cache key {cache_key}"
            )
        })?;
        let emit = serde_json::from_str::<Vec<String>>(&entry.emit_json).wrap_err_with(|| {
            format!(
                "parse artifact cache emit_json for rustc {rustc_version} cache key {cache_key}"
            )
        })?;
        let kind = serde_json::from_str::<ArtifactKind>(&entry.kind_json).wrap_err_with(|| {
            format!(
                "parse artifact cache kind_json for rustc {rustc_version} cache key {cache_key}"
            )
        })?;
        let crate_types = serde_json::from_str::<Vec<RustCrateType>>(&entry.crate_types_json)
            .wrap_err_with(|| {
                format!(
                    "parse artifact cache crate_types_json for rustc {rustc_version} cache key {cache_key}"
                )
            })?;
        if let Err(error) = stow_types::bundle_schema::validate_library_outputs(
            &crate_types,
            &emit,
            distinct_outputs(outputs),
        ) {
            tracing::warn!(%cache_key, %error, "skipping incomplete cached library");
            return Ok(None);
        }
        Ok(Some(Self {
            profile,
            emit,
            kind,
            crate_types,
        }))
    }
}

#[derive(Debug, Clone, FromRow)]
struct CompileKeyLookupRow {
    target: String,
    cache_key: String,
}

fn entry_key_from_cache_key<'a>(
    target: &str,
    cache_key: &'a str,
) -> stow_types::error::Result<&'a str> {
    let prefix = format!("{ARTIFACT_CACHE_LAYOUT_VERSION}/{target}/");
    cache_key.strip_prefix(&prefix).ok_or_else(|| {
        stow_types::stow_error!("artifact cache key `{cache_key}` does not start with `{prefix}`")
    })
}

fn parse_env_deps_json(
    raw: &str,
    rustc_version: &str,
    cache_key: &str,
) -> stow_types::error::Result<Vec<EnvDep>> {
    serde_json::from_str::<Vec<EnvDep>>(raw).wrap_err_with(|| {
        format!(
            "parse artifact cache env_deps_json for rustc {rustc_version} cache key {cache_key}"
        )
    })
}

/// List on-disk entry directories in `tier` matching `(rustc_version, target)`
/// and either `c_metadata` (when supplied) or `crate_name`, ordered most
/// recently accessed first, for direct-mode dep-info snapshot validation.
///
/// Returns `Ok(Vec::new())` without creating a database when `tier` has not
/// been populated yet.
pub async fn list_entry_dirs_in_tier_for_unit(
    config: &StowConfig,
    tier: CacheTier,
    rustc_version: &str,
    target: &str,
    crate_name: &str,
    c_metadata_filter: Option<&str>,
) -> stow_types::error::Result<Vec<PathBuf>> {
    if tier == CacheTier::CratesIo {
        return Ok(Vec::new());
    }
    let Some(connection) = config.existing_tier_db_read_pool(tier).await? else {
        return Ok(Vec::new());
    };
    let cache_keys: Vec<String> = if let Some(c_metadata) = c_metadata_filter {
        sqlx::query_scalar(
            "SELECT cache_key FROM artifact_cache_entries \
             WHERE rustc_version = ? AND target = ? AND c_metadata = ? \
             ORDER BY last_accessed_ms DESC, cache_key \
             LIMIT 32",
        )
        .bind(rustc_version)
        .bind(target)
        .bind(c_metadata)
        .fetch_all(&connection)
        .await?
    } else {
        let normalized_crate_name = crate_name.replace('-', "_");
        sqlx::query_scalar(
            "SELECT cache_key FROM artifact_cache_entries \
             WHERE rustc_version = ? AND target = ? AND REPLACE(crate_name, '-', '_') = ? \
             ORDER BY last_accessed_ms DESC, cache_key \
             LIMIT 32",
        )
        .bind(rustc_version)
        .bind(target)
        .bind(&normalized_crate_name)
        .fetch_all(&connection)
        .await?
    };
    let version_dir = config.tier_version_dir(tier, rustc_version);
    let mut dirs = Vec::with_capacity(cache_keys.len());
    for cache_key in cache_keys {
        if let Ok(entry_key) = entry_key_from_cache_key(target, &cache_key)
            && let Ok(rel) = validated_entry_relative_dir(target, entry_key)
        {
            dirs.push(version_dir.join(rel));
        }
    }
    Ok(dirs)
}

/// Find every env-scoped local cache entry sharing the exact
/// `(rustc_version, target, c_metadata, local_fingerprint)` (excluding the
/// non-env-scoped `{c_metadata}-f{fp16}` key already checked by the exact fast
/// path), returning `(entry_key, env_deps)` pairs for secondary environment
/// validation (`stow#1857`, `stow#1879`).
pub async fn find_scoped_entries_in_tier(
    config: &StowConfig,
    tier: CacheTier,
    rustc_version: &str,
    target: &str,
    c_metadata: &str,
    local_fingerprint: &str,
) -> stow_types::error::Result<Vec<(String, Vec<EnvDep>)>> {
    if tier == CacheTier::CratesIo {
        return Ok(Vec::new());
    }
    let Some(connection) = config.existing_tier_db_read_pool(tier).await? else {
        return Ok(Vec::new());
    };
    let base_entry_key = LocalEntryKey::fingerprinted(c_metadata, local_fingerprint);
    let base_cache_key = artifact_cache_key(target, base_entry_key.as_str());
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT cache_key, env_deps_json \
         FROM artifact_cache_entries \
         WHERE rustc_version = ? AND target = ? AND c_metadata = ? \
           AND local_fingerprint = ? AND cache_key != ? \
         ORDER BY last_accessed_ms DESC, cache_key",
    )
    .bind(rustc_version)
    .bind(target)
    .bind(c_metadata)
    .bind(local_fingerprint)
    .bind(&base_cache_key)
    .fetch_all(&connection)
    .await?;
    let mut candidates = Vec::with_capacity(rows.len());
    for (cache_key, env_deps_json) in rows {
        let entry_key = entry_key_from_cache_key(target, &cache_key)?.to_owned();
        let env_deps = parse_env_deps_json(&env_deps_json, rustc_version, &cache_key)?;
        candidates.push((entry_key, env_deps));
    }
    Ok(candidates)
}

/// Load a cached bundle matching `compile_key`, preferring the variant whose
/// output instance digest equals `expected_instance` when multiple env-scoped
/// variants of the same compile key coexist in the local cache (stow#1857).
pub async fn load_cached_bundle_by_compile_key_for_instance(
    config: &StowConfig,
    rustc_version: &str,
    compile_key: &str,
    expected_instance: Option<&str>,
) -> stow_types::error::Result<Option<CachedArtifactBundle>> {
    let mut fallback: Option<CachedArtifactBundle> = None;
    for tier in enabled_lookup_tiers(config) {
        let Some(connection) = config.existing_tier_db_read_pool(tier).await? else {
            continue;
        };
        let lookups = sqlx::query_as::<_, CompileKeyLookupRow>(
            "SELECT target, cache_key \
             FROM artifact_cache_entries \
             WHERE rustc_version = ? AND compile_key = ? \
             ORDER BY last_accessed_ms DESC, cache_key",
        )
        .bind(rustc_version)
        .bind(compile_key)
        .fetch_all(&connection)
        .await?;
        for lookup in lookups {
            let entry_key = entry_key_from_cache_key(&lookup.target, &lookup.cache_key)?;
            let Some(bundle) = load_cached_bundle_in_tier(
                config,
                tier,
                &FetchRequest {
                    target: &lookup.target,
                    rustc_version,
                    c_metadata: entry_key,
                },
            )
            .await?
            else {
                continue;
            };
            if let Some(expected) = expected_instance {
                if bundle.instance() == expected {
                    return Ok(Some(bundle));
                }
                if fallback.is_none() {
                    fallback = Some(bundle);
                }
            } else {
                return Ok(Some(bundle));
            }
        }
    }
    Ok(fallback)
}

/// Store a verified bundle's contents into `entry_dir` — the same layout a
/// local-cache entry has (`files/`, `oci/`, `manifest.json`).
///
/// The CI build's consumption path keeps each verified bundle in a
/// compile-key-addressed store the sandboxed phases mount read-only. The
/// host prefetch already digest-checked and cosign-verified every byte, so
/// the sqlite index and trust markers the CLI cache maintains do not exist
/// there — the read-only grant boundary is what keeps the entries
/// unforgeable. Returns the staged size like [`store_downloaded_bundle`].
pub fn store_bundle_entry_dir(
    entry_dir: &Path,
    bundle: &ArtifactBundle,
) -> stow_types::error::Result<u64> {
    if entry_dir.exists() {
        return Err(stow_types::stow_error!(
            "bundle entry dir {} already exists",
            entry_dir.display()
        ));
    }
    write_downloaded_bundle_to_entry(entry_dir, bundle)
}

/// Load a stored bundle entry back from its directory — the inverse of
/// [`store_bundle_entry_dir`], for the consumption path where the sqlite
/// index is unavailable. `lease_dir` must be writable and is where the
/// shared lease file lands; nothing evicts the CI store, so the lease is
/// plumbing, not eviction protection.
///
/// The entry's `manifest.json` is reparsed, so every identity field comes
/// from the bytes the prefetch verified — the same config the publisher
/// signed inside `oci/config.json`.
pub fn load_bundle_entry_dir(
    entry_dir: &Path,
    lease_dir: &Path,
    cache_key: &str,
) -> stow_types::error::Result<Option<CachedArtifactBundle>> {
    let manifest_path = entry_dir.join(STOW_BUNDLE_MANIFEST_PATH);
    if !manifest_path.exists() {
        return Ok(None);
    }
    let manifest_bytes = std::fs::read(&manifest_path)
        .wrap_err_with(|| format!("read bundle entry manifest {}", manifest_path.display()))?;
    let InstalledManifest {
        bundle_digest,
        manifest,
    } = serde_json::from_slice(&manifest_bytes)
        .wrap_err_with(|| format!("parse bundle entry manifest {}", manifest_path.display()))?;
    if let Err(error) = stow_types::bundle_schema::validate_library_outputs(
        &manifest.config.crate_types,
        &manifest.config.emit,
        &manifest.config.outputs,
    ) {
        tracing::warn!(%cache_key,%error,"skipping incomplete staged library");
        return Ok(None);
    }
    let lease_lock = acquire_entry_shared_lock(lease_dir, cache_key)?;
    Ok(Some(CachedArtifactBundle {
        bundle_digest,
        target: manifest.config.target.as_str().to_owned(),
        provenance: ArtifactProvenance::Remote,
        reach: stow_types::public_cache::Reach::Public,
        oci_reference: manifest.oci_reference,
        oci_digest: manifest.oci_digest,
        compile_key: manifest.config.compile_key,
        crate_name: manifest.config.crate_name.as_str().to_owned(),
        crate_version: manifest.config.crate_version.to_string(),
        c_metadata: manifest.config.c_metadata.as_str().to_owned(),
        features_json: manifest.config.features_json.raw(),
        dependency_c_metadata_json: manifest.config.dependency_c_metadata_json.raw(),
        dependency_compile_keys_json: manifest.config.dependency_compile_keys_json,
        // A manifest carries no binding; a consume-store entry is
        // remote-provenance, so its binding is the published instance by
        // construction.
        dependency_instances_json: "[]".to_owned(),
        env_deps: manifest.config.env_deps,
        native: manifest.config.native.map(Box::new),
        local_fingerprint: String::new(),
        rustc_vv: String::new(),
        min_glibc: None,
        diagnostics: RustcDiagnostics::default(),
        compile_millis: manifest.config.compile_millis,
        size_bytes: directory_size(entry_dir)?,
        profile: manifest.config.profile,
        emit: manifest.config.emit,
        kind: manifest.config.kind,
        crate_types: manifest.config.crate_types,
        outputs: manifest.config.outputs,
        sigstore_signatures: manifest.sigstore_signatures,
        tier: CacheTier::CratesIo,
        entry_dir: entry_dir.to_path_buf(),
        rustc_version: manifest.config.rustc_version.as_str().to_owned(),
        cache_key: cache_key.to_owned(),
        // The prefetch's signature check happens once, on the host, before
        // the entry lands in the store — there is no trust marker column to
        // reload because there is no database to carry one.
        verified_marker_version: None,
        verified_marker_policy: None,
        _lease_lock: lease_lock,
    }))
}

/// Total byte size of every file under `root` — the same quantity a stored
/// bundle's `size_bytes` column records.
fn directory_size(root: &Path) -> stow_types::error::Result<u64> {
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(root) {
        let entry = entry.wrap_err_with(|| format!("walk cache entry {}", root.display()))?;
        if entry.file_type().is_file() {
            total = total.saturating_add(
                entry
                    .metadata()
                    .wrap_err_with(|| format!("stat cache entry file {}", entry.path().display()))?
                    .len(),
            );
        }
    }
    Ok(total)
}

#[tracing::instrument(name = "stow.cache.load_semantic_cached_bundle", skip_all)]
#[cfg(test)]
pub async fn load_semantic_cached_bundle(
    config: &StowConfig,
    request: &SemanticFetchRequest,
) -> stow_types::error::Result<Option<CachedArtifactBundle>> {
    let mut tiers = Vec::with_capacity(2);
    if config.cache.remote {
        tiers.push(CacheTier::CratesIo);
    }
    if config.cache.local_crates_io {
        tiers.push(CacheTier::LocalCratesIo);
    }
    load_semantic_cached_bundle_in_tiers(config, request, &tiers, None, None).await
}

pub async fn load_semantic_cached_bundle_in_tiers(
    config: &StowConfig,
    request: &SemanticFetchRequest,
    tiers: &[CacheTier],
    invocation_env: Option<&InvocationEnv>,
    expected_local_fingerprint: Option<&str>,
) -> stow_types::error::Result<Option<CachedArtifactBundle>> {
    let profile_json = serde_json::to_string(&request.profile)?;
    let kind_json = serde_json::to_string(&request.kind)?;
    let crate_types_json = serde_json::to_string(&request.crate_types)?;
    let requested_version = Version::parse(&request.version)
        .wrap_err_with(|| format!("parse semantic cache request version {}", request.version))?;
    let requested_features = serde_json::from_str::<Vec<String>>(&request.features_json)
        .wrap_err("parse semantic cache request features_json")?;
    let mut candidates = Vec::new();
    for &tier in tiers {
        if tier != CacheTier::CratesIo && expected_local_fingerprint.is_none() {
            continue;
        }
        let Some(connection) = config.existing_tier_db_read_pool(tier).await? else {
            continue;
        };
        let rows = sqlx::query_as::<_, SemanticCacheCandidateRow>(
            "SELECT cache_key, c_metadata, crate_version, emit_json, features_json, crate_name, \
                    compile_key, dependency_c_metadata_json, env_deps_json, local_fingerprint \
             FROM artifact_cache_entries \
             WHERE rustc_version = ? AND target = ? AND crate_name = ? AND crate_version = ? \
               AND profile_json = ? AND kind_json = ? AND crate_types_json = ? \
               AND reach = ?",
        )
        .bind(&request.rustc_version)
        .bind(&request.target)
        .bind(&request.crate_name)
        .bind(&request.version)
        .bind(&profile_json)
        .bind(&kind_json)
        .bind(&crate_types_json)
        .bind(stow_types::public_cache::Reach::Public.to_int())
        .fetch_all(&connection)
        .await?;
        for row in rows {
            if row.dependency_c_metadata_json != request.dependency_c_metadata_json
                || (row.features_json != request.features_json
                    && !request.allowed_supersets.contains(&row.c_metadata))
            {
                continue;
            }
            if tier != CacheTier::CratesIo
                && expected_local_fingerprint != Some(row.local_fingerprint.as_str())
            {
                continue;
            }
            let env_deps =
                parse_env_deps_json(&row.env_deps_json, &request.rustc_version, &row.cache_key)?;
            let env_ok = invocation_env
                .as_ref()
                .map_or(env_deps.is_empty(), |env| env.matches_env_deps(&env_deps));
            if !env_ok {
                continue;
            }
            if let Some(candidate) = semantic_candidate_from_row(
                tier,
                row,
                &requested_version,
                &request.emit,
                &requested_features,
                &request.non_additive_features,
            )? {
                candidates.push(candidate);
            }
        }
    }
    candidates.sort_by(compare_semantic_candidates);
    for candidate in candidates {
        let entry_key = entry_key_from_cache_key(&request.target, &candidate.row.cache_key)?;
        let loaded = load_cached_bundle_in_tier(
            config,
            candidate.tier,
            &FetchRequest {
                target: &request.target,
                rustc_version: &request.rustc_version,
                c_metadata: entry_key,
            },
        )
        .await?;
        let Some(loaded) = loaded else {
            continue;
        };
        if semantic_candidate_honours_consumer(request, &candidate, &loaded)? {
            return Ok(Some(loaded));
        }
        tracing::debug!(
            crate_name = %request.crate_name,
            candidate_version = %candidate.row.crate_version,
            candidate_compile_key = %candidate.row.compile_key,
            "local semantic candidate was compiled with different cfgs, codegen or link options"
        );
    }
    Ok(None)
}

/// Whether `loaded`, a semantic candidate of `request`, was compiled with
/// the request's own cfgs, extra codegen and link options.
///
/// A candidate of the request's version and feature set differs in its
/// emit set alone and ran the request's own build script. Any other was
/// built with its own build script's output, which a stored entry carries
/// only in the manifest a downloaded bundle keeps beside its files; a
/// locally compiled entry has none, so it is judged as having no
/// build-script inputs.
fn semantic_candidate_honours_consumer(
    request: &SemanticFetchRequest,
    candidate: &SemanticCacheCandidate,
    loaded: &CachedArtifactBundle,
) -> stow_types::error::Result<bool> {
    let build_script = match request.semantic_script(
        &candidate.row.crate_version,
        &candidate.row.features_json,
        loaded.provenance,
        loaded.native.as_deref(),
    ) {
        Ok(inputs) => inputs,
        Err(reason) => {
            tracing::debug!(%reason, "rejecting cached semantic candidate");
            return Ok(false);
        }
    };
    request.candidate_honours_consumer(
        &crate::fetch::SemanticCandidate {
            crate_name: &candidate.row.crate_name,
            crate_version: &candidate.row.crate_version,
            features_json: &candidate.row.features_json,
            dependency_c_metadata_json: &candidate.row.dependency_c_metadata_json,
            emit: &candidate.emit,
            compile_key: &candidate.row.compile_key,
        },
        &build_script,
    )
}

/// The captured build-script output of the bundle an entry was stored
/// from; `None` for an entry with no manifest (a local build).
fn read_entry_manifest(entry_dir: &Path) -> stow_types::error::Result<Option<InstalledManifest>> {
    let manifest_path = entry_dir.join(STOW_BUNDLE_MANIFEST_PATH);
    let bytes = match std::fs::read(&manifest_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).wrap_err_with(|| {
                format!("read bundle entry manifest {}", manifest_path.display())
            });
        }
    };
    let manifest = serde_json::from_slice::<InstalledManifest>(&bytes)
        .wrap_err_with(|| format!("parse bundle entry manifest {}", manifest_path.display()))?;
    Ok(Some(manifest))
}

#[cfg(test)]
pub async fn store_downloaded_bundle(
    config: &StowConfig,
    request: &FetchRequest<'_>,
    bundle: &ArtifactBundle,
) -> stow_types::error::Result<CachedArtifactBundle> {
    store_downloaded_bundle_with_marker(config, request, bundle, None).await
}

async fn prepare_downloaded_bundle_entry_paths(
    config: &StowConfig,
    tier: CacheTier,
    request: &OwnedFetchRequest,
) -> stow_types::error::Result<(PathBuf, PathBuf, PathBuf)> {
    let version_dir = config.tier_version_dir(tier, &request.rustc_version);
    let bundles_dir = version_dir.join(BUNDLES_DIR);
    async_fs::create_dir_all(&bundles_dir)
        .await
        .wrap_err_with(|| format!("create bundle cache directory {}", bundles_dir.display()))?;

    let entry_relative_dir = entry_relative_dir_owned(request)?;
    let entry_dir = version_dir.join(&entry_relative_dir);
    let entry_parent = entry_dir.parent().ok_or_else(|| {
        stow_types::stow_error!(
            "artifact cache entry dir {} has no parent",
            entry_dir.display()
        )
    })?;
    async_fs::create_dir_all(entry_parent)
        .await
        .wrap_err_with(|| format!("create artifact cache parent {}", entry_parent.display()))?;
    Ok((version_dir, entry_relative_dir, entry_dir))
}

async fn finalize_downloaded_bundle_store(
    config: &StowConfig,
    version_dir: &Path,
    request: &OwnedFetchRequest,
    tier: CacheTier,
    cache_key: &str,
) -> stow_types::error::Result<FileLock> {
    let lease_lock = tokio::task::spawn_blocking({
        let version_dir = version_dir.to_path_buf();
        let cache_key = cache_key.to_owned();
        move || acquire_entry_shared_lock(&version_dir, &cache_key)
    })
    .await
    .wrap_err("join store_downloaded_bundle lock task")??;
    evict_entries(
        config,
        &request.rustc_version,
        &ProtectedEntry::Rustc(tier, cache_key),
    )
    .await?;
    Ok(lease_lock)
}

pub async fn store_downloaded_bundle_with_marker(
    config: &StowConfig,
    request: &FetchRequest<'_>,
    bundle: &ArtifactBundle,
    trust_marker: Option<TrustMarker<'_>>,
) -> stow_types::error::Result<CachedArtifactBundle> {
    let request = OwnedFetchRequest::from(request);
    let bundle = bundle.clone();
    let tier = CacheTier::CratesIo;
    let (version_dir, entry_relative_dir, entry_dir) =
        prepare_downloaded_bundle_entry_paths(config, tier, &request).await?;
    let cache_key = cache_key_owned(&request);
    let db = config.state_db.tier_pools(&config.cache_dir, tier).await?;

    let write_lease = acquire_entry_exclusive_lock_async(&version_dir, &cache_key).await?;
    let existing = load_artifact_cache_entry(&db.read, &request.rustc_version, &cache_key).await?;

    // A remote row whose directory exists already serves this identity: a
    // further bundle of the same compile key merges its original-named
    // files and output rows into the entry instead of replacing the row —
    // the replacement was what left the row naming files the directory
    // never held (stow#1044).
    if let Some(entry) = existing
        && same_download(&entry_dir, &bundle).await?
    {
        let merged = merge_downloaded_bundle_into_entry(
            config,
            &db,
            &request,
            &bundle,
            &entry,
            entry_dir,
            write_lease,
            trust_marker,
        )
        .await?;
        return Ok(merged);
    }

    // A leftover entry dir with no row is a crashed writer's stage output:
    // it is not an entry, and must not be silently adopted by the row the
    // insert below is about to write.
    if entry_dir.exists() {
        remove_orphaned_entry_dir(entry_dir.clone()).await?;
    }

    let staging_dir = config
        .artifact_cache_staging_dir(tier, &request.rustc_version)
        .await?;
    let size_bytes = tokio::task::spawn_blocking({
        let entry_dir = entry_dir.clone();
        let bundle = bundle.clone();
        let c_metadata = request.c_metadata.clone();
        move || write_bundle_entry_blocking(staging_dir.path(), &entry_dir, &bundle, &c_metadata)
    })
    .await
    .wrap_err("join store_downloaded_bundle file task")??;

    replace_artifact_cache_metadata_with_marker(
        &db.write,
        &request.rustc_version,
        &cache_key,
        &path_to_string(&entry_relative_dir)?,
        size_bytes,
        now_millis(),
        &CacheEntryMetadata::remote(&bundle),
        trust_marker,
    )
    .await?;
    drop(write_lease);
    let lease_lock =
        finalize_downloaded_bundle_store(config, &version_dir, &request, tier, &cache_key).await?;
    Ok(cached_bundle_for_entry(
        &bundle,
        entry_dir,
        request.rustc_version,
        cache_key,
        size_bytes,
        lease_lock,
        trust_marker,
    ))
}

/// A verified prefetched bundle whose files have already been staged onto disk
/// concurrently off the SQLite connection, awaiting batched catalog commit.
#[derive(Debug)]
pub struct StagedPrefetchBundle {
    request: OwnedFetchRequest,
    cache_key: String,
    entry_relative_dir: PathBuf,
    entry_dir: PathBuf,
    bundle: ArtifactBundle,
    /// `Some(size_bytes)` when staged fresh into a previously absent entry dir;
    /// `None` when `entry_dir` already existed and needs a merge/orphan check
    /// under SQLite.
    staged_size_bytes: Option<u64>,
    write_lease: FileLock,
    marker_version: u8,
    marker_policy: String,
}

/// Stage one verified prefetched bundle's files onto disk without acquiring the
/// SQLite connection so all concurrent prefetch workers unpack and write in
/// parallel.
pub async fn stage_prefetched_bundle_files(
    config: &StowConfig,
    request: &FetchRequest<'_>,
    bundle: ArtifactBundle,
    marker_version: u8,
    marker_policy: String,
) -> stow_types::error::Result<StagedPrefetchBundle> {
    let request = OwnedFetchRequest::from(request);
    let tier = CacheTier::CratesIo;
    let version_dir = config.tier_version_dir(tier, &request.rustc_version);
    let bundles_dir = version_dir.join(BUNDLES_DIR);
    async_fs::create_dir_all(&bundles_dir)
        .await
        .wrap_err_with(|| format!("create bundle cache directory {}", bundles_dir.display()))?;

    let entry_relative_dir = entry_relative_dir_owned(&request)?;
    let entry_dir = version_dir.join(&entry_relative_dir);
    let entry_parent = entry_dir.parent().ok_or_else(|| {
        stow_types::stow_error!(
            "artifact cache entry dir {} has no parent",
            entry_dir.display()
        )
    })?;
    async_fs::create_dir_all(entry_parent)
        .await
        .wrap_err_with(|| format!("create artifact cache parent {}", entry_parent.display()))?;
    let cache_key = cache_key_owned(&request);
    let write_lease = acquire_entry_exclusive_lock_async(&version_dir, &cache_key).await?;

    let staged_size_bytes = if entry_dir.exists() {
        None
    } else {
        let staging_dir = config
            .artifact_cache_staging_dir(tier, &request.rustc_version)
            .await?;
        let size = tokio::task::spawn_blocking({
            let entry_dir = entry_dir.clone();
            let bundle = bundle.clone();
            let c_metadata = request.c_metadata.clone();
            move || {
                write_bundle_entry_blocking(staging_dir.path(), &entry_dir, &bundle, &c_metadata)
            }
        })
        .await
        .wrap_err("join stage_prefetched_bundle_files task")??;
        Some(size)
    };

    Ok(StagedPrefetchBundle {
        request,
        cache_key,
        entry_relative_dir,
        entry_dir,
        bundle,
        staged_size_bytes,
        write_lease,
        marker_version,
        marker_policy,
    })
}

/// Commit a micro-batch of concurrently staged prefetched bundles into the
/// `crates-io` catalog in a single SQLite transaction (including their verified
/// trust markers), skipping per-entry shared lease locks and per-entry
/// eviction.
pub async fn commit_staged_prefetched_bundles(
    config: &StowConfig,
    staged_batch: Vec<StagedPrefetchBundle>,
) -> Vec<(String, stow_types::error::Result<()>)> {
    if staged_batch.is_empty() {
        return Vec::new();
    }
    let db = match config
        .state_db
        .tier_pools(&config.cache_dir, CacheTier::CratesIo)
        .await
    {
        Ok(pool) => pool,
        Err(error) => {
            let message = error.to_string();
            return staged_batch
                .into_iter()
                .map(|item| {
                    (
                        item.cache_key,
                        Err(stow_types::stow_error!("open crates-io catalog: {message}")),
                    )
                })
                .collect();
        }
    };

    let mut fresh = Vec::new();
    let mut merge_or_orphan = Vec::new();
    for item in staged_batch {
        if item.staged_size_bytes.is_some() {
            fresh.push(item);
        } else {
            merge_or_orphan.push(item);
        }
    }

    let mut outcomes = Vec::with_capacity(fresh.len() + merge_or_orphan.len());

    if !fresh.is_empty() {
        let now = now_millis();
        match commit_fresh_prefetch_transaction(&db.write, &fresh, now).await {
            Ok(()) => {
                for item in fresh {
                    drop(item.write_lease);
                    outcomes.push((item.cache_key, Ok(())));
                }
            }
            Err(batch_error) => {
                // Fall back to per-entry commits if one item in the batch failed
                // so healthy siblings still commit cleanly.
                tracing::debug!(
                    error = %batch_error,
                    count = fresh.len(),
                    "batched prefetch commit failed; retrying entries individually"
                );
                for item in fresh {
                    let key = item.cache_key.clone();
                    let result = commit_single_fresh_prefetch(&db.write, &item, now).await;
                    drop(item.write_lease);
                    outcomes.push((key, result));
                }
            }
        }
    }

    for item in merge_or_orphan {
        let key = item.cache_key.clone();
        let result = commit_existing_prefetch_entry(config, &db, item).await;
        outcomes.push((key, result));
    }

    outcomes
}

async fn commit_fresh_prefetch_transaction(
    connection: &sqlx::SqlitePool,
    items: &[StagedPrefetchBundle],
    now: u64,
) -> stow_types::error::Result<()> {
    let mut transaction = connection.begin().await?;
    for item in items {
        let size_bytes = item.staged_size_bytes.unwrap_or(0);
        let relative_dir = path_to_string(&item.entry_relative_dir)?;
        let metadata = CacheEntryMetadata::remote(&item.bundle);
        let marker = TrustMarker {
            version: item.marker_version,
            policy: &item.marker_policy,
        };
        insert_artifact_cache_entry(
            &mut transaction,
            &item.request.rustc_version,
            &item.cache_key,
            &relative_dir,
            size_bytes,
            now,
            &metadata,
            Some(marker),
        )
        .await?;
        insert_artifact_cache_outputs(
            &mut transaction,
            &item.request.rustc_version,
            &item.cache_key,
            metadata.outputs,
        )
        .await?;
        insert_artifact_cache_sigstore_signatures(
            &mut transaction,
            &item.request.rustc_version,
            &item.cache_key,
            metadata.sigstore_signatures,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

async fn commit_single_fresh_prefetch(
    connection: &sqlx::SqlitePool,
    item: &StagedPrefetchBundle,
    now: u64,
) -> stow_types::error::Result<()> {
    let size_bytes = item.staged_size_bytes.unwrap_or(0);
    let relative_dir = path_to_string(&item.entry_relative_dir)?;
    let metadata = CacheEntryMetadata::remote(&item.bundle);
    let marker = TrustMarker {
        version: item.marker_version,
        policy: &item.marker_policy,
    };
    replace_artifact_cache_metadata_with_marker(
        connection,
        &item.request.rustc_version,
        &item.cache_key,
        &relative_dir,
        size_bytes,
        now,
        &metadata,
        Some(marker),
    )
    .await
}

// The caller holds the entry write lease. A reissued key must never
// inherit the former bundle's outputs or trust marker.
async fn same_download(dir: &Path, bundle: &ArtifactBundle) -> stow_types::error::Result<bool> {
    Ok(load_entry_manifest(CacheTier::CratesIo, dir)
        .await?
        .and_then(|m| m.bundle_digest)
        .as_deref()
        == Some(&bundle.bundle_digest))
}

async fn commit_existing_prefetch_entry(
    config: &StowConfig,
    db: &DbPools,
    item: StagedPrefetchBundle,
) -> stow_types::error::Result<()> {
    let existing =
        load_artifact_cache_entry(&db.read, &item.request.rustc_version, &item.cache_key).await?;
    let marker = TrustMarker {
        version: item.marker_version,
        policy: &item.marker_policy,
    };
    if let Some(entry) = existing
        && same_download(&item.entry_dir, &item.bundle).await?
    {
        let recorded =
            load_artifact_outputs(&db.read, &item.request.rustc_version, &item.cache_key).await?;
        let merge = tokio::task::spawn_blocking({
            let entry_dir = item.entry_dir.clone();
            let bundle = item.bundle.clone();
            let entry_bundle = format!("{}@{}", entry.oci_reference, entry.oci_digest);
            move || merge_bundle_entry_files_blocking(&entry_dir, &bundle, &recorded, &entry_bundle)
        })
        .await
        .wrap_err("join prefetch merge task")??;
        merge_artifact_cache_outputs(
            &db.write,
            &item.request.rustc_version,
            &item.cache_key,
            &merge.added_outputs,
            merge.size_bytes,
            now_millis(),
        )
        .await?;
        update_trust_marker_columns(
            &db.write,
            &item.request.rustc_version,
            &item.cache_key,
            marker,
        )
        .await?;
        drop(item.write_lease);
        return Ok(());
    }
    if item.entry_dir.exists() {
        remove_orphaned_entry_dir(item.entry_dir.clone()).await?;
    }
    let staging_dir = config
        .artifact_cache_staging_dir(CacheTier::CratesIo, &item.request.rustc_version)
        .await?;
    let size_bytes = tokio::task::spawn_blocking({
        let entry_dir = item.entry_dir.clone();
        let bundle = item.bundle.clone();
        let c_metadata = item.request.c_metadata.clone();
        move || write_bundle_entry_blocking(staging_dir.path(), &entry_dir, &bundle, &c_metadata)
    })
    .await
    .wrap_err("join prefetch orphan rewrite task")??;
    let relative_dir = path_to_string(&item.entry_relative_dir)?;
    replace_artifact_cache_metadata_with_marker(
        &db.write,
        &item.request.rustc_version,
        &item.cache_key,
        &relative_dir,
        size_bytes,
        now_millis(),
        &CacheEntryMetadata::remote(&item.bundle),
        Some(marker),
    )
    .await?;
    drop(item.write_lease);
    Ok(())
}

/// Run a single eviction pass after a prefetch batch completes instead of
/// scanning all three tier catalogs after every individual prefetched bundle.
pub async fn evict_entries_after_prefetch(
    config: &StowConfig,
    rustc_version: &str,
) -> stow_types::error::Result<()> {
    evict_entries(config, rustc_version, &ProtectedEntry::None).await
}

/// Retire transitional `local-crates-io/` entries once a published `crates-io/`
/// bundle has passed all eligibility checks and actually been served.
///
/// Only entries matching the served bundle's `(rustc_version, target,
/// c_metadata, profile, emit, artifact_kind, crate_types, env_deps)` are
/// retired so distinct local variants (for example different `debuginfo`
/// profiles or env-scoped builds when the public bundle was refused) are never
/// deleted. Best-effort when another process currently holds a lease on a
/// transitional entry.
pub async fn retire_superseded_local_crates_io_entry(
    config: &StowConfig,
    served: &CachedArtifactBundle,
    target: &str,
) {
    if served.tier != CacheTier::CratesIo {
        return;
    }
    let Ok(Some(db)) = config
        .state_db
        .existing_tier_pools(&config.cache_dir, CacheTier::LocalCratesIo)
        .await
    else {
        return;
    };
    let Ok(profile_json) = serde_json::to_string(&served.profile) else {
        return;
    };
    let Ok(kind_json) = serde_json::to_string(&served.kind) else {
        return;
    };
    let Ok(crate_types_json) = serde_json::to_string(&served.crate_types) else {
        return;
    };
    let Ok(env_deps_json) = serde_json::to_string(&served.env_deps) else {
        return;
    };
    let rustc_version = served.rustc_version.as_str();
    let c_metadata = served.c_metadata.as_str();
    let rows = match sqlx::query_as::<_, (String, String)>(
        "SELECT cache_key, emit_json FROM artifact_cache_entries \
         WHERE rustc_version = ? AND target = ? AND c_metadata = ? \
           AND profile_json = ? AND kind_json = ? \
           AND crate_types_json = ? AND env_deps_json = ?",
    )
    .bind(rustc_version)
    .bind(target)
    .bind(c_metadata)
    .bind(&profile_json)
    .bind(&kind_json)
    .bind(&crate_types_json)
    .bind(&env_deps_json)
    .fetch_all(&db.read)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::debug!(
                %error,
                rustc_version,
                target,
                c_metadata,
                "deferred querying superseded local-crates-io entries"
            );
            return;
        }
    };
    let served_emit: std::collections::BTreeSet<&str> =
        served.emit.iter().map(String::as_str).collect();
    let covered = |emit_json: &str| {
        serde_json::from_str::<Vec<String>>(emit_json)
            .is_ok_and(|local| local.iter().all(|emit| served_emit.contains(emit.as_str())))
    };
    let version_dir = config.tier_version_dir(CacheTier::LocalCratesIo, rustc_version);
    for (cache_key, emit) in rows {
        if !covered(&emit) {
            continue;
        }
        // A local writer may have replaced the selected variant since the query.
        if let Err(error) =
            remove_cached_bundle_locked(&db, &version_dir, rustc_version, &cache_key, None, |row| {
                row.target == target
                    && row.c_metadata == c_metadata
                    && row.profile_json == profile_json
                    && row.kind_json == kind_json
                    && row.crate_types_json == crate_types_json
                    && row.env_deps_json == env_deps_json
                    && covered(&row.emit_json)
            })
            .await
        {
            tracing::debug!(
                %error,
                rustc_version,
                cache_key,
                "deferred retiring superseded local-crates-io entry"
            );
        }
    }
}

/// The `CachedArtifactBundle` a just-stored remote bundle serves from —
/// every field lifted from the verified manifest the store just wrote.
fn cached_bundle_for_entry(
    bundle: &ArtifactBundle,
    entry_dir: PathBuf,
    rustc_version: String,
    cache_key: String,
    size_bytes: u64,
    lease_lock: FileLock,
    trust_marker: Option<TrustMarker<'_>>,
) -> CachedArtifactBundle {
    CachedArtifactBundle {
        bundle_digest: Some(bundle.bundle_digest.clone()),
        target: bundle.manifest.config.target.as_str().to_owned(),
        provenance: ArtifactProvenance::Remote,
        reach: stow_types::public_cache::Reach::Public,
        oci_reference: bundle.manifest.oci_reference.clone(),
        oci_digest: bundle.manifest.oci_digest.clone(),
        compile_key: bundle.manifest.config.compile_key.clone(),
        crate_name: bundle.manifest.config.crate_name.as_str().to_owned(),
        crate_version: bundle.manifest.config.crate_version.to_string(),
        c_metadata: bundle.manifest.config.c_metadata.as_str().to_owned(),
        features_json: bundle.manifest.config.features_json.raw(),
        dependency_c_metadata_json: bundle.manifest.config.dependency_c_metadata_json.raw(),
        dependency_compile_keys_json: bundle.manifest.config.dependency_compile_keys_json.clone(),
        // A remote entry's binding is the published instance by
        // construction; the column records '[]'.
        dependency_instances_json: "[]".to_owned(),
        env_deps: bundle.manifest.config.env_deps.clone(),
        native: bundle.manifest.config.native.clone().map(Box::new),
        local_fingerprint: String::new(),
        rustc_vv: String::new(),
        min_glibc: None,
        diagnostics: RustcDiagnostics::default(),
        compile_millis: bundle.manifest.config.compile_millis,
        size_bytes,
        profile: bundle.manifest.config.profile.clone(),
        emit: bundle.manifest.config.emit.clone(),
        kind: bundle.manifest.config.kind.clone(),
        crate_types: bundle.manifest.config.crate_types.clone(),
        outputs: bundle.manifest.config.outputs.clone(),
        sigstore_signatures: bundle.manifest.sigstore_signatures.clone(),
        tier: CacheTier::CratesIo,
        entry_dir,
        rustc_version,
        cache_key,
        verified_marker_version: trust_marker.map(|marker| marker.version),
        verified_marker_policy: trust_marker.map(|marker| marker.policy.to_owned()),
        _lease_lock: lease_lock,
    }
}

/// Merge a further remote bundle of an already-cached compile key into the
/// existing entry — the two index rows name the same bytes under different
/// original file names (the builder's cargo hash), so the entry keeps its
/// row and gains the incoming bundle's names instead of replacing them.
/// The merge runs entirely under the caller's exclusive entry lock, so no
/// state ever names a file the directory does not hold (stow#1044).
#[allow(clippy::too_many_arguments)]
async fn merge_downloaded_bundle_into_entry(
    config: &StowConfig,
    db: &DbPools,
    request: &OwnedFetchRequest,
    bundle: &ArtifactBundle,
    entry: &ArtifactCacheEntryRow,
    entry_dir: PathBuf,
    write_lease: FileLock,
    trust_marker: Option<TrustMarker<'_>>,
) -> stow_types::error::Result<CachedArtifactBundle> {
    let tier = CacheTier::CratesIo;
    let version_dir = config.tier_version_dir(tier, &request.rustc_version);
    let cache_key = cache_key_owned(request);
    let recorded = load_artifact_outputs(&db.read, &request.rustc_version, &cache_key).await?;
    let merge = tokio::task::spawn_blocking({
        let entry_dir = entry_dir.clone();
        let bundle = bundle.clone();
        let entry_bundle = format!("{}@{}", entry.oci_reference, entry.oci_digest);
        move || merge_bundle_entry_files_blocking(&entry_dir, &bundle, &recorded, &entry_bundle)
    })
    .await
    .wrap_err("join store_downloaded_bundle merge task")??;
    merge_artifact_cache_outputs(
        &db.write,
        &request.rustc_version,
        &cache_key,
        &merge.added_outputs,
        merge.size_bytes,
        now_millis(),
    )
    .await?;
    if let Some(marker) = trust_marker {
        update_trust_marker_columns(&db.write, &request.rustc_version, &cache_key, marker).await?;
    }
    drop(write_lease);
    let lease_lock = tokio::task::spawn_blocking({
        let version_dir = version_dir.clone();
        let cache_key = cache_key.clone();
        move || acquire_entry_shared_lock(&version_dir, &cache_key)
    })
    .await
    .wrap_err("join store_downloaded_bundle lock task")??;
    evict_entries(
        config,
        &request.rustc_version,
        &ProtectedEntry::Rustc(tier, &cache_key),
    )
    .await?;
    Ok(cached_bundle_for_entry(
        bundle,
        entry_dir,
        request.rustc_version.clone(),
        cache_key,
        merge.size_bytes,
        lease_lock,
        trust_marker,
    ))
}

/// What the blocking merge pass over an entry's `files/` produced: the
/// incoming bundle's newly-recorded output names and the entry's size now
/// on disk.
struct BundleEntryMerge {
    added_outputs: Vec<ArtifactBundleFile>,
    size_bytes: u64,
}

/// Fail a merge whose bundle disagrees with the entry under one compile
/// key — the error names both published bundles so the defect is traceable
/// to the pair of OCI objects, never resolved by a silent pick (stow#1044).
fn bundle_identity_conflict(
    entry_bundle: &str,
    bundle: &ArtifactBundle,
    detail: &str,
) -> stow_types::error::Error {
    stow_types::stow_error!(
        "bundle {}@{} conflicts with cache entry {entry_bundle} under one compile key: {detail}",
        bundle.manifest.oci_reference,
        bundle.manifest.oci_digest,
    )
}

/// A downloaded entry can hold the same compiler file under several Cargo
/// names. Keep every name for dependency staging, but count the file once
/// when checking an invocation's required outputs.
pub fn distinct_outputs(files: &[ArtifactBundleFile]) -> impl Iterator<Item = &ArtifactBundleFile> {
    files.iter().enumerate().filter_map(move |(i, file)| {
        let alias = files[..i]
            .iter()
            .any(|prior| prior.media_type == file.media_type && prior.sha256 == file.sha256);
        (!alias).then_some(file)
    })
}

/// Check every incoming output against the entry's recorded ones — a
/// different digest under one compile key is an identity defect. Returns
/// the recorded outputs by name.
fn validate_incoming_outputs<'a>(
    bundle: &ArtifactBundle,
    recorded: &'a [ArtifactBundleFile],
    entry_bundle: &str,
) -> stow_types::error::Result<BTreeMap<&'a str, &'a ArtifactBundleFile>> {
    let recorded_by_name: BTreeMap<&str, &ArtifactBundleFile> = recorded
        .iter()
        .map(|file| (file.file_name.as_str(), file))
        .collect();
    let recorded_outputs: BTreeSet<_> = recorded
        .iter()
        .map(|file| (&file.media_type, &file.sha256))
        .collect();
    let incoming = &bundle.manifest.config.outputs;
    for output in incoming {
        match recorded_by_name.get(output.file_name.as_str()) {
            Some(existing)
                if existing.sha256 == output.sha256 && existing.media_type == output.media_type => {
            }
            Some(existing) => {
                return Err(bundle_identity_conflict(
                    entry_bundle,
                    bundle,
                    &format!(
                        "output {} carries {} sha256 {}, the entry records {} sha256 {}",
                        output.file_name,
                        output.media_type,
                        output.sha256,
                        existing.media_type,
                        existing.sha256
                    ),
                ));
            }
            None if !recorded_outputs.contains(&(&output.media_type, &output.sha256)) => {
                return Err(bundle_identity_conflict(
                    entry_bundle,
                    bundle,
                    &format!(
                        "output {} carries {} sha256 {} the entry does not record",
                        output.file_name, output.media_type, output.sha256
                    ),
                ));
            }
            None => {}
        }
    }
    Ok(recorded_by_name)
}

/// The sha256 of every file an entry's `files/` holds, by name. A crashed
/// merge's temp files are swept in the same pass.
fn scan_entry_files(files_dir: &Path) -> stow_types::error::Result<BTreeMap<String, String>> {
    let mut on_disk: BTreeMap<String, String> = BTreeMap::new();
    if files_dir.exists() {
        for dir_entry in std::fs::read_dir(files_dir)
            .wrap_err_with(|| format!("read cache entry files dir {}", files_dir.display()))?
        {
            let dir_entry = dir_entry?;
            if !dir_entry.file_type()?.is_file() {
                continue;
            }
            let name = dir_entry.file_name().to_string_lossy().to_string();
            if name.starts_with(".merge-") {
                std::fs::remove_file(dir_entry.path()).wrap_err_with(|| {
                    format!(
                        "remove stale merge temp file {}",
                        dir_entry.path().display()
                    )
                })?;
                continue;
            }
            let (sha256, _) = sha256_file_bytes(&dir_entry.path())?;
            on_disk.insert(name, sha256);
        }
    }
    Ok(on_disk)
}

/// The file half of a merge: validate the incoming bundle's digests against
/// the entry's recorded outputs — a different digest under one compile key
/// is an identity defect and fails with both bundles named — then write
/// every recorded- or incoming-named file the directory lacks from an
/// equal-digest source: another file the entry already holds, or this
/// bundle's own verified bytes. Each write lands through a temp file and
/// rename inside `files/`, so a reader never sees a partial file.
fn merge_bundle_entry_files_blocking(
    entry_dir: &Path,
    bundle: &ArtifactBundle,
    recorded: &[ArtifactBundleFile],
    entry_bundle: &str,
) -> stow_types::error::Result<BundleEntryMerge> {
    let recorded_by_name = validate_incoming_outputs(bundle, recorded, entry_bundle)?;
    let incoming = &bundle.manifest.config.outputs;

    // Hash every file the entry holds once: the merge's copy sources and
    // the proof a needed file is already there. A crashed merge's temp
    // files are swept in the same pass.
    let files_dir = entry_dir.join("files");
    let on_disk = scan_entry_files(&files_dir)?;
    let mut by_digest: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (name, sha256) in &on_disk {
        by_digest
            .entry(sha256.clone())
            .or_insert_with(|| files_dir.join(name));
    }

    // Everything the row and the incoming bundle name must exist on disk —
    // recorded names missing or holding different bytes are repaired here
    // the same way new incoming names are written (stow#1044).
    let mut needed: BTreeMap<&str, &str> = BTreeMap::new();
    for file in recorded {
        needed.insert(file.file_name.as_str(), file.sha256.as_str());
    }
    for file in incoming {
        needed.insert(file.file_name.as_str(), file.sha256.as_str());
    }
    let incoming_by_digest: BTreeMap<&str, &ArtifactBundleFile> = incoming
        .iter()
        .map(|file| (file.sha256.as_str(), file))
        .collect();
    // A damaged name may still hold the only good copy of another
    // output. Keep every source intact until all repairs are staged.
    let mut repairs = Vec::new();
    let mut staging = tempfile::Builder::new();
    staging.prefix(".merge-");
    for (name, sha256) in &needed {
        if on_disk.get(*name).map(String::as_str) == Some(*sha256) {
            continue;
        }
        let temp = if let Some(source) = by_digest.get(*sha256) {
            staging
                .make_in(&files_dir, |path| {
                    crate::inject::clone_or_copy_new(source, path).map(|_| ())
                })
                .wrap_err_with(|| {
                    format!(
                        "clone equal-digest cache file {} into {}",
                        source.display(),
                        files_dir.display()
                    )
                })?
                .into_temp_path()
        } else if let Some(output) = incoming_by_digest.get(sha256) {
            let contents = bundle
                .files
                .get(&bundle_file_path(&output.file_name))
                .ok_or_else(|| {
                    stow_types::stow_error!(
                        "bundle {}@{} is missing its output file {}",
                        bundle.manifest.oci_reference,
                        bundle.manifest.oci_digest,
                        output.file_name
                    )
                })?;
            let mut file = staging
                .tempfile_in(&files_dir)
                .wrap_err_with(|| format!("stage merged cache file {name}"))?;
            std::io::Write::write_all(&mut file, contents)
                .wrap_err_with(|| format!("write merged cache file {name}"))?;
            file.into_temp_path()
        } else {
            return Err(bundle_identity_conflict(
                entry_bundle,
                bundle,
                &format!(
                    "file {name} with sha256 {sha256} has no equal-digest source in the entry or the bundle"
                ),
            ));
        };
        verify_staged_output(&temp, sha256)?;
        repairs.push((temp, files_dir.join(name)));
    }
    for (temp, destination) in repairs {
        temp.persist(&destination)
            .map_err(|error| error.error)
            .wrap_err_with(|| format!("install merged cache file {}", destination.display()))?;
    }

    let added_outputs = incoming
        .iter()
        .filter(|output| !recorded_by_name.contains_key(output.file_name.as_str()))
        .cloned()
        .collect();
    Ok(BundleEntryMerge {
        added_outputs,
        size_bytes: directory_size(entry_dir)?,
    })
}

/// Append a merge's newly-named outputs to an existing entry and refresh
/// its size and LRU stamp — an update of the same row, never the
/// INSERT OR REPLACE that cascaded the recorded output names away
/// (stow#1044). The whole append commits atomically, so the database never
/// names a file the merge did not already write.
async fn merge_artifact_cache_outputs(
    connection: &sqlx::SqlitePool,
    rustc_version: &str,
    cache_key: &str,
    added_outputs: &[ArtifactBundleFile],
    size_bytes: u64,
    last_accessed_ms: u64,
) -> stow_types::error::Result<()> {
    let mut transaction = connection.begin().await?;
    let mut ordinal = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT MAX(ordinal) + 1 \
         FROM artifact_cache_outputs \
         WHERE rustc_version = ? AND cache_key = ?",
    )
    .bind(rustc_version)
    .bind(cache_key)
    .fetch_one(&mut *transaction)
    .await?
    .unwrap_or(0);
    for file in added_outputs {
        sqlx::query(
            "INSERT INTO artifact_cache_outputs \
             (rustc_version, cache_key, ordinal, file_name, media_type, sha256) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(rustc_version)
        .bind(cache_key)
        .bind(ordinal)
        .bind(&file.file_name)
        .bind(&file.media_type)
        .bind(&file.sha256)
        .execute(&mut *transaction)
        .await?;
        ordinal += 1;
    }
    let updated = sqlx::query(
        "UPDATE artifact_cache_entries \
         SET size_bytes = ?, last_accessed_ms = ? \
         WHERE rustc_version = ? AND cache_key = ?",
    )
    .bind(db_int::<_, i64>(
        size_bytes,
        "artifact cache entry size_bytes",
    )?)
    .bind(db_int::<_, i64>(
        last_accessed_ms,
        "artifact cache entry last_accessed_ms",
    )?)
    .bind(rustc_version)
    .bind(cache_key)
    .execute(&mut *transaction)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(stow_types::stow_error!(
            "artifact cache entry {cache_key} for rustc {rustc_version} is missing from the state database"
        ));
    }
    transaction.commit().await?;
    Ok(())
}

/// The `c_metadata` slot a locally built unit's entry lives under.
///
/// Format the 16-hex local fingerprint tag for local cache entry keys.
fn local_fingerprint_tag(local_fingerprint: &str) -> String {
    if local_fingerprint.len() >= 16
        && local_fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        local_fingerprint[..16].to_ascii_lowercase()
    } else {
        let digest = blake3::hash(local_fingerprint.as_bytes()).to_hex();
        digest[..16].to_owned()
    }
}

/// A local tier (`local-crates-io/` or `local/`) entry key decoupled from the
/// public GHCR `crates-io/` key space (`stow#1857`, `stow#1879`).
///
/// Every local entry carries `{c_metadata}-f<16-hex>` (derived from the full
/// `local_fingerprint` digest covering `rustc -vV`, sysroot shared libraries,
/// full normalized non-path argv, platform env vars, and `clippy-driver`
/// inputs). When a compile also reads any tracked `# env-dep:` variable or
/// compiles against an env-scoped dependency instance, its entry is further
/// partitioned under `{c_metadata}-f<16-hex>-e<16-hex>`. The entry's recorded
/// `c_metadata` column stays the base stable one so dependency resolution and
/// closure eviction keep working seamlessly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEntryKey {
    key: String,
    scoped: bool,
}

impl LocalEntryKey {
    /// The base key of a local entry with no environment-variable or
    /// env-scoped-dependency partitioning (`{c_metadata}-f<16-hex>`).
    #[must_use]
    pub fn fingerprinted(c_metadata: &str, local_fingerprint: &str) -> Self {
        let fp16 = local_fingerprint_tag(local_fingerprint);
        Self {
            key: format!("{c_metadata}-f{fp16}"),
            scoped: false,
        }
    }

    /// The key of a local entry partitioned by its `local_fingerprint`, its
    /// recorded `# env-dep:` list, and (when any direct dependency itself
    /// lived under an env-scoped entry) its canonical
    /// `dependency_instances_json` binding (`{c_metadata}-f<16-hex>-e<16-hex>`).
    #[must_use]
    pub fn env_scoped(
        c_metadata: &str,
        local_fingerprint: &str,
        env_deps: &[EnvDep],
        dep_instances_salt: Option<&str>,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"stow-local-entry-env-v1\0");
        for dep in env_deps {
            hasher.update(&(dep.name.len() as u64).to_le_bytes());
            hasher.update(dep.name.as_bytes());
            match &dep.value {
                None => {
                    hasher.update(&[0u8]);
                }
                Some(value) => {
                    hasher.update(&[1u8]);
                    hasher.update(&(value.len() as u64).to_le_bytes());
                    hasher.update(value.as_bytes());
                }
            }
        }
        if let Some(salt) = dep_instances_salt {
            hasher.update(b"\x02deps\0");
            hasher.update(&(salt.len() as u64).to_le_bytes());
            hasher.update(salt.as_bytes());
        }
        let fp16 = local_fingerprint_tag(local_fingerprint);
        let digest = hasher.finalize().to_hex();
        Self {
            key: format!("{c_metadata}-f{fp16}-e{}", &digest[..16]),
            scoped: true,
        }
    }

    /// Fingerprinted base key when `env_deps` contains only portable
    /// package-metadata vars already folded into `local_fingerprint` (including
    /// empty `env_deps`), otherwise [`Self::env_scoped`] without a
    /// dependency-instance salt (`stow#1881`).
    #[must_use]
    pub fn for_env_deps(c_metadata: &str, local_fingerprint: &str, env_deps: &[EnvDep]) -> Self {
        if env_deps_are_bucket_portable(env_deps) {
            Self::fingerprinted(c_metadata, local_fingerprint)
        } else {
            Self::env_scoped(c_metadata, local_fingerprint, env_deps, None)
        }
    }

    /// Whether `entry_key` carries an `-e<16-hex>` env-scoped suffix.
    #[must_use]
    pub fn is_env_scoped_entry_key(entry_key: &str) -> bool {
        entry_key.rsplit_once("-e").is_some_and(|(_, suffix)| {
            suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    }

    /// The path segment and cache-key component.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.key
    }

    /// Whether this entry is partitioned beyond `{c_metadata}-f<16-hex>` by
    /// tracked `# env-dep:` values or an env-scoped dependency.
    #[must_use]
    pub const fn is_scoped(&self) -> bool {
        self.scoped
    }
}

/// Outcome of storing a freshly compiled local build in the tier catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLocalEntry {
    /// The L1 entry key under which the entry was stored.
    pub entry_key: LocalEntryKey,
    /// Whether this entry carries no machine paths, caller secrets, or
    /// env-scoped dependencies and may be uploaded to a shared remote bucket
    /// (with its `env_deps` validated on pull).
    pub bucket_portable: bool,
}

/// Resolve the exact [`LocalEntryKey`] that `build` binds to (including any
/// env-scoped dependency salt) without writing to the tier cache, so local
/// alias isolation uses the exact key even when an entry already exists or
/// storage is skipped (`stow#1880`).
pub async fn resolve_local_entry_key(
    config: &StowConfig,
    parsed: &ParsedRustcArgs,
    build: &LocalBuildArtifact,
    host: &str,
) -> stow_types::error::Result<Option<LocalEntryKey>> {
    let Some(binding) = bind_dependency_instances(config, parsed, build, host).await? else {
        return Ok(None);
    };
    let (entry_key, _) = compute_local_entry_key(parsed, build, &binding);
    Ok(Some(entry_key))
}

/// Cache the outputs of a successful rustc passthrough build under the same
/// identity a remote bundle would carry, so the next worktree / `cargo
/// clean` / branch switch hits the local entry instead of recompiling.
///
/// Returns `Some(StoredLocalEntry)` when an entry was written and `None` when
/// there was nothing worth storing — no restorable outputs, an unbindable
/// dependency instance, or an entry of either provenance already covers the
/// key.
///
/// Only clean builds are stored: the caller gates on rustc exit 0 and every
/// expected output must be present on disk. The entry is staged under a temp
/// name inside the process's staging directory and renamed into place, so
/// readers never see a half-written entry; concurrent writers serialize on
/// the entry lock rather than double-storing.
#[tracing::instrument(name = "stow.cache.store_local_build", skip_all, fields(crate_name = %parsed.crate_name))]
pub async fn store_local_build_outputs(
    config: &StowConfig,
    parsed: &ParsedRustcArgs,
    build: &LocalBuildArtifact,
    host: &str,
) -> stow_types::error::Result<Option<StoredLocalEntry>> {
    if !all_build_outputs_present(parsed, build) {
        return Ok(None);
    }

    let Some(binding) = bind_dependency_instances(config, parsed, build, host).await? else {
        return Ok(None);
    };

    let (entry_key, bucket_portable) = compute_local_entry_key(parsed, build, &binding);

    let tier = CacheTier::for_local_reach(build.reach);
    let version_dir = config.tier_version_dir(tier, &build.rustc_version);
    let entry_relative_dir = validated_entry_relative_dir(&build.target, entry_key.as_str())?;
    let cache_key = artifact_cache_key(&build.target, entry_key.as_str());
    // When the remote tier already holds a published entry for this
    // canonical public unit, `local-crates-io/` is already superseded.
    if is_superseded_by_remote_entry(tier, &entry_key, parsed, build, config).await? {
        return Ok(None);
    }

    let entry_dir = version_dir.join(&entry_relative_dir);
    ensure_entry_parent_dir(&entry_dir).await?;
    let db = config.state_db.tier_pools(&config.cache_dir, tier).await?;

    let write_lease = acquire_entry_exclusive_lock_async(&version_dir, &cache_key).await?;
    let existing = load_artifact_cache_entry(&db.read, &build.rustc_version, &cache_key).await?;
    if let Some(entry) = existing.as_ref() {
        let _ = ArtifactProvenance::from_column(&entry.provenance)?;
        if !build.replace_existing && entry_dir.exists() {
            return Ok(None);
        }
    }
    if existing.is_none() && entry_dir.exists() {
        remove_orphaned_entry_dir(entry_dir.clone()).await?;
    }

    let staging_dir = config
        .artifact_cache_staging_dir(tier, &build.rustc_version)
        .await?;
    let replace_existing = build.replace_existing;
    let written = tokio::task::spawn_blocking({
        let staging_dir = staging_dir.clone();
        let entry_dir = entry_dir.clone();
        let outputs = build.outputs.clone();
        let diagnostics = build.diagnostics.clone();
        let dep_info_snapshot = build.dep_info_snapshot.clone();
        move || {
            write_local_build_entry_blocking(
                staging_dir.path(),
                &entry_dir,
                &outputs,
                &diagnostics,
                dep_info_snapshot.as_ref(),
                replace_existing,
            )
        }
    })
    .await
    .wrap_err("join store_local_build_outputs file task")??;

    record_local_entry_metadata(
        &db.write,
        parsed,
        build,
        &cache_key,
        &entry_relative_dir,
        &written,
        &binding,
    )
    .await?;
    drop(write_lease);

    evict_entries(
        config,
        &build.rustc_version,
        &ProtectedEntry::Rustc(tier, &cache_key),
    )
    .await?;
    Ok(Some(StoredLocalEntry {
        entry_key,
        bucket_portable,
    }))
}

fn all_build_outputs_present(parsed: &ParsedRustcArgs, build: &LocalBuildArtifact) -> bool {
    if build.outputs.is_empty() {
        return false;
    }
    for output in &build.outputs {
        if !output.source.exists() {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                output = %output.source.display(),
                "skipping local artifact cache store: expected rustc output is missing"
            );
            return false;
        }
    }
    true
}

fn compute_local_entry_key(
    parsed: &ParsedRustcArgs,
    build: &LocalBuildArtifact,
    binding: &DependencyBinding,
) -> (LocalEntryKey, bool) {
    let c_metadata = build.identity.c_metadata.as_str();
    let local_fingerprint = build.local_fingerprint.as_str();
    let env_deps_portable = env_deps_are_bucket_portable(&build.env_deps);
    let entry_key = if env_deps_portable && !binding.has_scoped_dependency {
        LocalEntryKey::fingerprinted(c_metadata, local_fingerprint)
    } else {
        LocalEntryKey::env_scoped(
            c_metadata,
            local_fingerprint,
            &build.env_deps,
            binding
                .has_scoped_dependency
                .then_some(binding.instances_json.as_str()),
        )
    };
    let bucket_portable = build.bucket_eligible
        && !entry_key.is_scoped()
        && !binding.has_scoped_dependency
        && env_deps_portable
        && parsed.has_complete_bucket_remaps(false)
        && !parsed.has_unresolved_native_target_cpu();
    (entry_key, bucket_portable)
}

async fn ensure_entry_parent_dir(entry_dir: &std::path::Path) -> stow_types::error::Result<()> {
    let entry_parent = entry_dir.parent().ok_or_else(|| {
        stow_types::stow_error!(
            "local artifact cache entry dir {} has no parent",
            entry_dir.display()
        )
    })?;
    async_fs::create_dir_all(entry_parent)
        .await
        .wrap_err_with(|| {
            format!(
                "create local artifact cache parent {}",
                entry_parent.display()
            )
        })
}

async fn is_superseded_by_remote_entry(
    tier: CacheTier,
    entry_key: &LocalEntryKey,
    parsed: &ParsedRustcArgs,
    build: &LocalBuildArtifact,
    config: &StowConfig,
) -> stow_types::error::Result<bool> {
    if tier != CacheTier::LocalCratesIo
        || entry_key.is_scoped()
        || !config.cache.remote
        || parsed.json.contains("timings")
        || parsed
            .unused_externs_request()
            .is_some_and(|request| !request.silent)
    {
        return Ok(false);
    }
    let c_metadata = build.identity.c_metadata.as_str();
    let remote_relative_dir = validated_entry_relative_dir(&build.target, c_metadata)?;
    let remote_entry_dir = config
        .tier_version_dir(CacheTier::CratesIo, &build.rustc_version)
        .join(&remote_relative_dir);
    if !remote_entry_dir.exists() {
        return Ok(false);
    }
    let Some(remote_pool) = config
        .existing_tier_db_read_pool(CacheTier::CratesIo)
        .await?
    else {
        return Ok(false);
    };
    let cache_key = artifact_cache_key(&build.target, c_metadata);
    let Some(remote_row) =
        load_artifact_cache_entry(&remote_pool, &build.rustc_version, &cache_key).await?
    else {
        return Ok(false);
    };
    // A remote entry supersedes a local-crates-io store only when its shape
    // matches this build and it carries neither env-deps nor build-script
    // native directives that could have caused lookup to refuse serving it.
    let profile = normalized_cache_profile(parsed)?;
    let kind = crate::parsed_artifact_kind(parsed)?;
    let crate_types = crate::parsed_crate_types(parsed)?;
    let expected_profile = serde_json::to_string(&profile)?;
    let expected_kind = serde_json::to_string(&kind)?;
    let expected_crate_types = serde_json::to_string(&crate_types)?;
    let remote_emit: Vec<String> = serde_json::from_str(&remote_row.emit_json).unwrap_or_default();
    let emit_covered = parsed
        .emit
        .iter()
        .all(|emit| remote_emit.iter().any(|candidate| candidate == emit));
    if remote_row.profile_json != expected_profile
        || !emit_covered
        || remote_row.kind_json != expected_kind
        || remote_row.crate_types_json != expected_crate_types
        || remote_row.env_deps_json != "[]"
        || !build.env_deps.is_empty()
    {
        return Ok(false);
    }
    let has_native = tokio::task::spawn_blocking(move || read_entry_manifest(&remote_entry_dir))
        .await
        .wrap_err("join read_entry_manifest task")?
        .map_or(true, |installed| {
            installed
                .is_none_or(|m| m.manifest.config.native.is_some() || m.bundle_digest.is_none())
        });
    Ok(!has_native)
}

/// Verified metadata for a remote-bucket artifact archive ready to be installed
/// atomically into a local L1 cache tier.
pub struct BucketInstallInput<'a> {
    pub tier: CacheTier,
    pub rustc_version: &'a str,
    pub target: &'a str,
    pub entry_key: &'a str,
    pub local_fingerprint: &'a str,
    pub rustc_vv: &'a str,
    pub min_glibc: Option<stow_types::glibc::GlibcVersion>,
    pub compile_key: &'a str,
    pub crate_name: &'a str,
    pub crate_version: String,
    pub c_metadata: &'a str,
    pub features_json: String,
    pub dependency_c_metadata_json: String,
    pub dependency_compile_keys_json: &'a str,
    pub dependency_instances_json: &'a str,
    pub env_deps: &'a [EnvDep],
    pub reach: stow_types::public_cache::Reach,
    pub compile_millis: u64,
    pub profile: &'a Profile,
    pub emit: &'a [String],
    pub kind: &'a ArtifactKind,
    pub crate_types: &'a [RustCrateType],
    pub outputs: &'a [ArtifactBundleFile],
    pub size_bytes: u64,
}

async fn record_bucket_entry_metadata(
    connection: &sqlx::SqlitePool,
    cache_key: &str,
    entry_relative_dir: &Path,
    input: &BucketInstallInput<'_>,
) -> stow_types::error::Result<()> {
    let env_deps_json =
        serde_json::to_string(input.env_deps).wrap_err("serialize bucket entry env_deps")?;
    replace_artifact_cache_metadata(
        connection,
        input.rustc_version,
        cache_key,
        &path_to_string(entry_relative_dir)?,
        input.size_bytes,
        now_millis(),
        &CacheEntryMetadata {
            oci_reference: LOCAL_ENTRY_SENTINEL,
            oci_digest: LOCAL_ENTRY_SENTINEL,
            provenance: ArtifactProvenance::Local,
            compile_key: input.compile_key,
            crate_name: input.crate_name,
            crate_version: input.crate_version.clone(),
            c_metadata: input.c_metadata,
            features_json: input.features_json.clone(),
            dependency_c_metadata_json: input.dependency_c_metadata_json.clone(),
            dependency_compile_keys_json: input.dependency_compile_keys_json,
            dependency_instances_json: input.dependency_instances_json,
            env_deps_json,
            local_fingerprint: input.local_fingerprint,
            rustc_vv: input.rustc_vv,
            min_glibc: input.min_glibc,
            reach: input.reach,
            compile_millis: input.compile_millis,
            target: input.target,
            profile: input.profile,
            emit: input.emit,
            kind: input.kind,
            crate_types: input.crate_types,
            outputs: input.outputs,
            sigstore_signatures: &[],
        },
    )
    .await
}

/// Atomically install a verified staged directory downloaded from a remote
/// bucket into `input.tier`'s L1 directory and SQLite catalog, then load and
/// return the installed [`CachedArtifactBundle`] holding its shared lease lock.
///
/// Never installs into [`CacheTier::CratesIo`].
pub async fn install_staged_bucket_entry(
    config: &StowConfig,
    staged: tempfile::TempDir,
    input: &BucketInstallInput<'_>,
) -> stow_types::error::Result<Option<CachedArtifactBundle>> {
    if input.tier == CacheTier::CratesIo {
        return Err(stow_types::stow_error!(
            "remote bucket entries may never be installed into the public crates-io tier"
        ));
    }
    let version_dir = config.tier_version_dir(input.tier, input.rustc_version);
    let entry_relative_dir = validated_entry_relative_dir(input.target, input.entry_key)?;
    let cache_key = artifact_cache_key(input.target, input.entry_key);
    let entry_dir = version_dir.join(&entry_relative_dir);
    let entry_parent = entry_dir.parent().ok_or_else(|| {
        stow_types::stow_error!(
            "bucket artifact cache entry dir {} has no parent",
            entry_dir.display()
        )
    })?;
    async_fs::create_dir_all(entry_parent)
        .await
        .wrap_err_with(|| {
            format!(
                "create bucket artifact cache parent {}",
                entry_parent.display()
            )
        })?;
    let db = config
        .state_db
        .tier_pools(&config.cache_dir, input.tier)
        .await?;
    let write_lease = acquire_entry_exclusive_lock_async(&version_dir, &cache_key).await?;

    let existing = load_artifact_cache_entry(&db.read, input.rustc_version, &cache_key).await?;
    let installed_now = if existing.is_some() && entry_dir.exists() {
        drop(staged);
        false
    } else {
        if existing.is_none() && entry_dir.exists() {
            remove_orphaned_entry_dir(entry_dir.clone()).await?;
        }
        let target_dir = entry_dir.clone();
        tokio::task::spawn_blocking(move || -> stow_types::error::Result<()> {
            std::fs::rename(staged.path(), &target_dir).wrap_err_with(|| {
                format!(
                    "move staged bucket artifact {} into place at {}",
                    staged.path().display(),
                    target_dir.display()
                )
            })?;
            let _ = staged.keep();
            Ok(())
        })
        .await
        .wrap_err("join bucket artifact install task")??;
        record_bucket_entry_metadata(&db.write, &cache_key, &entry_relative_dir, input).await?;
        true
    };
    drop(write_lease);

    if installed_now {
        evict_entries(
            config,
            input.rustc_version,
            &ProtectedEntry::Rustc(input.tier, &cache_key),
        )
        .await?;
    }

    load_cached_bundle_in_tier(
        config,
        input.tier,
        &FetchRequest {
            target: input.target,
            rustc_version: input.rustc_version,
            c_metadata: input.entry_key,
        },
    )
    .await
}

/// The dependency binding a stored local entry records — the compile keys
/// and the instances of its direct dependencies' cache entries.
struct DependencyBinding {
    compile_keys_json: String,
    instances_json: String,
    /// `true` when at least one direct dependency resolved to a scoped
    /// (`{c_metadata}-e...`) cache entry, so this consumer partitions its own
    /// local slot by its bound dependency instances as well (stow#1857).
    has_scoped_dependency: bool,
}

/// Bind a local build to the exact dependency instances it compiled
/// against, or `None` when the cache does not hold them: rustc binds a
/// dependent to its deps by SVH, so an artifact whose recorded instances the
/// cache does not hold could only ever be served into a broken pair
/// (E0460/E0463, stow#836).
async fn bind_dependency_instances(
    config: &StowConfig,
    parsed: &ParsedRustcArgs,
    build: &LocalBuildArtifact,
    host: &str,
) -> stow_types::error::Result<Option<DependencyBinding>> {
    let dep_entries = load_dependency_entry_instances(config, build, host).await?;
    let mut dependency_compile_keys = Vec::with_capacity(build.dependencies.externs.len());
    let mut dependency_instances = Vec::with_capacity(build.dependencies.externs.len());
    let mut has_scoped_dependency = false;
    for extern_dep in &build.dependencies.externs {
        let Some(candidates) = dep_entries.get(extern_dep.c_metadata.as_str()) else {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                dependency = %extern_dep.crate_name,
                compiled_against = %extern_dep.instance,
                "skipping local artifact cache store: no cache entry for dependency"
            );
            return Ok(None);
        };
        let matched = candidates.iter().find(|dep_entry| {
            dep_entry.instance == extern_dep.instance
                && config
                    .tier_version_dir(dep_entry.tier, &build.rustc_version)
                    .join(&dep_entry.relative_dir)
                    .exists()
        });
        let Some(dep_entry) = matched else {
            tracing::debug!(
                crate_name = %parsed.crate_name,
                dependency = %extern_dep.crate_name,
                compiled_against = %extern_dep.instance,
                "skipping local artifact cache store: dependency instance differs from the cached one"
            );
            return Ok(None);
        };
        if dep_entry.scoped {
            has_scoped_dependency = true;
        }
        dependency_compile_keys.push(DependencyCompileKeyIdentity {
            crate_name: CrateName::parse(extern_dep.crate_name.as_str()).map_err(|error| {
                stow_types::stow_error!(
                    "extern crate name `{}` is not a registry crate name: {error}",
                    extern_dep.crate_name
                )
            })?,
            compile_key: dep_entry.compile_key.clone(),
        });
        let bucket_ref = (dep_entry.tier != CacheTier::CratesIo
            && !dep_entry.scoped
            && !dep_entry.local_fingerprint.is_empty())
        .then(|| DependencyBucketRef {
            tier: dep_entry.tier.dir_name().to_owned(),
            target: dep_entry.target.clone(),
            entry_key: dep_entry.entry_key.clone(),
            local_fingerprint: dep_entry.local_fingerprint.clone(),
        });
        dependency_instances.push(DependencyInstanceIdentity {
            target: dep_entry.target.clone(),
            crate_name: extern_dep.crate_name.clone(),
            compile_key: dep_entry.compile_key.clone(),
            instance: extern_dep.instance.clone(),
            bucket_ref,
        });
    }
    let dependency_compile_keys_json = serde_json::to_string(
        &DependencyCompileKeyIdentity::canonicalize_list(dependency_compile_keys),
    )
    .wrap_err("serialize dependency compile keys")?;
    let dependency_instances_json = serde_json::to_string(
        &DependencyInstanceIdentity::canonicalize_list(dependency_instances),
    )
    .wrap_err("serialize dependency instances")?;
    Ok(Some(DependencyBinding {
        compile_keys_json: dependency_compile_keys_json,
        instances_json: dependency_instances_json,
        has_scoped_dependency,
    }))
}

/// Persist the `artifact_cache_entries` row for a freshly staged local entry:
/// local provenance, no signatures, no verified marker, and the dependency
/// binding — compile keys and instances — the refusal check just verified
/// against the entries that produced the deps.
async fn record_local_entry_metadata(
    connection: &sqlx::SqlitePool,
    parsed: &ParsedRustcArgs,
    build: &LocalBuildArtifact,
    cache_key: &str,
    entry_relative_dir: &Path,
    written: &LocalEntryWrite,
    binding: &DependencyBinding,
) -> stow_types::error::Result<()> {
    let profile = normalized_cache_profile(parsed)?;
    let kind = crate::parsed_artifact_kind(parsed)?;
    let crate_types = crate::parsed_crate_types(parsed)?;
    let emit = parsed.emit.iter().cloned().collect::<Vec<_>>();
    let env_deps_json =
        serde_json::to_string(&build.env_deps).wrap_err("serialize local entry env_deps")?;
    replace_artifact_cache_metadata(
        connection,
        &build.rustc_version,
        cache_key,
        &path_to_string(entry_relative_dir)?,
        written.size_bytes,
        now_millis(),
        &CacheEntryMetadata {
            oci_reference: LOCAL_ENTRY_SENTINEL,
            oci_digest: LOCAL_ENTRY_SENTINEL,
            provenance: ArtifactProvenance::Local,
            compile_key: &build.identity.compile_key,
            crate_name: build.identity.crate_name.as_str(),
            crate_version: build.identity.version.clone(),
            c_metadata: build.identity.c_metadata.as_str(),
            features_json: build.features_json.clone(),
            dependency_c_metadata_json: build.dependencies.c_metadata_json.clone(),
            dependency_compile_keys_json: &binding.compile_keys_json,
            dependency_instances_json: &binding.instances_json,
            env_deps_json,
            local_fingerprint: &build.local_fingerprint,
            rustc_vv: &build.rustc_vv,
            min_glibc: build.min_glibc,
            reach: build.reach,
            compile_millis: build.compile_millis,
            target: &build.target,
            profile: &profile,
            emit: &emit,
            kind: &kind,
            crate_types: &crate_types,
            outputs: &written.outputs,
            sigstore_signatures: &[],
        },
    )
    .await
}

/// Bind the actual output and alias digests to the instance of the
/// verified inputs. Relocated debug paths affect the former only.
pub async fn record_materialized_bundle_outputs(
    config: &StowConfig,
    bundle: &CachedArtifactBundle,
    written: crate::inject::Materialized,
) -> stow_types::error::Result<()> {
    let connection = config.state_db_pool().await?;
    let updated_at_ms: i64 = db_int(now_millis(), "materialized output timestamp")?;
    record_materialized_outputs(
        &connection,
        &written.paths,
        &written.metadata,
        &bundle.instance(),
        bundle.reach,
        updated_at_ms,
    )
    .await
}

/// The output paths a locally-compiled unit records in
/// `materialized_outputs` — the paths a dependent's `--extern` arguments
/// name — derived by the parsed invocation's own `output_*_path`
/// methods, never by naming files by hand (stow#618). Empty for a unit
/// that records nothing: no `-C metadata`, or no restorable artifact
/// shape at all.
pub fn materialized_output_paths(
    parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<Vec<PathBuf>> {
    if parsed.c_metadata.is_none() || !parsed.is_restorable_artifact() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    if parsed.emit.contains("metadata")
        && let Some(path) = parsed.output_rmeta_path()
    {
        paths.push(path);
    }
    if !parsed.emits_link() {
        return Ok(paths);
    }
    if let Some(path) = parsed.output_rlib_path() {
        paths.push(path);
    }
    if let Some(path) = parsed
        .output_linked_image_path(host)
        .map_err(stow_types::error::Error::msg)?
    {
        paths.push(path);
    }
    if let Some(path) = parsed
        .output_cdylib_path(host)
        .map_err(stow_types::error::Error::msg)?
    {
        paths.push(path);
    }
    if let Some(path) = parsed
        .output_staticlib_path(host)
        .map_err(stow_types::error::Error::msg)?
    {
        paths.push(path);
    }
    Ok(paths)
}

pub async fn record_materialized_local_build_outputs(
    config: &StowConfig,
    parsed: &ParsedRustcArgs,
    build: &LocalBuildArtifact,
    host: &str,
) -> stow_types::error::Result<()> {
    let connection = config.state_db_pool().await?;
    let updated_at_ms: i64 = db_int(now_millis(), "materialized output timestamp")?;
    let dependency_identity = build.identity.c_metadata.as_str();
    let instance = build.instance();
    let alias_extra_filename = build.alias_extra_filename();
    let stable_parsed =
        parsed_with_stable_identity(parsed, &build.identity.c_metadata, &alias_extra_filename);

    // Match by source, independent of the order in which rustc reported
    // the files. The alias suffix can change after resolving the entry key.
    let mut paths = Vec::with_capacity(build.outputs.len() * 2);
    for spec in local_build_output_specs(parsed, &stable_parsed, host)? {
        let output = build
            .outputs
            .iter()
            .find(|file| file.source == spec.source)
            .ok_or_else(|| {
                stow_types::stow_error!(
                    "missing compiled output digest for {}",
                    spec.source.display()
                )
            })?;
        let alias = output.source.with_file_name(spec.file_name);
        let digest = output
            .projection
            .as_ref()
            .map_or(output.sha256.as_str(), |archive| archive.installed.as_str());
        paths.push((output.source.clone(), digest));
        paths.push((alias, digest));
    }
    record_materialized_outputs(
        &connection,
        &paths,
        dependency_identity,
        &instance,
        build.reach,
        updated_at_ms,
    )
    .await
}

/// Resolve a set of `c_metadata` values to the artifact identities this
/// toolchain recorded — one batched read off the compile path, used at
/// build end to name each observed unit's `--extern` deps at the dep's
/// own identity.
pub async fn load_artifact_dep_identities(
    config: &StowConfig,
    rustc_version: &str,
    c_metadatas: &BTreeSet<String>,
) -> stow_types::error::Result<BTreeMap<String, ObservedDepIdentity>> {
    if c_metadatas.is_empty() {
        return Ok(BTreeMap::new());
    }
    let placeholders = c_metadatas
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT c_metadata, crate_name, crate_version, features_json, kind_json \
         FROM artifact_cache_entries \
         WHERE rustc_version = ? AND c_metadata IN ({placeholders})"
    );
    let mut identities = BTreeMap::new();
    for tier in CacheTier::ALL {
        let Some(connection) = config.existing_tier_db_read_pool(tier).await? else {
            continue;
        };
        let mut rows =
            sqlx::query_as::<_, ObservedDepIdentityRow>(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(rustc_version);
        for c_metadata in c_metadatas {
            rows = rows.bind(c_metadata);
        }
        let rows = rows.fetch_all(&connection).await?;
        for row in rows {
            if identities.contains_key(&row.c_metadata) {
                continue;
            }
            let Ok(features) = serde_json::from_str::<Vec<String>>(&row.features_json) else {
                continue;
            };
            let proc_macro = serde_json::from_str::<ArtifactKind>(&row.kind_json)
                .is_ok_and(|kind| kind == ArtifactKind::ProcMacro);
            identities.insert(
                row.c_metadata,
                ObservedDepIdentity {
                    crate_name: row.crate_name,
                    crate_version: row.crate_version,
                    features,
                    unit_shape: None,
                    proc_macro,
                },
            );
        }
    }
    Ok(identities)
}

#[derive(sqlx::FromRow)]
struct ObservedDepIdentityRow {
    c_metadata: String,
    crate_name: String,
    crate_version: String,
    features_json: String,
    kind_json: String,
}

/// Every `(crate_name, crate_version, target)` the local artifact cache
/// holds for this rustc — across all enabled cache tiers (stow#347).
pub async fn locally_covered_units(
    config: &StowConfig,
    rustc_version: &str,
) -> stow_types::error::Result<Vec<(String, String, String)>> {
    let mut units = BTreeSet::new();
    for tier in enabled_lookup_tiers(config) {
        let Some(connection) = config.existing_tier_db_read_pool(tier).await? else {
            continue;
        };
        let rows = sqlx::query_as::<_, (String, String, String)>(sqlx::AssertSqlSafe(
            "SELECT crate_name, crate_version, target \
             FROM artifact_cache_entries \
             WHERE rustc_version = ?",
        ))
        .bind(rustc_version)
        .fetch_all(&connection)
        .await
        .wrap_err("read locally covered crate units")?;
        units.extend(rows);
    }
    Ok(units.into_iter().collect())
}

/// The `(crate_name, output_path)` pairs a unit's `--extern` arguments
/// name, in the order the dependency-identity JSON serializes them —
/// sorted by crate name then path. The `output_path`s are the
/// `materialized_outputs` rows' keys: the same normalization the records
/// use on the write side (stow#618).
pub fn extern_output_paths(
    parsed: &ParsedRustcArgs,
) -> stow_types::error::Result<Vec<(String, String)>> {
    let mut identities = parsed
        .extern_crates
        .iter()
        .map(|extern_crate| {
            let path = path_to_string(&extern_crate.path)?;
            Ok((extern_crate.crate_name.clone(), path))
        })
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    identities.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
    Ok(identities)
}

/// What resolving a unit's `--extern` set against `materialized_outputs`
/// found (stow#618).
pub enum DependencyCMetadataResolution {
    /// Every extern resolved; the serialized dependency-identity JSON the
    /// compile key and the miss journal consume, plus each extern's
    /// recorded instance digest.
    Resolved(ResolvedDependencies),
    /// The first extern path — in `extern_output_paths` order — with no
    /// recorded row. The dependency's bookkeeping genuinely never landed:
    /// a path or git dependency, or a dependency whose own store was
    /// skipped.
    Unrecorded(String),
}

/// A unit's `--extern` set resolved against `materialized_outputs` — the
/// identity JSON the compile key consumes and, alongside it, the exact
/// dependency instances the compile ran against (stow#836).
#[derive(Debug)]
pub struct ResolvedDependencies {
    /// `[{crate_name, c_metadata}]` in canonical order — the
    /// `dependency_c_metadata_json` the compile key and the miss journal
    /// consume.
    pub c_metadata_json: String,
    /// Each extern's crate, stable identity and recorded instance digest,
    /// in `c_metadata_json` order.
    pub externs: Vec<MaterializedDependency>,
    /// The tightest reach any extern's row recorded — `LocalOnly` when a
    /// dependency is git-sourced or codegen-keyed (stow#1006).
    pub reach: stow_types::public_cache::Reach,
}

/// One resolved `--extern`: which stable identity the extern path belongs
/// to, and which exact instance of it the compile ran against.
#[derive(Debug, Clone)]
pub struct MaterializedDependency {
    /// The crate name as the `--extern` spelled it.
    pub crate_name: String,
    /// The dependency's stable `c_metadata`.
    pub c_metadata: String,
    /// [`outputs_instance_digest`] of the bytes the extern path carried.
    pub instance: String,
}

struct RecordedMaterializedRow {
    c_metadata: String,
    instance: String,
    reach: stow_types::public_cache::Reach,
    stamp: MaterializedFileStamp,
}

async fn load_materialized_output_rows(
    connection: &sqlx::SqlitePool,
    identities: &[(String, String)],
) -> stow_types::error::Result<BTreeMap<String, RecordedMaterializedRow>> {
    // One round trip for the whole extern set — this runs inside every
    // rustc invocation, so per-extern queries are not an option.
    let placeholders = identities
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT output_path, c_metadata, instance, reach, file_size, mtime_secs, mtime_nanos, file_id \
         FROM materialized_outputs \
         WHERE output_path IN ({placeholders})"
    );
    let mut rows = sqlx::query_as::<_, (String, String, String, i64, i64, i64, i64, String)>(
        sqlx::AssertSqlSafe(sql),
    );
    for output_path in identities.iter().map(|(_, output_path)| output_path) {
        rows = rows.bind(output_path);
    }
    let rows = rows.fetch_all(connection).await?;
    let mut metadata_by_path = BTreeMap::new();
    for (path, c_metadata, instance, row_reach, file_size, mtime_secs, mtime_nanos, file_id) in rows
    {
        // A reach value the table cannot decode is an inconsistent
        // schema — fail fast rather than misclassify a local-only dep
        // as public.
        let reach = stow_types::public_cache::Reach::from_int(row_reach).ok_or_else(|| {
            stow_types::stow_error!("materialized_outputs.reach has unknown value {row_reach}")
        })?;
        metadata_by_path.insert(
            path,
            RecordedMaterializedRow {
                c_metadata,
                instance,
                reach,
                stamp: MaterializedFileStamp {
                    file_size,
                    mtime_secs,
                    mtime_nanos,
                    file_id,
                },
            },
        );
    }
    Ok(metadata_by_path)
}

pub async fn resolve_dependency_c_metadata_json(
    config: &StowConfig,
    parsed: &ParsedRustcArgs,
) -> stow_types::error::Result<DependencyCMetadataResolution> {
    let connection = config.state_db_read_pool().await?;
    let identities = extern_output_paths(parsed)?;
    if identities.is_empty() {
        return Ok(DependencyCMetadataResolution::Resolved(
            ResolvedDependencies {
                c_metadata_json: "[]".to_owned(),
                externs: Vec::new(),
                reach: stow_types::public_cache::Reach::Public,
            },
        ));
    }

    let metadata_by_path = load_materialized_output_rows(&connection, &identities).await?;
    for (_, output_path) in &identities {
        if !metadata_by_path.contains_key(output_path) {
            return Ok(DependencyCMetadataResolution::Unrecorded(
                output_path.clone(),
            ));
        }
    }
    let stat_paths: Vec<PathBuf> = identities
        .iter()
        .map(|(_, output_path)| PathBuf::from(output_path))
        .collect();
    let db = config.state_db.clone();
    let live_stamps = tokio::task::spawn_blocking(move || {
        stat_paths
            .into_iter()
            .map(|path| stamp_with_digest(&path, || db.output_hashes().digest(&path)))
            .collect::<stow_types::error::Result<Vec<_>>>()
    })
    .await
    .wrap_err("join materialized output stamp verification task")??;

    let mut reach = stow_types::public_cache::Reach::Public;
    let mut resolved = Vec::with_capacity(identities.len());
    let mut externs = Vec::with_capacity(identities.len());
    for ((crate_name, output_path), live_stamp) in identities.into_iter().zip(live_stamps) {
        let Some(recorded) = metadata_by_path.get(&output_path) else {
            return Ok(DependencyCMetadataResolution::Unrecorded(output_path));
        };
        if live_stamp.as_ref() != Some(&recorded.stamp) {
            tracing::debug!(
                crate_name = %crate_name,
                output_path = %output_path,
                recorded = ?recorded.stamp,
                live = ?live_stamp,
                "materialized_outputs file stamp changed on disk; treating dependency as unrecorded"
            );
            return Ok(DependencyCMetadataResolution::Unrecorded(output_path));
        }
        reach = reach.fold(recorded.reach);
        resolved.push(DependencyCMetadataIdentity {
            crate_name: crate_name.clone(),
            c_metadata: recorded.c_metadata.clone(),
        });
        externs.push(MaterializedDependency {
            crate_name,
            c_metadata: recorded.c_metadata.clone(),
            instance: recorded.instance.clone(),
        });
    }

    Ok(DependencyCMetadataResolution::Resolved(
        ResolvedDependencies {
            c_metadata_json: serde_json::to_string(&resolved)?,
            externs,
            reach,
        },
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MaterializedFileStamp {
    file_size: i64,
    mtime_secs: i64,
    mtime_nanos: i64,
    file_id: String,
}

fn stamp_with_digest(
    path: &Path,
    digest: impl FnOnce() -> stow_types::error::Result<String>,
) -> stow_types::error::Result<Option<MaterializedFileStamp>> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .wrap_err_with(|| format!("stat materialized output {}", path.display()));
        }
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    let file_size = i64::try_from(metadata.len()).map_err(|_| {
        stow_types::stow_error!("materialized output {} size exceeds i64", path.display())
    })?;
    let (mtime_secs, mtime_nanos) = metadata.modified().map_or((0, 0), |modified| {
        match modified.duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => (
                i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
                i64::from(duration.subsec_nanos()),
            ),
            Err(error) => {
                let before = error.duration();
                let secs = i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
                (-secs, -i64::from(before.subsec_nanos()))
            }
        }
    });
    let file_id = digest()?;
    Ok(Some(MaterializedFileStamp {
        file_size,
        mtime_secs,
        mtime_nanos,
        file_id,
    }))
}

/// The state database owns one memo for its extern lookups. Only settled
/// file identities can avoid reading the current bytes.
#[derive(Debug, Default)]
pub struct OutputHashes(
    crate::probe_memo::ProbeMemo<
        crate::toolchain::FileStatKey,
        String,
        { crate::toolchain::MAX_CACHED_FILE_HASHES },
    >,
);

impl OutputHashes {
    fn digest(&self, path: &Path) -> stow_types::error::Result<String> {
        let key = crate::toolchain::FileStatKey::settled_from_path(path)?;
        self.0.probe(key, || Ok(sha256_file_bytes(path)?.0))
    }
}

const MATERIALIZED_OUTPUT_BATCH_SIZE: usize = 100;

async fn record_materialized_outputs(
    connection: &sqlx::SqlitePool,
    paths: &[(PathBuf, impl AsRef<str> + Sync)],
    c_metadata: &str,
    instance: &str,
    reach: stow_types::public_cache::Reach,
    updated_at_ms: i64,
) -> stow_types::error::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    // Store the digest computed when placing the output. Reading the
    // path here could bind a concurrent replacement to the previous instance.
    let mut unique = BTreeMap::new();
    for (path, digest) in paths {
        let key = path_to_string(path)?;
        let digest = digest.as_ref();
        if let Some(previous) = unique.insert(key, digest.to_owned())
            && previous != digest
        {
            return Err(stow_types::stow_error!(
                "conflicting output digests for {}",
                path.display()
            ));
        }
    }
    let stamped = tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(unique.len());
        for (path, digest) in unique {
            if let Some(stamp) = stamp_with_digest(Path::new(&path), || Ok(digest))? {
                out.push((path, stamp));
            }
        }
        Ok::<_, stow_types::error::Error>(out)
    })
    .await
    .wrap_err("join materialized output stamp capture task")??;
    if stamped.is_empty() {
        return Ok(());
    }
    let reach_int = reach.to_int();
    if stamped.len() <= MATERIALIZED_OUTPUT_BATCH_SIZE {
        return execute_materialized_output_batch(
            connection,
            &stamped,
            c_metadata,
            instance,
            reach_int,
            updated_at_ms,
        )
        .await;
    }
    let mut tx = connection.begin().await?;
    for chunk in stamped.chunks(MATERIALIZED_OUTPUT_BATCH_SIZE) {
        execute_materialized_output_batch(
            &mut *tx,
            chunk,
            c_metadata,
            instance,
            reach_int,
            updated_at_ms,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn execute_materialized_output_batch<'e, E>(
    executor: E,
    rows: &[(String, MaterializedFileStamp)],
    c_metadata: &str,
    instance: &str,
    reach: i64,
    updated_at_ms: i64,
) -> stow_types::error::Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let placeholders = std::iter::repeat_n("(?, ?, ?, ?, ?, ?, ?, ?, ?)", rows.len())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "INSERT INTO materialized_outputs \
             (output_path, c_metadata, instance, reach, file_size, mtime_secs, mtime_nanos, file_id, updated_at_ms) \
         VALUES {placeholders} \
         ON CONFLICT(output_path) DO UPDATE SET \
             c_metadata = excluded.c_metadata, \
             instance = excluded.instance, \
             reach = excluded.reach, \
             file_size = excluded.file_size, \
             mtime_secs = excluded.mtime_secs, \
             mtime_nanos = excluded.mtime_nanos, \
             file_id = excluded.file_id, \
             updated_at_ms = excluded.updated_at_ms"
    );
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for (path, stamp) in rows {
        query = query
            .bind(path)
            .bind(c_metadata)
            .bind(instance)
            .bind(reach)
            .bind(stamp.file_size)
            .bind(stamp.mtime_secs)
            .bind(stamp.mtime_nanos)
            .bind(&stamp.file_id)
            .bind(updated_at_ms);
    }
    query.execute(executor).await?;
    Ok(())
}

#[cfg(test)]
async fn remove_cached_bundle(
    config: &StowConfig,
    request: &FetchRequest<'_>,
) -> stow_types::error::Result<()> {
    let cache_key = cache_key(request);
    let rustc_version = request.rustc_version.to_owned();
    for tier in CacheTier::ALL {
        let Some(db) = config
            .state_db
            .existing_tier_pools(&config.cache_dir, tier)
            .await?
        else {
            continue;
        };
        let version_dir = config.tier_version_dir(tier, &rustc_version);
        remove_cached_bundle_locked(&db, &version_dir, &rustc_version, &cache_key, None, |_| {
            true
        })
        .await?;
    }
    Ok(())
}

/// Remove the entry a loaded bundle was read from — addressed by the
/// bundle's own `(tier, cache_key)` (stow#836). The bundle is consumed:
/// its shared lease goes before the removal takes the entry's exclusive lock.
pub async fn remove_loaded_bundle_entry(
    config: &StowConfig,
    bundle: CachedArtifactBundle,
) -> stow_types::error::Result<()> {
    // Every installation renames a fresh directory into the slot. Pin its
    // identity across the lease change, even if the new outputs are identical.
    let CachedArtifactBundle {
        tier,
        rustc_version,
        cache_key,
        entry_dir,
        _lease_lock: lease,
        ..
    } = bundle;
    let rejected = tokio::task::spawn_blocking(move || same_file::Handle::from_path(entry_dir))
        .await
        .wrap_err("join rejected directory lookup")??;
    drop(lease);
    let Some(db) = config
        .state_db
        .existing_tier_pools(&config.cache_dir, tier)
        .await?
    else {
        return Ok(());
    };
    let version_dir = config.tier_version_dir(tier, &rustc_version);
    remove_cached_bundle_locked(
        &db,
        &version_dir,
        &rustc_version,
        &cache_key,
        Some(rejected),
        |_| true,
    )
    .await
}

/// One process's staging directory inside a cache version's staging root:
/// `<name>/` holds every entry the process is mid-store on, and the
/// sibling `<name>.lock` carries the exclusive lock that marks the
/// owner alive. `<name>` is the process id plus tempfile's random suffix.
///
/// The lock file is created under a temporary name, locked, then renamed
/// to `<name>.lock`, so a `<name>.lock` a sweeper sees is always either
/// held by its live owner or left by a dead one — never mid-acquisition.
/// Dropping removes the directory and the lock file. Every command
/// returns to the entry point rather than exiting on the spot
/// (stow#682), so the drop is the ordinary end; a process killed before
/// it gets there runs no destructor, which is what
/// [`sweep_staging_locks`] covers.
#[derive(Debug)]
pub struct StagingDir {
    rustc_version: String,
    dir: PathBuf,
    lock_path: PathBuf,
    _lock: FileLock,
}

impl StagingDir {
    /// Create this process's staging directory under `staging_root`,
    /// holding `<name>.lock` until the returned value drops.
    pub fn acquire(staging_root: &Path, rustc_version: &str) -> stow_types::error::Result<Self> {
        std::fs::create_dir_all(staging_root).wrap_err_with(|| {
            format!(
                "create artifact cache staging root {}",
                staging_root.display()
            )
        })?;
        let (file, temp_path) = tempfile::Builder::new()
            .prefix(&format!("{}-", std::process::id()))
            .tempfile_in(staging_root)
            .wrap_err_with(|| format!("create staging lock in {}", staging_root.display()))?
            .into_parts();
        let lock = FileLock::exclusive(file)
            .wrap_err_with(|| format!("lock staging lock {}", temp_path.display()))?;
        let name = temp_path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .ok_or_else(|| {
                stow_types::stow_error!("staging lock {} has no UTF-8 name", temp_path.display())
            })?
            .to_owned();
        let lock_path = staging_root.join(format!("{name}.lock"));
        temp_path.persist_noclobber(&lock_path).map_err(|error| {
            stow_types::stow_error!("persist staging lock {}: {error}", lock_path.display())
        })?;
        let dir = staging_root.join(&name);
        std::fs::create_dir(&dir)
            .wrap_err_with(|| format!("create staging dir {}", dir.display()))?;
        Ok(Self {
            rustc_version: rustc_version.to_owned(),
            dir,
            lock_path,
            _lock: lock,
        })
    }

    /// The `<name>/` directory stores stage their entries into.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// The cache version this staging directory belongs to.
    pub fn rustc_version(&self) -> &str {
        &self.rustc_version
    }

    /// Whether both `<name>/` and `<name>.lock` still exist at their expected
    /// paths (`false` when an idle version sweep moved `<rustc_version>/` into
    /// `.purge/` or `stow clean` removed the tier).
    #[must_use]
    pub fn is_live_on_disk(&self) -> bool {
        self.dir.is_dir() && self.lock_path.is_file()
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = stow_types::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_file(&self.lock_path);
    }
}

fn prepare_tier_cache_blocking(
    tier: CacheTier,
    tier_root: &Path,
    purge_root: &Path,
    rustc_version: &str,
    active_version_matches: bool,
    existing_lease: Option<std::sync::Arc<FileLock>>,
) -> stow_types::error::Result<PreparedTierCache> {
    std::fs::create_dir_all(tier_root)
        .wrap_err_with(|| format!("create artifact cache tier {}", tier_root.display()))?;
    std::fs::create_dir_all(purge_root)
        .wrap_err_with(|| format!("create artifact purge root {}", purge_root.display()))?;
    let leases_root = tier_root.join(VERSION_LEASES_DIR);
    std::fs::create_dir_all(&leases_root)
        .wrap_err_with(|| format!("create artifact lease root {}", leases_root.display()))?;

    let version_dir = tier_root.join(rustc_version);
    std::fs::create_dir_all(version_dir.join(BUNDLES_DIR)).wrap_err_with(|| {
        format!(
            "create rustc artifact cache directory {}",
            version_dir.display()
        )
    })?;
    std::fs::create_dir_all(version_dir.join("locks")).wrap_err_with(|| {
        format!(
            "create rustc artifact cache lock directory {}",
            version_dir.display()
        )
    })?;
    std::fs::create_dir_all(version_dir.join(STAGING_DIR)).wrap_err_with(|| {
        format!(
            "create rustc artifact cache staging directory {}",
            version_dir.display()
        )
    })?;
    let version_lock = match existing_lease {
        Some(lease) => lease,
        None => std::sync::Arc::new(acquire_version_shared_lock(&leases_root, rustc_version)?),
    };
    sweep_staging_locks(&version_dir.join(STAGING_DIR))?;

    if active_version_matches {
        return Ok(PreparedTierCache {
            stale_dirs: Vec::new(),
            purged_versions: Vec::new(),
            version_lock,
        });
    }

    let mut stale_dirs = Vec::new();
    let mut purged_versions = Vec::new();
    for entry in std::fs::read_dir(tier_root)
        .wrap_err_with(|| format!("read artifact cache tier {}", tier_root.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        if file_name == rustc_version
            || file_name == VERSION_LEASES_DIR
            || file_name == CC_DIR
            || file_name == BUILD_SCRIPTS_DIR
        {
            continue;
        }
        let stale_path = entry.path();
        let stale_version = file_name.to_string_lossy().to_string();
        let Some(_stale_lease) = try_acquire_version_exclusive_lock(&leases_root, &stale_version)?
        else {
            continue;
        };
        let purge_path = purge_root.join(format!(
            "{}-{}-{}",
            tier.dir_name(),
            file_name.to_string_lossy(),
            now_millis()
        ));
        std::fs::rename(&stale_path, &purge_path).wrap_err_with(|| {
            format!(
                "move stale rustc cache directory {} to {}",
                stale_path.display(),
                purge_path.display()
            )
        })?;
        purged_versions.push(stale_version);
        stale_dirs.push(purge_path);
    }

    Ok(PreparedTierCache {
        stale_dirs,
        purged_versions,
        version_lock,
    })
}

fn write_bundle_entry_blocking(
    staging_dir: &Path,
    entry_dir: &Path,
    bundle: &ArtifactBundle,
    c_metadata: &str,
) -> stow_types::error::Result<u64> {
    let tempdir = tempfile::Builder::new()
        .prefix(&format!("{c_metadata}-"))
        .tempdir_in(staging_dir)
        .wrap_err_with(|| format!("create temp cache directory for {}", entry_dir.display()))?;
    let size_bytes = write_downloaded_bundle_to_entry(tempdir.path(), bundle)?;
    if !entry_dir.exists() {
        if let Some(parent) = entry_dir.parent() {
            std::fs::create_dir_all(parent)
                .wrap_err_with(|| format!("create artifact cache parent {}", parent.display()))?;
        }
        std::fs::rename(tempdir.path(), entry_dir).wrap_err_with(|| {
            format!(
                "move artifact cache entry {} into place at {}",
                tempdir.path().display(),
                entry_dir.display()
            )
        })?;
    }
    Ok(size_bytes)
}

/// One rustc output file captured into a local cache entry.
#[derive(Debug, Clone)]
pub struct LocalBuildOutput {
    projection: Option<std::sync::Arc<crate::inject::debug_files::FreshArchive>>,
    /// Where the passthrough build wrote the artifact.
    pub(crate) source: PathBuf,
    /// The file name inside the entry's `files/` dir — the stable-name form
    /// a remote bundle would have carried.
    file_name: String,
    media_type: &'static str,
    /// SHA-256 of the source's bytes, hashed once at compile finish.
    sha256: String,
    /// Measured `GLIBC_x.y[.z]` floor when this output is a Linux ELF linked
    /// image (`proc-macro`, `dylib`, or `build-script`).
    min_glibc: Option<stow_types::glibc::GlibcVersion>,
}

/// Whether `media_type` names a dynamically linked image or executable whose
/// ELF version-needed table can constrain which Linux hosts may load or run it.
#[must_use]
pub fn is_linked_image_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        STOW_PROC_MACRO_MEDIA_TYPE
            | STOW_DYLIB_MEDIA_TYPE
            | STOW_CDYLIB_MEDIA_TYPE
            | STOW_BUILD_SCRIPT_MEDIA_TYPE
    )
}

/// Highest measured glibc floor across a local build's hashed outputs.
#[must_use]
pub fn min_glibc_of_outputs(
    outputs: &[LocalBuildOutput],
) -> Option<stow_types::glibc::GlibcVersion> {
    outputs.iter().filter_map(|output| output.min_glibc).max()
}

/// The files a local store captured into the staged entry, plus its size.
struct LocalEntryWrite {
    outputs: Vec<ArtifactBundleFile>,
    size_bytes: u64,
}

/// The artifacts a successful rustc invocation produced, paired with the
/// stable-name file names they carry inside the cache entry. The dep-info
/// file is not an output: like remote bundles it is synthesized on restore.
pub fn local_build_output_specs(
    parsed: &ParsedRustcArgs,
    stable_parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<Vec<LocalBuildOutput>> {
    let mut outputs = Vec::new();
    if parsed.emits_link() && parsed.produces_rlib() {
        outputs.push(LocalBuildOutput {
            projection: None,
            source: parsed.output_rlib_path().ok_or_else(|| {
                stow_types::stow_error!(
                    "rlib output path unavailable for crate {}",
                    parsed.crate_name
                )
            })?,
            file_name: output_file_name(&stable_parsed.output_rlib_path().ok_or_else(|| {
                stow_types::stow_error!(
                    "stable rlib output path unavailable for crate {}",
                    stable_parsed.crate_name
                )
            })?)?,
            media_type: STOW_RLIB_MEDIA_TYPE,
            sha256: String::new(),
            min_glibc: None,
        });
    }
    if parsed.emit.contains("metadata") {
        outputs.push(LocalBuildOutput {
            projection: None,
            source: parsed.output_rmeta_path().ok_or_else(|| {
                stow_types::stow_error!(
                    "rmeta output path unavailable for crate {}",
                    parsed.crate_name
                )
            })?,
            file_name: output_file_name(&stable_parsed.output_rmeta_path().ok_or_else(|| {
                stow_types::stow_error!(
                    "stable rmeta output path unavailable for crate {}",
                    stable_parsed.crate_name
                )
            })?)?,
            media_type: STOW_RMETA_MEDIA_TYPE,
            sha256: String::new(),
            min_glibc: None,
        });
    }
    if parsed.emits_link() && (parsed.produces_dynamic_library() || parsed.is_build_script()) {
        let mut source = parsed
            .output_linked_image_path(host)
            .map_err(stow_types::error::Error::msg)?
            .ok_or_else(|| {
                stow_types::stow_error!(
                    "linked image output path unavailable for crate {}",
                    parsed.crate_name
                )
            })?;
        // A crates.io build-script binary is wrapped before `Answer::Received`
        // so Cargo executes the thin-client launcher immediately; capture the
        // real compiled binary from its `.stow-real` sibling into the cache.
        if parsed.is_build_script() {
            let real_path = crate::wrapper_shim::build_script_real_path(&source);
            if real_path.is_file() {
                source = real_path;
            }
        }
        let file_name = output_file_name(
            &stable_parsed
                .output_linked_image_path(host)
                .map_err(stow_types::error::Error::msg)?
                .ok_or_else(|| {
                    stow_types::stow_error!(
                        "stable linked image output path unavailable for crate {}",
                        stable_parsed.crate_name
                    )
                })?,
        )?;
        outputs.push(LocalBuildOutput {
            projection: None,
            source,
            file_name,
            media_type: match crate::parsed_artifact_kind(parsed)? {
                ArtifactKind::ProcMacro => STOW_PROC_MACRO_MEDIA_TYPE,
                ArtifactKind::BuildScript => STOW_BUILD_SCRIPT_MEDIA_TYPE,
                ArtifactKind::Rlib
                | ArtifactKind::Dylib
                | ArtifactKind::Cdylib
                | ArtifactKind::Staticlib => STOW_DYLIB_MEDIA_TYPE,
            },
            sha256: String::new(),
            min_glibc: None,
        });
    }
    if parsed.emits_link() && parsed.produces_cdylib() {
        outputs.push(cdylib_output_spec(parsed, stable_parsed, host)?);
    }
    if parsed.emits_link() && parsed.produces_staticlib() {
        outputs.push(staticlib_output_spec(parsed, stable_parsed, host)?);
    }
    Ok(outputs)
}

fn cdylib_output_spec(
    parsed: &ParsedRustcArgs,
    stable_parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<LocalBuildOutput> {
    let source = parsed
        .output_cdylib_path(host)
        .map_err(stow_types::error::Error::msg)?
        .ok_or_else(|| {
            stow_types::stow_error!(
                "cdylib output path unavailable for crate {}",
                parsed.crate_name
            )
        })?;
    let file_name = output_file_name(
        &stable_parsed
            .output_cdylib_path(host)
            .map_err(stow_types::error::Error::msg)?
            .ok_or_else(|| {
                stow_types::stow_error!(
                    "stable cdylib output path unavailable for crate {}",
                    stable_parsed.crate_name
                )
            })?,
    )?;
    Ok(LocalBuildOutput {
        projection: None,
        source,
        file_name,
        media_type: STOW_CDYLIB_MEDIA_TYPE,
        sha256: String::new(),
        min_glibc: None,
    })
}

fn staticlib_output_spec(
    parsed: &ParsedRustcArgs,
    stable_parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<LocalBuildOutput> {
    let source = parsed
        .output_staticlib_path(host)
        .map_err(stow_types::error::Error::msg)?
        .ok_or_else(|| {
            stow_types::stow_error!(
                "staticlib output path unavailable for crate {}",
                parsed.crate_name
            )
        })?;
    let file_name = output_file_name(
        &stable_parsed
            .output_staticlib_path(host)
            .map_err(stow_types::error::Error::msg)?
            .ok_or_else(|| {
                stow_types::stow_error!(
                    "stable staticlib output path unavailable for crate {}",
                    stable_parsed.crate_name
                )
            })?,
    )?;
    Ok(LocalBuildOutput {
        projection: None,
        source,
        file_name,
        media_type: STOW_STATICLIB_MEDIA_TYPE,
        sha256: String::new(),
        min_glibc: None,
    })
}

/// Bind the compile's outputs before downstream units can consume them.
pub async fn hash_local_build_outputs(
    mut outputs: Vec<LocalBuildOutput>,
    witness: Option<crate::daemon::wrapper::ExpansionOutput>,
) -> stow_types::error::Result<(Vec<LocalBuildOutput>, Option<[u8; 32]>)> {
    tokio::task::spawn_blocking(move || {
        let digest = hash_outputs(&mut outputs, witness.as_ref())?;
        Ok((outputs, digest))
    })
    .await
    .wrap_err("join local build output hashing task")?
}

#[cfg(test)]
pub fn hash_local_build_outputs_sync(
    outputs: &mut [LocalBuildOutput],
) -> stow_types::error::Result<()> {
    hash_outputs(outputs, None).map(drop)
}

// Use the very bytes hashed for storage, without reopening a file that
// another compiler invocation could have replaced in the meantime.
fn hash_outputs(
    outputs: &mut [LocalBuildOutput],
    witness: Option<&crate::daemon::wrapper::ExpansionOutput>,
) -> stow_types::error::Result<Option<[u8; 32]>> {
    let mut digest = None;
    for output in outputs {
        let bytes = std::fs::read(&output.source)
            .wrap_err_with(|| format!("read staged cache file {}", output.source.display()))?;
        let file_hash: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&bytes).into();
        output.sha256 = hex::encode(file_hash);
        if let Some(witness) = witness
            && output.source.file_name() == Some(std::ffi::OsStr::new(witness.name()))
            && !bytes.is_empty()
        {
            use crate::daemon::wrapper::ExpansionOutput;
            digest = match witness {
                ExpansionOutput::Metadata(_) | ExpansionOutput::Archive(_) => Some(file_hash),
                ExpansionOutput::Dynamic(_) => witness.digest(&bytes),
            };
        }
        output.min_glibc = if is_linked_image_media_type(output.media_type) {
            stow_types::glibc::min_glibc_of_elf_bytes(&bytes).wrap_err_with(|| {
                format!(
                    "measure glibc floor for linked output {}",
                    output.source.display()
                )
            })?
        } else {
            None
        };
    }
    Ok(digest)
}

/// Stage a locally-built entry under a temp name in the process's staging
/// directory and rename it into place. Runs under the exclusive entry
/// lock, so a partial stage never lands: a failed stage drops the
/// `TempDir`, and a crash between rename and row insert leaves an orphan
/// `entry_dir` the next store removes. A process killed mid-stage leaves
/// the temp dir under `<version>/staging/<name>/`, which the
/// `prepare_local_cache` sweep reclaims.
fn write_local_build_entry_blocking(
    staging_dir: &Path,
    entry_dir: &Path,
    outputs: &[LocalBuildOutput],
    diagnostics: &RustcDiagnostics,
    dep_info_snapshot: Option<&crate::dep_info::DepInfoInputSnapshot>,
    replace_existing: bool,
) -> stow_types::error::Result<LocalEntryWrite> {
    let entry_name = entry_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            stow_types::stow_error!(
                "local artifact cache entry dir {} has no UTF-8 name",
                entry_dir.display()
            )
        })?;
    let tempdir = tempfile::Builder::new()
        .prefix(&format!("{entry_name}-"))
        .tempdir_in(staging_dir)
        .wrap_err_with(|| {
            format!(
                "create temp local cache directory for {}",
                entry_dir.display()
            )
        })?;
    let files_dir = tempdir.path().join("files");
    std::fs::create_dir_all(&files_dir)
        .wrap_err_with(|| format!("create local cache entry files dir {}", files_dir.display()))?;

    let mut written_outputs = Vec::with_capacity(outputs.len());
    let mut size_bytes = 0u64;
    for output in outputs {
        let dest = files_dir.join(&output.file_name);
        if let Some(archive) = &output.projection {
            use std::io::Write as _;
            std::fs::File::create_new(&dest)?.write_all(&archive.original)?;
        } else {
            crate::inject::clone_or_copy_new(&output.source, &dest).wrap_err_with(|| {
                format!(
                    "materialize {} into local cache entry",
                    output.source.display()
                )
            })?;
        }
        // The build path can change between compile finish and this copy.
        let len = verify_staged_output(&dest, &output.sha256)?;
        size_bytes = size_bytes.saturating_add(len);
        written_outputs.push(ArtifactBundleFile {
            file_name: output.file_name.clone(),
            media_type: output.media_type.to_owned(),
            sha256: output.sha256.clone(),
        });
    }
    let diag_bytes = write_entry_diagnostics_blocking(tempdir.path(), diagnostics)?;
    size_bytes = size_bytes.saturating_add(diag_bytes);
    if let Some(snapshot) = dep_info_snapshot {
        let encoded = serde_json::to_vec(snapshot).wrap_err("serialize dep-info input snapshot")?;
        let snapshot_path = tempdir
            .path()
            .join(crate::dep_info::DEP_INFO_INPUTS_FILE_NAME);
        std::fs::write(&snapshot_path, &encoded).wrap_err_with(|| {
            format!("write dep-info input snapshot {}", snapshot_path.display())
        })?;
        size_bytes = size_bytes.saturating_add(encoded.len() as u64);
    }

    if !entry_dir.exists() {
        std::fs::rename(tempdir.path(), entry_dir).wrap_err_with(|| {
            format!(
                "move local artifact cache entry {} into place at {}",
                tempdir.path().display(),
                entry_dir.display()
            )
        })?;
        let _ = tempdir.keep();
    } else if replace_existing {
        let trash_holder = tempfile::Builder::new()
            .prefix(&format!("{entry_name}-replaced-"))
            .tempdir_in(staging_dir)
            .wrap_err_with(|| {
                format!(
                    "create replacement trash holder for {}",
                    entry_dir.display()
                )
            })?;
        let trash_dir = trash_holder.path().join("old");
        std::fs::rename(entry_dir, &trash_dir).wrap_err_with(|| {
            format!(
                "move stale local artifact cache entry {} aside before replacement",
                entry_dir.display()
            )
        })?;
        if let Err(error) = std::fs::rename(tempdir.path(), entry_dir) {
            let _ = std::fs::rename(&trash_dir, entry_dir);
            return Err(error).wrap_err_with(|| {
                format!(
                    "replace local artifact cache entry {} with {}",
                    entry_dir.display(),
                    tempdir.path().display()
                )
            });
        }
        let _ = tempdir.keep();
        drop(trash_holder);
    }
    Ok(LocalEntryWrite {
        outputs: written_outputs,
        size_bytes,
    })
}

/// Remote-bucket address for a local-populated direct dependency so a consumer
/// pulled from the bucket can also pull missing closure dependencies before
/// giving up on the parent entry (`stow#1881`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct DependencyBucketRef {
    /// Local tier directory name (`local-crates-io` or `local`).
    pub tier: String,
    /// Target triple of the dependency artifact.
    pub target: String,
    /// Full immutable entry key in the bucket (`{c_metadata}-f<fp16>`).
    pub entry_key: String,
    /// Local fingerprint of the dependency artifact.
    pub local_fingerprint: String,
}

/// One entry in `dependency_instances_json`: which instance of a direct
/// dependency a stored artifact was compiled against — the
/// [`outputs_instance_digest`] of the dep entry's recorded outputs at
/// store time. A served hit is sound only while the dep's current entry
/// still carries that instance (stow#836).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct DependencyInstanceIdentity {
    /// The target that owns this direct edge (host for a macro).
    pub target: String,
    /// Crate name as known to crates.io.
    pub crate_name: String,
    /// Blake3 compile key of the dependency's cache entry.
    pub compile_key: String,
    /// Instance digest of the dependency's cache entry when the store
    /// verified the binding.
    pub instance: String,
    /// Remote-bucket lookup reference when the dependency lives in a
    /// bucket-backed local tier (`LocalCratesIo` or `Local`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_ref: Option<DependencyBucketRef>,
}

impl DependencyInstanceIdentity {
    /// Sort and deduplicate a list of identities into canonical order —
    /// the same order [`DependencyCompileKeyIdentity::canonicalize_list`]
    /// gives the parallel column.
    pub fn canonicalize_list(mut identities: Vec<Self>) -> Vec<Self> {
        identities.sort();
        identities.dedup();
        identities
    }
}

/// A dependency's current cache entry reduced to what the store's instance
/// check reads.
struct DependencyEntryInstance {
    tier: CacheTier,
    target: String,
    entry_key: String,
    local_fingerprint: String,
    compile_key: String,
    relative_dir: String,
    instance: String,
    scoped: bool,
}

struct DependencyEntryInstanceWithMeta {
    c_metadata: String,
    instance: DependencyEntryInstance,
}

struct TierEntryOutputs {
    c_metadata: String,
    target: String,
    local_fingerprint: String,
    compile_key: String,
    relative_dir: String,
    outputs: Vec<(i64, String)>,
}

async fn load_tier_entries(
    config: &StowConfig,
    tier: CacheTier,
    rustc_version: &str,
    sql: &str,
    targets: &[&str],
    c_metadatas: &[&str],
) -> stow_types::error::Result<Vec<DependencyEntryInstanceWithMeta>> {
    let Some(connection) = config.existing_tier_db_read_pool(tier).await? else {
        return Ok(Vec::new());
    };
    let mut query = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            String,
            String,
            String,
            Option<i64>,
            Option<String>,
        ),
    >(sqlx::AssertSqlSafe(sql))
    .bind(rustc_version);
    for target in targets {
        query = query.bind(*target);
    }
    for c_metadata in c_metadatas {
        query = query.bind(*c_metadata);
    }
    let rows = query.fetch_all(&connection).await?;
    let mut tier_entries: BTreeMap<String, TierEntryOutputs> = BTreeMap::new();
    for (
        c_metadata,
        target,
        cache_key,
        compile_key,
        relative_dir,
        local_fingerprint,
        ordinal,
        sha256,
    ) in rows
    {
        let entry = tier_entries
            .entry(cache_key)
            .or_insert_with(|| TierEntryOutputs {
                c_metadata,
                target,
                local_fingerprint,
                compile_key,
                relative_dir,
                outputs: Vec::new(),
            });
        if let Some(sha256) = sha256 {
            entry.outputs.push((ordinal.unwrap_or(0), sha256));
        }
    }
    let mut instances = Vec::new();
    for (cache_key, tier_entry) in tier_entries {
        let TierEntryOutputs {
            c_metadata,
            target,
            local_fingerprint,
            compile_key,
            relative_dir,
            outputs: mut sha256s,
        } = tier_entry;
        if !config
            .tier_version_dir(tier, rustc_version)
            .join(&relative_dir)
            .exists()
        {
            continue;
        }
        sha256s.sort_by_key(|(ordinal, _)| *ordinal);
        let entry_key = entry_key_from_cache_key(&target, &cache_key)?.to_owned();
        let scoped = LocalEntryKey::is_env_scoped_entry_key(&entry_key);
        let instance = outputs_instance_digest(sha256s.iter().map(|(_, sha256)| sha256.as_str()));
        instances.push(DependencyEntryInstanceWithMeta {
            c_metadata,
            instance: DependencyEntryInstance {
                tier,
                target,
                entry_key,
                local_fingerprint,
                compile_key,
                relative_dir,
                instance,
                scoped,
            },
        });
    }
    Ok(instances)
}

/// The current cache entries for a local build's direct dependencies across
/// the enabled cache tiers (`CratesIo` preferred over `LocalCratesIo` and
/// `Local`), including env-scoped variants sharing the same base `c_metadata`
/// (stow#1857).
async fn load_dependency_entry_instances(
    config: &StowConfig,
    build: &LocalBuildArtifact,
    host: &str,
) -> stow_types::error::Result<BTreeMap<String, Vec<DependencyEntryInstance>>> {
    if build.dependencies.externs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let targets: Vec<&str> = [build.target.as_str(), host]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let c_metadatas: Vec<&str> = build
        .dependencies
        .externs
        .iter()
        .map(|extern_dep| extern_dep.c_metadata.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let target_placeholders = targets.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
    let meta_placeholders = c_metadatas
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    // Omit `ORDER BY e.cache_key, o.ordinal` so SQLite uses
    // `idx_artifact_cache_entries_c_metadata(rustc_version, target, c_metadata)`
    // instead of scanning every entry for `rustc_version`; grouping into
    // `BTreeMap` and sorting each entry's outputs by `o.ordinal` preserves the
    // exact same order in Rust.
    let sql = format!(
        "SELECT e.c_metadata, e.target, e.cache_key, e.compile_key, e.relative_dir, e.local_fingerprint, o.ordinal, o.sha256 \
         FROM artifact_cache_entries e \
         LEFT JOIN artifact_cache_outputs o \
             ON o.rustc_version = e.rustc_version AND o.cache_key = e.cache_key \
         WHERE e.rustc_version = ? AND e.target IN ({target_placeholders}) \
           AND e.c_metadata IN ({meta_placeholders})"
    );
    let mut resolved: BTreeMap<String, Vec<DependencyEntryInstance>> = BTreeMap::new();
    for tier in enabled_lookup_tiers(config) {
        let entries = load_tier_entries(
            config,
            tier,
            &build.rustc_version,
            &sql,
            &targets,
            &c_metadatas,
        )
        .await?;
        for entry in entries {
            resolved
                .entry(entry.c_metadata)
                .or_default()
                .push(entry.instance);
        }
    }
    Ok(resolved)
}

fn output_file_name(path: &Path) -> stow_types::error::Result<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            stow_types::stow_error!(
                "rustc output path {} has no UTF-8 file name",
                path.display()
            )
        })
}

fn verify_staged_output(path: &Path, expected: &str) -> stow_types::error::Result<u64> {
    let (actual, len) = sha256_file_bytes(path)?;
    if actual != expected {
        return Err(stow_types::stow_error!(
            "staged output {} has SHA-256 {actual}, expected {expected}",
            path.display()
        ));
    }
    Ok(len)
}

fn sha256_file_bytes(path: &Path) -> stow_types::error::Result<(String, u64)> {
    std::fs::File::open(path)
        .and_then(|file| sha256_open_file(&file))
        .wrap_err_with(|| format!("read staged cache file {}", path.display()))
}

/// Digest and length of the same byte stream from a freshly opened file.
pub fn sha256_open_file(file: &std::fs::File) -> std::io::Result<(String, u64)> {
    use sha2::Digest as _;
    use std::io::BufRead as _;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = sha2::Sha256::new();
    let mut len = 0;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        hasher.update(chunk);
        let read = chunk.len();
        len += read as u64;
        reader.consume(read);
    }
    Ok((hex::encode(hasher.finalize()), len))
}

async fn remove_cached_bundle_locked(
    db: &DbPools,
    version_dir: &Path,
    rustc_version: &str,
    cache_key: &str,
    rejected: Option<same_file::Handle>,
    matches: impl FnOnce(&ArtifactCacheEntryRow) -> bool,
) -> stow_types::error::Result<()> {
    // Acquire the exclusive lock BEFORE deleting the row: if another process
    // holds a lease we bail with the entry fully intact, instead of having to
    // reconstruct the row (a reconstruction that historically drifted from
    // the canonical insert and silently dropped dependency metadata columns).
    let Some(eviction_lock) = tokio::task::spawn_blocking({
        let version_dir = version_dir.to_path_buf();
        let cache_key = cache_key.to_owned();
        move || try_acquire_entry_exclusive_lock(&version_dir, &cache_key)
    })
    .await
    .wrap_err("join remove_cached_bundle lock task")??
    else {
        return Err(stow_types::stow_error!(
            "artifact cache entry {cache_key} is in use by another stow process"
        ));
    };
    let Some(entry) = load_artifact_cache_entry(&db.read, rustc_version, cache_key).await? else {
        return Ok(());
    };
    if !matches(&entry) {
        return Ok(());
    }
    let entry_dir = version_dir.join(&entry.relative_dir);
    if let Some(rejected) = rejected {
        let path = entry_dir.clone();
        let unchanged = tokio::task::spawn_blocking(move || {
            same_file::Handle::from_path(path).map(|current| current == rejected)
        })
        .await
        .wrap_err("join entry identity comparison")??;
        if !unchanged {
            return Ok(());
        }
    }
    delete_artifact_cache_entry(&db.write, rustc_version, cache_key).await?;
    if entry_dir.exists() {
        tokio::task::spawn_blocking({
            let entry_dir = entry_dir.clone();
            move || {
                stow_types::fs::remove_dir_all(&entry_dir).wrap_err_with(|| {
                    format!("remove cached artifact entry {}", entry_dir.display())
                })
            }
        })
        .await
        .wrap_err("join remove_cached_bundle remove_dir task")??;
    }
    drop(eviction_lock);
    Ok(())
}

/// The entry the store that just ran shields from its own eviction
/// pass: it already joined the shared budget, and being its own pass's
/// first victim serves no one.
enum ProtectedEntry<'a> {
    None,
    Rustc(CacheTier, &'a str),
    Cc(&'a str),
}

impl ProtectedEntry<'_> {
    fn matches(&self, candidate: &EvictionCandidate) -> bool {
        match (self, &candidate.location) {
            (Self::Rustc(tier, key), EvictionLocation::Rustc) => {
                *tier == candidate.tier && *key == candidate.cache_key
            }
            (Self::Cc(key), EvictionLocation::Cc) => {
                candidate.tier == CacheTier::Local && *key == candidate.cache_key
            }
            _ => false,
        }
    }
}

/// Where an eviction candidate's bytes live.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EvictionLocation {
    /// An `artifact_cache_entries` row; its `relative_dir` in the pass's
    /// listing names the entry dir under `<tier>/<version>`.
    Rustc,
    /// A `cc_cache_entries` row; the object file is `local/cc/<key>.o`.
    Cc,
}

impl EvictionLocation {
    /// Deterministic order between candidates tied on stamp and key.
    const fn rank(self) -> u8 {
        match self {
            Self::Rustc => 0,
            Self::Cc => 1,
        }
    }
}

/// One entry under the `artifact_cache_max_bytes` budget at its place in
/// the three-tier eviction order (`crates-io > local-crates-io > local`):
/// shared entries last, then `tier` (`CratesIo < LocalCratesIo < Local`),
/// then `last_accessed_ms`, `cache_key`, and `location`.
struct EvictionCandidate {
    tier: CacheTier,
    cache_key: String,
    shared: bool,
    shared_measured_ms: i64,
    last_accessed_ms: u64,
    location: EvictionLocation,
    path: PathBuf,
}

impl EvictionCandidate {
    /// Re-measure the candidate's shared bytes and record them on its row.
    /// Returns whether any byte is shared, or None if the row changed.
    async fn measure(
        &self,
        connection: &sqlx::SqlitePool,
        rustc_version: &str,
    ) -> stow_types::error::Result<Option<bool>> {
        let path = self.path.clone();
        let shared_bytes = tokio::task::spawn_blocking(move || {
            crate::reclaimable::shared_bytes(&path)
                .wrap_err_with(|| format!("measure shared bytes of {}", path.display()))
        })
        .await
        .wrap_err("join eviction candidate measure task")??;
        let updated = record_shared_bytes(
            &mut *connection.acquire().await?,
            rustc_version,
            &self.cache_key,
            self.location,
            (self.last_accessed_ms, self.shared_measured_ms),
            shared_bytes,
            now_millis(),
        )
        .await?;
        Ok(updated.then_some(shared_bytes > 0))
    }
}

/// Write a measurement onto an entry's row; the totals' triggers carry
/// the change into `shared_bytes` of the budget.
async fn record_shared_bytes(
    connection: &mut sqlx::SqliteConnection,
    rustc_version: &str,
    cache_key: &str,
    location: EvictionLocation,
    (accessed, previous): (u64, i64),
    shared_bytes: u64,
    measured_ms: u64,
) -> stow_types::error::Result<bool> {
    let accessed = db_int::<_, i64>(accessed, "cache entry last access")?;
    let shared_bytes = db_int::<_, i64>(shared_bytes, "cache entry shared_bytes")?;
    let measured_ms = db_int::<_, i64>(measured_ms, "cache entry shared_measured_ms")?;
    let update = match location {
        EvictionLocation::Rustc => {
            sqlx::query(
                "UPDATE artifact_cache_entries \
                 SET shared_bytes = ?, shared_measured_ms = ? \
                 WHERE rustc_version = ? AND cache_key = ? AND last_accessed_ms = ? AND shared_measured_ms = ?",
            )
            .bind(shared_bytes)
            .bind(measured_ms)
            .bind(rustc_version)
            .bind(cache_key)
            .bind(accessed).bind(previous)
            .execute(&mut *connection)
            .await?
        }
        EvictionLocation::Cc => {
            sqlx::query(
                "UPDATE cc_cache_entries SET shared_bytes = ?, shared_measured_ms = ? \
                 WHERE cache_key = ? AND last_accessed_ms = ? AND shared_measured_ms = ?",
            )
            .bind(shared_bytes)
            .bind(measured_ms)
            .bind(cache_key)
            .bind(accessed).bind(previous)
            .execute(&mut *connection)
            .await?
        }
    };
    Ok(update.rows_affected() == 1)
}

/// Post-store eviction for a C/C++ object store under `local/cc/`.
pub async fn evict_after_cc_store(
    config: &StowConfig,
    cache_key: &str,
) -> stow_types::error::Result<()> {
    let host_connection = config.state_db_read_pool().await?;
    let rustc_version: Option<String> =
        sqlx::query_scalar("SELECT value FROM metadata_values WHERE key = 'active_rustc_version'")
            .fetch_optional(&host_connection)
            .await?;
    let rustc_version = rustc_version.unwrap_or_default();
    evict_entries(config, &rustc_version, &ProtectedEntry::Cc(cache_key)).await
}

/// Evict entries inside a single `tier` down to `max_bytes` (used when an
/// archive policy gives a transitional tier such as `local-crates-io/` a
/// tighter per-tier ceiling than the global budget).
pub async fn evict_tier_to_max_bytes(
    config: &StowConfig,
    tier: CacheTier,
    max_bytes: u64,
) -> stow_types::error::Result<()> {
    let Some(pool) = config.existing_tier_db_read_pool(tier).await? else {
        return Ok(());
    };
    let rustc_version: Option<String> =
        sqlx::query_scalar("SELECT value FROM tier_metadata WHERE key = 'active_rustc_version'")
            .fetch_optional(&pool)
            .await?;
    let rustc_version = match rustc_version {
        Some(v) => v,
        None => sqlx::query_scalar::<_, String>(
            "SELECT rustc_version FROM artifact_cache_totals ORDER BY total_bytes DESC LIMIT 1",
        )
        .fetch_optional(&pool)
        .await?
        .unwrap_or_default(),
    };
    evict_entries_in_scope(
        config,
        &[tier],
        &rustc_version,
        max_bytes,
        EvictionBudgetMetric::Logical,
        &ProtectedEntry::None,
    )
    .await
}

type TieredKey = (CacheTier, String);

/// One entry of the closure walk: what an eviction pass needs of an
/// `artifact_cache_entries` row besides its LRU position.
#[derive(Clone)]
struct GraphRow {
    relative_dir: String,
    size_bytes: u64,
    compile_key: String,
}

/// Cross-tier dependency-closure view of one eviction pass (stow#1005,
/// stow#1053): a victim in `crates-io/` or `local-crates-io/` carries out
/// every entry across the active tiers whose dependency `compile_key`
/// would lose its last provider, while nothing in the protected entry's
/// transitive dependency closure across tiers may be evicted.
struct ClosureGraph<'a> {
    pools: &'a [(CacheTier, sqlx::SqlitePool)],
    rustc_version: &'a str,
    rows: BTreeMap<TieredKey, Option<GraphRow>>,
    providers: BTreeMap<String, BTreeSet<TieredKey>>,
    dependents_of: BTreeMap<String, BTreeSet<TieredKey>>,
}

impl<'a> ClosureGraph<'a> {
    fn new(pools: &'a EvictionPools, rustc_version: &'a str) -> Self {
        Self {
            pools: &pools.readers,
            rustc_version,
            rows: BTreeMap::new(),
            providers: BTreeMap::new(),
            dependents_of: BTreeMap::new(),
        }
    }

    fn pool(&self, tier: CacheTier) -> Option<&'a sqlx::SqlitePool> {
        self.pools
            .iter()
            .find_map(|(candidate, pool)| (*candidate == tier).then_some(pool))
    }

    async fn row(&mut self, key: &TieredKey) -> stow_types::error::Result<Option<GraphRow>> {
        if let Some(row) = self.rows.get(key) {
            return Ok(row.clone());
        }
        let Some(connection) = self.pool(key.0) else {
            self.rows.insert(key.clone(), None);
            return Ok(None);
        };
        let row = sqlx::query_as::<_, (String, i64, String)>(
            "SELECT relative_dir, size_bytes, compile_key FROM artifact_cache_entries \
             WHERE rustc_version = ? AND cache_key = ?",
        )
        .bind(self.rustc_version)
        .bind(&key.1)
        .fetch_optional(connection)
        .await?
        .map(|(relative_dir, size_bytes, compile_key)| {
            Ok::<_, stow_types::error::Error>(GraphRow {
                relative_dir,
                size_bytes: db_int(size_bytes, "artifact cache entry size_bytes")?,
                compile_key,
            })
        })
        .transpose()?;
        self.rows.insert(key.clone(), row.clone());
        Ok(row)
    }

    // Traverse one level at a time. Each phase has at most one query
    // per open tier, independent of the number of entries at that level.
    async fn dependency_keys(
        &self,
        frontier: &[TieredKey],
    ) -> stow_types::error::Result<BTreeSet<String>> {
        let queries = self.pools.iter().filter_map(|(tier, connection)| {
            let keys: Vec<_> = frontier
                .iter()
                .filter_map(|(t, k)| (t == tier).then_some(k))
                .collect();
            if keys.is_empty() {
                return None;
            }
            Some(async move {
                let keys = sqlx::query_scalar::<_, String>(
                    "SELECT dependency_compile_key FROM artifact_cache_dependencies \
                     WHERE rustc_version = ? AND cache_key IN (SELECT value FROM json_each(?))",
                )
                .bind(self.rustc_version)
                .bind(serde_json::to_string(&keys)?)
                .fetch_all(connection)
                .await?;
                Ok::<_, stow_types::error::Error>(keys)
            })
        });
        Ok(futures_util::future::try_join_all(queries)
            .await?
            .into_iter()
            .flatten()
            .collect())
    }

    async fn load_providers(&mut self, keys: &BTreeSet<String>) -> stow_types::error::Result<()> {
        let missing: Vec<_> = keys
            .iter()
            .filter(|k| !self.providers.contains_key(*k))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let encoded = serde_json::to_string(&missing)?;
        let queries = self.pools.iter().map(async |(tier, connection)| {
            let rows = sqlx::query_as::<_, (String, String)>(
                "SELECT compile_key, cache_key FROM artifact_cache_entries \
                 WHERE rustc_version = ? AND compile_key IN (SELECT value FROM json_each(?))",
            )
            .bind(self.rustc_version)
            .bind(&encoded)
            .fetch_all(connection)
            .await?;
            Ok::<_, sqlx::Error>((*tier, rows))
        });
        let levels = futures_util::future::try_join_all(queries).await?;
        for key in missing {
            self.providers.insert(key.clone(), BTreeSet::new());
        }
        for (tier, rows) in levels {
            for (compile_key, cache_key) in rows {
                self.providers
                    .entry(compile_key)
                    .or_default()
                    .insert((tier, cache_key));
            }
        }
        Ok(())
    }

    async fn dependents(
        &mut self,
        compile_key: &str,
    ) -> stow_types::error::Result<BTreeSet<TieredKey>> {
        if let Some(dependents) = self.dependents_of.get(compile_key) {
            return Ok(dependents.clone());
        }
        let queries = self.pools.iter().map(async |(tier, connection)| {
            let keys: Vec<String> = sqlx::query_scalar(
                "SELECT cache_key FROM artifact_cache_dependencies \
                 WHERE rustc_version = ? AND dependency_compile_key = ?",
            )
            .bind(self.rustc_version)
            .bind(compile_key)
            .fetch_all(connection)
            .await?;
            Ok::<_, sqlx::Error>(keys.into_iter().map(move |key| (*tier, key)))
        });
        let dependents: BTreeSet<_> = futures_util::future::try_join_all(queries)
            .await?
            .into_iter()
            .flatten()
            .collect();
        self.dependents_of
            .insert(compile_key.to_owned(), dependents.clone());
        Ok(dependents)
    }

    async fn untouchable_closure(
        &mut self,
        protected_key: TieredKey,
    ) -> stow_types::error::Result<BTreeSet<TieredKey>> {
        let mut closure = BTreeSet::from([protected_key.clone()]);
        let mut frontier = vec![protected_key];
        while !frontier.is_empty() {
            let keys = self.dependency_keys(&frontier).await?;
            self.load_providers(&keys).await?;
            frontier.clear();
            for key in keys {
                for provider in &self.providers[&key] {
                    if closure.insert(provider.clone()) {
                        frontier.push(provider.clone());
                    }
                }
            }
        }
        Ok(closure)
    }

    async fn victim_group(
        &mut self,
        victim: TieredKey,
        evicted: &BTreeSet<TieredKey>,
        untouchable: &BTreeSet<TieredKey>,
    ) -> stow_types::error::Result<Option<BTreeSet<TieredKey>>> {
        let mut group = BTreeSet::from([victim.clone()]);
        let mut frontier = vec![victim];
        while let Some(member) = frontier.pop() {
            let Some(row) = self.row(&member).await? else {
                continue;
            };
            if !self.providers.contains_key(&row.compile_key) {
                self.load_providers(&BTreeSet::from([row.compile_key.clone()]))
                    .await?;
            }
            let last_provider = self.providers[&row.compile_key]
                .iter()
                .all(|provider| group.contains(provider) || evicted.contains(provider));
            if !last_provider {
                continue;
            }
            for dependent in self.dependents(&row.compile_key).await? {
                if group.contains(&dependent) || evicted.contains(&dependent) {
                    continue;
                }
                if untouchable.contains(&dependent) {
                    return Ok(None);
                }
                group.insert(dependent.clone());
                frontier.push(dependent);
            }
        }
        Ok(Some(group))
    }

    async fn group_members(
        &mut self,
        group: &BTreeSet<TieredKey>,
    ) -> stow_types::error::Result<(Vec<(CacheTier, String, String)>, u64)> {
        let mut members = Vec::with_capacity(group.len());
        let mut bytes = 0u64;
        for key in group {
            if let Some(row) = self.row(key).await? {
                bytes = bytes.saturating_add(row.size_bytes);
                members.push((key.0, key.1.clone(), row.relative_dir));
            }
        }
        Ok((members, bytes))
    }
}

const EVICTION_BATCH: i64 = 64;
const SHARE_REFRESH_INTERVAL_MS: u64 = LRU_STAMP_INTERVAL_MS;

#[derive(Clone, Copy, Default)]
struct ResidentBytes {
    logical: u64,
    shared: u64,
}

impl ResidentBytes {
    const fn reclaimable(self) -> u64 {
        self.logical.saturating_sub(self.shared)
    }
}

async fn resident_bytes_across(
    pools: &[(CacheTier, sqlx::SqlitePool)],
    rustc_version: &str,
) -> stow_types::error::Result<ResidentBytes> {
    // At most one query for each of CacheTier::ALL.
    let totals = futures_util::future::try_join_all(pools.iter().map(async |(_, connection)| {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT COALESCE(rustc.total_bytes, 0) + cc.total_bytes, \
                    COALESCE(rustc.shared_bytes, 0) + cc.shared_bytes \
             FROM cc_cache_totals AS cc \
             LEFT JOIN artifact_cache_totals AS rustc ON rustc.rustc_version = ?",
        )
        .bind(rustc_version)
        .fetch_one(connection)
        .await
    }))
    .await?;
    let mut total = ResidentBytes::default();
    for (logical, shared) in totals {
        total.logical = total
            .logical
            .saturating_add(db_int(logical, "artifact cache resident bytes")?);
        total.shared = total
            .shared
            .saturating_add(db_int(shared, "artifact cache shared bytes")?);
    }
    Ok(total)
}

async fn refresh_stale_shares_across(
    config: &StowConfig,
    pools: &[(CacheTier, sqlx::SqlitePool)],
    writers: &[(CacheTier, sqlx::SqlitePool)],
    rustc_version: &str,
) -> stow_types::error::Result<()> {
    let now = now_millis();
    let stale_before = db_int::<_, i64>(
        now.saturating_sub(SHARE_REFRESH_INTERVAL_MS),
        "share refresh cutoff",
    )?;
    let cc_dir = config.cc_cache_dir();
    // Each tier owns its catalog. The refresh has at most one job per
    // tier and each query is bounded by EVICTION_BATCH.
    futures_util::future::try_join_all(pools.iter().map(async |(tier, connection)| {
        let version_dir = config.tier_version_dir(*tier, rustc_version);
        let rustc_rows = sqlx::query_as::<_, (String, String, i64)>(
            "SELECT cache_key, relative_dir, shared_measured_ms FROM artifact_cache_entries \
             WHERE rustc_version = ? AND shared_bytes > 0 AND shared_measured_ms < ? \
             ORDER BY shared_measured_ms LIMIT ?",
        )
        .bind(rustc_version)
        .bind(stale_before)
        .bind(EVICTION_BATCH)
        .fetch_all(connection);
        let cc_rows = async {
            if *tier == CacheTier::Local {
                sqlx::query_as::<_, (String, i64)>(
                    "SELECT cache_key, shared_measured_ms FROM cc_cache_entries \
                 WHERE shared_bytes > 0 AND shared_measured_ms < ? \
                 ORDER BY shared_measured_ms LIMIT ?",
                )
                .bind(stale_before)
                .bind(EVICTION_BATCH)
                .fetch_all(connection)
                .await
            } else {
                Ok(Vec::new())
            }
        };
        let (rustc_rows, cc_rows) = tokio::try_join!(rustc_rows, cc_rows)?;
        if rustc_rows.is_empty() && cc_rows.is_empty() {
            return Ok::<_, stow_types::error::Error>(());
        }
        let cc_dir_for_tier = cc_dir.clone();
        let measured = tokio::task::spawn_blocking(move || {
            let mut measured = ShareRefresh::default();
            for (key, dir, stamp) in rustc_rows {
                measured
                    .rustc
                    .insert(key, (stamp, measure_share(&version_dir.join(dir))?));
            }
            for (key, stamp) in cc_rows {
                let path = crate::cc::cc_object_path(&cc_dir_for_tier, &key);
                measured.cc.insert(key, (stamp, measure_share(&path)?));
            }
            Ok::<_, stow_types::error::Error>(measured)
        })
        .await
        .wrap_err("join share refresh task")??;
        let (_, writer) = writers
            .iter()
            .find(|(t, _)| t == tier)
            .expect("each catalog has both pools");
        measured.commit(writer, rustc_version, now).await
    }))
    .await?;
    Ok(())
}

fn measure_share(path: &Path) -> stow_types::error::Result<i64> {
    let shared = crate::reclaimable::shared_bytes(path)
        .wrap_err_with(|| format!("measure shared bytes of {}", path.display()))?;
    db_int(shared, "cache entry shared_bytes")
}

/// Each value is the observed measurement time and the new byte count.
/// A concurrent refresh advances the stamp. Replacing an entry resets its
/// share to zero. Neither row may take the earlier filesystem observation.
#[derive(Default)]
struct ShareRefresh {
    rustc: BTreeMap<String, (i64, i64)>,
    cc: BTreeMap<String, (i64, i64)>,
}

impl ShareRefresh {
    async fn commit(
        &self,
        writer: &sqlx::SqlitePool,
        rustc_version: &str,
        now: u64,
    ) -> stow_types::error::Result<()> {
        let now = db_int::<_, i64>(now, "share refresh timestamp")?;
        let rustc = (!self.rustc.is_empty())
            .then(|| serde_json::to_string(&self.rustc))
            .transpose()?;
        let cc = (!self.cc.is_empty())
            .then(|| serde_json::to_string(&self.cc))
            .transpose()?;
        let mut tx = writer.begin().await?;
        if let Some(rows) = rustc {
            // Bind both parts of the primary key through the small batch.
            // A separate version predicate can scan every row for that rustc.
            sqlx::query(
                "WITH m AS MATERIALIZED (SELECT key, value, ? AS version FROM json_each(?)) \
                 UPDATE artifact_cache_entries SET shared_bytes = json_extract(m.value, '$[1]'), shared_measured_ms = ? \
                 FROM m WHERE rustc_version = m.version AND cache_key = m.key \
                 AND shared_bytes > 0 AND shared_measured_ms = json_extract(m.value, '$[0]')"
            )
            .bind(rustc_version)
            .bind(rows)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(rows) = cc {
            sqlx::query(
                "UPDATE cc_cache_entries SET shared_bytes = json_extract(m.value, '$[1]'), shared_measured_ms = ? \
                 FROM json_each(?) AS m WHERE cache_key = m.key \
                 AND shared_bytes > 0 AND shared_measured_ms = json_extract(m.value, '$[0]')"
            ).bind(now).bind(rows).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

/// Cursor in the global eviction order:
/// `(shared, tier, last_accessed_ms, cache_key, location)`.
struct EvictionPosition {
    shared: i64,
    tier: CacheTier,
    last_accessed_ms: i64,
    cache_key: String,
    location: EvictionLocation,
}

impl EvictionPosition {
    const START: Self = Self {
        shared: -1,
        tier: CacheTier::CratesIo,
        last_accessed_ms: 0,
        cache_key: String::new(),
        location: EvictionLocation::Cc,
    };

    fn of(candidate: &EvictionCandidate) -> stow_types::error::Result<Self> {
        Ok(Self {
            shared: i64::from(candidate.shared),
            tier: candidate.tier,
            last_accessed_ms: db_int(
                candidate.last_accessed_ms,
                "eviction cursor last_accessed_ms",
            )?,
            cache_key: candidate.cache_key.clone(),
            location: candidate.location,
        })
    }
}

async fn query_tier_rustc_candidates(
    tier: CacheTier,
    connection: &sqlx::SqlitePool,
    version_dir: &Path,
    rustc_version: &str,
    after: &EvictionPosition,
) -> stow_types::error::Result<Vec<EvictionCandidate>> {
    let rustc_rows: Vec<(String, String, bool, i64, i64)> = match tier.cmp(&after.tier) {
        std::cmp::Ordering::Less => {
            sqlx::query_as(
                "SELECT cache_key, relative_dir, shared, last_accessed_ms, shared_measured_ms \
                 FROM artifact_cache_entries \
                 WHERE rustc_version = ? AND shared > ? \
                 ORDER BY shared, last_accessed_ms, cache_key LIMIT ?",
            )
            .bind(rustc_version)
            .bind(after.shared)
            .bind(EVICTION_BATCH)
            .fetch_all(connection)
            .await?
        }
        std::cmp::Ordering::Equal => {
            sqlx::query_as(
                "SELECT cache_key, relative_dir, shared, last_accessed_ms, shared_measured_ms \
                 FROM artifact_cache_entries \
                 WHERE rustc_version = ? \
                   AND (shared, last_accessed_ms, cache_key) > (?, ?, ?) \
                 ORDER BY shared, last_accessed_ms, cache_key LIMIT ?",
            )
            .bind(rustc_version)
            .bind(after.shared)
            .bind(after.last_accessed_ms)
            .bind(&after.cache_key)
            .bind(EVICTION_BATCH)
            .fetch_all(connection)
            .await?
        }
        std::cmp::Ordering::Greater => {
            sqlx::query_as(
                "SELECT cache_key, relative_dir, shared, last_accessed_ms, shared_measured_ms \
                 FROM artifact_cache_entries \
                 WHERE rustc_version = ? AND shared >= ? \
                 ORDER BY shared, last_accessed_ms, cache_key LIMIT ?",
            )
            .bind(rustc_version)
            .bind(after.shared)
            .bind(EVICTION_BATCH)
            .fetch_all(connection)
            .await?
        }
    };
    rustc_rows
        .into_iter()
        .map(
            |(cache_key, relative_dir, shared, last_accessed_ms, shared_measured_ms)| {
                Ok(EvictionCandidate {
                    tier,
                    cache_key,
                    shared,
                    shared_measured_ms,
                    last_accessed_ms: db_int(
                        last_accessed_ms,
                        "eviction candidate last_accessed_ms",
                    )?,
                    location: EvictionLocation::Rustc,
                    path: version_dir.join(relative_dir),
                })
            },
        )
        .collect()
}

/// Fetch the next `EVICTION_BATCH` candidates strictly after `after` in
/// `(shared, tier, last_accessed_ms, cache_key, location)` order.
async fn next_eviction_candidates(
    config: &StowConfig,
    pools: &[(CacheTier, sqlx::SqlitePool)],
    rustc_version: &str,
    after: &EvictionPosition,
) -> stow_types::error::Result<Vec<EvictionCandidate>> {
    let cc_dir = config.cc_cache_dir();
    let mut candidates = Vec::new();
    for (tier, connection) in pools {
        let version_dir = config.tier_version_dir(*tier, rustc_version);
        candidates.extend(
            query_tier_rustc_candidates(*tier, connection, &version_dir, rustc_version, after)
                .await?,
        );
        if *tier == CacheTier::Local {
            let cc_rows: Vec<(String, bool, i64, i64)> = if after.tier < CacheTier::Local {
                sqlx::query_as(
                    "SELECT cache_key, shared, last_accessed_ms, shared_measured_ms FROM cc_cache_entries \
                     WHERE shared >= ? \
                     ORDER BY shared, last_accessed_ms, cache_key LIMIT ?",
                )
                .bind(after.shared)
                .bind(EVICTION_BATCH)
                .fetch_all(connection)
                .await?
            } else {
                let comparison = match after.location {
                    EvictionLocation::Rustc => ">=",
                    EvictionLocation::Cc => ">",
                };
                sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT cache_key, shared, last_accessed_ms, shared_measured_ms FROM cc_cache_entries \
                     WHERE (shared, last_accessed_ms, cache_key) {comparison} (?, ?, ?) \
                     ORDER BY shared, last_accessed_ms, cache_key LIMIT ?"
                )))
                .bind(after.shared)
                .bind(after.last_accessed_ms)
                .bind(&after.cache_key)
                .bind(EVICTION_BATCH)
                .fetch_all(connection)
                .await?
            };
            for (cache_key, shared, last_accessed_ms, shared_measured_ms) in cc_rows {
                candidates.push(EvictionCandidate {
                    tier: CacheTier::Local,
                    path: crate::cc::cc_object_path(&cc_dir, &cache_key),
                    cache_key,
                    shared,
                    shared_measured_ms,
                    last_accessed_ms: db_int(
                        last_accessed_ms,
                        "eviction candidate last_accessed_ms",
                    )?,
                    location: EvictionLocation::Cc,
                });
            }
        }
    }

    candidates.sort_by(|left, right| {
        (left.shared, left.tier, left.last_accessed_ms)
            .cmp(&(right.shared, right.tier, right.last_accessed_ms))
            .then_with(|| left.cache_key.cmp(&right.cache_key))
            .then_with(|| left.location.rank().cmp(&right.location.rank()))
    });
    candidates.truncate(usize::try_from(EVICTION_BATCH).expect("batch size fits usize"));
    Ok(candidates)
}

async fn protected_candidate(
    config: &StowConfig,
    pools: &[(CacheTier, sqlx::SqlitePool)],
    rustc_version: &str,
    protected: &ProtectedEntry<'_>,
) -> stow_types::error::Result<Option<EvictionCandidate>> {
    let find_pool = |target: CacheTier| {
        pools
            .iter()
            .find_map(|(tier, pool)| (*tier == target).then_some(pool))
    };
    let candidate = match protected {
        ProtectedEntry::None => None,
        ProtectedEntry::Rustc(tier, cache_key) => {
            let Some(connection) = find_pool(*tier) else {
                return Ok(None);
            };
            let version_dir = config.tier_version_dir(*tier, rustc_version);
            sqlx::query_as::<_, (String, bool, i64, i64)>(
                "SELECT relative_dir, shared, last_accessed_ms, shared_measured_ms \
                 FROM artifact_cache_entries WHERE rustc_version = ? AND cache_key = ?",
            )
            .bind(rustc_version)
            .bind(*cache_key)
            .fetch_optional(connection)
            .await?
            .map(
                |(relative_dir, shared, last_accessed_ms, shared_measured_ms)| {
                    Ok::<_, stow_types::error::Error>(EvictionCandidate {
                        tier: *tier,
                        cache_key: (*cache_key).to_owned(),
                        shared,
                        shared_measured_ms,
                        last_accessed_ms: db_int(
                            last_accessed_ms,
                            "protected entry last_accessed_ms",
                        )?,
                        location: EvictionLocation::Rustc,
                        path: version_dir.join(relative_dir),
                    })
                },
            )
        }
        ProtectedEntry::Cc(cache_key) => {
            let Some(connection) = find_pool(CacheTier::Local) else {
                return Ok(None);
            };
            let cc_dir = config.cc_cache_dir();
            sqlx::query_as::<_, (bool, i64, i64)>(
                "SELECT shared, last_accessed_ms, shared_measured_ms FROM cc_cache_entries WHERE cache_key = ?",
            )
            .bind(*cache_key)
            .fetch_optional(connection)
            .await?
            .map(|(shared, last_accessed_ms, shared_measured_ms)| {
                Ok(EvictionCandidate {
                    tier: CacheTier::Local,
                    cache_key: (*cache_key).to_owned(),
                    shared, shared_measured_ms,
                    last_accessed_ms: db_int(last_accessed_ms, "protected entry last_accessed_ms")?,
                    location: EvictionLocation::Cc,
                    path: crate::cc::cc_object_path(&cc_dir, cache_key),
                })
            })
        }
    };
    candidate.transpose()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvictionBudgetMetric {
    /// Local volume cap (`stow#1539`): count `logical - shared` bytes freed on
    /// disk and prefer unshared entries over `CoW`-cloned ones.
    Reclaimable,
    /// Archive cap (`evict_tier_to_max_bytes`): count full logical bytes
    /// regardless of `CoW` clones into a live `target/` directory, since tar
    /// archives pack logical bytes.
    Logical,
}

impl EvictionBudgetMetric {
    const fn measure(self, resident: ResidentBytes) -> u64 {
        match self {
            Self::Reclaimable => resident.reclaimable(),
            Self::Logical => resident.logical,
        }
    }
}

type TierPools = Vec<(CacheTier, sqlx::SqlitePool)>;

struct EvictionPools {
    // Only these tiers count toward the budget. A dependency can cross
    // that boundary, so graph reads and removals need every open tier.
    scope: TierPools,
    readers: TierPools,
    writers: TierPools,
}

async fn open_tier_pools_for_scope(
    config: &StowConfig,
    scope_tiers: &[CacheTier],
) -> stow_types::error::Result<EvictionPools> {
    let mut scope = Vec::with_capacity(scope_tiers.len());
    let mut readers = Vec::with_capacity(CacheTier::ALL.len());
    let mut writers = Vec::with_capacity(CacheTier::ALL.len());
    let available = futures_util::future::try_join_all(CacheTier::ALL.map(async |tier| {
        let db = config
            .state_db
            .existing_tier_pools(&config.cache_dir, tier)
            .await?;
        Ok::<_, stow_types::error::Error>((tier, db))
    }))
    .await?;
    for (tier, db) in available {
        if let Some(db) = db {
            if scope_tiers.contains(&tier) {
                scope.push((tier, db.read.clone()));
            }
            readers.push((tier, db.read));
            writers.push((tier, db.write));
        }
    }
    Ok(EvictionPools {
        scope,
        readers,
        writers,
    })
}

/// One automatic pass per cache directory. All tiers and compiler
/// versions draw from the same C object budget.
#[derive(Debug)]
pub struct AutomaticEviction(tokio::sync::watch::Sender<PassState>);

#[derive(Debug)]
enum PassState {
    Idle,
    Measuring,
    Checked(String),
}

impl Default for AutomaticEviction {
    fn default() -> Self {
        Self(tokio::sync::watch::channel(PassState::Idle).0)
    }
}

struct PassOwner<'a> {
    coordinator: &'a AutomaticEviction,
    checked: Option<String>,
}

impl Drop for PassOwner<'_> {
    fn drop(&mut self) {
        // Cancellation and errors wake the next store without certifying a pass.
        self.coordinator.0.send_replace(
            self.checked
                .take()
                .map_or(PassState::Idle, PassState::Checked),
        );
    }
}

impl AutomaticEviction {
    /// A follower can reuse a completed measurement only for its own
    /// compiler. It must still read the totals after its store.
    async fn claim(&self, rustc_version: &str) -> Option<PassOwner<'_>> {
        let mut changes = self.0.subscribe();
        loop {
            if self.0.send_if_modified(|state| {
                if matches!(state, PassState::Measuring) {
                    return false;
                }
                *state = PassState::Measuring;
                true
            }) {
                return Some(PassOwner {
                    coordinator: self,
                    checked: None,
                });
            }
            let finished = changes
                .wait_for(|state| !matches!(state, PassState::Measuring))
                .await
                .expect("the coordinator owns the sender");
            if matches!(&*finished, PassState::Checked(version) if version == rustc_version) {
                return None;
            }
        }
    }
}

async fn evict_entries(
    config: &StowConfig,
    rustc_version: &str,
    protected: &ProtectedEntry<'_>,
) -> stow_types::error::Result<()> {
    evict_entries_in_scope(
        config,
        &CacheTier::ALL,
        rustc_version,
        config.artifact_cache_max_bytes,
        EvictionBudgetMetric::Reclaimable,
        protected,
    )
    .await
}

async fn evict_entries_in_scope(
    config: &StowConfig,
    scope_tiers: &[CacheTier],
    rustc_version: &str,
    max_bytes: u64,
    metric: EvictionBudgetMetric,
    protected: &ProtectedEntry<'_>,
) -> stow_types::error::Result<()> {
    let mut pools = open_tier_pools_for_scope(config, scope_tiers).await?;
    if pools.scope.is_empty()
        || resident_bytes_across(&pools.scope, rustc_version)
            .await?
            .logical
            <= max_bytes
    {
        return Ok(());
    }
    let mut owner = if metric == EvictionBudgetMetric::Reclaimable {
        loop {
            if let Some(pass) = config.state_db.eviction().claim(rustc_version).await {
                break Some(pass);
            }
            // Another store may have created a tier, or written after the
            // owner's final read. Reopen the scope and apply our own limit.
            pools = open_tier_pools_for_scope(config, scope_tiers).await?;
            if resident_bytes_across(&pools.scope, rustc_version)
                .await?
                .reclaimable()
                <= max_bytes
            {
                return Ok(());
            }
        }
    } else {
        None
    };
    trim_entries(config, rustc_version, max_bytes, metric, protected, &pools).await?;
    if let Some(owner) = &mut owner {
        owner.checked = Some(rustc_version.to_owned());
    }
    Ok(())
}

async fn trim_entries(
    config: &StowConfig,
    rustc_version: &str,
    max_bytes: u64,
    metric: EvictionBudgetMetric,
    protected: &ProtectedEntry<'_>,
    pools: &EvictionPools,
) -> stow_types::error::Result<()> {
    let scope_pools = &pools.scope;
    if metric == EvictionBudgetMetric::Reclaimable {
        refresh_stale_shares_across(config, scope_pools, &pools.writers, rustc_version).await?;
        if metric.measure(resident_bytes_across(scope_pools, rustc_version).await?) <= max_bytes {
            return Ok(());
        }
    }

    let cc_dir = config.cc_cache_dir();
    let mut pass = EvictionPass {
        config,
        pools: &pools.writers,
        rustc_version,
        graph: ClosureGraph::new(pools, rustc_version),
        evicted: BTreeSet::new(),
    };
    let untouchable: BTreeSet<TieredKey> = match protected {
        ProtectedEntry::Rustc(tier, cache_key) => {
            pass.graph
                .untouchable_closure((*tier, (*cache_key).to_owned()))
                .await?
        }
        ProtectedEntry::None | ProtectedEntry::Cc(_) => BTreeSet::new(),
    };
    let mut cursor = EvictionPosition::START;
    loop {
        let batch = next_eviction_candidates(config, scope_pools, rustc_version, &cursor).await?;
        let Some(last) = batch.last() else {
            break;
        };
        cursor = EvictionPosition::of(last)?;
        for candidate in &batch {
            let tiered_key = (candidate.tier, candidate.cache_key.clone());
            if protected.matches(candidate)
                || (candidate.location == EvictionLocation::Rustc
                    && (untouchable.contains(&tiered_key) || pass.evicted.contains(&tiered_key)))
            {
                continue;
            }
            let Some((_, tier_pool)) = pools.writers.iter().find(|(t, _)| *t == candidate.tier)
            else {
                continue;
            };
            if metric == EvictionBudgetMetric::Reclaimable {
                let shared = candidate.measure(tier_pool, rustc_version).await?;
                if shared.is_none() || (shared == Some(true) && !candidate.shared) {
                    if metric.measure(resident_bytes_across(scope_pools, rustc_version).await?)
                        <= max_bytes
                    {
                        return Ok(());
                    }
                    continue;
                }
            }
            match &candidate.location {
                EvictionLocation::Rustc => {
                    if !pass.try_evict_lru_victim(tiered_key, &untouchable).await? {
                        continue;
                    }
                }
                EvictionLocation::Cc => {
                    evict_cc_object(tier_pool, &cc_dir, &candidate.cache_key).await?;
                }
            }
            if metric.measure(resident_bytes_across(scope_pools, rustc_version).await?) <= max_bytes
            {
                return Ok(());
            }
        }
    }

    if let Some(candidate) =
        protected_candidate(config, scope_pools, rustc_version, protected).await?
    {
        pass.evict_protected_entry(&cc_dir, &candidate).await?;
        return Err(stow_types::stow_error!(
            "artifact cache entry {} exceeds max local cache size {} bytes",
            candidate.cache_key,
            max_bytes
        ));
    }

    Err(stow_types::stow_error!(
        "artifact cache is full but all eviction candidates are currently in use by other stow processes"
    ))
}

struct EvictionPass<'a> {
    config: &'a StowConfig,
    pools: &'a [(CacheTier, sqlx::SqlitePool)],
    rustc_version: &'a str,
    graph: ClosureGraph<'a>,
    evicted: BTreeSet<TieredKey>,
}

impl EvictionPass<'_> {
    async fn try_evict_lru_victim(
        &mut self,
        victim: TieredKey,
        untouchable: &BTreeSet<TieredKey>,
    ) -> stow_types::error::Result<bool> {
        let Some(group) = self
            .graph
            .victim_group(victim, &self.evicted, untouchable)
            .await?
        else {
            return Ok(false);
        };
        let (members, _) = self.graph.group_members(&group).await?;
        if !try_evict_rustc_entry_group(self.config, self.pools, self.rustc_version, &members)
            .await?
        {
            return Ok(false);
        }
        self.evicted.extend(group);
        Ok(true)
    }

    async fn evict_protected_entry(
        &mut self,
        cc_dir: &Path,
        candidate: &EvictionCandidate,
    ) -> stow_types::error::Result<()> {
        match &candidate.location {
            EvictionLocation::Rustc => {
                let group = self
                    .graph
                    .victim_group(
                        (candidate.tier, candidate.cache_key.clone()),
                        &self.evicted,
                        &BTreeSet::new(),
                    )
                    .await?
                    .expect("the protected entry's group has no untouchable member");
                let (members, _) = self.graph.group_members(&group).await?;
                let Some(eviction_locks) = tokio::task::spawn_blocking({
                    let config = self.config.clone();
                    let rustc_version = self.rustc_version.to_owned();
                    let members = members.clone();
                    move || try_lock_entry_group(&config, &rustc_version, &members)
                })
                .await
                .wrap_err("join evict_entries protected lock task")??
                else {
                    return Err(stow_types::stow_error!(
                        "artifact cache is full and the protected entry {} or one of its dependents is in use by another stow process",
                        candidate.cache_key
                    ));
                };
                remove_entry_group(self.config, self.pools, self.rustc_version, &members).await?;
                drop(eviction_locks);
            }
            EvictionLocation::Cc => {
                if let Some((_, pool)) = self.pools.iter().find(|(t, _)| *t == CacheTier::Local) {
                    evict_cc_object(pool, cc_dir, &candidate.cache_key).await?;
                }
            }
        }
        Ok(())
    }
}

/// Exclusive entry locks on every group member, taken in `(tier, cache_key)`
/// order; `None` when another process holds one.
fn try_lock_entry_group(
    config: &StowConfig,
    rustc_version: &str,
    members: &[(CacheTier, String, String)],
) -> stow_types::error::Result<Option<Vec<FileLock>>> {
    let mut locks = Vec::with_capacity(members.len());
    for (tier, cache_key, _) in members {
        let version_dir = config.tier_version_dir(*tier, rustc_version);
        match try_acquire_entry_exclusive_lock(&version_dir, cache_key)? {
            Some(lock) => locks.push(lock),
            None => return Ok(None),
        }
    }
    Ok(Some(locks))
}

async fn remove_entry_group(
    config: &StowConfig,
    pools: &[(CacheTier, sqlx::SqlitePool)],
    rustc_version: &str,
    members: &[(CacheTier, String, String)],
) -> stow_types::error::Result<()> {
    for (tier, cache_key, relative_dir) in members {
        if let Some((_, connection)) = pools.iter().find(|(t, _)| t == tier) {
            delete_artifact_cache_entry(connection, rustc_version, cache_key).await?;
        }
        let entry_dir = config
            .tier_version_dir(*tier, rustc_version)
            .join(relative_dir);
        if entry_dir.exists() {
            tokio::task::spawn_blocking({
                let entry_dir = entry_dir.clone();
                move || {
                    stow_types::fs::remove_dir_all(&entry_dir).wrap_err_with(|| {
                        format!("evict artifact cache entry {}", entry_dir.display())
                    })
                }
            })
            .await
            .wrap_err("join evict_entries remove_dir task")??;
        }
    }
    Ok(())
}

async fn try_evict_rustc_entry_group(
    config: &StowConfig,
    pools: &[(CacheTier, sqlx::SqlitePool)],
    rustc_version: &str,
    members: &[(CacheTier, String, String)],
) -> stow_types::error::Result<bool> {
    let Some(eviction_locks) = tokio::task::spawn_blocking({
        let config = config.clone();
        let rustc_version = rustc_version.to_owned();
        let members = members.to_vec();
        move || try_lock_entry_group(&config, &rustc_version, &members)
    })
    .await
    .wrap_err("join evict_entries lock task")??
    else {
        return Ok(false);
    };
    remove_entry_group(config, pools, rustc_version, members).await?;
    drop(eviction_locks);
    Ok(true)
}

/// Evict one C/C++ object: the row goes, then the file. A lookup racing
/// the delete misses or fails its clone and compiles — the shim's hit
/// path carries no lease machinery.
async fn evict_cc_object(
    connection: &sqlx::SqlitePool,
    cc_dir: &Path,
    cache_key: &str,
) -> stow_types::error::Result<()> {
    crate::cc::delete_cc_cache_entry(connection, cache_key).await?;
    let object_path = crate::cc::cc_object_path(cc_dir, cache_key);
    let diag_path = crate::cc::cc_diagnostics_path(cc_dir, cache_key);
    tokio::task::spawn_blocking(move || -> stow_types::error::Result<()> {
        if object_path.exists() {
            std::fs::remove_file(&object_path)
                .wrap_err_with(|| format!("evict C/C++ object {}", object_path.display()))?;
        }
        match std::fs::remove_file(&diag_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .wrap_err_with(|| format!("evict C/C++ diagnostics {}", diag_path.display()));
            }
        }
        Ok(())
    })
    .await
    .wrap_err("join evict_entries remove_file task")??;
    Ok(())
}

fn write_downloaded_bundle_to_entry(
    entry_dir: &Path,
    bundle: &ArtifactBundle,
) -> stow_types::error::Result<u64> {
    let mut total_bytes = 0u64;
    // `manifest.json` is what makes an entry loadable, so it is written
    // last. Anything that stops this function part-way — the disk filling
    // up mid-write, the process dying — then leaves an
    // entry a reader skips rather than a torn one it loads and then fails
    // on a file that never arrived. A miss compiles the unit; a
    // half-written hit would kill the build.
    let write_entry_file = |relative_path: &String, contents: &Vec<u8>| {
        let path = join_relative_path(entry_dir, relative_path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .wrap_err_with(|| format!("create cache parent {}", parent.display()))?;
        }
        std::fs::write(&path, contents)
            .wrap_err_with(|| format!("write cached bundle file {}", path.display()))?;
        stow_types::error::Result::Ok(contents.len() as u64)
    };
    // The native archive is signature-covered bytes the fetch verified
    // and nothing reads from an entry: it is not stored (stow#640).
    let native_archive_path = bundle
        .manifest
        .config
        .native_archive
        .as_ref()
        .map(|file| bundle_file_path(&file.file_name));
    for (relative_path, contents) in &bundle.files {
        if relative_path == stow_types::bundle::STOW_BUNDLE_MANIFEST_PATH
            || Some(relative_path) == native_archive_path.as_ref()
        {
            continue;
        }
        total_bytes = total_bytes.saturating_add(write_entry_file(relative_path, contents)?);
    }

    // `parse_bundle` lifts `manifest.json` into `bundle.manifest`, so it is
    // never among `files` — the entry's manifest comes from the parsed and
    // verified value, written last so a torn write stays unloadable.
    let manifest_path = stow_types::bundle::STOW_BUNDLE_MANIFEST_PATH.to_owned();
    let manifest_json = serde_json::to_vec(&InstalledManifest {
        bundle_digest: Some(bundle.bundle_digest.clone()),
        manifest: bundle.manifest.clone(),
    })
    .wrap_err("serialize bundle manifest for the cache entry")?;
    total_bytes = total_bytes.saturating_add(write_entry_file(&manifest_path, &manifest_json)?);

    Ok(total_bytes)
}

fn join_relative_path(root: &Path, relative_path: &str) -> stow_types::error::Result<PathBuf> {
    let path = Path::new(relative_path);
    if relative_path.is_empty()
        || !path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
    {
        return Err(stow_types::stow_error!(
            "invalid relative cache path {relative_path}"
        ));
    }
    Ok(root.join(path))
}

fn cache_key(request: &FetchRequest<'_>) -> String {
    format!(
        "{}/{}/{}",
        ARTIFACT_CACHE_LAYOUT_VERSION, request.target, request.c_metadata
    )
}

fn cache_key_owned(request: &OwnedFetchRequest) -> String {
    format!(
        "{}/{}/{}",
        ARTIFACT_CACHE_LAYOUT_VERSION, request.target, request.c_metadata
    )
}

fn validate_cache_path_component(value: &str, label: &str) -> stow_types::error::Result<()> {
    let mut components = Path::new(value).components();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(_)), None)
            if !value.contains('/') && !value.contains('\\') =>
        {
            Ok(())
        }
        _ => Err(stow_types::stow_error!(
            "invalid artifact cache {label} `{value}`: must be a single path component"
        )),
    }
}

fn validated_entry_relative_dir(
    target: &str,
    entry_key: &str,
) -> stow_types::error::Result<PathBuf> {
    validate_cache_path_component(target, "target")?;
    validate_cache_path_component(entry_key, "entry key")?;
    Ok(PathBuf::from(BUNDLES_DIR)
        .join(ARTIFACT_CACHE_LAYOUT_VERSION)
        .join(target)
        .join(entry_key))
}

fn entry_relative_dir(request: &FetchRequest<'_>) -> stow_types::error::Result<PathBuf> {
    validated_entry_relative_dir(request.target, request.c_metadata)
}

fn entry_relative_dir_owned(request: &OwnedFetchRequest) -> stow_types::error::Result<PathBuf> {
    validated_entry_relative_dir(&request.target, &request.c_metadata)
}

pub fn path_to_string(path: &Path) -> stow_types::error::Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| stow_types::stow_error!("path {} is not UTF-8", path.display()))
}

fn acquire_version_shared_lock(
    leases_root: &Path,
    rustc_version: &str,
) -> stow_types::error::Result<FileLock> {
    let lock_path = version_lease_path(leases_root, rustc_version);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .wrap_err_with(|| format!("open version lease {}", lock_path.display()))?;
    FileLock::shared(file).wrap_err_with(|| format!("lock version lease {}", lock_path.display()))
}

/// Whether opening or removing a staging lock failed because another
/// sweeper has removed it. On unix the file is simply gone. On Windows a file
/// removed while a handle to it is still open — the sweeper holds its
/// lock through the removal — stays listed in delete-pending state and
/// refuses every open with access denied until that handle closes.
fn is_being_reclaimed(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || (cfg!(windows) && error.kind() == std::io::ErrorKind::PermissionDenied)
}

/// Reclaim staging directories their owning process abandoned. A live
/// store holds `<name>.lock` exclusively for the process's whole life, so
/// an exclusive try-lock that succeeds names a dead process: its sibling
/// `<name>/` and the lock file are removed. A contended lock is a live
/// writer and is left alone. The cost is one listing of the staging root,
/// whose size is the number of live and dead stow processes — never the
/// number of cache entries.
///
/// Every stow process of a build sweeps, so several reach the same dead
/// lock at once. The lock serializes them: the first removes the
/// directory and the lock file, and a later one either cannot open the
/// file any more or locks the unlinked file and has nothing left to
/// remove.
fn sweep_staging_locks(staging_root: &Path) -> stow_types::error::Result<()> {
    for entry in std::fs::read_dir(staging_root)
        .wrap_err_with(|| format!("read staging root {}", staging_root.display()))?
    {
        let lock_path = entry?.path();
        if lock_path.extension() != Some(std::ffi::OsStr::new("lock")) {
            continue;
        }
        let file = match OpenOptions::new().read(true).write(true).open(&lock_path) {
            Ok(file) => file,
            Err(error) if is_being_reclaimed(&error) => continue,
            Err(error) => {
                return Err(stow_types::stow_error!(
                    "open staging lock {}: {error}",
                    lock_path.display()
                ));
            }
        };
        let _reclaim = match FileLock::try_exclusive(file) {
            Ok(Some(lock)) => lock,
            Ok(None) => continue,
            Err(error) => {
                return Err(stow_types::stow_error!(
                    "lock staging lease {}: {error}",
                    lock_path.display()
                ));
            }
        };
        let staged_dir = lock_path.with_extension("");
        if staged_dir.exists() {
            stow_types::fs::remove_dir_all(&staged_dir).wrap_err_with(|| {
                format!("remove abandoned staging dir {}", staged_dir.display())
            })?;
        }
        match std::fs::remove_file(&lock_path) {
            Ok(()) => {}
            Err(error) if is_being_reclaimed(&error) => {}
            Err(error) => {
                return Err(stow_types::stow_error!(
                    "remove staging lock {}: {error}",
                    lock_path.display()
                ));
            }
        }
    }
    Ok(())
}

fn try_acquire_version_exclusive_lock(
    leases_root: &Path,
    rustc_version: &str,
) -> stow_types::error::Result<Option<FileLock>> {
    let lock_path = version_lease_path(leases_root, rustc_version);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .wrap_err_with(|| format!("open stale version lease {}", lock_path.display()))?;
    FileLock::try_exclusive(file).map_err(|error| {
        stow_types::stow_error!("lock stale version lease {}: {error}", lock_path.display())
    })
}

fn version_lease_path(leases_root: &Path, rustc_version: &str) -> PathBuf {
    leases_root.join(format!("{rustc_version}.lock"))
}

fn acquire_entry_shared_lock(
    version_dir: &Path,
    cache_key: &str,
) -> stow_types::error::Result<FileLock> {
    let lock_path = entry_lock_path(version_dir, cache_key);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)
            .wrap_err_with(|| format!("create cache lock parent {}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .wrap_err_with(|| format!("open cache lease lock {}", lock_path.display()))?;
    FileLock::shared(file).wrap_err_with(|| format!("lock cache lease {}", lock_path.display()))
}

fn acquire_entry_exclusive_lock(
    version_dir: &Path,
    cache_key: &str,
) -> stow_types::error::Result<FileLock> {
    let lock_path = entry_lock_path(version_dir, cache_key);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)
            .wrap_err_with(|| format!("create cache lock parent {}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .wrap_err_with(|| format!("open cache write lock {}", lock_path.display()))?;
    FileLock::exclusive(file)
        .wrap_err_with(|| format!("lock cache entry writer {}", lock_path.display()))
}

async fn acquire_entry_exclusive_lock_async(
    version_dir: &Path,
    cache_key: &str,
) -> stow_types::error::Result<FileLock> {
    tokio::task::spawn_blocking({
        let version_dir = version_dir.to_path_buf();
        let cache_key = cache_key.to_owned();
        move || acquire_entry_exclusive_lock(&version_dir, &cache_key)
    })
    .await
    .wrap_err("join entry exclusive lock task")?
}

/// A leftover entry dir with no row is a crashed writer's stage output: not
/// an entry, and never silently adopted by the row about to be written.
async fn load_tier_catalog_row(
    config: &StowConfig,
    tier: CacheTier,
    rustc_version: &str,
    cache_key: &str,
) -> stow_types::error::Result<
    Option<(
        ArtifactCacheEntryRow,
        Vec<ArtifactBundleFile>,
        Vec<SigstoreSignature>,
    )>,
> {
    let Some(read_pool) = config.existing_tier_db_read_pool(tier).await? else {
        return Ok(None);
    };
    let mut conn = read_pool.acquire().await?;
    let Some(entry) = load_artifact_cache_entry(&mut *conn, rustc_version, cache_key).await? else {
        return Ok(None);
    };
    let outputs = load_artifact_outputs(&mut *conn, rustc_version, cache_key).await?;
    let sigstore_signatures =
        load_sigstore_signatures(&mut *conn, rustc_version, cache_key).await?;
    Ok(Some((entry, outputs, sigstore_signatures)))
}

/// Recover an orphaned artifact entry directory on disk whose SQLite catalog
/// row is missing (e.g. crash between `rename` and SQLite commit). Returns
/// `true` if a concurrent writer populated the catalog row before we took the
/// exclusive lock so the caller may retry once (`stow#1881`).
async fn recover_orphan_entry_dir(
    config: &StowConfig,
    tier: CacheTier,
    version_dir: &Path,
    entry_dir: &Path,
    rustc_version: &str,
    cache_key: &str,
) -> stow_types::error::Result<bool> {
    tracing::warn!(
        cache_key,
        rustc_version,
        tier = tier.dir_name(),
        entry_dir = %entry_dir.display(),
        "artifact cache entry directory exists without a catalog row; recovering orphaned directory"
    );
    let write_lease = acquire_entry_exclusive_lock_async(version_dir, cache_key).await?;
    if !entry_dir.exists() {
        drop(write_lease);
        return Ok(false);
    }
    let row_now_present = match config.existing_tier_db_read_pool(tier).await? {
        Some(read_pool) => load_artifact_cache_entry(&read_pool, rustc_version, cache_key)
            .await?
            .is_some(),
        None => false,
    };
    if row_now_present {
        drop(write_lease);
        return Ok(true);
    }
    remove_orphaned_entry_dir(entry_dir.to_path_buf()).await?;
    drop(write_lease);
    Ok(false)
}

async fn remove_orphaned_entry_dir(entry_dir: PathBuf) -> stow_types::error::Result<()> {
    tokio::task::spawn_blocking(move || {
        stow_types::fs::remove_dir_all(&entry_dir).wrap_err_with(|| {
            format!(
                "remove orphaned artifact cache entry dir {}",
                entry_dir.display()
            )
        })
    })
    .await
    .wrap_err("join orphaned entry cleanup task")?
}

fn try_acquire_entry_exclusive_lock(
    version_dir: &Path,
    cache_key: &str,
) -> stow_types::error::Result<Option<FileLock>> {
    let lock_path = entry_lock_path(version_dir, cache_key);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)
            .wrap_err_with(|| format!("create cache lock parent {}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .wrap_err_with(|| format!("open cache eviction lock {}", lock_path.display()))?;
    FileLock::try_exclusive(file).map_err(|error| {
        stow_types::stow_error!("lock cache eviction {}: {error}", lock_path.display())
    })
}

fn entry_lock_path(version_dir: &Path, cache_key: &str) -> PathBuf {
    let mut path = version_dir.join("locks").join(cache_key);
    path.set_extension("lock");
    path
}

fn spawn_purge_worker(paths: Vec<PathBuf>) -> stow_types::error::Result<()> {
    let current_exe = std::env::current_exe().wrap_err("resolve current stow executable")?;
    let mut command = std::process::Command::new(current_exe);
    command
        .arg("__purge-cache-dir")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for path in paths {
        command.arg(path);
    }
    command
        .spawn()
        .wrap_err("spawn detached artifact cache purge worker")?;
    Ok(())
}

#[derive(Debug, Clone)]
struct OwnedFetchRequest {
    target: String,
    rustc_version: String,
    c_metadata: String,
}

impl From<&FetchRequest<'_>> for OwnedFetchRequest {
    fn from(value: &FetchRequest<'_>) -> Self {
        Self {
            target: value.target.to_owned(),
            rustc_version: value.rustc_version.to_owned(),
            c_metadata: value.c_metadata.to_owned(),
        }
    }
}

/// One `artifact_cache_entries` row as the tests read the whole table.
#[cfg(test)]
#[derive(Debug, Clone)]
struct ArtifactCacheIndexEntry {
    size_bytes: u64,
    last_accessed_ms: u64,
    compile_key: String,
    dependency_compile_keys_json: String,
}

#[derive(Debug)]
struct PreparedTierCache {
    stale_dirs: Vec<PathBuf>,
    purged_versions: Vec<String>,
    version_lock: std::sync::Arc<FileLock>,
}

#[derive(Debug, Clone, FromRow)]
struct ArtifactCacheEntryRow {
    target: String,
    relative_dir: String,
    last_accessed_ms: i64,
    oci_reference: String,
    oci_digest: String,
    compile_key: String,
    crate_name: String,
    crate_version: String,
    c_metadata: String,
    features_json: String,
    dependency_c_metadata_json: String,
    dependency_compile_keys_json: String,
    dependency_instances_json: String,
    env_deps_json: String,
    local_fingerprint: String,
    rustc_vv: String,
    min_glibc: Option<String>,
    compile_millis: i64,
    size_bytes: i64,
    profile_json: String,
    emit_json: String,
    kind_json: String,
    crate_types_json: String,
    verified_marker_version: Option<i64>,
    verified_marker_policy: Option<String>,
    provenance: String,
    reach: i64,
}

#[derive(Debug, Clone, FromRow)]
struct SemanticCacheCandidateRow {
    cache_key: String,
    c_metadata: String,
    crate_version: String,
    emit_json: String,
    features_json: String,
    crate_name: String,
    compile_key: String,
    dependency_c_metadata_json: String,
    env_deps_json: String,
    local_fingerprint: String,
}

#[derive(Debug, Clone)]
struct SemanticCacheCandidate {
    tier: CacheTier,
    version: Version,
    c_metadata: String,
    emit_len: usize,
    /// The bundle's recorded feature set — a request is served from the
    /// smallest staged set containing it (stow#881), so the order keys
    /// on this.
    features: Vec<String>,
    emit: Vec<String>,
    row: SemanticCacheCandidateRow,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DependencyCMetadataIdentity {
    pub crate_name: String,
    pub c_metadata: String,
}

#[derive(Debug, Clone, FromRow)]
struct OutputRow {
    file_name: String,
    media_type: String,
    sha256: String,
}

#[derive(Debug, Clone, FromRow)]
struct SigstoreSignatureRow {
    payload_path: String,
    signature: String,
    certificate_pem: String,
    rekor_bundle_json: Option<String>,
}

async fn load_artifact_cache_entry<'e, E>(
    executor: E,
    rustc_version: &str,
    cache_key: &str,
) -> stow_types::error::Result<Option<ArtifactCacheEntryRow>>
where
    E: sqlx::SqliteExecutor<'e>,
{
    sqlx::query_as::<_, ArtifactCacheEntryRow>(
        "SELECT target, relative_dir, last_accessed_ms, oci_reference, oci_digest, \
                compile_key, crate_name, crate_version, c_metadata, features_json, dependency_c_metadata_json, dependency_compile_keys_json, dependency_instances_json, env_deps_json, local_fingerprint, \
                rustc_vv, min_glibc, compile_millis, size_bytes, \
                profile_json, emit_json, kind_json, crate_types_json, \
                verified_marker_version, verified_marker_policy, provenance, reach \
         FROM artifact_cache_entries \
         WHERE rustc_version = ? AND cache_key = ?",
    )
    .bind(rustc_version)
    .bind(cache_key)
    .fetch_optional(executor)
    .await
    .map_err(Into::into)
}

#[cfg(test)]
async fn list_artifact_cache_entries(
    connection: &sqlx::SqlitePool,
    rustc_version: &str,
) -> stow_types::error::Result<BTreeMap<String, ArtifactCacheIndexEntry>> {
    let rows = sqlx::query_as::<_, (String, i64, i64, String, String)>(
        "SELECT cache_key, size_bytes, last_accessed_ms, compile_key, \
                dependency_compile_keys_json \
         FROM artifact_cache_entries \
         WHERE rustc_version = ?",
    )
    .bind(rustc_version)
    .fetch_all(connection)
    .await?;
    let mut entries = BTreeMap::new();
    for (cache_key, size_bytes, last_accessed_ms, compile_key, dependency_compile_keys_json) in rows
    {
        entries.insert(
            cache_key,
            ArtifactCacheIndexEntry {
                size_bytes: db_int(size_bytes, "artifact cache entry size_bytes")?,
                last_accessed_ms: db_int(
                    last_accessed_ms,
                    "artifact cache entry last_accessed_ms",
                )?,
                compile_key,
                dependency_compile_keys_json,
            },
        );
    }
    Ok(entries)
}

fn semantic_candidate_from_row(
    tier: CacheTier,
    row: SemanticCacheCandidateRow,
    requested_version: &Version,
    requested_emit: &[String],
    requested_features: &[String],
    non_additive_features: &stow_types::non_additive::FeatureEvidence,
) -> stow_types::error::Result<Option<SemanticCacheCandidate>> {
    let candidate_version = Version::parse(&row.crate_version)
        .wrap_err_with(|| format!("parse cached semantic crate version {}", row.crate_version))?;
    if candidate_version != *requested_version {
        return Ok(None);
    }
    let candidate_emit =
        serde_json::from_str::<Vec<String>>(&row.emit_json).wrap_err("parse cached emit_json")?;
    let candidate_emit_set = candidate_emit
        .iter()
        .collect::<std::collections::BTreeSet<_>>();
    if !requested_emit
        .iter()
        .all(|requested| candidate_emit_set.contains(requested))
    {
        return Ok(None);
    }
    // A bundle serves the request when its recorded feature set additively
    // contains the requested one — superset serving, never unioned (stow#881,
    // stow#1668).
    let candidate_features = serde_json::from_str::<Vec<String>>(&row.features_json)
        .wrap_err("parse cached features_json")?;
    if !stow_types::feature_sets::contains_additively(
        &candidate_features,
        requested_features,
        non_additive_features,
    ) {
        return Ok(None);
    }
    Ok(Some(SemanticCacheCandidate {
        tier,
        version: candidate_version,
        c_metadata: row.c_metadata.clone(),
        emit_len: candidate_emit.len(),
        features: candidate_features,
        emit: candidate_emit,
        row,
    }))
}

/// The deterministic order a staged semantic candidate is tried in: the
/// smallest containing feature set first (the stow#881 serving set —
/// an exactly-matching bundle always precedes a superset), then version
/// descending, shortest emit list, `tier` (`CratesIo` ahead of
/// `LocalCratesIo`), and `c_metadata`.
fn compare_semantic_candidates(
    left: &SemanticCacheCandidate,
    right: &SemanticCacheCandidate,
) -> std::cmp::Ordering {
    left.features
        .len()
        .cmp(&right.features.len())
        .then(left.features.cmp(&right.features))
        .then(right.version.cmp(&left.version))
        .then(left.emit_len.cmp(&right.emit_len))
        .then(left.tier.cmp(&right.tier))
        .then(left.c_metadata.cmp(&right.c_metadata))
}

async fn load_artifact_outputs<'e, E>(
    executor: E,
    rustc_version: &str,
    cache_key: &str,
) -> stow_types::error::Result<Vec<ArtifactBundleFile>>
where
    E: sqlx::SqliteExecutor<'e>,
{
    let rows = sqlx::query_as::<_, OutputRow>(
        "SELECT file_name, media_type, sha256 \
         FROM artifact_cache_outputs \
         WHERE rustc_version = ? AND cache_key = ? \
         ORDER BY ordinal",
    )
    .bind(rustc_version)
    .bind(cache_key)
    .fetch_all(executor)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| ArtifactBundleFile {
            file_name: row.file_name,
            media_type: row.media_type,
            sha256: row.sha256,
        })
        .collect())
}

async fn load_sigstore_signatures<'e, E>(
    executor: E,
    rustc_version: &str,
    cache_key: &str,
) -> stow_types::error::Result<Vec<SigstoreSignature>>
where
    E: sqlx::SqliteExecutor<'e>,
{
    let rows = sqlx::query_as::<_, SigstoreSignatureRow>(
        "SELECT payload_path, signature, certificate_pem, rekor_bundle_json \
         FROM artifact_cache_sigstore_signatures \
         WHERE rustc_version = ? AND cache_key = ? \
         ORDER BY ordinal",
    )
    .bind(rustc_version)
    .bind(cache_key)
    .fetch_all(executor)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| SigstoreSignature {
            payload_path: row.payload_path,
            signature: row.signature,
            certificate_pem: row.certificate_pem,
            rekor_bundle_json: row.rekor_bundle_json,
        })
        .collect())
}

/// The full row payload `artifact_cache_entries` plus its child tables store
/// for one cached bundle — the same shape whether the bundle was fetched
/// from the edge or produced by a local rustc build.
struct CacheEntryMetadata<'a> {
    oci_reference: &'a str,
    oci_digest: &'a str,
    provenance: ArtifactProvenance,
    compile_key: &'a str,
    crate_name: &'a str,
    crate_version: String,
    c_metadata: &'a str,
    features_json: String,
    dependency_c_metadata_json: String,
    dependency_compile_keys_json: &'a str,
    dependency_instances_json: &'a str,
    env_deps_json: String,
    local_fingerprint: &'a str,
    rustc_vv: &'a str,
    min_glibc: Option<stow_types::glibc::GlibcVersion>,
    /// `Public` for remote bundles; the local build's folded reach for
    /// self-produced entries.
    reach: stow_types::public_cache::Reach,
    /// Publisher-recorded compile time; `0` for locally produced entries.
    compile_millis: u64,
    target: &'a str,
    profile: &'a Profile,
    emit: &'a [String],
    kind: &'a ArtifactKind,
    crate_types: &'a [RustCrateType],
    outputs: &'a [ArtifactBundleFile],
    sigstore_signatures: &'a [SigstoreSignature],
}

impl<'a> CacheEntryMetadata<'a> {
    /// Row payload for a verified remote bundle.
    fn remote(bundle: &'a ArtifactBundle) -> Self {
        Self {
            oci_reference: &bundle.manifest.oci_reference,
            oci_digest: &bundle.manifest.oci_digest,
            provenance: ArtifactProvenance::Remote,
            compile_key: &bundle.manifest.config.compile_key,
            crate_name: bundle.manifest.config.crate_name.as_str(),
            crate_version: bundle.manifest.config.crate_version.to_string(),
            c_metadata: bundle.manifest.config.c_metadata.as_str(),
            features_json: bundle.manifest.config.features_json.raw(),
            dependency_c_metadata_json: bundle.manifest.config.dependency_c_metadata_json.raw(),
            dependency_compile_keys_json: &bundle.manifest.config.dependency_compile_keys_json,
            dependency_instances_json: "[]",
            env_deps_json: serde_json::to_string(&bundle.manifest.config.env_deps)
                .unwrap_or_else(|_| "[]".to_owned()),
            local_fingerprint: "",
            rustc_vv: "",
            min_glibc: None,
            reach: stow_types::public_cache::Reach::Public,
            compile_millis: bundle.manifest.config.compile_millis,
            target: bundle.manifest.config.target.as_str(),
            profile: &bundle.manifest.config.profile,
            emit: &bundle.manifest.config.emit,
            kind: &bundle.manifest.config.kind,
            crate_types: &bundle.manifest.config.crate_types,
            outputs: &bundle.manifest.config.outputs,
            sigstore_signatures: &bundle.manifest.sigstore_signatures,
        }
    }
}

async fn replace_artifact_cache_metadata(
    connection: &sqlx::SqlitePool,
    rustc_version: &str,
    cache_key: &str,
    relative_dir: &str,
    size_bytes: u64,
    last_accessed_ms: u64,
    metadata: &CacheEntryMetadata<'_>,
) -> stow_types::error::Result<()> {
    replace_artifact_cache_metadata_with_marker(
        connection,
        rustc_version,
        cache_key,
        relative_dir,
        size_bytes,
        last_accessed_ms,
        metadata,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn replace_artifact_cache_metadata_with_marker(
    connection: &sqlx::SqlitePool,
    rustc_version: &str,
    cache_key: &str,
    relative_dir: &str,
    size_bytes: u64,
    last_accessed_ms: u64,
    metadata: &CacheEntryMetadata<'_>,
    trust_marker: Option<TrustMarker<'_>>,
) -> stow_types::error::Result<()> {
    // One entry owns its child rows. Replacing the parent cascades the old
    // children away; a new entry has none to delete. Keep the replacement
    // and all its children on one connection in one atomic commit.
    let mut transaction = connection.begin().await?;
    insert_artifact_cache_entry(
        &mut transaction,
        rustc_version,
        cache_key,
        relative_dir,
        size_bytes,
        last_accessed_ms,
        metadata,
        trust_marker,
    )
    .await?;
    insert_artifact_cache_outputs(&mut transaction, rustc_version, cache_key, metadata.outputs)
        .await?;
    insert_artifact_cache_sigstore_signatures(
        &mut transaction,
        rustc_version,
        cache_key,
        metadata.sigstore_signatures,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Insert or refresh the `artifact_cache_entries` row. When `trust_marker` is
/// `None`, clears the verified-trust marker columns so a replacement entry is
/// not falsely marked verified; when `Some`, stamps the verified marker
/// atomically in the same transaction.
#[allow(clippy::too_many_arguments)]
async fn insert_artifact_cache_entry(
    connection: &mut sqlx::SqliteConnection,
    rustc_version: &str,
    cache_key: &str,
    relative_dir: &str,
    size_bytes: u64,
    last_accessed_ms: u64,
    metadata: &CacheEntryMetadata<'_>,
    trust_marker: Option<TrustMarker<'_>>,
) -> stow_types::error::Result<()> {
    // Delete-then-insert rather than `INSERT OR REPLACE`: a REPLACE's
    // implicit delete fires no delete trigger, and the triggers are what
    // keep `artifact_cache_totals` and the dependency edges exact.
    sqlx::query("DELETE FROM artifact_cache_entries WHERE rustc_version = ? AND cache_key = ?")
        .bind(rustc_version)
        .bind(cache_key)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "INSERT INTO artifact_cache_entries \
         (rustc_version, cache_key, relative_dir, size_bytes, last_accessed_ms, oci_reference, oci_digest, compile_key, crate_name, crate_version, c_metadata, features_json, dependency_c_metadata_json, dependency_compile_keys_json, dependency_instances_json, env_deps_json, local_fingerprint, rustc_vv, min_glibc, compile_millis, target, profile_json, emit_json, kind_json, crate_types_json, verified_marker_version, verified_marker_policy, provenance, reach) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(rustc_version)
    .bind(cache_key)
    .bind(relative_dir)
    .bind(db_int::<_, i64>(size_bytes, "artifact cache entry size_bytes")?)
    .bind(db_int::<_, i64>(
        last_accessed_ms,
        "artifact cache entry last_accessed_ms",
    )?)
    .bind(metadata.oci_reference)
    .bind(metadata.oci_digest)
    .bind(metadata.compile_key)
    .bind(metadata.crate_name)
    .bind(&metadata.crate_version)
    .bind(metadata.c_metadata)
    .bind(&metadata.features_json)
    .bind(&metadata.dependency_c_metadata_json)
    .bind(metadata.dependency_compile_keys_json)
    .bind(metadata.dependency_instances_json)
    .bind(&metadata.env_deps_json)
    .bind(metadata.local_fingerprint)
    .bind(metadata.rustc_vv)
    .bind(metadata.min_glibc.map(|version| version.to_string()))
    .bind(db_int::<_, i64>(
        metadata.compile_millis,
        "artifact cache entry compile_millis",
    )?)
    .bind(metadata.target)
    .bind(serde_json::to_string(metadata.profile)?)
    .bind(serde_json::to_string(metadata.emit)?)
    .bind(serde_json::to_string(metadata.kind)?)
    .bind(serde_json::to_string(metadata.crate_types)?)
    .bind(trust_marker.map(|marker| i64::from(marker.version)))
    .bind(trust_marker.map(|marker| marker.policy))
    .bind(metadata.provenance.as_column())
    .bind(metadata.reach.to_int())
    .execute(connection)
    .await?;
    Ok(())
}

/// Persist the bundle's output file list, one row per file in bundle order.
async fn insert_artifact_cache_outputs(
    connection: &mut sqlx::SqliteConnection,
    rustc_version: &str,
    cache_key: &str,
    outputs: &[ArtifactBundleFile],
) -> stow_types::error::Result<()> {
    for (ordinal, file) in outputs.iter().enumerate() {
        sqlx::query(
            "INSERT INTO artifact_cache_outputs \
             (rustc_version, cache_key, ordinal, file_name, media_type, sha256) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(rustc_version)
        .bind(cache_key)
        .bind(db_int::<_, i64>(ordinal, "artifact output ordinal")?)
        .bind(&file.file_name)
        .bind(&file.media_type)
        .bind(&file.sha256)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Persist the bundle's sigstore signature material, one row per signature
/// in bundle order.
async fn insert_artifact_cache_sigstore_signatures(
    connection: &mut sqlx::SqliteConnection,
    rustc_version: &str,
    cache_key: &str,
    sigstore_signatures: &[SigstoreSignature],
) -> stow_types::error::Result<()> {
    for (ordinal, material) in sigstore_signatures.iter().enumerate() {
        sqlx::query(
            "INSERT INTO artifact_cache_sigstore_signatures \
             (rustc_version, cache_key, ordinal, payload_path, signature, certificate_pem, rekor_bundle_json) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(rustc_version)
        .bind(cache_key)
        .bind(db_int::<_, i64>(ordinal, "sigstore signature ordinal")?)
        .bind(&material.payload_path)
        .bind(&material.signature)
        .bind(&material.certificate_pem)
        .bind(material.rekor_bundle_json.as_deref())
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// How stale an entry's LRU stamp may be before a read rewrites it.
pub const LRU_STAMP_INTERVAL_MS: u64 = 60_000;

/// A stamp read back from the database, clamped: a negative value is a row
/// written by something that did not go through `db_int`, and "very old" is
/// the reading that keeps eviction honest.
pub const fn recorded_millis(stamp: i64) -> u64 {
    if stamp < 0 { 0 } else { stamp.cast_unsigned() }
}

async fn touch_artifact_cache_entry(
    connection: &sqlx::SqlitePool,
    rustc_version: &str,
    cache_key: &str,
    last_accessed_ms: u64,
) -> stow_types::error::Result<()> {
    let result = sqlx::query(
        "UPDATE artifact_cache_entries \
         SET last_accessed_ms = ? \
         WHERE rustc_version = ? AND cache_key = ?",
    )
    .bind(db_int::<_, i64>(
        last_accessed_ms,
        "artifact cache entry last_accessed_ms",
    )?)
    .bind(rustc_version)
    .bind(cache_key)
    .execute(connection)
    .await?;
    if result.rows_affected() != 1 {
        return Err(stow_types::stow_error!(
            "artifact cache entry {cache_key} for rustc {rustc_version} is missing from the state database"
        ));
    }
    Ok(())
}

pub async fn persist_cached_bundle_trust_marker(
    config: &StowConfig,
    bundle: &CachedArtifactBundle,
    marker_version: u8,
    marker_policy: &str,
) -> stow_types::error::Result<()> {
    if bundle.provenance != ArtifactProvenance::Remote {
        return Err(stow_types::stow_error!(
            "refusing to persist a verified trust marker on a {} cache entry",
            bundle.provenance.as_column()
        ));
    }
    let connection = config.tier_db_pool(bundle.tier).await?;
    update_trust_marker_columns(
        &connection,
        &bundle.rustc_version,
        &bundle.cache_key,
        TrustMarker {
            version: marker_version,
            policy: marker_policy,
        },
    )
    .await
}

async fn update_trust_marker_columns(
    connection: &sqlx::SqlitePool,
    rustc_version: &str,
    cache_key: &str,
    marker: TrustMarker<'_>,
) -> stow_types::error::Result<()> {
    let result = sqlx::query(
        "UPDATE artifact_cache_entries \
         SET verified_marker_version = ?, verified_marker_policy = ? \
         WHERE rustc_version = ? AND cache_key = ?",
    )
    .bind(i64::from(marker.version))
    .bind(marker.policy)
    .bind(rustc_version)
    .bind(cache_key)
    .execute(connection)
    .await?;
    if result.rows_affected() != 1 {
        return Err(stow_types::stow_error!(
            "artifact cache trust marker update did not match exactly one entry"
        ));
    }
    Ok(())
}

async fn delete_artifact_cache_entry(
    connection: &sqlx::SqlitePool,
    rustc_version: &str,
    cache_key: &str,
) -> stow_types::error::Result<()> {
    sqlx::query("DELETE FROM artifact_cache_entries WHERE rustc_version = ? AND cache_key = ?")
        .bind(rustc_version)
        .bind(cache_key)
        .execute(connection)
        .await?;
    Ok(())
}

/// Batched "which of these public remote artifacts are already materialized
/// in `crates-io/`?".
///
/// Queries `CacheTier::CratesIo` specifically so prefetch downloads newly
/// published remote bundles even when `local-crates-io/` held an earlier
/// transitional local build.
pub async fn filter_locally_cached_keys(
    config: &StowConfig,
    rustc_version: &str,
    cache_keys: &[(String, String)],
) -> stow_types::error::Result<std::collections::BTreeSet<(String, String)>> {
    // SQLite's default host-parameter limit is 999; stay well under it.
    const CHUNK: usize = 256;

    if cache_keys.is_empty() {
        return Ok(std::collections::BTreeSet::new());
    }
    let Some(connection) = config
        .existing_tier_db_read_pool(CacheTier::CratesIo)
        .await?
    else {
        return Ok(std::collections::BTreeSet::new());
    };
    let version_dir = config.tier_version_dir(CacheTier::CratesIo, rustc_version);
    let mut present = std::collections::BTreeSet::new();
    for chunk in cache_keys.chunks(CHUNK) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT cache_key, relative_dir FROM artifact_cache_entries \
             WHERE rustc_version = ? AND cache_key IN ({placeholders})"
        );
        let mut query =
            sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(sql)).bind(rustc_version);
        for (cache_key, _) in chunk {
            query = query.bind(cache_key);
        }
        let rows = query.fetch_all(&connection).await?;
        // A row whose bundle directory was pruned underneath us is a miss,
        // not an error: the caller simply re-fetches it. One stat per row
        // of the build's graph, so the chunk's stats run on a blocking
        // thread (stow#624).
        let version_dir = version_dir.clone();
        let requested = chunk
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        present.extend(
            smol::unblock(move || {
                let mut matches = Vec::new();
                for (key, dir) in rows {
                    if let Some(digest) = read_entry_manifest(&version_dir.join(dir))?
                        .and_then(|entry| entry.bundle_digest)
                    {
                        let candidate = (key, digest);
                        if requested.contains(&candidate) {
                            matches.push(candidate);
                        }
                    }
                }
                Ok::<_, stow_types::error::Error>(matches)
            })
            .await?,
        );
    }

    if !present.is_empty()
        && let Some(write_connection) = config.existing_tier_db_pool(CacheTier::CratesIo).await?
    {
        let now = now_millis();
        let last_accessed_ms = db_int::<_, i64>(now, "artifact cache entry last_accessed_ms")?;
        let keys = present.iter().map(|(key, _)| key).collect::<Vec<_>>();
        for chunk in keys.chunks(CHUNK) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "UPDATE artifact_cache_entries SET last_accessed_ms = ? \
                 WHERE rustc_version = ? AND cache_key IN ({placeholders})"
            );
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(last_accessed_ms)
                .bind(rustc_version);
            for cache_key in chunk {
                query = query.bind(cache_key);
            }
            query.execute(&write_connection).await?;
        }
    }

    Ok(present)
}

/// The state-database cache key for one artifact identity, so callers can
/// pre-filter with [`filter_locally_cached_keys`] before doing per-artifact work.
#[must_use]
pub fn artifact_cache_key(target: &str, c_metadata: &str) -> String {
    format!("{ARTIFACT_CACHE_LAYOUT_VERSION}/{target}/{c_metadata}")
}

#[cfg(test)]
pub mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};

    /// An output that read environment variables is partitioned by its
    /// recorded `# env-dep:` values: unset, empty, and distinct values key
    /// apart and never collide with the plain key.
    #[test]
    fn env_scoped_entry_key_partitions_by_env_deps() {
        use super::LocalEntryKey;
        use stow_types::rustc::EnvDep;
        let fp = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        let fp_other = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
        let base = LocalEntryKey::fingerprinted("0123456789abcdef", fp);
        let base_other = LocalEntryKey::fingerprinted("0123456789abcdef", fp_other);
        let here = LocalEntryKey::for_env_deps(
            "0123456789abcdef",
            fp,
            &[EnvDep {
                name: "CARGO_MANIFEST_DIR".to_owned(),
                value: Some("/work/a/itoa-1.0.0".to_owned()),
            }],
        );
        let there = LocalEntryKey::for_env_deps(
            "0123456789abcdef",
            fp,
            &[EnvDep {
                name: "CARGO_MANIFEST_DIR".to_owned(),
                value: Some("/work/b/itoa-1.0.0".to_owned()),
            }],
        );
        let unset = LocalEntryKey::for_env_deps(
            "0123456789abcdef",
            fp,
            &[EnvDep {
                name: "STOW_REPRO_PORT".to_owned(),
                value: None,
            }],
        );
        let empty = LocalEntryKey::for_env_deps(
            "0123456789abcdef",
            fp,
            &[EnvDep {
                name: "STOW_REPRO_PORT".to_owned(),
                value: Some(String::new()),
            }],
        );
        let port = LocalEntryKey::for_env_deps(
            "0123456789abcdef",
            fp,
            &[EnvDep {
                name: "STOW_REPRO_PORT".to_owned(),
                value: Some("11111".to_owned()),
            }],
        );
        assert_eq!(base.as_str(), "0123456789abcdef-faabbccddeeff0011");
        assert_ne!(base, base_other);
        assert!(!base.is_scoped());
        assert!(!LocalEntryKey::is_env_scoped_entry_key(base.as_str()));
        assert!(here.is_scoped());
        assert!(LocalEntryKey::is_env_scoped_entry_key(here.as_str()));
        assert_ne!(here, base);
        assert_ne!(here, there);
        assert_ne!(unset, empty);
        assert_ne!(unset, port);
        assert_ne!(empty, port);
        assert_eq!(
            here,
            LocalEntryKey::for_env_deps(
                "0123456789abcdef",
                fp,
                &[EnvDep {
                    name: "CARGO_MANIFEST_DIR".to_owned(),
                    value: Some("/work/a/itoa-1.0.0".to_owned()),
                }],
            )
        );
        assert!(
            here.as_str()
                .starts_with("0123456789abcdef-faabbccddeeff0011-e")
        );
    }
    use std::time::Duration;

    use sha2::Digest;
    use stow_types::artifact::{ArtifactKind, NativeArtifacts, RustCrateType};
    use stow_types::bundle::{
        ArtifactBlobConfig, ArtifactBundleFile, ArtifactBundleManifest, SigstoreSignature,
    };
    use stow_types::public_cache::StableUnitIdentity;

    use stow_types::rustc::ParsedExternCrate;

    use super::{
        CachedArtifactBundle, STAGING_DIR, cache_key, join_relative_path,
        list_artifact_cache_entries, load_bundle_entry_dir, load_cached_bundle,
        load_semantic_cached_bundle, prepare_local_cache, prepare_tier_cache_blocking,
        store_bundle_entry_dir, touch_artifact_cache_entry, write_downloaded_bundle_to_entry,
    };
    use crate::config::{StowConfig, VerifyMode};
    use crate::fetch::{ArtifactBundle, FetchRequest, SemanticFetchRequest, bundle_file_path};
    use crate::rustc_args::ParsedRustcArgs;
    use crate::state_db::{CacheTier, connect, connect_tier, tier_db_path};

    async fn list_all_tier_entries(
        config: &StowConfig,
        rustc_version: &str,
    ) -> BTreeMap<String, super::ArtifactCacheIndexEntry> {
        let mut merged = BTreeMap::new();
        for tier in CacheTier::ALL {
            if !tier_db_path(&config.cache_dir, tier).exists() {
                continue;
            }
            let pool = connect_tier(&config.cache_dir, tier)
                .await
                .expect("connect tier db");
            let entries = list_artifact_cache_entries(&pool, rustc_version)
                .await
                .expect("list tier entries");
            for (k, v) in entries {
                merged.entry(k).or_insert(v);
            }
        }
        merged
    }

    /// The consume-store layout the build prefetch and the serve path
    /// share — an entry under `store_dir/<slice target>/<compile key>`:
    /// a unit asking for a key under a different target misses, because
    /// only the slice for its own effective target can vouch for a row.
    /// A catalog row whose compile key points at a target its slice does
    /// not carry sits in a directory no unit is ever served from.
    #[test]
    fn load_bundle_entry_dir_scopes_hits_to_the_slice_target_dir() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let store = tempdir.path().join("store");
        let lease = tempdir.path().join("lease");
        let entry = store.join("aarch64-unknown-linux-gnu").join("key-1");
        store_bundle_entry_dir(
            &entry,
            &sample_bundle("aabbccddeeff0011", "libdemo-aabbccddeeff0011.rmeta"),
        )
        .expect("stage bundle");
        assert!(
            load_bundle_entry_dir(
                &store.join("x86_64-unknown-linux-gnu").join("key-1"),
                &lease,
                "key-1"
            )
            .expect("load other-target dir")
            .is_none()
        );
        assert!(
            load_bundle_entry_dir(&entry, &lease, "key-1")
                .expect("load slice-target dir")
                .is_some()
        );
    }

    #[test]
    fn prepare_local_cache_only_purges_on_version_change() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        for tier in CacheTier::ALL {
            let stale_dir = config.tier_version_dir(tier, "1.90.0");
            std::fs::create_dir_all(&stale_dir).expect("create stale dir");
            std::fs::write(stale_dir.join("stale.txt"), b"stale").expect("write stale file");
        }

        run_async(async {
            let lease = prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            drop(lease);
            for tier in CacheTier::ALL {
                assert!(config.tier_version_dir(tier, "1.91.1").exists());
                assert!(!config.tier_version_dir(tier, "1.90.0").exists());
            }

            let pool = connect(&config.cache_dir).await.expect("connect state db");
            let active = sqlx::query_scalar::<_, String>(
                "SELECT value FROM metadata_values WHERE key = 'active_rustc_version'",
            )
            .fetch_optional(&pool)
            .await
            .expect("load active rustc version");
            assert_eq!(active.as_deref(), Some("1.91.1"));
        });
    }

    #[test]
    fn busy_old_rustc_version_is_not_purged() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let artifact_root = tempdir.path().join("cache");
        let purge_root = tempdir.path().join("purge");

        let first = prepare_tier_cache_blocking(
            CacheTier::CratesIo,
            &artifact_root,
            &purge_root,
            "1.90.0",
            false,
            None,
        )
        .expect("prepare old rustc cache");
        std::fs::write(artifact_root.join("1.90.0").join("busy.txt"), b"busy")
            .expect("write busy marker");

        let switched = prepare_tier_cache_blocking(
            CacheTier::CratesIo,
            &artifact_root,
            &purge_root,
            "1.91.1",
            false,
            None,
        )
        .expect("prepare new rustc cache");
        assert_eq!(switched.stale_dirs, Vec::<PathBuf>::new());
        assert!(artifact_root.join("1.90.0").exists());
        assert!(artifact_root.join("1.91.1").exists());

        drop(first.version_lock);
    }

    #[test]
    #[expect(
        clippy::used_underscore_binding,
        reason = "test inspects held lease Arc identity"
    )]
    fn shared_version_leases_reuse_one_lock_and_release_when_last_drops() {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        runtime.block_on(async {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let handles = crate::daemon::session::CacheDirHandles::default();
            let mut first_config = test_config(tempdir.path());
            let mut second_config = test_config(tempdir.path());
            handles.install(&mut first_config);
            handles.install(&mut second_config);

            let first = prepare_local_cache(&first_config, "1.91.1")
                .await
                .expect("prepare first lease");
            let second = prepare_local_cache(&second_config, "1.91.1")
                .await
                .expect("prepare second lease");
            assert_eq!(first._locks.len(), second._locks.len());
            assert!(!first._locks.is_empty());
            for (left, right) in first._locks.iter().zip(second._locks.iter()) {
                assert!(
                    std::sync::Arc::ptr_eq(left, right),
                    "concurrent sessions on one rustc version should share the same FileLock"
                );
            }

            let leases_root = first_config
                .tier_dir(CacheTier::CratesIo)
                .join(super::VERSION_LEASES_DIR);
            drop(first);
            assert!(
                super::try_acquire_version_exclusive_lock(&leases_root, "1.91.1")
                    .expect("probe exclusive lock while second lease is live")
                    .is_none(),
                "exclusive lock must remain blocked while second session holds the shared lease"
            );

            drop(second);
            assert!(
                super::try_acquire_version_exclusive_lock(&leases_root, "1.91.1")
                    .expect("probe exclusive lock after all leases drop")
                    .is_some(),
                "exclusive lock must succeed once the last session drops its lease"
            );
        });
    }

    const STAGING_HELPER_ENV: &str = "STOW_TEST_STAGING_HELPER";
    const STAGING_HELPER_ROOT_ENV: &str = "STOW_TEST_STAGING_ROOT";
    const STAGING_HELPER_MARKER_ENV: &str = "STOW_TEST_STAGING_MARKER";
    const STAGING_HELPER_TEST: &str = "artifact_cache::tests::staging_helper_process";

    /// The child half of the staging-sweep tests: the parent re-executes
    /// this test binary as `--exact <this test> --nocapture` with the
    /// helper env vars set. In a normal `cargo test` run the gate is
    /// unset and it is a no-op; armed, it acquires the process staging
    /// directory through the production accessor, leaves a half-written
    /// staged entry inside it, writes the readiness marker the parent
    /// polls for, then blocks until killed.
    #[test]
    fn staging_helper_process() {
        if std::env::var_os(STAGING_HELPER_ENV).is_none() {
            return;
        }
        let root = PathBuf::from(
            std::env::var_os(STAGING_HELPER_ROOT_ENV).expect("staging helper root env"),
        );
        let marker = PathBuf::from(
            std::env::var_os(STAGING_HELPER_MARKER_ENV).expect("staging helper marker env"),
        );
        let config = test_config(&root);
        run_async(async move {
            let staging = config
                .artifact_cache_staging_dir(CacheTier::CratesIo, "1.91.1")
                .await
                .expect("acquire staging dir");
            let staged = tempfile::Builder::new()
                .prefix("entry-")
                .tempdir_in(staging.path())
                .expect("stage entry");
            std::fs::write(staged.path().join("partial.txt"), b"partial")
                .expect("write staged file");
            let staged = staged.keep();
            assert!(staged.join("partial.txt").exists());
            std::fs::write(&marker, b"ready").expect("write readiness marker");
            loop {
                std::thread::park();
            }
        });
    }

    fn spawn_staging_helper(root: &Path, marker: &Path) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().expect("current test executable"))
            .arg("--exact")
            .arg(STAGING_HELPER_TEST)
            .arg("--nocapture")
            .env(STAGING_HELPER_ENV, "1")
            .env(STAGING_HELPER_ROOT_ENV, root)
            .env(STAGING_HELPER_MARKER_ENV, marker)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn staging helper process")
    }

    fn wait_for_staging_marker(marker: &Path) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !marker.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "staging helper never wrote its readiness marker"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Kills the helper on drop so a failed assertion cannot leak a
    /// parked child.
    struct KillOnDrop(std::process::Child);

    impl KillOnDrop {
        fn kill(&mut self) {
            self.0.kill().expect("kill staging helper");
            self.0.wait().expect("reap staging helper");
        }
    }

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A process killed mid-store leaves its staging dir and lock file;
    /// the next `prepare_local_cache` sweep reclaims both.
    #[test]
    fn prepare_sweeps_dead_process_staging() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let marker = tempdir.path().join("helper-ready");
        let mut child = KillOnDrop(spawn_staging_helper(tempdir.path(), &marker));
        wait_for_staging_marker(&marker);
        child.kill();

        let config = test_config(tempdir.path());
        let prepared = prepare_tier_cache_blocking(
            CacheTier::CratesIo,
            &config.tier_dir(CacheTier::CratesIo),
            &config.artifact_cache_purge_root(),
            "1.91.1",
            true,
            None,
        )
        .expect("prepare cache");
        let staging_root = config
            .tier_version_dir(CacheTier::CratesIo, "1.91.1")
            .join(STAGING_DIR);
        let leftovers = std::fs::read_dir(&staging_root)
            .expect("read staging root")
            .count();
        assert_eq!(
            leftovers, 0,
            "the dead process's staging dir and lock must be swept"
        );
        drop(prepared.version_lock);
    }

    /// Every stow process of a build sweeps, so the same dead locks are
    /// reached by several sweepers at once; none of them may fail on a
    /// lock another one reclaimed first.
    #[test]
    fn concurrent_sweeps_reclaim_the_same_dead_staging() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let staging_root = tempdir.path().join(STAGING_DIR);
        std::fs::create_dir_all(&staging_root).expect("create staging root");
        for index in 0..64 {
            let name = format!("{index}-dead");
            std::fs::write(staging_root.join(format!("{name}.lock")), b"").expect("write lock");
            std::fs::create_dir(staging_root.join(&name)).expect("create staging dir");
            std::fs::write(staging_root.join(&name).join("partial.txt"), b"partial")
                .expect("write staged file");
        }

        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let sweepers = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        super::sweep_staging_locks(&staging_root)
                    })
                })
                .collect::<Vec<_>>();
            for sweeper in sweepers {
                sweeper
                    .join()
                    .expect("join sweeper")
                    .expect("a sweep must not fail on a lock another sweep reclaimed");
            }
        });
        assert_eq!(
            std::fs::read_dir(&staging_root)
                .expect("read staging root")
                .count(),
            0
        );
    }

    #[tokio::test]
    async fn artifact_cache_staging_dir_supports_multiple_rustcs_and_reacquires_after_purge() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());

        let lease_100 = prepare_local_cache(&config, "1.100.0")
            .await
            .expect("prepare 1.100.0");
        let s100 = config
            .artifact_cache_staging_dir(CacheTier::CratesIo, "1.100.0")
            .await
            .expect("stage 1.100.0");
        let old_100_path = s100.path().to_path_buf();

        let lease_99 = prepare_local_cache(&config, "1.99.1")
            .await
            .expect("prepare 1.99.1 alongside active 1.100.0");
        let s99 = config
            .artifact_cache_staging_dir(CacheTier::CratesIo, "1.99.1")
            .await
            .expect("stage 1.99.1 alongside 1.100.0");
        assert!(s100.is_live_on_disk());
        assert!(s99.is_live_on_disk());
        assert_ne!(s100.path(), s99.path());

        // End the 1.100.0 session: only `config.artifact_cache_staging` still
        // holds `StagingDir` for 1.100.0. Switching to 1.101.0 must release
        // that idle staging handle first so purging `crates-io/1.100.0` works
        // on Windows as well as Unix.
        drop(s100);
        drop(lease_100);
        let _lease_101 = prepare_local_cache(&config, "1.101.0")
            .await
            .expect("prepare 1.101.0 and purge idle 1.100.0");
        assert!(
            !old_100_path.exists(),
            "idle 1.100.0 staging dir must be released and purged"
        );
        assert!(
            s99.is_live_on_disk(),
            "active 1.99.1 lease must keep 1.99.1 staging dir alive"
        );

        let _lease_100_again = prepare_local_cache(&config, "1.100.0")
            .await
            .expect("re-prepare 1.100.0");
        let reacquired = config
            .artifact_cache_staging_dir(CacheTier::CratesIo, "1.100.0")
            .await
            .expect("reacquire 1.100.0 staging dir");
        assert!(reacquired.is_live_on_disk());
        tempfile::Builder::new()
            .prefix("probe-")
            .tempdir_in(reacquired.path())
            .expect("create temp entry inside reacquired staging dir");
        drop((lease_99, s99));
    }

    /// A live process's staging dir survives the sweep: its `<name>.lock`
    /// is held, so `prepare_local_cache` leaves it and its staged files.
    #[test]
    fn prepare_leaves_live_process_staging() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let marker = tempdir.path().join("helper-ready");
        let mut child = KillOnDrop(spawn_staging_helper(tempdir.path(), &marker));
        wait_for_staging_marker(&marker);

        let config = test_config(tempdir.path());
        let prepared = prepare_tier_cache_blocking(
            CacheTier::CratesIo,
            &config.tier_dir(CacheTier::CratesIo),
            &config.artifact_cache_purge_root(),
            "1.91.1",
            true,
            None,
        )
        .expect("prepare cache");
        let staging_root = config
            .tier_version_dir(CacheTier::CratesIo, "1.91.1")
            .join(STAGING_DIR);
        let entries = std::fs::read_dir(&staging_root)
            .expect("read staging root")
            .map(|entry| entry.expect("staging root entry"))
            .collect::<Vec<_>>();
        assert_eq!(
            entries.len(),
            2,
            "a live process's lock file and staging dir must survive the sweep"
        );
        let process_dir = entries
            .iter()
            .map(std::fs::DirEntry::path)
            .find(|path| path.is_dir())
            .expect("process staging dir");
        let staged = std::fs::read_dir(&process_dir)
            .expect("read process staging dir")
            .map(|entry| entry.expect("staged entry").path())
            .collect::<Vec<_>>();
        assert_eq!(staged.len(), 1);
        assert!(staged[0].join("partial.txt").exists());
        child.kill();
        drop(prepared.version_lock);
    }

    /// A completed store renames its staged entry out of the process's
    /// staging dir: `<name>/` is left empty and the entry is in place.
    #[test]
    fn store_leaves_process_staging_dir_empty() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let stable_c_metadata = "0123456789abcdef";
        let parsed = local_build_parsed(
            "demo",
            "cargo-meta-staging",
            out_dir,
            &["dep-info", "metadata", "link"],
        );
        std::fs::write(
            parsed.output_rlib_path().expect("rlib output path"),
            b"staged-rlib-bytes",
        )
        .expect("write rlib");
        std::fs::write(
            parsed.output_rmeta_path().expect("rmeta output path"),
            b"staged-rmeta-bytes",
        )
        .expect("write rmeta");
        let build = local_build_artifact(&parsed, stable_c_metadata);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(
                super::store_local_build_outputs(&config, &parsed, &build, "aarch64-apple-darwin")
                    .await
                    .expect("store local build")
                    .is_some()
            );

            let staging = config
                .artifact_cache_staging_dir(CacheTier::LocalCratesIo, "1.91.1")
                .await
                .expect("staging dir");
            assert_eq!(
                std::fs::read_dir(staging.path())
                    .expect("read process staging dir")
                    .count(),
                0,
                "the rename moves the staged entry out of <name>/"
            );
            let entry_key = local_entry_key(stable_c_metadata);
            let entry_dir = config
                .tier_version_dir(CacheTier::LocalCratesIo, "1.91.1")
                .join("bundles/v3/aarch64-apple-darwin")
                .join(&entry_key);
            assert!(
                entry_dir
                    .join("files/libdemo-0123456789abcdef.rlib")
                    .exists()
            );
        });
    }

    /// A second published bundle of the sample unit: the same bytes under
    /// another original file name (the builder's cargo hash) and another
    /// OCI digest — the shape two index rows of one compile key carry
    /// (stow#1044).
    fn renamed_sample_bundle(
        source: &ArtifactBundle,
        file_name: &str,
        oci_digest: &str,
    ) -> ArtifactBundle {
        let mut bundle = source.clone();
        let old_name = bundle.manifest.config.outputs[0].file_name.clone();
        let contents = bundle
            .files
            .remove(&bundle_file_path(&old_name))
            .expect("sample output file");
        bundle.files.insert(bundle_file_path(file_name), contents);
        bundle.manifest.config.outputs[0].file_name = file_name.to_owned();
        bundle.manifest.oci_digest = oci_digest.to_owned();
        bundle
    }

    fn assert_entry_serves_names(
        loaded: &CachedArtifactBundle,
        expected: &[&str],
        expected_bytes: &[u8],
    ) {
        let names: BTreeSet<&str> = loaded
            .outputs
            .iter()
            .map(|file| file.file_name.as_str())
            .collect();
        assert_eq!(names, expected.iter().copied().collect::<BTreeSet<_>>());
        for name in expected {
            let path = loaded.entry_dir.join("files").join(name);
            assert_eq!(
                std::fs::read(&path).unwrap_or_else(|error| {
                    panic!(
                        "row names {name} but {} is unreadable: {error}",
                        path.display()
                    )
                }),
                expected_bytes,
                "{name}"
            );
        }
    }

    #[test]
    fn bundle_merge_preserves_both_sources_when_cached_files_are_swapped() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        std::fs::create_dir(&files).unwrap();
        let bundle = sample_bundle("aabbccddeeff0011", "a.rmeta");
        let a = bundle.manifest.config.outputs[0].clone();
        let mut b = a.clone();
        b.file_name = "b.rmeta".into();
        b.sha256 = hex::encode(sha2::Sha256::digest(b"other"));
        std::fs::write(files.join(&a.file_name), b"other").unwrap();
        std::fs::write(files.join(&b.file_name), b"demo-artifact").unwrap();
        super::merge_bundle_entry_files_blocking(dir.path(), &bundle, &[a, b], "entry").unwrap();
        assert_eq!(
            std::fs::read(files.join("a.rmeta")).unwrap(),
            b"demo-artifact"
        );
        assert_eq!(std::fs::read(files.join("b.rmeta")).unwrap(), b"other");
    }

    #[test]
    fn merged_aliases_cannot_relabel_metadata_as_a_linked_library() {
        let mut bundle = sample_bundle("aabbccddeeff0011", "libdemo-d294755568193717.rmeta");
        let recorded = bundle.manifest.config.outputs.clone();
        bundle.manifest.config.outputs[0].media_type =
            stow_types::bundle::STOW_RLIB_MEDIA_TYPE.into();
        for name in [
            "libdemo-d294755568193717.rmeta",
            "libdemo-0123456789abcdef.rlib",
        ] {
            bundle.manifest.config.outputs[0].file_name = name.into();
            assert!(super::validate_incoming_outputs(&bundle, &recorded, "entry").is_err());
        }
    }

    #[test]
    fn two_bundles_of_one_compile_key_merge_in_either_order() {
        let first = sample_bundle("aabbccddeeff0011", "libdemo-d294755568193717.rmeta");
        let second =
            renamed_sample_bundle(&first, "libdemo-d889e926a647c184.rmeta", "sha256:second");
        for (a, b) in [(&first, &second), (&second, &first)] {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let config = test_config(tempdir.path());
            let request = fetch_request("aabbccddeeff0011");
            run_async(async {
                prepare_local_cache(&config, "1.91.1")
                    .await
                    .expect("prepare cache");
                drop(
                    super::store_downloaded_bundle(&config, &request, a)
                        .await
                        .expect("store first bundle"),
                );
                drop(
                    super::store_downloaded_bundle(&config, &request, b)
                        .await
                        .expect("store second bundle"),
                );
                // A repeat of an already-merged bundle changes nothing.
                drop(
                    super::store_downloaded_bundle(&config, &request, b)
                        .await
                        .expect("store second bundle again"),
                );
                let loaded = super::load_cached_bundle(&config, &request)
                    .await
                    .expect("load bundle")
                    .expect("cached bundle");
                // The row keeps its first bundle's identity and gains the
                // second bundle's names; every name is on disk.
                assert_eq!(loaded.oci_digest, a.manifest.oci_digest);
                assert_entry_serves_names(
                    &loaded,
                    &[
                        "libdemo-d294755568193717.rmeta",
                        "libdemo-d889e926a647c184.rmeta",
                    ],
                    b"demo-artifact",
                );
            });
        }
    }

    #[test]
    fn a_bundle_whose_digests_differ_under_one_compile_key_fails_naming_both() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let request = fetch_request("aabbccddeeff0011");
        let first = sample_bundle("aabbccddeeff0011", "libdemo-d294755568193717.rmeta");
        let mut second =
            renamed_sample_bundle(&first, "libdemo-d889e926a647c184.rmeta", "sha256:second");
        second.manifest.config.outputs[0].sha256 = hex::encode(sha2::Sha256::digest(b"other"));
        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            drop(
                super::store_downloaded_bundle(&config, &request, &first)
                    .await
                    .expect("store first bundle"),
            );
            let error = super::store_downloaded_bundle(&config, &request, &second)
                .await
                .map(drop)
                .expect_err("a different digest under one compile key is an identity defect")
                .to_string();
            assert!(error.contains("sha256:second"), "{error}");
            assert!(error.contains("sha256:test"), "{error}");
            // The entry is untouched.
            let loaded = super::load_cached_bundle(&config, &request)
                .await
                .expect("load bundle")
                .expect("cached bundle");
            assert_entry_serves_names(
                &loaded,
                &["libdemo-d294755568193717.rmeta"],
                b"demo-artifact",
            );
        });
    }

    #[test]
    fn store_and_load_cached_bundle_round_trip() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let request = fetch_request("round-trip");
        let bundle = sample_bundle("aabbccddeeff0011", "libdemo-aabbccddeeff0011.rmeta");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let stored = super::store_downloaded_bundle(&config, &request, &bundle)
                .await
                .expect("store bundle");
            assert!(stored.entry_dir.exists());

            let loaded = super::load_cached_bundle(&config, &request)
                .await
                .expect("load bundle")
                .expect("cached bundle");
            assert_eq!(loaded.oci_reference, bundle.manifest.oci_reference);
            assert_eq!(loaded.oci_digest, bundle.manifest.oci_digest);
            assert_eq!(loaded.outputs.len(), 1);
            assert_eq!(
                loaded.outputs[0].file_name,
                "libdemo-aabbccddeeff0011.rmeta"
            );
            assert_eq!(loaded.sigstore_signatures.len(), 1);
        });
    }

    #[test]
    fn reissued_remote_key_replaces_the_original_download() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let request = fetch_request("reissued");
        let original = sample_bundle("aabbccddeeff0011", "liboriginal.rmeta");
        let mut replacement = sample_bundle("aabbccddeeff0011", "libreplacement.rmeta");
        replacement.bundle_digest = stow_types::registry::sha256_digest(b"replacement");
        run_async(async {
            prepare_local_cache(&config, "1.91.1").await.unwrap();
            for bundle in [&original, &replacement] {
                drop(
                    super::store_downloaded_bundle(&config, &request, bundle)
                        .await
                        .unwrap(),
                );
                let loaded = super::load_cached_bundle(&config, &request)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(loaded.bundle_digest.as_ref(), Some(&bundle.bundle_digest));
                assert_eq!(loaded.outputs, bundle.manifest.config.outputs);
            }
        });
    }

    #[test]
    fn metadata_replacement_rolls_back_children_and_verification_on_failure() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let bundle = sample_bundle("aabbccddeeff0011", "libdemo-aabbccddeeff0011.rmeta");
        run_async(async {
            let pool = config
                .tier_db_pool(CacheTier::CratesIo)
                .await
                .expect("crates-io tier db");
            let original = super::CacheEntryMetadata::remote(&bundle);
            super::replace_artifact_cache_metadata(
                &pool, "1.91.1", "entry", "original", 100, 1, &original,
            )
            .await
            .expect("original metadata");
            sqlx::query(
                "UPDATE artifact_cache_entries SET verified_marker_version = 2, verified_marker_policy = 'verified'",
            )
            .execute(&pool)
            .await
            .expect("verified original");
            sqlx::raw_sql(include_str!("../tests/fixtures/reject-cache-output.sql"))
                .execute(&pool)
                .await
                .expect("inject output write failure");
            let mut replacement = super::CacheEntryMetadata::remote(&bundle);
            replacement.sigstore_signatures = &[];
            let error = super::replace_artifact_cache_metadata(
                &pool,
                "1.91.1",
                "entry",
                "replacement",
                200,
                2,
                &replacement,
            )
            .await
            .expect_err("child insertion fails after parent replacement");
            assert!(error.to_string().contains("injected output write failure"));
            let row = super::load_artifact_cache_entry(&pool, "1.91.1", "entry")
                .await
                .expect("load original")
                .expect("original survives");
            assert_eq!(row.relative_dir, "original");
            assert_eq!(row.size_bytes, 100);
            assert_eq!(row.verified_marker_version, Some(2));
            assert_eq!(row.verified_marker_policy.as_deref(), Some("verified"));
            assert_metadata_children(&pool, &original).await;

            sqlx::query("DROP TRIGGER reject_cache_output")
                .execute(&pool)
                .await
                .expect("remove injected failure");
            super::replace_artifact_cache_metadata(
                &pool,
                "1.91.1",
                "entry",
                "replacement",
                200,
                2,
                &replacement,
            )
            .await
            .expect("replace metadata");
            let row = super::load_artifact_cache_entry(&pool, "1.91.1", "entry")
                .await
                .expect("load replacement")
                .expect("replacement exists");
            assert_eq!(row.relative_dir, "replacement");
            assert_eq!(row.size_bytes, 200);
            assert_eq!(row.verified_marker_version, None);
            assert_eq!(row.verified_marker_policy, None);
            assert_metadata_children(&pool, &replacement).await;
        });
    }

    async fn assert_metadata_children(
        pool: &sqlx::SqlitePool,
        expected: &super::CacheEntryMetadata<'_>,
    ) {
        assert_eq!(
            super::load_artifact_outputs(pool, "1.91.1", "entry")
                .await
                .expect("outputs"),
            expected.outputs
        );
        assert_eq!(
            super::load_sigstore_signatures(pool, "1.91.1", "entry")
                .await
                .expect("signatures")
                .len(),
            expected.sigstore_signatures.len()
        );
    }

    /// A stored `ignore` 0.4.24 bundle whose compile key is the one it
    /// would carry under `build_script`, and the request for 0.4.22 the
    /// semantic lookup answers.
    fn semantic_fixture(
        features: &[&str],
        build_script: &stow_types::upload_plan::BuildScriptInputs,
    ) -> (ArtifactBundle, SemanticFetchRequest) {
        let mut bundle = sample_bundle("11223344aabbccdd", "libdemo-11223344aabbccdd.rmeta");
        let config = &mut bundle.manifest.config;
        config.crate_name = stow_types::identity::CrateName::parse("ignore").unwrap();
        config.crate_version =
            stow_types::identity::CrateVersion::new(semver::Version::parse("0.4.24").unwrap());
        config.features_json = stow_types::identity::FeaturesJson::canonicalize(
            features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
        )
        .unwrap();
        config.compile_key = stow_types::upload_plan::candidate_compile_key(
            &stow_types::upload_plan::CandidateIdentity {
                crate_name: "ignore",
                crate_version: "0.4.24",
                target: "aarch64-apple-darwin",
                rustc_version: "1.91.1",
                features_json: &config.features_json.raw(),
                dependency_c_metadata_json: &config.dependency_c_metadata_json.raw(),
                kind: &config.kind,
                profile: &config.profile,
                crate_types: &config.crate_types,
                emit: &config.emit,
            },
            &stow_types::upload_plan::ConsumerInputs::stock(),
            build_script,
        )
        .expect("compile key");
        bundle.manifest.oci_reference =
            "ghcr.io/water-rs/stow-cache-v2-1.91.1:ignore.test".to_owned();
        let config = &bundle.manifest.config;
        let request = SemanticFetchRequest {
            crate_name: "ignore".to_owned(),
            version: "0.4.24".to_owned(),
            features_json: "[\"default\"]".to_owned(),
            dependency_c_metadata_json: "[]".to_owned(),
            target: "aarch64-apple-darwin".to_owned(),
            rustc_version: "1.91.1".to_owned(),
            profile: config.profile.clone(),
            emit: config.emit.clone(),
            kind: config.kind.clone(),
            crate_types: config.crate_types.clone(),
            consumer: stow_types::upload_plan::ConsumerInputs::stock(),
            build_script: stow_types::upload_plan::BuildScriptInputs::default(),
            allowed_supersets: std::collections::BTreeSet::new(),
            non_additive_features: std::collections::BTreeSet::new().into(),
        };
        (bundle, request)
    }

    async fn store_and_load_semantic(
        config: &StowConfig,
        bundle: &ArtifactBundle,
        request: &SemanticFetchRequest,
    ) -> Option<super::CachedArtifactBundle> {
        prepare_local_cache(config, "1.91.1")
            .await
            .expect("prepare cache");
        super::store_downloaded_bundle(config, &fetch_request("11223344aabbccdd"), bundle)
            .await
            .expect("store bundle");
        load_semantic_cached_bundle(config, request)
            .await
            .expect("load semantic bundle")
    }

    #[test]
    fn load_semantic_cached_bundle_matches_same_version_with_different_metadata_and_rejects_other_patch()
     {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let (bundle, request) = semantic_fixture(
            &["default"],
            &stow_types::upload_plan::BuildScriptInputs::default(),
        );

        run_async(async {
            let loaded = store_and_load_semantic(&config, &bundle, &request)
                .await
                .expect("semantic cache hit on exact version");
            assert_eq!(loaded.crate_name, "ignore");
            assert_eq!(loaded.crate_version, "0.4.24");
            assert_eq!(loaded.c_metadata, "11223344aabbccdd");

            let mut older_request = request;
            older_request.version = "0.4.22".to_owned();
            assert!(
                load_semantic_cached_bundle(&config, &older_request)
                    .await
                    .expect("load semantic bundle")
                    .is_none(),
                "0.4.24 cached entry must never serve a 0.4.22 request"
            );
        });
    }

    #[test]
    fn disk_candidates_require_graph_permission_and_matching_dependencies() {
        let tempdir = tempfile::tempdir().unwrap();
        let config = test_config(tempdir.path());
        let (bundle, mut request) = semantic_fixture(
            &["default", "extra"],
            &stow_types::upload_plan::BuildScriptInputs::default(),
        );
        run_async(async {
            assert!(
                store_and_load_semantic(&config, &bundle, &request)
                    .await
                    .is_none()
            );
            request.allowed_supersets.insert("11223344aabbccdd".into());
            assert!(
                load_semantic_cached_bundle(&config, &request)
                    .await
                    .unwrap()
                    .is_some()
            );
            request.dependency_c_metadata_json =
                r#"[{"crate_name":"other","c_metadata":"11223344aabbccdd"}]"#.into();
            assert!(
                load_semantic_cached_bundle(&config, &request)
                    .await
                    .unwrap()
                    .is_none()
            );
        });
    }

    /// stow#1047: an entry compiled without the request's own `--cfg`
    /// answers the requests that carry none, never one that does.
    #[test]
    fn a_semantic_entry_compiled_without_the_requests_cfg_is_a_miss() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let (bundle, mut request) = semantic_fixture(
            &["default"],
            &stow_types::upload_plan::BuildScriptInputs::default(),
        );
        request.consumer.cfgs = vec!["custom".to_owned()];

        run_async(async {
            assert!(
                store_and_load_semantic(&config, &bundle, &request)
                    .await
                    .is_none()
            );
        });
    }

    /// Superset serving stays intact when the serving set's own build
    /// script set a cfg the request's set never saw (stow#881): the cfg
    /// is read from the candidate's captured build-script output.
    #[test]
    fn a_superset_entry_keeps_serving_with_its_own_build_script_cfg() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let own = stow_types::upload_plan::BuildScriptInputs::from_directives(&[
            "cargo:rustc-cfg=has_extra".to_owned(),
        ]);
        let (mut bundle, mut request) = semantic_fixture(&["default", "extra"], &own);
        request.allowed_supersets.insert("11223344aabbccdd".into());
        bundle.manifest.config.native = Some(stow_types::artifact::NativeArtifacts {
            static_libs: Vec::new(),
            cargo_directives: vec!["cargo:rustc-cfg=has_extra".to_owned()],
            dep_env_vars: BTreeMap::new(),
            out_dir_files: Vec::new(),
            original_out_dir: PathBuf::from("/out"),
        });

        run_async(async {
            let loaded = store_and_load_semantic(&config, &bundle, &request)
                .await
                .expect("the superset serves the request");
            assert_eq!(loaded.features_json, "[\"default\",\"extra\"]");
        });
    }

    /// stow#1047: a local entry keyed before the check defaults were
    /// corrected, labeled `opt-level=3` with checks on, is never served to
    /// a request that spells those checks out.
    #[test]
    fn a_stale_optimized_entry_is_not_served_for_explicit_checks() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let (mut bundle, mut request) = semantic_fixture(
            &["default"],
            &stow_types::upload_plan::BuildScriptInputs::default(),
        );
        let stale_profile = stow_types::platform::Profile {
            opt_level: "3".to_owned(),
            debug_assertions: true,
            overflow_checks: true,
            ..bundle.manifest.config.profile
        };
        // The key the entry for a plain `-C opt-level=3` was stored under
        // before the correction: the same hash without the check-defaults
        // tag, as computed by the code of that day.
        bundle.manifest.config.profile = stale_profile.clone();
        bundle.manifest.config.compile_key =
            "3bdb535cb0261859019abc13bebfbdf50ff3f48647bd89270f7e4e0318c48645".to_owned();
        request.profile = stale_profile;

        run_async(async {
            assert!(
                store_and_load_semantic(&config, &bundle, &request)
                    .await
                    .is_none()
            );
        });
    }

    #[test]
    fn store_downloaded_bundle_evicts_least_recently_used_entry() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let first_request = fetch_request("aaaa");
        let second_request = fetch_request("bbbb");
        let first_bundle = sample_bundle("aaaa", "libdemo-aaaa.rmeta");
        let second_bundle = sample_bundle("bbbb", "libdemo-bbbb.rmeta");
        let second_size = write_downloaded_bundle_to_entry(
            &tempdir.path().join("scratch-second"),
            &second_bundle,
        )
        .expect("measure second bundle size");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let first_cached =
                super::store_downloaded_bundle(&config, &first_request, &first_bundle)
                    .await
                    .expect("store first bundle");
            let first_entry_dir = first_cached.entry_dir.clone();
            let first_index = list_all_tier_entries(&config, "1.91.1").await;
            let first_size = first_index
                .get(&cache_key(&first_request))
                .expect("first entry")
                .size_bytes;
            config.artifact_cache_max_bytes = first_size + second_size - 1;
            drop(first_cached);

            super::store_downloaded_bundle(&config, &second_request, &second_bundle)
                .await
                .expect("store second bundle");

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(index.contains_key(&cache_key(&second_request)));
            assert!(!index.contains_key(&cache_key(&first_request)));
            assert!(!first_entry_dir.exists());
        });
    }

    #[test]
    fn load_cached_bundle_updates_lru_timestamp() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let request = fetch_request("touch-me");
        let bundle = sample_bundle("aa11bb22cc33dd44", "libdemo-aa11bb22cc33dd44.rmeta");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let cached = super::store_downloaded_bundle(&config, &request, &bundle)
                .await
                .expect("store bundle");
            drop(cached);

            let pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("connect tier db");
            touch_artifact_cache_entry(&pool, "1.91.1", &cache_key(&request), 1)
                .await
                .expect("set stale lru timestamp");

            let loaded = load_cached_bundle(&config, &request)
                .await
                .expect("load bundle")
                .expect("cached bundle");
            drop(loaded);

            let updated = list_artifact_cache_entries(&pool, "1.91.1")
                .await
                .expect("list entries")
                .get(&cache_key(&request))
                .expect("cache entry")
                .last_accessed_ms;
            assert!(updated > 1);
        });
    }

    #[test]
    fn filter_locally_cached_keys_updates_lru_on_write_pool() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let request = fetch_request("filter-touch");
        let bundle = sample_bundle("1122334455667788", "libdemo-1122334455667788.rmeta");
        let present_key = cache_key(&request);
        let missing_key = super::artifact_cache_key(request.target, "missing-entry");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let cached = super::store_downloaded_bundle(&config, &request, &bundle)
                .await
                .expect("store bundle");
            drop(cached);

            let pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("connect tier db");
            touch_artifact_cache_entry(&pool, "1.91.1", &present_key, 1)
                .await
                .expect("set stale lru timestamp");

            let present = super::filter_locally_cached_keys(
                &config,
                "1.91.1",
                &[
                    (present_key.clone(), bundle.bundle_digest.clone()),
                    (present_key.clone(), "replaced".into()),
                    (missing_key, String::new()),
                ],
            )
            .await
            .expect("filter_locally_cached_keys must use write pool for LRU update");
            assert_eq!(
                present,
                BTreeSet::from([(present_key.clone(), bundle.bundle_digest.clone())])
            );

            let updated = list_artifact_cache_entries(&pool, "1.91.1")
                .await
                .expect("list entries")
                .get(&present_key)
                .expect("cache entry")
                .last_accessed_ms;
            assert!(
                updated > 1,
                "last_accessed_ms must be updated on the write pool: {updated}"
            );
        });
    }

    /// A bundle whose signed config declares a `native` block and a
    /// `native_archive` member still stores, and the entry holds its
    /// outputs alone: the archive is neither unpacked nor kept.
    #[test]
    fn a_bundle_with_a_native_archive_stores_only_its_outputs() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let request = fetch_request("deadbeefcafe0001");
        let mut bundle = sample_bundle("deadbeefcafe0001", "libdemo-deadbeefcafe0001.rmeta");
        let archive_bytes = b"native-archive-bytes".to_vec();
        bundle.manifest.config.native = Some(NativeArtifacts {
            static_libs: vec![stow_types::artifact::NativeLib {
                name: "demo".to_owned(),
                bytes_sha256: "native-digest".to_owned(),
            }],
            cargo_directives: vec!["cargo:rustc-link-lib=static=demo".to_owned()],
            dep_env_vars: BTreeMap::from([("DEP_DEMO_ROOT".to_owned(), "/build/out".to_owned())]),
            out_dir_files: vec![stow_types::artifact::OutDirFile {
                relative_path: "libdemo.a".to_owned(),
                sha256: "native-digest".to_owned(),
            }],
            original_out_dir: PathBuf::from("/build/out"),
        });
        bundle.manifest.config.native_archive = Some(ArtifactBundleFile {
            file_name: "native.tar.zst".to_owned(),
            media_type: "application/vnd.stow.native+tar".to_owned(),
            sha256: hex::encode(sha2::Sha256::digest(&archive_bytes)),
        });
        bundle
            .files
            .insert(bundle_file_path("native.tar.zst"), archive_bytes);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let stored = super::store_downloaded_bundle(&config, &request, &bundle)
                .await
                .expect("store bundle");
            let entry_dir = stored.entry_dir.clone();
            assert!(entry_dir.exists());
            assert!(
                !entry_dir.join("native").exists(),
                "the native archive is verified bytes, never unpacked into the entry"
            );
            assert!(
                !entry_dir.join(bundle_file_path("native.tar.zst")).exists(),
                "the native archive itself is not stored either"
            );
            drop(stored);

            let loaded = super::load_cached_bundle(&config, &request)
                .await
                .expect("load bundle")
                .expect("cached bundle");
            assert_eq!(loaded.outputs.len(), 1);
            assert_eq!(
                loaded.outputs[0].file_name,
                "libdemo-deadbeefcafe0001.rmeta"
            );
            assert!(loaded.output_source_path(&loaded.outputs[0]).exists());
        });
    }

    #[test]
    fn load_cached_bundle_rejects_unknown_provenance() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let request = fetch_request("provenance");
        let bundle = sample_bundle("55aa66bb77cc88dd", "libdemo-55aa66bb77cc88dd.rmeta");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let stored = super::store_downloaded_bundle(&config, &request, &bundle)
                .await
                .expect("store bundle");
            assert_eq!(stored.provenance, super::ArtifactProvenance::Remote);
            drop(stored);

            let pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("connect tier db");
            sqlx::query(
                "UPDATE artifact_cache_entries SET provenance = 'bogus' \
                 WHERE rustc_version = '1.91.1' AND cache_key = ?",
            )
            .bind(cache_key(&request))
            .execute(&pool)
            .await
            .expect("corrupt provenance column");

            let error = super::load_cached_bundle(&config, &request)
                .await
                .expect_err("unknown provenance must fail fast");
            assert!(error.to_string().contains("unknown provenance"));
        });
    }

    #[test]
    fn trust_marker_is_refused_for_non_remote_entries() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let lease_path = tempdir.path().join("local.lock");
        let bundle = super::CachedArtifactBundle {
            bundle_digest: None,
            target: "aarch64-apple-darwin".to_owned(),
            provenance: super::ArtifactProvenance::Local,
            reach: stow_types::public_cache::Reach::Public,
            oci_reference: "local".to_owned(),
            oci_digest: "local".to_owned(),
            compile_key: "compile-key".to_owned(),
            crate_name: "demo".to_owned(),
            crate_version: "1.0.0".to_owned(),
            c_metadata: "deadbeef".to_owned(),
            features_json: "[]".to_owned(),
            dependency_c_metadata_json: "[]".to_owned(),
            dependency_compile_keys_json: "[]".to_owned(),
            dependency_instances_json: "[]".to_owned(),
            env_deps: Vec::new(),
            native: None,
            local_fingerprint: "0123456789abcdef".to_owned(),
            rustc_vv: "rustc 1.91.1 (test)\n".to_owned(),
            min_glibc: None,
            diagnostics: crate::daemon::wrapper::RustcDiagnostics::default(),
            compile_millis: 0,
            size_bytes: 0,
            profile: stow_types::platform::Profile {
                opt_level: "0".to_owned(),
                debuginfo: 0,
                debug_assertions: true,
                overflow_checks: true,
                panic: stow_types::platform::PanicStrategy::Unwind,
                strip: stow_types::platform::StripLevel::None,
            },
            emit: vec!["metadata".to_owned()],
            kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Lib],
            outputs: Vec::new(),
            sigstore_signatures: Vec::new(),
            tier: CacheTier::LocalCratesIo,
            entry_dir: tempdir.path().join("entry"),
            rustc_version: "1.91.1".to_owned(),
            cache_key: "cache-key".to_owned(),
            verified_marker_version: None,
            verified_marker_policy: None,
            _lease_lock: super::FileLock::shared(
                std::fs::File::create(&lease_path).expect("lease file"),
            )
            .expect("lease lock"),
        };

        run_async(async {
            let error = super::persist_cached_bundle_trust_marker(&config, &bundle, 1, "policy")
                .await
                .expect_err("local entries must never receive trust markers");
            assert!(error.to_string().contains("local"));
        });
    }

    #[tokio::test]
    async fn absent_entry_and_under_budget_tier_do_not_wait_for_writer() {
        let tempdir = tempfile::tempdir().unwrap();
        let config = test_config(tempdir.path());
        prepare_local_cache(&config, "1.91.1").await.unwrap();
        let writer = config.tier_db_pool(CacheTier::CratesIo).await.unwrap();
        let _busy = writer.acquire().await.unwrap();
        let request = fetch_request("absent");
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::try_join!(
                super::remove_cached_bundle(&config, &request),
                super::evict_tier_to_max_bytes(&config, CacheTier::CratesIo, u64::MAX),
            )
        })
        .await
        .expect("a read-only catalog pass waited for the writer")
        .unwrap();
    }

    #[tokio::test]
    async fn rejected_installation_cannot_remove_a_same_key_replacement() {
        let tempdir = tempfile::tempdir().unwrap();
        let config = test_config(tempdir.path());
        let request = fetch_request("replaced");
        let bundle = sample_bundle("ee44ff55aa66bb77", "libdemo-ee44ff55aa66bb77.rmeta");
        prepare_local_cache(&config, "1.91.1").await.unwrap();
        let cached = super::store_downloaded_bundle(&config, &request, &bundle)
            .await
            .unwrap();
        let rejected = same_file::Handle::from_path(&cached.entry_dir).unwrap();
        super::remove_loaded_bundle_entry(&config, cached)
            .await
            .unwrap();
        let winner = super::store_downloaded_bundle(&config, &request, &bundle)
            .await
            .unwrap();
        let dir = winner.entry_dir.clone();
        let key = winner.cache_key.clone();
        let db = config
            .state_db
            .tier_pools(&config.cache_dir, winner.tier)
            .await
            .unwrap();
        let version = config.tier_version_dir(winner.tier, "1.91.1");
        drop(winner);
        super::remove_cached_bundle_locked(&db, &version, "1.91.1", &key, Some(rejected), |_| true)
            .await
            .unwrap();
        assert!(dir.exists());
        assert!(
            list_all_tier_entries(&config, "1.91.1")
                .await
                .contains_key(&key)
        );
    }

    #[test]
    fn remove_cached_bundle_drops_entry_and_files() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let request = fetch_request("remove-me");
        let bundle = sample_bundle("ee44ff55aa66bb77", "libdemo-ee44ff55aa66bb77.rmeta");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let cached = super::store_downloaded_bundle(&config, &request, &bundle)
                .await
                .expect("store bundle");
            let entry_dir = cached.entry_dir.clone();
            drop(cached);

            super::remove_cached_bundle(&config, &request)
                .await
                .expect("remove cached bundle");

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(!index.contains_key(&cache_key(&request)));
            assert!(!entry_dir.exists());
        });
    }

    #[test]
    fn record_materialized_local_build_outputs_populates_dependency_metadata_lookup() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let dependency = parsed_rustc_args(
            "colorchoice",
            "abc123",
            out_dir,
            Vec::new(),
            vec!["lib".to_owned()],
        );
        std::fs::write(
            dependency
                .output_rmeta_path()
                .expect("dependency rmeta path"),
            b"colorchoice-rmeta",
        )
        .expect("write dependency rmeta");

        run_async(async {
            super::record_materialized_local_build_outputs(
                &config,
                &dependency,
                &local_build_artifact(&dependency, "stable-colorchoice"),
                "aarch64-apple-darwin",
            )
            .await
            .expect("record local build outputs");

            let consumer = consumer_parsed_args(
                tempdir.path(),
                dependency
                    .output_rmeta_path()
                    .expect("dependency rmeta path"),
            );

            let resolved = super::resolve_dependency_c_metadata_json(&config, &consumer)
                .await
                .expect("resolve dependency metadata");
            let super::DependencyCMetadataResolution::Resolved(resolved) = resolved else {
                panic!("the dependency's bookkeeping resolved");
            };
            assert_eq!(
                resolved.c_metadata_json,
                r#"[{"crate_name":"colorchoice","c_metadata":"stable-colorchoice"}]"#
            );
        });
    }

    #[test]
    fn record_materialized_bundle_outputs_populates_dependency_metadata_lookup() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let stable_c_metadata = "0123456789abcdef";
        let dependency = parsed_rustc_args(
            "colorchoice",
            "compile-key",
            out_dir,
            Vec::new(),
            vec!["lib".to_owned()],
        );
        let mut artifact_bundle =
            sample_bundle(stable_c_metadata, "libcolorchoice-0123456789abcdef.rmeta");
        std::fs::write(
            dependency
                .output_rmeta_path()
                .expect("dependency rmeta path"),
            &artifact_bundle.files
                [&bundle_file_path(&artifact_bundle.manifest.config.outputs[0].file_name)],
        )
        .expect("write dependency rmeta");
        artifact_bundle.manifest.config.compile_key =
            "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210".to_owned();
        let bundle = remote_cached_bundle(&artifact_bundle, tempdir.path());

        run_async(async {
            super::record_materialized_bundle_outputs(
                &config,
                &bundle,
                crate::inject::Materialized {
                    metadata: bundle.c_metadata.clone(),
                    paths: vec![(
                        dependency.output_rmeta_path().unwrap(),
                        bundle.outputs[0].sha256.clone(),
                    )],
                },
            )
            .await
            .expect("record bundle outputs");

            let consumer = consumer_parsed_args(
                tempdir.path(),
                dependency
                    .output_rmeta_path()
                    .expect("dependency rmeta path"),
            );

            let resolved = super::resolve_dependency_c_metadata_json(&config, &consumer)
                .await
                .expect("resolve dependency metadata");
            let super::DependencyCMetadataResolution::Resolved(resolved) = resolved else {
                panic!("the dependency's bookkeeping resolved");
            };
            assert_eq!(
                resolved.c_metadata_json,
                r#"[{"crate_name":"colorchoice","c_metadata":"0123456789abcdef"}]"#
            );
        });
    }

    #[test]
    fn dependency_reach_folds_local_only_rows_whatever_recorded_them() {
        use stow_types::public_cache::Reach;

        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        // A local build recorded local-only, and a served bundle whose
        // entry was stored local-only, both mark their outputs so.
        let built = parsed_rustc_args(
            "colorchoice",
            "abc123",
            out_dir.clone(),
            Vec::new(),
            vec!["lib".to_owned()],
        );
        std::fs::write(
            built.output_rmeta_path().expect("built rmeta path"),
            b"built-rmeta",
        )
        .expect("write built rmeta");
        let mut local_build = local_build_artifact(&built, "stable-colorchoice");
        local_build.reach = Reach::LocalOnly;
        let served = parsed_rustc_args(
            "anstyle",
            "compile-key",
            out_dir,
            Vec::new(),
            vec!["lib".to_owned()],
        );
        let mut artifact_bundle =
            sample_bundle("0123456789abcdef", "libanstyle-0123456789abcdef.rmeta");
        std::fs::write(
            served.output_rmeta_path().expect("served rmeta path"),
            &artifact_bundle.files
                [&bundle_file_path(&artifact_bundle.manifest.config.outputs[0].file_name)],
        )
        .expect("write served rmeta");
        artifact_bundle.manifest.config.compile_key =
            "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210".to_owned();
        let mut bundle = remote_cached_bundle(&artifact_bundle, tempdir.path());
        bundle.reach = Reach::LocalOnly;

        run_async(async {
            super::record_materialized_local_build_outputs(
                &config,
                &built,
                &local_build,
                "aarch64-apple-darwin",
            )
            .await
            .expect("record local build outputs");
            super::record_materialized_bundle_outputs(
                &config,
                &bundle,
                crate::inject::Materialized {
                    metadata: bundle.c_metadata.clone(),
                    paths: vec![(
                        served.output_rmeta_path().unwrap(),
                        bundle.outputs[0].sha256.clone(),
                    )],
                },
            )
            .await
            .expect("record bundle outputs");

            for dependency in [&built, &served] {
                let consumer = consumer_parsed_args(
                    tempdir.path(),
                    dependency
                        .output_rmeta_path()
                        .expect("dependency rmeta path"),
                );
                let super::DependencyCMetadataResolution::Resolved(resolved) =
                    super::resolve_dependency_c_metadata_json(&config, &consumer)
                        .await
                        .expect("resolve dependency metadata")
                else {
                    panic!("the dependency's bookkeeping resolved");
                };
                assert_eq!(
                    resolved.reach,
                    Reach::LocalOnly,
                    "a consumer of {} did not fold local-only",
                    dependency.crate_name
                );
            }
        });
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_fresh_unpacked_rlib_records_local_paths_but_stores_the_original() {
        use crate::inject::debug_files::{
            fresh,
            tests::{compile_mixed, host},
        };
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("deps");
        let target = host();
        compile_mixed(&out);
        let mut parsed = local_build_parsed("unpacked", "0d8f40d8d8f7201c", out.clone(), &["link"]);
        parsed.crate_types.push("staticlib".into());
        parsed.target = Some(target.clone());
        parsed.debuginfo = Some("1".into());
        parsed
            .extra_codegen
            .push("-C split-debuginfo=unpacked".into());
        let path = parsed.output_rlib_path().unwrap();
        let original = std::fs::read(&path).unwrap();
        let stable = "0123456789abcdef";
        let expected = local_build_artifact(&parsed, stable).instance();
        let [capture, native]: [_; 2] = fresh(&parsed, &target).await.unwrap().try_into().unwrap();
        assert_eq!(
            native.source,
            parsed.output_staticlib_path(&target).unwrap().unwrap()
        );
        assert_ne!(native.digest, native.installed);
        let installed = std::fs::read(&path).unwrap();
        assert_ne!(original, installed);
        assert_eq!(original, capture.original);
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&installed)),
            capture.installed
        );
        let mut build = local_build_artifact(&parsed, stable);
        build.target.clone_from(&target);
        build.retain_original_archive(&capture).unwrap();
        build.retain_original_archive(&native).unwrap();
        assert_eq!(build.instance(), expected);

        let config = test_config(root.path());
        let _lease = prepare_local_cache(&config, &build.rustc_version)
            .await
            .unwrap();
        let stored = super::store_local_build_outputs(&config, &parsed, &build, &target)
            .await
            .unwrap()
            .unwrap();
        let entry = config
            .tier_version_dir(CacheTier::LocalCratesIo, &build.rustc_version)
            .join(super::validated_entry_relative_dir(&target, stored.entry_key.as_str()).unwrap());
        let suffix = build.alias_extra_filename();
        crate::inject::materialize_local_build_stable_aliases(
            &parsed,
            &build.identity,
            &suffix,
            &target,
            &config.exec_write_gate,
        )
        .await
        .unwrap();
        super::record_materialized_local_build_outputs(&config, &parsed, &build, &target)
            .await
            .unwrap();
        let pool = config.state_db_pool().await.unwrap();
        for (archive, ext) in [(&capture, "rlib"), (&native, "a")] {
            let cached = build
                .outputs
                .iter()
                .find(|o| o.source == archive.source)
                .unwrap();
            assert_eq!(
                std::fs::read(entry.join("files").join(&cached.file_name)).unwrap(),
                archive.original
            );
            for file in [
                archive.source.clone(),
                out.join(format!("libunpacked{suffix}.{ext}")),
            ] {
                assert_eq!(
                    hex::encode(sha2::Sha256::digest(std::fs::read(&file).unwrap())),
                    archive.installed
                );
                let row: (String, String) = sqlx::query_as(
                    "SELECT instance, file_id FROM materialized_outputs WHERE output_path = ?",
                )
                .bind(file.to_str().unwrap())
                .fetch_one(&pool)
                .await
                .unwrap();
                assert_eq!(row, (expected.clone(), archive.installed.clone()));
            }
        }
        std::fs::write(&path, original).unwrap();
        assert!(
            local_build_artifact(&parsed, stable)
                .retain_original_archive(&capture)
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_incremental_or_binary_compile_needs_no_archive() {
        use crate::inject::debug_files::{fresh, tests::host};
        let target = host();
        let mut parsed =
            local_build_parsed("unpacked", "0d8f40d8d8f7201c", "deps".into(), &["link"]);
        parsed.debuginfo = Some("1".into());
        parsed
            .extra_codegen
            .push("-C split-debuginfo=unpacked".into());
        parsed.extra_codegen.push("-C incremental=build".into());
        assert!(fresh(&parsed, &target).await.unwrap().is_empty());
        parsed.extra_codegen.pop();
        parsed.crate_types = vec!["bin".into()];
        assert!(fresh(&parsed, &target).await.unwrap().is_empty());
    }

    #[test]
    fn store_local_build_outputs_stores_and_serves_entry() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let stable_c_metadata = "0123456789abcdef";
        let parsed = local_build_parsed(
            "demo",
            "cargo-meta-1",
            out_dir,
            &["dep-info", "metadata", "link"],
        );
        let rlib_source = parsed.output_rlib_path().expect("rlib output path");
        let rmeta_source = parsed.output_rmeta_path().expect("rmeta output path");
        std::fs::write(&rlib_source, b"local-rlib-bytes").expect("write rlib");
        std::fs::write(&rmeta_source, b"local-rmeta-bytes").expect("write rmeta");
        let build = local_build_artifact(&parsed, stable_c_metadata);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let stored =
                super::store_local_build_outputs(&config, &parsed, &build, "aarch64-apple-darwin")
                    .await
                    .expect("store local build");
            assert!(stored.is_some());

            let entry_key = local_entry_key(stable_c_metadata);
            let entry_dir = config
                .tier_version_dir(CacheTier::LocalCratesIo, "1.91.1")
                .join("bundles/v3/aarch64-apple-darwin")
                .join(&entry_key);
            // Outputs land under the stable-name file names a remote bundle
            // would carry, with bytes identical to what rustc wrote.
            let staged_rlib = entry_dir.join("files/libdemo-0123456789abcdef.rlib");
            let staged_rmeta = entry_dir.join("files/libdemo-0123456789abcdef.rmeta");
            assert_eq!(
                std::fs::read(&staged_rlib).expect("read staged rlib"),
                b"local-rlib-bytes"
            );
            assert_eq!(
                std::fs::read(&staged_rmeta).expect("read staged rmeta"),
                b"local-rmeta-bytes"
            );
            // No temp stage dirs leak into the bundles dir.
            let leftovers = std::fs::read_dir(entry_dir.parent().expect("entry parent"))
                .expect("read bundles dir")
                .filter_map(std::result::Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy() != entry_key)
                .count();
            assert_eq!(leftovers, 0);

            let request = fetch_request(&entry_key);
            let loaded = super::load_cached_bundle(&config, &request)
                .await
                .expect("load bundle")
                .expect("local entry must load");
            assert_eq!(loaded.provenance, super::ArtifactProvenance::Local);
            assert!(loaded.sigstore_signatures.is_empty());
            assert_eq!(loaded.compile_key, "0123456789abcdef0123456789abcdef");
            let outputs = loaded
                .outputs
                .iter()
                .map(|output| (output.file_name.as_str(), output.sha256.as_str()))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(
                outputs.get("libdemo-0123456789abcdef.rlib").copied(),
                Some(hex::encode(sha2::Sha256::digest(b"local-rlib-bytes")).as_str())
            );
            assert_eq!(
                outputs.get("libdemo-0123456789abcdef.rmeta").copied(),
                Some(hex::encode(sha2::Sha256::digest(b"local-rmeta-bytes")).as_str())
            );

            // A local entry is trusted by construction: verification is a
            // no-op rather than a sigstore round-trip.
            crate::verify::verify_cached_bundle_signature(&config, &loaded)
                .await
                .expect("local entry verification is trusted by construction");
        });
    }

    #[test]
    fn store_local_build_outputs_skips_missing_output() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let parsed = local_build_parsed("demo", "cargo-meta-2", out_dir, &["link"]);
        // A failed or partial build leaves outputs absent: rustc exited
        // non-zero, or wrote only some of them. Nothing may be stored.
        let build = local_build_artifact(&parsed, "aaaabbbbccccdddd");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let stored =
                super::store_local_build_outputs(&config, &parsed, &build, "aarch64-apple-darwin")
                    .await
                    .expect("store must not error on a dirty build");
            assert!(stored.is_none());

            let version_dir = config.tier_version_dir(CacheTier::LocalCratesIo, "1.91.1");
            let leftovers = std::fs::read_dir(version_dir.join("bundles/v3/aarch64-apple-darwin"))
                .map_or(0, std::iter::Iterator::count);
            assert_eq!(leftovers, 0, "no staged dir or entry may remain");
            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(index.is_empty());
        });
    }

    #[test]
    fn store_local_build_outputs_is_idempotent() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let stable_c_metadata = "ffeeddccbbaa0099";
        let parsed = local_build_parsed("demo", "cargo-meta-3", out_dir, &["link"]);
        std::fs::write(
            parsed.output_rlib_path().expect("rlib output path"),
            b"first-build",
        )
        .expect("write rlib");
        let build = local_build_artifact(&parsed, stable_c_metadata);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(
                super::store_local_build_outputs(&config, &parsed, &build, "aarch64-apple-darwin")
                    .await
                    .expect("first store")
                    .is_some()
            );
            // A second worktree building the same identity must not
            // double-store or error.
            assert!(
                super::store_local_build_outputs(&config, &parsed, &build, "aarch64-apple-darwin")
                    .await
                    .expect("second store")
                    .is_none()
            );
        });
    }

    /// Staging is a clone-or-copy of the build's outputs, never a view
    /// of them: bytes staged into the entry must not move when the
    /// worktree's outputs are rewritten afterwards — a hardlink would
    /// carry the rewrite straight through.
    #[test]
    fn staged_entry_keeps_its_bytes_when_the_build_output_changes() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let staging_dir = tempdir.path().join("staging");
        let entry_dir = tempdir.path().join("bundles").join("key-1");
        std::fs::create_dir_all(&staging_dir).expect("create staging dir");
        std::fs::create_dir_all(entry_dir.parent().unwrap()).expect("create bundles dir");
        let source = tempdir.path().join("libdemo-abc.rlib");
        std::fs::write(&source, b"local-rlib-bytes").expect("write build output");

        let outputs = vec![super::LocalBuildOutput {
            projection: None,
            source: source.clone(),
            file_name: "libdemo-def.rlib".to_owned(),
            media_type: super::STOW_RLIB_MEDIA_TYPE,
            sha256: hex::encode(sha2::Sha256::digest(b"local-rlib-bytes")),
            min_glibc: None,
        }];
        let write = super::write_local_build_entry_blocking(
            &staging_dir,
            &entry_dir,
            &outputs,
            &crate::daemon::wrapper::RustcDiagnostics::default(),
            None,
            false,
        )
        .expect("stage local build entry");
        assert_eq!(write.size_bytes, b"local-rlib-bytes".len() as u64);

        std::fs::write(&source, b"rewritten").expect("rewrite build output");
        let error = super::write_local_build_entry_blocking(
            &staging_dir,
            &entry_dir,
            &outputs,
            &crate::daemon::wrapper::RustcDiagnostics::default(),
            None,
            true,
        )
        .err()
        .expect("a replacement must match the digest recorded at compile finish");
        assert!(error.to_string().contains("SHA-256"), "{error}");
        assert_eq!(std::fs::read_dir(&staging_dir).unwrap().count(), 0);
        assert_eq!(
            std::fs::read(entry_dir.join("files/libdemo-def.rlib")).expect("read staged file"),
            b"local-rlib-bytes",
            "a rewrite of the build output reached the staged file"
        );
    }

    /// Record a dependency's materialized outputs the way the wrapper does
    /// after its compile, then offer it to the store.
    async fn store_dependency(
        config: &StowConfig,
        parsed: &ParsedRustcArgs,
        build: &super::LocalBuildArtifact,
    ) -> bool {
        super::record_materialized_local_build_outputs(
            config,
            parsed,
            build,
            "aarch64-apple-darwin",
        )
        .await
        .expect("record dependency outputs");
        super::store_local_build_outputs(config, parsed, build, "aarch64-apple-darwin")
            .await
            .expect("store dependency")
            .is_some()
    }

    /// Resolve a dependent's externs through the materialized outputs, as
    /// the wrapper's finish path does, and offer it to the store under
    /// `target` with the host the tests run on.
    async fn store_dependent(
        config: &StowConfig,
        parsed: &ParsedRustcArgs,
        stable_c_metadata: &str,
        target: &str,
    ) -> (bool, super::LocalBuildArtifact) {
        let super::DependencyCMetadataResolution::Resolved(dependencies) =
            super::resolve_dependency_c_metadata_json(config, parsed)
                .await
                .expect("resolve dependent externs")
        else {
            panic!("the dependent's externs resolve")
        };
        let mut build = local_build_artifact(parsed, stable_c_metadata);
        build.target = target.to_owned();
        build.dependencies = dependencies;
        let stored =
            super::store_local_build_outputs(config, parsed, &build, "aarch64-apple-darwin")
                .await
                .expect("store dependent")
                .is_some();
        (stored, build)
    }

    /// A `toml` unit in `out_dir` linking `serde_core` through `dep_rmeta`,
    /// with its rlib and rmeta written.
    fn toml_dependent(out_dir: &Path, dep_rmeta: PathBuf) -> ParsedRustcArgs {
        let mut parsed = parsed_rustc_args(
            "toml",
            "cargo-meta-toml",
            out_dir.to_path_buf(),
            vec![ParsedExternCrate {
                crate_name: "serde_core".to_owned(),
                path: dep_rmeta,
            }],
            vec!["lib".to_owned()],
        );
        parsed.emit = ["metadata", "link"]
            .iter()
            .map(|value| (*value).to_owned())
            .collect();
        std::fs::write(parsed.output_rlib_path().expect("toml rlib"), b"toml-rlib")
            .expect("write toml rlib");
        std::fs::write(
            parsed.output_rmeta_path().expect("toml rmeta"),
            b"toml-rmeta",
        )
        .expect("write toml rmeta");
        parsed
    }

    /// stow#836: two concurrent cold builds compile the same unit to
    /// different bytes (different target dirs, different `OUT_DIR` in the
    /// SVH). First-writer-wins keeps the dep's entry to build A; build B's
    /// dependent, compiled against the other instance, must be refused —
    /// storing it would bind a dependent to bytes the cache does not
    /// hold, and every later build served the pair fails E0460/E0463.
    /// Build A's dependent, compiled against the stored instance, stores
    /// and records that instance.
    #[test]
    fn a_dependent_compiled_against_another_builds_dependency_is_not_stored() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let first_dir = tempdir.path().join("a/deps");
        let second_dir = tempdir.path().join("b/deps");
        let dependents_dir = tempdir.path().join("consumer/deps");
        for dir in [&first_dir, &second_dir, &dependents_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        // One stable identity, two instances: the dep's bytes differ
        // between target dirs while its identity does not.
        let dep_stable = "5edec0de5edec0de";
        let stored_dep =
            local_build_parsed("serde_core", "cargo-meta-dep", first_dir, &["metadata"]);
        std::fs::write(stored_dep.output_rmeta_path().expect("rmeta"), b"svh-a").expect("write");
        let losing_dep =
            local_build_parsed("serde_core", "cargo-meta-dep", second_dir, &["metadata"]);
        std::fs::write(losing_dep.output_rmeta_path().expect("rmeta"), b"svh-b").expect("write");
        let stored_dep_build = local_build_artifact(&stored_dep, dep_stable);
        let losing_dep_build = local_build_artifact(&losing_dep, dep_stable);
        assert_ne!(
            stored_dep_build.instance(),
            losing_dep_build.instance(),
            "different bytes must produce different instances"
        );

        let toml_stable = "70a170a170a170a1";
        let refused = toml_dependent(
            &dependents_dir,
            losing_dep.output_rmeta_path().expect("rmeta"),
        );
        let admitted = toml_dependent(
            &dependents_dir,
            stored_dep.output_rmeta_path().expect("rmeta"),
        );

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(
                store_dependency(&config, &stored_dep, &stored_dep_build).await,
                "build a's dep stores first"
            );
            assert!(
                !store_dependency(&config, &losing_dep, &losing_dep_build).await,
                "first-writer-wins keeps build a's dep"
            );

            let (stored, _) =
                store_dependent(&config, &refused, toml_stable, "aarch64-apple-darwin").await;
            assert!(
                !stored,
                "a dependent bound to an instance the cache does not hold must not store"
            );
            assert!(
                super::load_cached_bundle(&config, &fetch_request(&local_entry_key(toml_stable)))
                    .await
                    .expect("load toml bundle")
                    .is_none(),
                "no entry may exist for the refused dependent"
            );

            let (stored, _) =
                store_dependent(&config, &admitted, toml_stable, "aarch64-apple-darwin").await;
            assert!(stored, "a dependent bound to the stored instance stores");
            let instances = stored_dependency_instances(
                &config,
                &local_cache_key("aarch64-apple-darwin", toml_stable),
            )
            .await;
            assert_eq!(instances.len(), 1);
            assert_eq!(instances[0].crate_name, "serde_core");
            assert_eq!(
                instances[0].compile_key, stored_dep_build.identity.compile_key,
                "the row binds to build a's dep entry"
            );
            assert_eq!(
                instances[0].instance,
                stored_dep_build.instance(),
                "the row records the instance the dependent compiled against"
            );
        });
    }

    /// A `--target` build's dependent links host-side deps (proc-macros)
    /// whose entries sit under the host triple, not the dependent's
    /// target; the binding finds them there and the dependent stores.
    #[test]
    fn a_cross_target_dependent_binds_a_host_side_dependency() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let host_dir = tempdir.path().join("host/deps");
        let target_dir = tempdir.path().join("x86_64-unknown-linux-gnu/deps");
        for dir in [&host_dir, &target_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }
        let dep = local_build_parsed("serde_core", "cargo-meta-dep", host_dir, &["metadata"]);
        std::fs::write(dep.output_rmeta_path().expect("rmeta"), b"host-side").expect("write");
        let dep_build = local_build_artifact(&dep, "5edec0de5edec0de");
        let mut dependent = toml_dependent(&target_dir, dep.output_rmeta_path().expect("rmeta"));
        dependent.target = Some("x86_64-unknown-linux-gnu".to_owned());

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &dep, &dep_build).await);
            let (stored, _) = store_dependent(
                &config,
                &dependent,
                "70a170a170a170a1",
                "x86_64-unknown-linux-gnu",
            )
            .await;
            assert!(
                stored,
                "the host-side dep's entry binds the cross dependent"
            );
            let instances = stored_dependency_instances(
                &config,
                &local_cache_key("x86_64-unknown-linux-gnu", "70a170a170a170a1"),
            )
            .await;
            assert_eq!(instances.len(), 1);
            assert_eq!(instances[0].instance, dep_build.instance());
        });
    }

    async fn stored_dependency_instances(
        config: &StowConfig,
        cache_key: &str,
    ) -> Vec<super::DependencyInstanceIdentity> {
        for tier in CacheTier::ALL {
            if !tier_db_path(&config.cache_dir, tier).exists() {
                continue;
            }
            let pool = connect_tier(&config.cache_dir, tier)
                .await
                .expect("connect tier db");
            if let Some(instances_json) = sqlx::query_scalar::<_, String>(
                "SELECT dependency_instances_json FROM artifact_cache_entries \
                 WHERE rustc_version = '1.91.1' AND cache_key = ?",
            )
            .bind(cache_key)
            .fetch_optional(&pool)
            .await
            .expect("read dependency instances")
            {
                return serde_json::from_str(&instances_json).expect("parse dependency instances");
            }
        }
        panic!("missing cache entry {cache_key} across tiers");
    }

    /// Serve the cached entry under `stable_c_metadata` into `parsed`'s
    /// out dir the way the serve path does: write its files, then record
    /// their `materialized_outputs` rows with the entry's instance.
    async fn materialize_served(
        config: &StowConfig,
        parsed: &ParsedRustcArgs,
        stable_c_metadata: &str,
    ) {
        let entry_key = local_entry_key(stable_c_metadata);
        let bundle = super::load_cached_bundle(config, &fetch_request(&entry_key))
            .await
            .expect("load served bundle")
            .expect("served entry present");
        let written = crate::inject::write_artifacts_with_tracked_files_gated(
            parsed,
            &bundle,
            "aarch64-apple-darwin",
            None,
            &config.exec_write_gate,
        )
        .await
        .expect("materialize served bundle");
        super::record_materialized_bundle_outputs(config, &bundle, written)
            .await
            .expect("record served outputs");
    }

    /// stow#836: dep-A's entry is evicted and dep-B re-stored under the
    /// same identity — same compile key, different instance. The dependent
    /// bound to dep-A's instance is stale: serving it misses, and its
    /// entry is evicted so a later local compile can store a consistent
    /// replacement.
    #[test]
    fn a_closure_entry_bound_to_an_evicted_dependency_is_not_served() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let first_dir = tempdir.path().join("a/deps");
        let second_dir = tempdir.path().join("b/deps");
        let third_dir = tempdir.path().join("c/deps");
        let dependent_dir = tempdir.path().join("a-dependent/deps");
        for dir in [&first_dir, &second_dir, &third_dir, &dependent_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let dep_stable = "5edec0de5edec0de";
        let evicted_dep =
            local_build_parsed("serde_core", "cargo-meta-dep", first_dir, &["metadata"]);
        std::fs::write(evicted_dep.output_rmeta_path().expect("rmeta"), b"svh-a").expect("write");
        let refilled_dep =
            local_build_parsed("serde_core", "cargo-meta-dep", second_dir, &["metadata"]);
        std::fs::write(refilled_dep.output_rmeta_path().expect("rmeta"), b"svh-b").expect("write");
        let evicted_dep_build = local_build_artifact(&evicted_dep, dep_stable);
        let refilled_dep_build = local_build_artifact(&refilled_dep, dep_stable);
        assert_ne!(
            evicted_dep_build.instance(),
            refilled_dep_build.instance(),
            "different bytes must produce different instances"
        );

        let toml_stable = "70a170a170a170a1";
        let dependent = toml_dependent(
            &dependent_dir,
            evicted_dep.output_rmeta_path().expect("rmeta"),
        );

        // The serving build is served dep-B: its files land in the third
        // out dir the way the serve path writes them, and the rows it
        // records carry dep-B's instance.
        let refilled_dep_served = local_build_parsed(
            "serde_core",
            "cargo-meta-dep",
            third_dir.clone(),
            &["metadata"],
        );

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &evicted_dep, &evicted_dep_build).await);
            let (stored, _) =
                store_dependent(&config, &dependent, toml_stable, "aarch64-apple-darwin").await;
            assert!(stored, "the dependent binds to dep-a's instance");

            // Dep-A's entry is evicted; another build's dep-B fills the key.
            let dep_entry_key = local_entry_key(dep_stable);
            super::remove_cached_bundle(&config, &fetch_request(&dep_entry_key))
                .await
                .expect("evict dep-a entry");
            assert!(store_dependency(&config, &refilled_dep, &refilled_dep_build).await);

            materialize_served(&config, &refilled_dep_served, dep_stable).await;

            let dependent_third = toml_dependent(
                &third_dir,
                refilled_dep_served.output_rmeta_path().expect("rmeta"),
            );
            let toml_entry_key = local_entry_key(toml_stable);
            let request = fetch_request(&toml_entry_key);
            let bundle = super::load_cached_bundle(&config, &request)
                .await
                .expect("load dependent bundle")
                .expect("dependent entry present");
            let served = crate::prune_materialized_aliases_for_cached_closure(
                &config,
                &dependent_third,
                &request,
                bundle,
            )
            .await
            .expect("closure binding check");
            assert!(
                served.is_none(),
                "a dependent bound to an evicted instance must miss"
            );
            assert!(
                super::load_cached_bundle(&config, &request)
                    .await
                    .expect("reload dependent")
                    .is_none(),
                "the stale dependent entry is evicted"
            );
        });
    }

    /// `toml_edit` in `out_dir`, compiled against the `toml` rmeta at
    /// `toml_rmeta` — a dependent one level above `toml_dependent`.
    fn toml_edit_dependent(out_dir: &Path, toml_rmeta: PathBuf) -> ParsedRustcArgs {
        let mut parsed = parsed_rustc_args(
            "toml_edit",
            "cargo-meta-top",
            out_dir.to_path_buf(),
            vec![ParsedExternCrate {
                crate_name: "toml".to_owned(),
                path: toml_rmeta,
            }],
            vec!["lib".to_owned()],
        );
        parsed.emit = ["metadata", "link"]
            .iter()
            .map(|value| (*value).to_owned())
            .collect();
        parsed
    }

    /// stow#836: the stale entry need not be the one served. `toml` binds
    /// to dep-A, `toml_edit` binds to `toml`; dep-A is evicted and dep-B
    /// fills its key. Serving `toml_edit` — whose own binding to `toml`
    /// still holds — misses, and the stale `toml` deeper in the closure is
    /// the entry evicted.
    #[test]
    fn a_stale_entry_deeper_in_the_closure_is_evicted() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let first_dir = tempdir.path().join("a/deps");
        let second_dir = tempdir.path().join("b/deps");
        let serving_dir = tempdir.path().join("c/deps");
        for dir in [&first_dir, &second_dir, &serving_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let dep_stable = "5edec0de5edec0de";
        let evicted_dep = local_build_parsed(
            "serde_core",
            "cargo-meta-dep",
            first_dir.clone(),
            &["metadata"],
        );
        std::fs::write(evicted_dep.output_rmeta_path().expect("rmeta"), b"svh-a").expect("write");
        let refilled_dep =
            local_build_parsed("serde_core", "cargo-meta-dep", second_dir, &["metadata"]);
        std::fs::write(refilled_dep.output_rmeta_path().expect("rmeta"), b"svh-b").expect("write");
        let evicted_dep_build = local_build_artifact(&evicted_dep, dep_stable);
        let refilled_dep_build = local_build_artifact(&refilled_dep, dep_stable);

        let toml_stable = "70a170a170a170a1";
        let toml = toml_dependent(&first_dir, evicted_dep.output_rmeta_path().expect("rmeta"));
        let top_stable = "70e170e170e170e1";
        let top_first = toml_edit_dependent(&first_dir, toml.output_rmeta_path().expect("rmeta"));
        std::fs::write(top_first.output_rlib_path().expect("rlib"), b"top-rlib").expect("write");
        std::fs::write(top_first.output_rmeta_path().expect("rmeta"), b"top-rmeta").expect("write");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &evicted_dep, &evicted_dep_build).await);
            let (stored, toml_build) =
                store_dependent(&config, &toml, toml_stable, "aarch64-apple-darwin").await;
            assert!(stored, "toml binds to dep-a");
            super::record_materialized_local_build_outputs(
                &config,
                &toml,
                &toml_build,
                "aarch64-apple-darwin",
            )
            .await
            .expect("record toml outputs");
            let (stored, _) =
                store_dependent(&config, &top_first, top_stable, "aarch64-apple-darwin").await;
            assert!(stored, "toml_edit binds to toml");

            let dep_entry_key = local_entry_key(dep_stable);
            super::remove_cached_bundle(&config, &fetch_request(&dep_entry_key))
                .await
                .expect("evict dep-a entry");
            assert!(store_dependency(&config, &refilled_dep, &refilled_dep_build).await);

            // The serving build is served `toml` itself, unchanged — the
            // extern `toml_edit` checks against still carries the bound
            // instance; only `toml`'s own binding is stale.
            let toml_served = toml_dependent(
                &serving_dir,
                refilled_dep.output_rmeta_path().expect("rmeta"),
            );
            materialize_served(&config, &toml_served, toml_stable).await;

            let top_serving = toml_edit_dependent(
                &serving_dir,
                toml_served.output_rmeta_path().expect("rmeta"),
            );
            let top_entry_key = local_entry_key(top_stable);
            let request = fetch_request(&top_entry_key);
            let bundle = super::load_cached_bundle(&config, &request)
                .await
                .expect("load toml_edit bundle")
                .expect("toml_edit entry present");
            let served = crate::prune_materialized_aliases_for_cached_closure(
                &config,
                &top_serving,
                &request,
                bundle,
            )
            .await
            .expect("closure binding check");
            assert!(
                served.is_none(),
                "a closure holding a stale entry must miss"
            );
            let toml_entry_key = local_entry_key(toml_stable);
            assert!(
                super::load_cached_bundle(&config, &fetch_request(&toml_entry_key))
                    .await
                    .expect("reload toml")
                    .is_none(),
                "the stale toml entry deeper in the closure is evicted"
            );
            assert!(
                super::load_cached_bundle(&config, &request)
                    .await
                    .expect("reload toml_edit")
                    .is_some(),
                "toml_edit's own binding still holds; it stays cached"
            );
        });
    }

    /// stow#836: a remote dependent was compiled against the published dep
    /// instance; a dep whose cache entry is local-provenance can never
    /// satisfy it. The serve misses and the local dep entry is evicted, so
    /// the next build downloads the published dep and the remote pair
    /// serves; the remote dependent stays cached.
    #[test]
    fn a_remote_dependent_over_a_local_dependency_evicts_the_local_dependency() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dep_dir = tempdir.path().join("dep/deps");
        let out_dir = tempdir.path().join("served/deps");
        for dir in [&dep_dir, &out_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let dep_stable = "5edec0de5edec0de";
        let dep = local_build_parsed("serde_core", "cargo-meta-dep", dep_dir, &["metadata"]);
        std::fs::write(dep.output_rmeta_path().expect("rmeta"), b"local-dep").expect("write");
        let dep_build = local_build_artifact(&dep, dep_stable);

        // A remote dependent bound to the dep's compile key — the binding
        // a published artifact carries.
        let remote_meta = "70a170a170a170a1";
        let mut remote = sample_bundle(remote_meta, "libtoml-70a170a170a170a1.rmeta");
        remote.manifest.config.dependency_compile_keys_json =
            serde_json::to_string(&[stow_types::bundle::PublishedDependency {
                key: stow_types::identity::DependencyCompileKeyIdentity {
                    crate_name: stow_types::identity::CrateName::parse("serde_core")
                        .expect("crate name"),
                    compile_key: dep_build.identity.compile_key.clone(),
                },
                target: remote.manifest.config.target.clone(),
                instance: Some("e".repeat(64)),
            }])
            .expect("serialize dependency compile keys");

        // The build serving the remote dependent compiled the dep locally:
        // its extern carries the local instance.
        let local_dep_in_out = local_build_parsed(
            "serde_core",
            "cargo-meta-dep",
            out_dir.clone(),
            &["metadata"],
        );
        std::fs::write(
            local_dep_in_out.output_rmeta_path().expect("rmeta"),
            b"local-dep",
        )
        .expect("write local dep rmeta");
        let served_dep = local_build_artifact(&local_dep_in_out, dep_stable);
        assert_eq!(served_dep.instance(), dep_build.instance());
        let dependent = toml_dependent(
            &out_dir,
            local_dep_in_out.output_rmeta_path().expect("rmeta"),
        );

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &dep, &dep_build).await);
            let stored =
                super::store_downloaded_bundle(&config, &fetch_request(remote_meta), &remote)
                    .await
                    .expect("store remote dependent");
            assert_eq!(stored.provenance, super::ArtifactProvenance::Remote);

            super::record_materialized_local_build_outputs(
                &config,
                &local_dep_in_out,
                &served_dep,
                "aarch64-apple-darwin",
            )
            .await
            .expect("record local dep outputs");

            let request = fetch_request(remote_meta);
            let served = crate::prune_materialized_aliases_for_cached_closure(
                &config, &dependent, &request, stored,
            )
            .await
            .expect("closure binding check");
            assert!(
                served.is_none(),
                "a remote dependent over a local dependency must miss"
            );
            assert!(
                super::load_cached_bundle(&config, &request)
                    .await
                    .expect("reload remote dependent")
                    .is_some(),
                "the remote dependent stays cached"
            );
            let dep_entry_key = local_entry_key(dep_stable);
            assert!(
                super::load_cached_bundle(&config, &fetch_request(&dep_entry_key))
                    .await
                    .expect("reload dep")
                    .is_none(),
                "the local dep entry the remote dependent sits on is evicted"
            );
        });
    }

    #[test]
    fn remote_download_retires_superseded_local_crates_io_entry_and_preserves_local_tier() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let stable_c_metadata = "1122334455667788";
        let parsed = local_build_parsed("demo", "cargo-meta-4", out_dir.clone(), &["link"]);
        std::fs::write(
            parsed.output_rlib_path().expect("rlib output path"),
            b"locally-built",
        )
        .expect("write rlib");
        let build = local_build_artifact(&parsed, stable_c_metadata);

        let private_meta = "9988776655443322";
        let private_parsed = local_build_parsed("priv", "cargo-meta-priv", out_dir, &["link"]);
        std::fs::write(
            private_parsed.output_rlib_path().expect("rlib output path"),
            b"private-built",
        )
        .expect("write private rlib");
        let mut private_build = local_build_artifact(&private_parsed, private_meta);
        private_build.reach = stow_types::public_cache::Reach::LocalOnly;
        private_build.identity.reach = stow_types::public_cache::Reach::LocalOnly;

        let request = fetch_request(stable_c_metadata);
        let mut bundle = sample_bundle(stable_c_metadata, "libdemo-1122334455667788.rlib");
        bundle.manifest.config.emit = vec!["link".to_owned(), "metadata".to_owned()];
        bundle.manifest.config.crate_types = vec![RustCrateType::Rlib];

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(
                super::store_local_build_outputs(&config, &parsed, &build, "aarch64-apple-darwin")
                    .await
                    .expect("store local-crates-io build")
                    .is_some()
            );
            assert!(
                super::store_local_build_outputs(
                    &config,
                    &private_parsed,
                    &private_build,
                    "aarch64-apple-darwin",
                )
                .await
                .expect("store local build")
                .is_some()
            );

            // Downloading into `crates-io/` alone must not prematurely retire
            // `local-crates-io/` before eligibility checks succeed; retiring
            // once the remote bundle is verified and served cleans up the
            // matching transitional entry while leaving `local/` untouched.
            let served = super::store_downloaded_bundle(&config, &request, &bundle)
                .await
                .expect("download into crates-io");
            assert_eq!(served.provenance, super::ArtifactProvenance::Remote);
            assert_eq!(served.tier, CacheTier::CratesIo);
            let local_crates_io_pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("connect local-crates-io db");
            let transitional_entry_key = local_entry_key(stable_c_metadata);
            assert!(
                list_artifact_cache_entries(&local_crates_io_pool, "1.91.1")
                    .await
                    .expect("list local-crates-io")
                    .contains_key(&local_cache_key("aarch64-apple-darwin", stable_c_metadata)),
                "storing a remote bundle must not retire local-crates-io before serve"
            );
            super::retire_superseded_local_crates_io_entry(
                &config,
                &served,
                "aarch64-apple-darwin",
            )
            .await;
            drop(served);

            assert!(
                !list_artifact_cache_entries(&local_crates_io_pool, "1.91.1")
                    .await
                    .expect("list local-crates-io")
                    .contains_key(&local_cache_key("aarch64-apple-darwin", stable_c_metadata,)),
                "transitional local-crates-io entry must be retired on remote serve"
            );
            assert!(
                !config
                    .tier_version_dir(CacheTier::LocalCratesIo, "1.91.1")
                    .join("bundles/v3/aarch64-apple-darwin")
                    .join(&transitional_entry_key)
                    .exists()
            );

            let local_pool = connect_tier(&config.cache_dir, CacheTier::Local)
                .await
                .expect("connect local db");
            assert!(
                list_artifact_cache_entries(&local_pool, "1.91.1")
                    .await
                    .expect("list local")
                    .contains_key(&local_cache_key("aarch64-apple-darwin", private_meta)),
                "private local/ entry must never be displaced by remote stores"
            );
        });
    }

    /// stow#1007: with the remote cache off an entry downloaded earlier is
    /// superseded in lookup by this build's own compile stored in
    /// `local-crates-io/`; with it on the `crates-io/` download keeps serving.
    #[test]
    fn a_local_store_replaces_a_downloaded_entry_only_with_the_remote_off() {
        for remote in [true, false] {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let mut config = test_config(tempdir.path());
            config.cache.remote = remote;
            let out_dir = tempdir.path().join("deps");
            std::fs::create_dir_all(&out_dir).expect("create dep out dir");

            let stable_c_metadata = "1122334455667788";
            let parsed = local_build_parsed("demo", "cargo-meta-5", out_dir, &["link"]);
            std::fs::write(
                parsed.output_rlib_path().expect("rlib output path"),
                b"locally-built",
            )
            .expect("write rlib");
            let build = local_build_artifact(&parsed, stable_c_metadata);
            let request = fetch_request(stable_c_metadata);
            let mut bundle = sample_bundle(stable_c_metadata, "libdemo-1122334455667788.rlib");
            bundle.manifest.config.emit = vec!["link".to_owned()];
            bundle.manifest.config.outputs[0].media_type =
                stow_types::bundle::STOW_RLIB_MEDIA_TYPE.to_owned();
            bundle.manifest.config.crate_types = vec![RustCrateType::Rlib];

            run_async(async {
                prepare_local_cache(&config, "1.91.1")
                    .await
                    .expect("prepare cache");
                drop(
                    super::store_downloaded_bundle(&config, &request, &bundle)
                        .await
                        .expect("download"),
                );
                let stored = super::store_local_build_outputs(
                    &config,
                    &parsed,
                    &build,
                    "aarch64-apple-darwin",
                )
                .await
                .expect("store local build");
                assert_eq!(stored.is_some(), !remote, "remote {remote}: store outcome");

                let expected_tier = if remote {
                    CacheTier::CratesIo
                } else {
                    CacheTier::LocalCratesIo
                };
                let expected_entry_key = if remote {
                    stable_c_metadata.to_owned()
                } else {
                    local_entry_key(stable_c_metadata)
                };
                let expected_request = fetch_request(&expected_entry_key);
                let pool = connect_tier(&config.cache_dir, expected_tier)
                    .await
                    .expect("connect tier db");
                let provenance: String = sqlx::query_scalar(
                    "SELECT provenance FROM artifact_cache_entries \
                     WHERE rustc_version = '1.91.1' AND cache_key = ?",
                )
                .bind(cache_key(&expected_request))
                .fetch_one(&pool)
                .await
                .expect("load provenance row");
                assert_eq!(
                    provenance,
                    if remote { "remote" } else { "local" },
                    "remote {remote}: provenance"
                );
                let served = super::load_cached_bundle(&config, &expected_request)
                    .await
                    .expect("reload")
                    .expect("the entry stays cached");
                assert_eq!(
                    served.provenance == super::ArtifactProvenance::Local,
                    !remote
                );
            });
        }
    }

    #[test]
    fn ineligible_remote_bundle_neither_blocks_nor_retires_local_crates_io_entry() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let stable_c_metadata = "aabbccddeeff0011";
        let parsed = local_build_parsed("mime_guess", "cargo-meta-mg", out_dir, &["link"]);
        std::fs::write(
            parsed.output_rlib_path().expect("rlib output path"),
            b"local-mime-guess",
        )
        .expect("write rlib");
        let mut build = local_build_artifact(&parsed, stable_c_metadata);
        build.env_deps = vec![stow_types::rustc::EnvDep {
            name: "MIME_TYPES_GENERATED_PATH".to_owned(),
            value: Some("$OUT_DIR/mime_types_generated.rs".to_owned()),
        }];

        // Remote bundle carries a conflicting env-dep (simulating an unnormalized
        // or different env-dep in `crates-io/`).
        let request = fetch_request(stable_c_metadata);
        let mut remote_bundle =
            sample_bundle(stable_c_metadata, "libmime_guess-aabbccddeeff0011.rlib");
        remote_bundle.manifest.config.emit = vec!["link".to_owned(), "metadata".to_owned()];
        remote_bundle.manifest.config.crate_types = vec![RustCrateType::Rlib];
        remote_bundle.manifest.config.env_deps = vec![stow_types::rustc::EnvDep {
            name: "MIME_TYPES_GENERATED_PATH".to_owned(),
            value: Some("/ci/build/out/mime_types_generated.rs".to_owned()),
        }];

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            let remote_served = super::store_downloaded_bundle(&config, &request, &remote_bundle)
                .await
                .expect("store remote");

            // Storing the locally compiled unit must NOT be blocked by the
            // remote entry carrying env-deps.
            let stored =
                super::store_local_build_outputs(&config, &parsed, &build, "aarch64-apple-darwin")
                    .await
                    .expect("store local-crates-io")
                    .expect("local-crates-io entry must be stored when remote has env_deps");
            let local_cache_key =
                super::artifact_cache_key("aarch64-apple-darwin", stored.entry_key.as_str());

            // Even if the remote bundle were served for a different env-dep,
            // it must NOT retire the distinct `local-crates-io/` entry.
            super::retire_superseded_local_crates_io_entry(
                &config,
                &remote_served,
                "aarch64-apple-darwin",
            )
            .await;

            let local_crates_io_pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("connect local-crates-io db");
            assert!(
                list_artifact_cache_entries(&local_crates_io_pool, "1.91.1")
                    .await
                    .expect("list local-crates-io")
                    .contains_key(&local_cache_key),
                "distinct env-dep local-crates-io entry must survive remote bundle with different env-deps"
            );
        });
    }

    #[test]
    fn local_entry_is_evicted_by_shared_lru_budget() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let local_meta = "10ca1e7710ca1e77";
        let local_parsed = local_build_parsed("demo", "cargo-meta-ev1", out_dir, &["link"]);
        let local_rlib = local_parsed.output_rlib_path().expect("rlib output path");
        std::fs::write(&local_rlib, b"evict-me").expect("write rlib");
        let local_build = local_build_artifact(&local_parsed, local_meta);
        let local_entry = local_entry_key(local_meta);
        let local_key = local_cache_key("aarch64-apple-darwin", local_meta);
        let remote_request = fetch_request("bbbb");
        let remote_bundle = sample_bundle("bbbb", "libdemo-bbbb.rmeta");
        let third_request = fetch_request("cccc");
        let third_bundle = sample_bundle("cccc", "libdemo-cccc.rmeta");
        let third_size =
            write_downloaded_bundle_to_entry(&tempdir.path().join("scratch-third"), &third_bundle)
                .expect("measure third bundle size");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(
                super::store_local_build_outputs(
                    &config,
                    &local_parsed,
                    &local_build,
                    "aarch64-apple-darwin",
                )
                .await
                .expect("store local build")
                .is_some()
            );
            // The build output the entry was cloned from is gone, so the
            // entry frees its full size on a copy-on-write volume too.
            std::fs::remove_file(&local_rlib).expect("clean the build output");
            super::store_downloaded_bundle(&config, &remote_request, &remote_bundle)
                .await
                .expect("store remote bundle");

            let local_pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("connect local-crates-io db");
            // Only the third entry fits: the remote entry goes first
            // (stow#1539), and the local one must go too.
            config.artifact_cache_max_bytes = third_size;
            touch_artifact_cache_entry(&local_pool, "1.91.1", &local_key, 1)
                .await
                .expect("stale local lru timestamp");
            let local_dir = config
                .tier_version_dir(CacheTier::LocalCratesIo, "1.91.1")
                .join("bundles/v3/aarch64-apple-darwin")
                .join(&local_entry);
            assert!(local_dir.exists());

            super::store_downloaded_bundle(&config, &third_request, &third_bundle)
                .await
                .expect("store third bundle");

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(
                !index.contains_key(&local_key),
                "local entry must be evicted by the shared budget like a remote one"
            );
            assert!(!index.contains_key(&cache_key(&remote_request)));
            assert!(index.contains_key(&cache_key(&third_request)));
            assert!(!local_dir.exists());
        });
    }

    #[test]
    fn remote_entry_evicts_before_newer_local_entry() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let remote_request = fetch_request("dddd");
        let remote_bundle = sample_bundle("dddd", "libdemo-dddd.rmeta");
        let remote_size = write_downloaded_bundle_to_entry(
            &tempdir.path().join("scratch-remote"),
            &remote_bundle,
        )
        .expect("measure remote bundle size");
        let third_request = fetch_request("eeee");
        let third_bundle = sample_bundle("eeee", "libdemo-eeee.rmeta");
        let third_size =
            write_downloaded_bundle_to_entry(&tempdir.path().join("scratch-third"), &third_bundle)
                .expect("measure third bundle size");

        let local_meta = "10ca1e7710ca1e78";
        let local_parsed = local_build_parsed("demo", "cargo-meta-ev2", out_dir, &["link"]);
        std::fs::write(
            local_parsed.output_rlib_path().expect("rlib output path"),
            b"newer-local",
        )
        .expect("write rlib");
        let local_build = local_build_artifact(&local_parsed, local_meta);
        let local_key = local_cache_key("aarch64-apple-darwin", local_meta);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            super::store_downloaded_bundle(&config, &remote_request, &remote_bundle)
                .await
                .expect("store remote bundle");
            let remote_pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("connect crates-io db");
            touch_artifact_cache_entry(&remote_pool, "1.91.1", &cache_key(&remote_request), 1)
                .await
                .expect("stale remote lru timestamp");

            assert!(
                super::store_local_build_outputs(
                    &config,
                    &local_parsed,
                    &local_build,
                    "aarch64-apple-darwin",
                )
                .await
                .expect("store local build")
                .is_some()
            );
            let local_size = list_all_tier_entries(&config, "1.91.1")
                .await
                .get(&local_key)
                .expect("local entry")
                .size_bytes;
            config.artifact_cache_max_bytes = remote_size + local_size + third_size - 1;

            super::store_downloaded_bundle(&config, &third_request, &third_bundle)
                .await
                .expect("store third bundle");

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(
                !index.contains_key(&cache_key(&remote_request)),
                "the stale remote entry is evicted before the newer local one"
            );
            assert!(index.contains_key(&local_key));
            assert!(index.contains_key(&cache_key(&third_request)));
        });
    }

    /// stow#1539: among unshared entries, one that can be downloaded
    /// again goes before one only a compile rebuilds, even when the local
    /// entry was touched longer ago.
    #[test]
    fn remote_entry_evicts_before_an_older_local_entry() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create dep out dir");

        let local_meta = "10ca1e7710ca1e79";
        let local_parsed = local_build_parsed("demo", "cargo-meta-ev3", out_dir, &["link"]);
        let local_rlib = local_parsed.output_rlib_path().expect("rlib output path");
        std::fs::write(&local_rlib, b"older-local").expect("write rlib");
        let local_build = local_build_artifact(&local_parsed, local_meta);
        let local_key = local_cache_key("aarch64-apple-darwin", local_meta);
        let remote_request = fetch_request("ffff");
        let remote_bundle = sample_bundle("ffff", "libdemo-ffff.rmeta");
        let third_request = fetch_request("abab");
        let third_bundle = sample_bundle("abab", "libdemo-abab.rmeta");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(
                super::store_local_build_outputs(
                    &config,
                    &local_parsed,
                    &local_build,
                    "aarch64-apple-darwin",
                )
                .await
                .expect("store local build")
                .is_some()
            );
            // The build directory's output is gone, so on a copy-on-write
            // volume the local entry shares nothing either.
            std::fs::remove_file(&local_rlib).expect("clean the build output");
            super::store_downloaded_bundle(&config, &remote_request, &remote_bundle)
                .await
                .expect("store remote bundle");
            let local_pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("connect local-crates-io db");
            let remote_pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("connect crates-io db");
            touch_artifact_cache_entry(&local_pool, "1.91.1", &local_key, 1)
                .await
                .expect("older local lru timestamp");
            touch_artifact_cache_entry(&remote_pool, "1.91.1", &cache_key(&remote_request), 2)
                .await
                .expect("newer remote lru timestamp");
            let third_size = write_downloaded_bundle_to_entry(
                &tempdir.path().join("scratch-third"),
                &third_bundle,
            )
            .expect("measure third bundle size");
            let resident = list_all_tier_entries(&config, "1.91.1")
                .await
                .values()
                .fold(0u64, |sum, entry| sum.saturating_add(entry.size_bytes));
            config.artifact_cache_max_bytes = resident + third_size - 1;

            super::store_downloaded_bundle(&config, &third_request, &third_bundle)
                .await
                .expect("store third bundle");

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(
                !index.contains_key(&cache_key(&remote_request)),
                "the remote entry goes first: it can be downloaded again"
            );
            assert!(
                index.contains_key(&local_key),
                "the older local entry stays: only a compile rebuilds it"
            );
            assert!(index.contains_key(&cache_key(&third_request)));
        });
    }

    #[cfg(target_os = "macos")]
    async fn resident_logical(pool: &sqlx::SqlitePool) -> u64 {
        list_artifact_cache_entries(pool, "1.91.1")
            .await
            .expect("list entries")
            .values()
            .fold(0u64, |sum, entry| sum.saturating_add(entry.size_bytes))
    }

    /// Clone every file of a cache entry into `build_dir`, as a serve
    /// materializes the entry into a build directory.
    #[cfg(target_os = "macos")]
    fn clone_entry_into(entry_dir: &Path, build_dir: &Path) -> Vec<PathBuf> {
        std::fs::create_dir_all(build_dir).expect("create build dir");
        let mut clones = Vec::new();
        for (index, file) in walkdir::WalkDir::new(entry_dir).into_iter().enumerate() {
            let file = file.expect("walk entry");
            if !file.file_type().is_file() {
                continue;
            }
            let clone = build_dir.join(format!("{index}-{}", file.file_name().to_string_lossy()));
            reflink_copy::reflink(file.path(), &clone).expect("clone on the APFS temp volume");
            clones.push(clone);
        }
        clones
    }

    /// stow#1539 on a copy-on-write volume: an entry a build directory
    /// still clones frees close to nothing, so it outlasts an unshared
    /// entry touched after it, and its bytes do not count against the
    /// cap. Once the clone is deleted the entry frees its full size again,
    /// and the next over-cap store, re-measuring the stale share, evicts
    /// it.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_cloned_entry_outlasts_unshared_ones_until_its_clone_is_deleted() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let entries_dir = config
            .tier_version_dir(CacheTier::CratesIo, "1.91.1")
            .join("bundles/v3/aarch64-apple-darwin");
        let build_dir = tempdir.path().join("project/target/debug/deps");
        let bundles: Vec<(FetchRequest<'_>, ArtifactBundle, u64)> =
            ["a1a1", "b2b2", "c3c3", "d4d4"]
                .into_iter()
                .map(|meta| {
                    let bundle = sample_bundle(meta, &format!("libdemo-{meta}.rmeta"));
                    let size = write_downloaded_bundle_to_entry(
                        &tempdir.path().join(format!("scratch-{meta}")),
                        &bundle,
                    )
                    .expect("measure bundle size");
                    (fetch_request(meta), bundle, size)
                })
                .collect();
        let [
            (cloned_request, cloned_bundle, cloned_size),
            (plain_request, plain_bundle, _),
            (third_request, third_bundle, third_size),
            (fourth_request, fourth_bundle, fourth_size),
        ] = <[_; 4]>::try_from(bundles).unwrap_or_else(|_| unreachable!("four bundles"));

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            super::store_downloaded_bundle(&config, &cloned_request, &cloned_bundle)
                .await
                .expect("store the entry a build directory clones");
            super::store_downloaded_bundle(&config, &plain_request, &plain_bundle)
                .await
                .expect("store the unshared entry");
            let pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("connect crates-io db");
            touch_artifact_cache_entry(&pool, "1.91.1", &cache_key(&cloned_request), 1)
                .await
                .expect("oldest stamp on the cloned entry");
            touch_artifact_cache_entry(&pool, "1.91.1", &cache_key(&plain_request), 2)
                .await
                .expect("newer stamp on the unshared entry");
            let clones = clone_entry_into(&entries_dir.join("a1a1"), &build_dir);
            assert_ne!(clones, [] as [std::path::PathBuf; 0]);

            // Counting logical bytes, evicting the oldest entry would do;
            // counting what deleting frees, the clone holds the oldest
            // entry's bytes and the unshared one must go.
            let plain_size = resident_logical(&pool).await - cloned_size;
            config.artifact_cache_max_bytes = plain_size + third_size - 1;
            super::store_downloaded_bundle(&config, &third_request, &third_bundle)
                .await
                .expect("store third bundle");
            let index = list_artifact_cache_entries(&pool, "1.91.1")
                .await
                .expect("list entries after the first pass");
            assert!(
                index.contains_key(&cache_key(&cloned_request)),
                "the cloned entry frees nothing and is kept"
            );
            assert!(
                !index.contains_key(&cache_key(&plain_request)),
                "the unshared entry is evicted first although touched later"
            );
            assert!(index.contains_key(&cache_key(&third_request)));
            let resident =
                super::resident_bytes_across(&[(CacheTier::CratesIo, pool.clone())], "1.91.1")
                    .await
                    .expect("resident after the first pass");
            assert_eq!(
                resident.shared, cloned_size,
                "the pass recorded the clone's share of the whole entry"
            );

            // The project is cleaned. The recorded share is now stale; once
            // it is older than the refresh interval, the next over-cap
            // store re-measures it and the entry counts in full.
            for clone in clones {
                std::fs::remove_file(clone).expect("delete the build directory's clone");
            }
            sqlx::query(
                "UPDATE artifact_cache_entries SET shared_measured_ms = 1 \
                 WHERE rustc_version = '1.91.1' AND cache_key = ?",
            )
            .bind(cache_key(&cloned_request))
            .execute(&pool)
            .await
            .expect("age the recorded share");
            // By the stale record everything fits; by the disk it does not.
            config.artifact_cache_max_bytes = third_size + fourth_size;
            super::store_downloaded_bundle(&config, &fourth_request, &fourth_bundle)
                .await
                .expect("store fourth bundle");
            let index = list_artifact_cache_entries(&pool, "1.91.1")
                .await
                .expect("list entries after the second pass");
            assert!(
                !index.contains_key(&cache_key(&cloned_request)),
                "with its clone gone the entry frees its full size and goes"
            );
            assert!(index.contains_key(&cache_key(&third_request)));
            assert!(index.contains_key(&cache_key(&fourth_request)));
            assert_eq!(
                super::resident_bytes_across(&[(CacheTier::CratesIo, pool)], "1.91.1")
                    .await
                    .expect("resident after the second pass")
                    .shared,
                0
            );
        });
    }

    /// stow#1539 on a volume, or a placement, without clones: an entry
    /// written as plain bytes and never cloned frees its whole size, so
    /// the pass evicts by logical bytes and last access alone.
    #[test]
    fn unshared_entries_free_their_full_size() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let first_request = fetch_request("e5e5");
        let first_bundle = sample_bundle("e5e5", "libdemo-e5e5.rmeta");
        let second_request = fetch_request("f6f6");
        let second_bundle = sample_bundle("f6f6", "libdemo-f6f6.rmeta");
        let second_size =
            write_downloaded_bundle_to_entry(&tempdir.path().join("scratch"), &second_bundle)
                .expect("measure second bundle size");

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            super::store_downloaded_bundle(&config, &first_request, &first_bundle)
                .await
                .expect("store first bundle");
            let pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("connect crates-io db");
            config.artifact_cache_max_bytes = second_size;
            super::store_downloaded_bundle(&config, &second_request, &second_bundle)
                .await
                .expect("store second bundle");
            let index = list_artifact_cache_entries(&pool, "1.91.1")
                .await
                .expect("list entries after eviction");
            assert!(!index.contains_key(&cache_key(&first_request)));
            assert!(index.contains_key(&cache_key(&second_request)));
            let resident = super::resident_bytes_across(&[(CacheTier::CratesIo, pool)], "1.91.1")
                .await
                .expect("resident after eviction");
            assert_eq!(
                resident.shared, 0,
                "nothing written as plain bytes is shared"
            );
            assert_eq!(resident.reclaimable(), second_size);
        });
    }

    /// A `derive_demo` proc-macro unit in `out_dir`, compiled against the
    /// `serde_core` rmeta at `dep_rmeta`, with its dylib written — the
    /// host-side dependent shape stow#1005 names.
    fn proc_macro_dependent(out_dir: &Path, dep_rmeta: PathBuf) -> ParsedRustcArgs {
        let mut parsed = parsed_rustc_args(
            "derive_demo",
            "cargo-meta-derive",
            out_dir.to_path_buf(),
            vec![ParsedExternCrate {
                crate_name: "serde_core".to_owned(),
                path: dep_rmeta,
            }],
            vec!["proc-macro".to_owned()],
        );
        parsed.emit = BTreeSet::from(["link".to_owned()]);
        std::fs::write(
            parsed
                .output_dynamic_library_path("aarch64-apple-darwin")
                .expect("proc-macro dylib path")
                .expect("proc-macro produces a dylib"),
            b"derive-dylib",
        )
        .expect("write proc-macro dylib");
        parsed
    }

    /// Delete projects' build directories under `root`, as `cargo clean`
    /// does: the local entries stored as clones of their outputs share
    /// nothing any more and free their full size (stow#1539).
    fn clean_build_dirs(root: &Path, projects: &[&str]) {
        for project in projects {
            std::fs::remove_dir_all(root.join(project)).expect("clean build dir");
        }
    }

    /// The invariant a closure-aware pass leaves (stow#1005): every
    /// dependency compile key a stored entry names is still carried by a
    /// stored entry.
    fn assert_closure_complete(index: &BTreeMap<String, super::ArtifactCacheIndexEntry>) {
        let provided: BTreeSet<&str> = index
            .values()
            .map(|entry| entry.compile_key.as_str())
            .collect();
        for (cache_key, entry) in index {
            let deps: Vec<stow_types::identity::DependencyCompileKeyIdentity> =
                serde_json::from_str(&entry.dependency_compile_keys_json)
                    .expect("parse dependency compile keys");
            for dep in deps {
                assert!(
                    provided.contains(dep.compile_key.as_str()),
                    "entry {cache_key} lost the entry for dependency compile key {}",
                    dep.compile_key
                );
            }
        }
    }

    /// stow#1005: evicting a dependency's entry carries out every entry
    /// that depends on it — a proc macro over evicted deps is dead
    /// weight, so it goes out in the same pass.
    #[test]
    fn evicting_a_dependency_evicts_its_proc_macro_dependent() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let dep_dir = tempdir.path().join("dep/deps");
        let derive_dir = tempdir.path().join("derive/deps");
        let leaf_dir = tempdir.path().join("leaf/deps");
        for dir in [&dep_dir, &derive_dir, &leaf_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let dep_stable = "5edec0de5edec0de";
        let dep = local_build_parsed("serde_core", "cargo-meta-dep", dep_dir, &["metadata"]);
        std::fs::write(dep.output_rmeta_path().expect("rmeta"), b"dep-rmeta").expect("write");
        let dep_build = local_build_artifact(&dep, dep_stable);

        let derive_stable = "de31c0dede31c0de";
        let derive = proc_macro_dependent(&derive_dir, dep.output_rmeta_path().expect("rmeta"));

        let leaf_stable = "1eaf1eaf1eaf1eaf";
        let leaf = local_build_parsed("leaf", "cargo-meta-leaf", leaf_dir, &["metadata"]);
        let leaf_rmeta = leaf.output_rmeta_path().expect("rmeta");
        std::fs::write(&leaf_rmeta, b"leaf-rmeta").expect("write");
        let leaf_build = local_build_artifact(&leaf, leaf_stable);
        let leaf_size = std::fs::metadata(&leaf_rmeta)
            .expect("leaf rmeta metadata")
            .len();

        let dep_entry = local_entry_key(dep_stable);
        let derive_entry = local_entry_key(derive_stable);
        let dep_key = local_cache_key("aarch64-apple-darwin", dep_stable);
        let derive_key = local_cache_key("aarch64-apple-darwin", derive_stable);
        let leaf_key = local_cache_key("aarch64-apple-darwin", leaf_stable);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &dep, &dep_build).await);
            let (stored, _) =
                store_dependent(&config, &derive, derive_stable, "aarch64-apple-darwin").await;
            assert!(stored, "the proc-macro dependent binds to the dep");

            let pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("connect local-crates-io db");
            let resident: u64 = list_all_tier_entries(&config, "1.91.1")
                .await
                .values()
                .fold(0u64, |sum, entry| sum.saturating_add(entry.size_bytes));
            config.artifact_cache_max_bytes = resident + leaf_size - 1;
            touch_artifact_cache_entry(&pool, "1.91.1", &dep_key, 1)
                .await
                .expect("stale dep lru timestamp");
            clean_build_dirs(tempdir.path(), &["dep", "derive"]);

            assert!(
                store_dependency(&config, &leaf, &leaf_build).await,
                "the leaf store triggers the pass"
            );

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(!index.contains_key(&dep_key), "the dep is evicted");
            assert!(
                !index.contains_key(&derive_key),
                "its proc-macro dependent goes out in the same pass"
            );
            assert!(index.contains_key(&leaf_key));
            let entries_dir = config
                .tier_version_dir(CacheTier::LocalCratesIo, "1.91.1")
                .join("bundles/v3/aarch64-apple-darwin");
            assert!(!entries_dir.join(&dep_entry).exists());
            assert!(!entries_dir.join(&derive_entry).exists());
            assert_closure_complete(&index);
        });
    }

    /// stow#1005: nothing in the protected entry's dependency closure is
    /// ever a victim — the oldest entry stays when the just-stored entry
    /// depends on it, provenance-agnostic: a remote dependent over a
    /// local dep keeps the dep.
    #[test]
    fn the_protected_entrys_dependency_closure_is_never_evicted() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let dep_dir = tempdir.path().join("dep/deps");
        let leaf_dir = tempdir.path().join("leaf/deps");
        for dir in [&dep_dir, &leaf_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let dep_stable = "5edec0de5edec0de";
        let dep = local_build_parsed("serde_core", "cargo-meta-dep", dep_dir, &["metadata"]);
        std::fs::write(dep.output_rmeta_path().expect("rmeta"), b"dep-rmeta").expect("write");
        let dep_build = local_build_artifact(&dep, dep_stable);

        let leaf_stable = "1eaf1eaf1eaf1eaf";
        let leaf = local_build_parsed("leaf", "cargo-meta-leaf", leaf_dir, &["metadata"]);
        std::fs::write(leaf.output_rmeta_path().expect("rmeta"), b"leaf-rmeta").expect("write");
        let leaf_build = local_build_artifact(&leaf, leaf_stable);

        // A remote dependent bound to the dep's compile key — the binding
        // a published artifact carries.
        let remote_meta = "70a170a170a170a1";
        let mut remote = sample_bundle(remote_meta, "libtoml-70a170a170a170a1.rmeta");
        remote.manifest.config.dependency_compile_keys_json =
            serde_json::to_string(&[stow_types::bundle::PublishedDependency {
                key: stow_types::identity::DependencyCompileKeyIdentity {
                    crate_name: stow_types::identity::CrateName::parse("serde_core")
                        .expect("crate name"),
                    compile_key: dep_build.identity.compile_key.clone(),
                },
                target: remote.manifest.config.target.clone(),
                instance: Some("e".repeat(64)),
            }])
            .expect("serialize dependency compile keys");
        let remote_size =
            write_downloaded_bundle_to_entry(&tempdir.path().join("scratch"), &remote)
                .expect("measure remote bundle size");
        let remote_key = cache_key(&fetch_request(remote_meta));

        let dep_key = local_cache_key("aarch64-apple-darwin", dep_stable);
        let leaf_key = local_cache_key("aarch64-apple-darwin", leaf_stable);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &dep, &dep_build).await);
            assert!(store_dependency(&config, &leaf, &leaf_build).await);

            let pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("connect local-crates-io db");
            let dep_size = list_artifact_cache_entries(&pool, "1.91.1")
                .await
                .expect("list entries")
                .get(&dep_key)
                .expect("dep entry")
                .size_bytes;
            // Evicting the dep's group would leave the remote dependent
            // without its dependency, but the remote store's own pass
            // protects its closure: the leaf goes instead.
            config.artifact_cache_max_bytes = dep_size + remote_size;
            touch_artifact_cache_entry(&pool, "1.91.1", &dep_key, 1)
                .await
                .expect("stale dep lru timestamp");
            clean_build_dirs(tempdir.path(), &["dep", "leaf"]);

            super::store_downloaded_bundle(&config, &fetch_request(remote_meta), &remote)
                .await
                .expect("store remote dependent");

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(
                index.contains_key(&dep_key),
                "the protected entry's dependency is never a victim"
            );
            assert!(index.contains_key(&remote_key));
            assert!(
                !index.contains_key(&leaf_key),
                "the unprotected leaf takes the eviction"
            );
            assert_closure_complete(&index);
        });
    }

    /// stow#1005: a victim group is evicted whole or not at all — a
    /// member another process holds a lock on skips the whole group, so
    /// no pass can leave a dependent without its dependency.
    #[test]
    fn a_victim_group_with_a_locked_member_is_skipped_whole() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let dep_dir = tempdir.path().join("dep/deps");
        let dependent_dir = tempdir.path().join("dependent/deps");
        let leaf_dir = tempdir.path().join("leaf/deps");
        let trigger_dir = tempdir.path().join("trigger/deps");
        for dir in [&dep_dir, &dependent_dir, &leaf_dir, &trigger_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let dep_stable = "5edec0de5edec0de";
        let dep = local_build_parsed("serde_core", "cargo-meta-dep", dep_dir, &["metadata"]);
        std::fs::write(dep.output_rmeta_path().expect("rmeta"), b"dep-rmeta").expect("write");
        let dep_build = local_build_artifact(&dep, dep_stable);

        let toml_stable = "70a170a170a170a1";
        let toml = toml_dependent(&dependent_dir, dep.output_rmeta_path().expect("rmeta"));

        let leaf_stable = "1eaf1eaf1eaf1eaf";
        let leaf = local_build_parsed("leaf", "cargo-meta-leaf", leaf_dir, &["metadata"]);
        std::fs::write(leaf.output_rmeta_path().expect("rmeta"), b"leaf-rmeta").expect("write");
        let leaf_build = local_build_artifact(&leaf, leaf_stable);

        let trigger_stable = "71a971a971a971a9";
        let trigger =
            local_build_parsed("trigger", "cargo-meta-trigger", trigger_dir, &["metadata"]);
        let trigger_rmeta = trigger.output_rmeta_path().expect("rmeta");
        std::fs::write(&trigger_rmeta, b"trigger").expect("write");
        let trigger_build = local_build_artifact(&trigger, trigger_stable);
        let trigger_size = std::fs::metadata(&trigger_rmeta)
            .expect("trigger rmeta metadata")
            .len();

        let dep_key = local_cache_key("aarch64-apple-darwin", dep_stable);
        let toml_key = local_cache_key("aarch64-apple-darwin", toml_stable);
        let leaf_key = local_cache_key("aarch64-apple-darwin", leaf_stable);
        let trigger_key = local_cache_key("aarch64-apple-darwin", trigger_stable);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &dep, &dep_build).await);
            let (stored, _) =
                store_dependent(&config, &toml, toml_stable, "aarch64-apple-darwin").await;
            assert!(stored, "the dependent binds to the dep");
            assert!(store_dependency(&config, &leaf, &leaf_build).await);

            let pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("connect local-crates-io db");
            let index = list_all_tier_entries(&config, "1.91.1").await;
            let leaf_size = index.get(&leaf_key).expect("leaf entry").size_bytes;
            let resident: u64 = index
                .values()
                .fold(0u64, |sum, entry| sum.saturating_add(entry.size_bytes));
            // The dep's group holds `toml`; with `toml` locked the whole
            // group is skipped and the budget comes out of the leaf alone.
            config.artifact_cache_max_bytes = resident - leaf_size + trigger_size;
            touch_artifact_cache_entry(&pool, "1.91.1", &dep_key, 1)
                .await
                .expect("stale dep lru timestamp");
            touch_artifact_cache_entry(&pool, "1.91.1", &toml_key, 2)
                .await
                .expect("stale dependent lru timestamp");
            touch_artifact_cache_entry(&pool, "1.91.1", &leaf_key, 3)
                .await
                .expect("stale leaf lru timestamp");
            clean_build_dirs(tempdir.path(), &["dep", "dependent", "leaf"]);

            // Another process holds the dependent's lease.
            let _dependent_lease = super::acquire_entry_shared_lock(
                &config.tier_version_dir(CacheTier::LocalCratesIo, "1.91.1"),
                &toml_key,
            )
            .expect("lease the dependent entry");

            assert!(
                store_dependency(&config, &trigger, &trigger_build).await,
                "the trigger store runs the pass"
            );

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(
                index.contains_key(&dep_key),
                "a locked member skips the whole group — the dep stays"
            );
            assert!(index.contains_key(&toml_key));
            assert!(index.contains_key(&trigger_key));
            assert!(!index.contains_key(&leaf_key));
            assert_closure_complete(&index);
        });
    }

    /// stow#1005, the done-when: after a pass no stored entry lacks a
    /// dependency entry. `serde_core` ← `toml` ← `toml_edit`; evicting the
    /// dep carries the whole chain out, transitively.
    #[test]
    fn an_eviction_pass_leaves_no_dependent_without_its_dependency() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let dep_dir = tempdir.path().join("dep/deps");
        let toml_dir = tempdir.path().join("toml/deps");
        let top_dir = tempdir.path().join("top/deps");
        let leaf_dir = tempdir.path().join("leaf/deps");
        for dir in [&dep_dir, &toml_dir, &top_dir, &leaf_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let dep_stable = "5edec0de5edec0de";
        let dep = local_build_parsed("serde_core", "cargo-meta-dep", dep_dir, &["metadata"]);
        std::fs::write(dep.output_rmeta_path().expect("rmeta"), b"dep-rmeta").expect("write");
        let dep_build = local_build_artifact(&dep, dep_stable);

        let toml_stable = "70a170a170a170a1";
        let toml = toml_dependent(&toml_dir, dep.output_rmeta_path().expect("rmeta"));
        let top_stable = "70e170e170e170e1";
        let top = toml_edit_dependent(&top_dir, toml.output_rmeta_path().expect("rmeta"));
        std::fs::write(top.output_rlib_path().expect("rlib"), b"top-rlib").expect("write");
        std::fs::write(top.output_rmeta_path().expect("rmeta"), b"top-rmeta").expect("write");

        let leaf_stable = "1eaf1eaf1eaf1eaf";
        let leaf = local_build_parsed("leaf", "cargo-meta-leaf", leaf_dir, &["metadata"]);
        let leaf_rmeta = leaf.output_rmeta_path().expect("rmeta");
        std::fs::write(&leaf_rmeta, b"leaf-rmeta").expect("write");
        let leaf_build = local_build_artifact(&leaf, leaf_stable);
        let leaf_size = std::fs::metadata(&leaf_rmeta)
            .expect("leaf rmeta metadata")
            .len();

        let dep_key = local_cache_key("aarch64-apple-darwin", dep_stable);
        let toml_key = local_cache_key("aarch64-apple-darwin", toml_stable);
        let top_key = local_cache_key("aarch64-apple-darwin", top_stable);
        let leaf_key = local_cache_key("aarch64-apple-darwin", leaf_stable);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &dep, &dep_build).await);
            let (stored, toml_build) =
                store_dependent(&config, &toml, toml_stable, "aarch64-apple-darwin").await;
            assert!(stored, "toml binds to the dep");
            super::record_materialized_local_build_outputs(
                &config,
                &toml,
                &toml_build,
                "aarch64-apple-darwin",
            )
            .await
            .expect("record toml outputs");
            let (stored, _) =
                store_dependent(&config, &top, top_stable, "aarch64-apple-darwin").await;
            assert!(stored, "toml_edit binds to toml");

            let pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("connect local-crates-io db");
            let resident: u64 = list_all_tier_entries(&config, "1.91.1")
                .await
                .values()
                .fold(0u64, |sum, entry| sum.saturating_add(entry.size_bytes));
            config.artifact_cache_max_bytes = resident + leaf_size - 1;
            touch_artifact_cache_entry(&pool, "1.91.1", &dep_key, 1)
                .await
                .expect("stale dep lru timestamp");
            clean_build_dirs(tempdir.path(), &["dep", "toml", "top"]);

            assert!(
                store_dependency(&config, &leaf, &leaf_build).await,
                "the leaf store triggers the pass"
            );

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(!index.contains_key(&dep_key), "the dep is evicted");
            assert!(
                !index.contains_key(&toml_key),
                "the direct dependent goes with it"
            );
            assert!(
                !index.contains_key(&top_key),
                "the transitive dependent goes with it"
            );
            assert!(index.contains_key(&leaf_key));
            assert_closure_complete(&index);
        });
    }

    /// `n` entries of one byte each, stamps `1..=n`, each its own compile
    /// key and depending on nothing, in one statement.
    async fn seed_entries(pool: &sqlx::SqlitePool, n: i64) {
        sqlx::query(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?) \
             INSERT INTO artifact_cache_entries \
             (rustc_version, cache_key, relative_dir, size_bytes, last_accessed_ms, \
              oci_reference, oci_digest, compile_key, reach) \
             SELECT '1.91.1', 'key-' || i, 'dir-' || i, 1, i, '', '', 'ck-' || i, 0 FROM n",
        )
        .bind(n)
        .execute(pool)
        .await
        .expect("seed entries");
    }

    /// The SQLite VM instructions `work` runs on the pool's connection —
    /// deterministic for given data, and proportional to the rows a
    /// statement reads, which wall time is not.
    async fn vm_instructions<T>(
        pool: &sqlx::SqlitePool,
        work: impl std::future::Future<Output = T>,
    ) -> (u64, T) {
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        {
            let mut connection = pool.acquire().await.expect("acquire connection");
            let mut handle = connection.lock_handle().await.expect("lock handle");
            let counter = counter.clone();
            handle.set_progress_handler(1, move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            });
        }
        let output = work.await;
        {
            let mut connection = pool.acquire().await.expect("acquire connection");
            let mut handle = connection.lock_handle().await.expect("lock handle");
            handle.set_progress_handler(0, || true);
        }
        (counter.load(std::sync::atomic::Ordering::Relaxed), output)
    }

    async fn counted_total(pool: &sqlx::SqlitePool) -> (i64, i64) {
        let rustc: i64 = sqlx::query_scalar(
            "SELECT COALESCE((SELECT total_bytes FROM artifact_cache_totals \
                              WHERE rustc_version = '1.91.1'), 0)",
        )
        .fetch_one(pool)
        .await
        .expect("rustc total");
        let cc: i64 = sqlx::query_scalar("SELECT total_bytes FROM cc_cache_totals")
            .fetch_one(pool)
            .await
            .expect("cc total");
        (rustc, cc)
    }

    async fn summed_total(pool: &sqlx::SqlitePool) -> (i64, i64) {
        let rustc: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM artifact_cache_entries \
             WHERE rustc_version = '1.91.1'",
        )
        .fetch_one(pool)
        .await
        .expect("rustc sum");
        let cc: i64 =
            sqlx::query_scalar("SELECT COALESCE(SUM(size_bytes), 0) FROM cc_cache_entries")
                .fetch_one(pool)
                .await
                .expect("cc sum");
        (rustc, cc)
    }

    /// stow#1053: the maintained totals equal the sum of the rows after
    /// every kind of row change — insert, replace, resize, delete, a
    /// rolled-back transaction, a cascade — for both tables.
    #[test]
    fn the_cached_totals_track_every_row_change() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        run_async(async {
            let pool = connect_tier(&config.cache_dir, CacheTier::Local)
                .await
                .expect("connect local tier db");
            seed_entries(&pool, 5).await;
            assert_eq!(counted_total(&pool).await, summed_total(&pool).await);
            assert_eq!(counted_total(&pool).await, (5, 0));

            // A replace through the production path swaps one byte for 200.
            let bundle = sample_bundle("11223344aabbccdd", "libdemo-11223344aabbccdd.rmeta");
            super::replace_artifact_cache_metadata(
                &pool,
                "1.91.1",
                "key-3",
                "replacement",
                200,
                10,
                &super::CacheEntryMetadata::remote(&bundle),
            )
            .await
            .expect("replace entry");
            assert_eq!(counted_total(&pool).await, (204, 0));

            sqlx::query(
                "UPDATE artifact_cache_entries SET size_bytes = 7 WHERE cache_key = 'key-1'",
            )
            .execute(&pool)
            .await
            .expect("resize");
            super::delete_artifact_cache_entry(&pool, "1.91.1", "key-2")
                .await
                .expect("delete");
            assert_eq!(counted_total(&pool).await, summed_total(&pool).await);
            assert_eq!(counted_total(&pool).await, (209, 0));

            // A transaction that does not commit leaves the total alone.
            let mut transaction = pool.begin().await.expect("begin");
            sqlx::query("DELETE FROM artifact_cache_entries")
                .execute(&mut *transaction)
                .await
                .expect("delete all");
            drop(transaction);
            assert_eq!(counted_total(&pool).await, summed_total(&pool).await);

            // A different rustc version keeps its own total.
            sqlx::query(
                "INSERT INTO artifact_cache_entries \
                 (rustc_version, cache_key, relative_dir, size_bytes, last_accessed_ms, \
                  oci_reference, oci_digest, reach) \
                 VALUES ('1.90.0', 'old', 'old', 1000, 0, '', '', 0)",
            )
            .execute(&pool)
            .await
            .expect("old version entry");
            assert_eq!(counted_total(&pool).await, summed_total(&pool).await);

            for (key, size, stamp) in [("a", 30, 1), ("a", 50, 2), ("b", 5, 3)] {
                crate::cc::upsert_cc_cache_entry(&pool, key, size, stamp)
                    .await
                    .expect("upsert cc");
            }
            crate::cc::delete_cc_cache_entry(&pool, "b")
                .await
                .expect("delete cc");
            assert_eq!(counted_total(&pool).await.1, 50);
            assert_eq!(counted_total(&pool).await, summed_total(&pool).await);
            assert_eq!(
                super::resident_bytes_across(&[(CacheTier::Local, pool.clone())], "1.91.1")
                    .await
                    .expect("resident")
                    .logical,
                u64::try_from(counted_total(&pool).await.0 + 50).expect("non-negative"),
            );

            // stow#1539: a recorded share moves the shared totals with it,
            // and a deleted row takes its share out.
            let mut transaction = pool.begin().await.expect("begin");
            for (key, location, shared, accessed) in [
                ("key-1", super::EvictionLocation::Rustc, 3, 1),
                ("key-4", super::EvictionLocation::Rustc, 1, 4),
                ("a", super::EvictionLocation::Cc, 20, 2),
            ] {
                super::record_shared_bytes(
                    &mut transaction,
                    "1.91.1",
                    key,
                    location,
                    (accessed, 0),
                    shared,
                    9,
                )
                .await
                .expect("record share");
            }
            transaction.commit().await.expect("commit shares");
            assert_eq!(shared_totals(&pool).await, summed_shares(&pool).await);
            assert_eq!(shared_totals(&pool).await, (4, 20));
            super::delete_artifact_cache_entry(&pool, "1.91.1", "key-4")
                .await
                .expect("delete shared entry");
            assert_eq!(shared_totals(&pool).await, summed_shares(&pool).await);
            let resident = super::resident_bytes_across(&[(CacheTier::Local, pool)], "1.91.1")
                .await
                .expect("resident after shares");
            assert_eq!(resident.shared, 3 + 20);
            assert_eq!(resident.reclaimable(), resident.logical - 23);
        });
    }

    #[tokio::test]
    async fn overlapping_stores_share_a_pass_only_for_the_checked_compiler() {
        let db = crate::state_db::StateDb::default();
        let copy = db.clone();
        let mut first = db.eviction().claim("1.91.1").await.unwrap();
        let mut same = std::pin::pin!(copy.eviction().claim("1.91.1"));
        let mut other = std::pin::pin!(copy.eviction().claim("1.92.0"));
        assert!(futures_util::poll!(&mut same).is_pending());
        assert!(futures_util::poll!(&mut other).is_pending());
        let separate = crate::state_db::StateDb::default();
        assert!(separate.eviction().claim("1.91.1").await.is_some());
        first.checked = Some("1.91.1".to_owned());
        drop(first);
        assert!(same.await.is_none());
        drop(other.await.unwrap());
        assert!(db.eviction().claim("1.91.1").await.is_some());
    }

    #[tokio::test]
    async fn an_interrupted_eviction_cannot_satisfy_a_waiting_store() {
        let db = crate::state_db::StateDb::default();
        let first = db.eviction().claim("1.91.1").await.unwrap();
        let mut retry = std::pin::pin!(db.eviction().claim("1.91.1"));
        assert!(futures_util::poll!(&mut retry).is_pending());
        drop(first);
        drop(retry.await.unwrap());
        assert!(db.eviction().claim("1.91.1").await.is_some());
    }

    #[tokio::test]
    async fn overlapping_stores_recheck_their_own_limit_after_a_shared_pass() {
        let root = tempfile::tempdir().unwrap();
        let mut config = test_config(root.path());
        let version = "1.91.1";
        prepare_local_cache(&config, version).await.unwrap();
        let first = fetch_request("e5e5");
        let second = fetch_request("f6f6");
        let first_bundle = sample_bundle("e5e5", "libdemo-e5e5.rmeta");
        let second_bundle = sample_bundle("f6f6", "libdemo-f6f6.rmeta");
        super::store_downloaded_bundle(&config, &first, &first_bundle)
            .await
            .unwrap();
        let mut leader = config.state_db.eviction().claim(version).await;
        config.artifact_cache_max_bytes =
            write_downloaded_bundle_to_entry(&root.path().join("scratch"), &second_bundle).unwrap();
        let mut follower = std::pin::pin!(super::store_downloaded_bundle(
            &config,
            &second,
            &second_bundle
        ));
        // End a successful, higher-budget pass only when the second store
        // has actually committed and is waiting to share its result.
        futures_util::future::poll_fn(|cx| {
            let poll = follower.as_mut().poll(cx);
            if leader.is_some() && config.state_db.eviction().0.receiver_count() != 0 {
                assert!(poll.is_pending());
                let mut pass = leader.take().unwrap();
                pass.checked = Some(version.to_owned());
            }
            poll
        })
        .await
        .unwrap();
        assert!(leader.is_none());
        let pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
            .await
            .unwrap();
        let index = list_artifact_cache_entries(&pool, version).await.unwrap();
        assert!(!index.contains_key(&cache_key(&first)));
        assert!(index.contains_key(&cache_key(&second)));
        assert!(config.state_db.eviction().claim(version).await.is_some());
    }

    #[test]
    fn share_refresh_work_depends_only_on_the_selected_keys() {
        let mut costs = Vec::new();
        for entries in [500, 5_000] {
            let tempdir = tempfile::tempdir().unwrap();
            let config = test_config(tempdir.path());
            run_async(async {
                let pool = config.tier_db_pool(CacheTier::Local).await.unwrap();
                seed_entries(&pool, entries).await;
                sqlx::query(
                    "UPDATE artifact_cache_entries SET shared_bytes = 1, shared_measured_ms = 1",
                )
                .execute(&pool)
                .await
                .unwrap();
                let batch = super::ShareRefresh {
                    rustc: [("key-1".to_owned(), (1, 0))].into(),
                    ..Default::default()
                };
                let (cost, result) = vm_instructions(&pool, batch.commit(&pool, "1.91.1", 2)).await;
                result.unwrap();
                assert_eq!(shared_totals(&pool).await, (entries - 1, 0));
                costs.push(cost);
            });
        }
        assert_eq!(costs[0], costs[1]);
    }

    #[test]
    fn a_changed_candidate_cannot_be_evicted_on_an_old_measurement() {
        let tempdir = tempfile::tempdir().unwrap();
        let config = test_config(tempdir.path());
        run_async(async {
            let pool = config.tier_db_pool(CacheTier::Local).await.unwrap();
            seed_entries(&pool, 1).await;
            crate::cc::upsert_cc_cache_entry(&pool, "object", 64, 1)
                .await
                .unwrap();
            let candidates = super::next_eviction_candidates(
                &config,
                &[(CacheTier::Local, pool.clone())],
                "1.91.1",
                &super::EvictionPosition::START,
            )
            .await
            .unwrap();
            assert_eq!(candidates.len(), 2);
            sqlx::query("UPDATE artifact_cache_entries SET shared_bytes=1, shared_measured_ms=2")
                .execute(&pool)
                .await
                .unwrap();
            crate::cc::upsert_cc_cache_entry(&pool, "object", 64, 2)
                .await
                .unwrap();
            for candidate in candidates {
                assert_eq!(candidate.measure(&pool, "1.91.1").await.unwrap(), None);
            }
            assert_eq!(shared_totals(&pool).await, (1, 0));
        });
    }

    #[test]
    fn stale_share_refresh_skips_newer_measurements_and_replacements() {
        let tempdir = tempfile::tempdir().unwrap();
        let config = test_config(tempdir.path());
        run_async(async {
            let pool = config.tier_db_pool(CacheTier::Local).await.unwrap();
            seed_entries(&pool, 3).await;
            let mut tx = pool.begin().await.unwrap();
            for (key, accessed) in [("key-1", 1), ("key-2", 2), ("key-3", 3)] {
                super::record_shared_bytes(
                    &mut tx,
                    "1.91.1",
                    key,
                    super::EvictionLocation::Rustc,
                    (accessed, 0),
                    1,
                    9,
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
            for key in ["a", "b"] {
                crate::cc::upsert_cc_cache_entry(&pool, key, 50, 9)
                    .await
                    .unwrap();
            }
            sqlx::query("UPDATE cc_cache_entries SET shared_bytes=20, shared_measured_ms=9")
                .execute(&pool)
                .await
                .unwrap();
            let stale = super::ShareRefresh {
                rustc: ["key-1", "key-2", "key-3"]
                    .into_iter()
                    .map(|key| (key.to_owned(), (9, 0)))
                    .collect(),
                cc: [("a".to_owned(), (9, 30)), ("b".to_owned(), (9, 30))].into(),
            };
            let fresh = super::ShareRefresh {
                rustc: [("key-1".to_owned(), (9, 1))].into(),
                cc: [("a".to_owned(), (9, 10))].into(),
            };
            fresh.commit(&pool, "1.91.1", 11).await.unwrap();
            crate::cc::upsert_cc_cache_entry(&pool, "b", 50, 12)
                .await
                .unwrap();
            let bundle = sample_bundle("11223344aabbccdd", "libdemo-11223344aabbccdd.rmeta");
            super::replace_artifact_cache_metadata(
                &pool,
                "1.91.1",
                "key-2",
                "dir-2",
                1,
                12,
                &super::CacheEntryMetadata::remote(&bundle),
            )
            .await
            .unwrap();
            stale.commit(&pool, "1.91.1", 10).await.unwrap();
            let stamps: Vec<i64> = sqlx::query_scalar(
                "SELECT shared_measured_ms FROM artifact_cache_entries ORDER BY cache_key",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(stamps, [11, 0, 10]);
            assert_eq!(shared_totals(&pool).await, (1, 10));
            assert_eq!(shared_totals(&pool).await, summed_shares(&pool).await);
        });
    }

    async fn shared_totals(pool: &sqlx::SqlitePool) -> (i64, i64) {
        let rustc: i64 = sqlx::query_scalar(
            "SELECT shared_bytes FROM artifact_cache_totals WHERE rustc_version = '1.91.1'",
        )
        .fetch_one(pool)
        .await
        .expect("rustc shared total");
        let cc: i64 = sqlx::query_scalar("SELECT shared_bytes FROM cc_cache_totals")
            .fetch_one(pool)
            .await
            .expect("cc shared total");
        (rustc, cc)
    }

    async fn summed_shares(pool: &sqlx::SqlitePool) -> (i64, i64) {
        let rustc: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(shared_bytes), 0) FROM artifact_cache_entries \
             WHERE rustc_version = '1.91.1'",
        )
        .fetch_one(pool)
        .await
        .expect("rustc shared sum");
        let cc: i64 =
            sqlx::query_scalar("SELECT COALESCE(SUM(shared_bytes), 0) FROM cc_cache_entries")
                .fetch_one(pool)
                .await
                .expect("cc shared sum");
        (rustc, cc)
    }

    /// stow#1053: the dependency edges follow the entry row — inserted
    /// with it from `dependency_compile_keys_json`, gone with it.
    #[test]
    fn dependency_edges_follow_their_entry() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        run_async(async {
            let pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("connect crates-io db");
            sqlx::query(
                "INSERT INTO artifact_cache_entries \
                 (rustc_version, cache_key, relative_dir, size_bytes, last_accessed_ms, \
                  oci_reference, oci_digest, dependency_compile_keys_json, reach) \
                 VALUES ('1.91.1', 'dependent', 'dir', 1, 1, '', '', \
                  '[{\"crate_name\":\"serde\",\"compile_key\":\"aa\"},\
                    {\"crate_name\":\"cfg-if\",\"compile_key\":\"bb\"}]', 0)",
            )
            .execute(&pool)
            .await
            .expect("insert dependent");
            let edges = |pool: sqlx::SqlitePool| async move {
                sqlx::query_scalar::<_, String>(
                    "SELECT dependency_compile_key FROM artifact_cache_dependencies \
                     ORDER BY dependency_compile_key",
                )
                .fetch_all(&pool)
                .await
                .expect("edges")
            };
            assert_eq!(edges(pool.clone()).await, ["aa", "bb"]);
            super::delete_artifact_cache_entry(&pool, "1.91.1", "dependent")
                .await
                .expect("delete");
            assert_eq!(edges(pool.clone()).await.len(), 0);
        });
    }

    /// stow#1053: a store's eviction pass under the cap does the same
    /// work whatever the number of cached entries — counted in SQLite VM
    /// instructions, not wall time — and so does a pass over the cap that
    /// removes one victim, which reads one LRU batch and the victim's
    /// closure and not the table.
    #[test]
    fn eviction_work_does_not_grow_with_the_entry_count() {
        let mut under_cap = Vec::new();
        let mut over_cap = Vec::new();
        for entries in [1_i64, 500, 5_000] {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let mut config = test_config(tempdir.path());
            let version_dir = config.tier_version_dir(CacheTier::CratesIo, "1.91.1");
            std::fs::create_dir_all(version_dir.join("locks")).expect("locks dir");
            run_async(async {
                let pool = config
                    .tier_db_pool(CacheTier::CratesIo)
                    .await
                    .expect("connect crates-io db");
                seed_entries(&pool, entries).await;
                let protected_key = format!("key-{entries}");
                config.artifact_cache_max_bytes = u64::try_from(entries).expect("count");
                let (instructions, result) = vm_instructions(
                    &pool,
                    super::evict_entries(
                        &config,
                        "1.91.1",
                        &super::ProtectedEntry::Rustc(CacheTier::CratesIo, &protected_key),
                    ),
                )
                .await;
                result.expect("a pass at the cap");
                assert_eq!(
                    list_artifact_cache_entries(&pool, "1.91.1")
                        .await
                        .expect("list")
                        .len(),
                    usize::try_from(entries).expect("count"),
                    "nothing is evicted at the cap"
                );
                under_cap.push(instructions);

                if entries > 1 {
                    config.artifact_cache_max_bytes = u64::try_from(entries - 1).expect("count");
                    let (instructions, result) = vm_instructions(
                        &pool,
                        super::evict_entries(
                            &config,
                            "1.91.1",
                            &super::ProtectedEntry::Rustc(CacheTier::CratesIo, &protected_key),
                        ),
                    )
                    .await;
                    result.expect("a pass one byte over the cap");
                    let index = list_artifact_cache_entries(&pool, "1.91.1")
                        .await
                        .expect("list");
                    assert_eq!(index.len(), usize::try_from(entries - 1).expect("count"));
                    assert!(
                        !index.contains_key("key-1"),
                        "the oldest entry is the victim"
                    );
                    over_cap.push(instructions);
                }
            });
        }
        assert!(
            under_cap.windows(2).all(|pair| pair[0] == pair[1]),
            "a store under the cap does work independent of the entry count: {under_cap:?}"
        );
        assert!(
            over_cap.windows(2).all(|pair| pair[0] == pair[1]),
            "a one-victim pass does work independent of the entry count: {over_cap:?}"
        );
    }

    #[test]
    fn join_relative_path_rejects_non_normal_components() {
        let root = Path::new("/cache-root");
        for path in ["", "..", "a/../b", "./a", "/a"] {
            assert!(
                join_relative_path(root, path).is_err(),
                "path {path:?} must be rejected"
            );
        }
        assert_eq!(
            join_relative_path(root, "files/x.rlib").expect("normal relative path"),
            root.join("files/x.rlib")
        );
    }

    #[cfg(windows)]
    #[test]
    fn join_relative_path_rejects_windows_roots() {
        let root = Path::new("C:/cache-root");
        for path in ["\\a", "C:a"] {
            assert!(
                join_relative_path(root, path).is_err(),
                "path {path:?} must be rejected"
            );
        }
    }

    pub fn test_config(root: &std::path::Path) -> StowConfig {
        StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url: "http://127.0.0.1:8787".to_owned(),
            registry_base_url: "http://127.0.0.1:8787".to_owned(),
            cache_dir: root.join(".stow"),
            request_timeout: Duration::from_secs(1),
            negative_cache_ttl: Duration::from_mins(1),
            circuit_reset_after: Duration::from_mins(1),
            circuit_trip_threshold: 5,
            artifact_cache_max_bytes: u64::MAX,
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

    const TEST_LOCAL_FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn local_entry_key(c_metadata: &str) -> String {
        super::LocalEntryKey::fingerprinted(c_metadata, TEST_LOCAL_FP)
            .as_str()
            .to_owned()
    }

    fn local_cache_key(target: &str, c_metadata: &str) -> String {
        super::artifact_cache_key(target, &local_entry_key(c_metadata))
    }

    fn fetch_request(c_metadata: &str) -> FetchRequest<'_> {
        FetchRequest {
            target: "aarch64-apple-darwin",
            rustc_version: "1.91.1",
            c_metadata,
        }
    }

    pub fn sample_bundle(c_metadata: &str, file_name: &str) -> ArtifactBundle {
        let file_contents = b"demo-artifact".to_vec();
        ArtifactBundle {
            bundle_digest: format!("sha256:{c_metadata:0>64}"),
            manifest: ArtifactBundleManifest {
                oci_reference: "ghcr.io/water-rs/stow-cache-v2-1.91.1:demo.test".to_owned(),
                oci_digest: "sha256:test".to_owned(),
                config: ArtifactBlobConfig {
                    dependency_identity: stow_types::identity::DependencyIdentity::leaf()
                        .expect("leaf identity"),
                    compile_key: "compile-key".to_owned(),
                    crate_name: stow_types::identity::CrateName::parse("demo").unwrap(),
                    crate_version: stow_types::identity::CrateVersion::new(
                        semver::Version::parse("1.0.0").unwrap(),
                    ),
                    c_metadata: stow_types::identity::CMetadata::parse(c_metadata).unwrap(),
                    extra_filename: format!("-{c_metadata}"),
                    target: stow_types::identity::TargetTriple::parse("aarch64-apple-darwin")
                        .unwrap(),
                    rustc_version: stow_types::identity::WireRustcVersion::parse("1.91.1").unwrap(),
                    features_json: stow_types::identity::FeaturesJson::default(),
                    dependency_c_metadata_json:
                        stow_types::identity::DependencyCMetadataJson::default(),
                    dependency_compile_keys_json: "[]".to_owned(),
                    profile: stow_types::platform::Profile {
                        opt_level: "0".to_owned(),
                        debuginfo: 0,
                        debug_assertions: true,
                        overflow_checks: true,
                        panic: stow_types::platform::PanicStrategy::Unwind,
                        strip: stow_types::platform::StripLevel::None,
                    },
                    emit: vec!["metadata".to_owned()],
                    artifact_size: file_contents.len() as u64,
                    compile_millis: 0,
                    kind: ArtifactKind::Rlib,
                    crate_types: vec![RustCrateType::Lib],
                    outputs: vec![ArtifactBundleFile {
                        file_name: file_name.to_owned(),
                        media_type: stow_types::bundle::STOW_RMETA_MEDIA_TYPE.to_owned(),
                        sha256: hex::encode(sha2::Sha256::digest(&file_contents)),
                    }],
                    native: None,
                    env_deps: Vec::new(),
                    native_archive: None,
                },
                sigstore_signatures: vec![SigstoreSignature {
                    payload_path: "sigstore/payload.json".to_owned(),
                    signature: "MEUCIQDUMMY".to_owned(),
                    certificate_pem: "mock-local".to_owned(),
                    rekor_bundle_json: None,
                }],
            },
            files: BTreeMap::from([
                (bundle_file_path(file_name), file_contents),
                (
                    "sigstore/payload.json".to_owned(),
                    serde_json::to_vec(&serde_json::json!({
                        "critical": {
                            "identity": {
                                "docker-reference": "ghcr.io/water-rs/stow-cache-v2-1.91.1:demo.test"
                            },
                            "image": {
                                "docker-manifest-digest": "sha256:test"
                            },
                            "type": "cosign container image signature"
                        },
                        "optional": null
                    }))
                    .expect("serialize sample sigstore payload"),
                ),
            ]),
        }
    }

    fn run_async(future: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime")
            .block_on(future);
    }

    fn parsed_rustc_args(
        crate_name: &str,
        c_metadata: &str,
        out_dir: PathBuf,
        extern_crates: Vec<ParsedExternCrate>,
        crate_types: Vec<String>,
    ) -> ParsedRustcArgs {
        ParsedRustcArgs {
            crate_name: crate_name.to_owned(),
            crate_types,
            edition: None,
            features: BTreeSet::default(),
            cfgs: BTreeSet::default(),
            cfg_args: Vec::new(),
            check_cfgs: Vec::new(),
            emit: BTreeSet::from(["metadata".into(), "link".into()]),
            json: BTreeSet::default(),
            error_format: None,
            color: None,
            diagnostic_width: None,
            verbose: false,
            unused_externs_lint_flags: Vec::new(),
            cap_lints: Vec::new(),
            lint_flags: Vec::new(),
            input_path: Some(out_dir.join(format!("{crate_name}.rs"))),
            target: Some("aarch64-apple-darwin".to_owned()),
            c_metadata: Some(c_metadata.to_owned()),
            c_metadata_values: vec![c_metadata.to_owned()],
            out_dir: Some(out_dir),
            extra_filename: format!("-{c_metadata}"),
            opt_level: Some("0".to_owned()),
            debuginfo: Some("0".to_owned()),
            panic_strategy: None,
            debug_assertions: Some(true),
            overflow_checks: Some(true),
            strip: None,
            native_search_paths: Vec::new(),
            native_link_search_dirs: Vec::new(),
            library_search_paths: Vec::new(),
            link_libs: Vec::new(),
            bundled_static_libs: Vec::new(),
            build_script_out_dir: None,
            cargo_bin_name: false,
            extern_crates,
            extern_proc_macro: false,
            bare_externs: Vec::new(),
            uncacheable_flags: Vec::new(),
            unrecognized_flags: Vec::new(),
            embed_metadata: None,
            embed_bitcode: false,
            deployment: stow_types::node_profile::DeploymentTargets::EMPTY,
            extra_codegen: Vec::new(),
            link_options: Vec::new(),
            virtual_path_remaps: Vec::new(),
        }
    }

    /// A parsed invocation as a successful passthrough left it: the stable
    /// identity lives in `build`, while `parsed` carries cargo's own
    /// `c_metadata`/`extra_filename` (different values on purpose — the entry
    /// must store outputs under the stable names, not the cargo ones).
    fn local_build_parsed(
        crate_name: &str,
        cargo_c_metadata: &str,
        out_dir: PathBuf,
        emit: &[&str],
    ) -> ParsedRustcArgs {
        let mut parsed = parsed_rustc_args(
            crate_name,
            cargo_c_metadata,
            out_dir,
            Vec::new(),
            vec!["rlib".to_owned()],
        );
        parsed.emit = emit.iter().map(|value| (*value).to_owned()).collect();
        parsed
    }

    fn local_build_artifact(
        parsed: &ParsedRustcArgs,
        stable_c_metadata: &str,
    ) -> super::LocalBuildArtifact {
        let identity = StableUnitIdentity {
            // Real compile keys are hex; the stable c_metadata is the
            // first 16 hex digits of the key.
            compile_key: format!("{stable_c_metadata}{stable_c_metadata}"),
            c_metadata: stable_c_metadata.to_owned(),
            extra_filename: format!("-{stable_c_metadata}"),
            crate_name: parsed.crate_name.clone(),
            version: "1.0.0".to_owned(),
            source: stow_types::public_cache::UnitSource::CratesIo {
                package: parsed.crate_name.clone(),
                version: "1.0.0".to_owned(),
            },
            reach: stow_types::public_cache::Reach::Public,
        };
        // The fixture mirrors the resolve path's hashing, except it
        // tolerates a missing source — the skips-missing-output test
        // needs an artifact whose outputs rustc never wrote, which the
        // real resolve path can never produce.
        let stable_parsed = crate::inject::parsed_with_stable_identity(
            parsed,
            &identity.c_metadata,
            &identity.extra_filename,
        );
        let mut outputs =
            super::local_build_output_specs(parsed, &stable_parsed, "aarch64-apple-darwin")
                .expect("local build output specs");
        for output in &mut outputs {
            if output.source.exists() {
                output.sha256 = super::sha256_file_bytes(&output.source)
                    .expect("hash fixture output")
                    .0;
            }
        }
        super::LocalBuildArtifact {
            compile_millis: 0,
            target: "aarch64-apple-darwin".to_owned(),
            rustc_version: "1.91.1".to_owned(),
            identity,
            reach: stow_types::public_cache::Reach::Public,
            features_json: "[]".to_owned(),
            dependencies: super::ResolvedDependencies {
                c_metadata_json: "[]".to_owned(),
                externs: Vec::new(),
                reach: stow_types::public_cache::Reach::Public,
            },
            outputs,
            env_deps: Vec::new(),
            local_fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
            rustc_vv: "rustc 1.91.1 (test)\n".to_owned(),
            min_glibc: None,
            diagnostics: crate::daemon::wrapper::RustcDiagnostics::default(),
            bucket_eligible: true,
            replace_existing: false,
            resolved_entry_key: None,
            dep_info_snapshot: None,
        }
    }

    /// A `demo` consumer unit that links `colorchoice` through
    /// `dependency_rmeta` — the shape `resolve_dependency_c_metadata_json`
    /// reads to answer "which `c_metadata` did this dependency compile with".
    fn consumer_parsed_args(temp_dir: &Path, dependency_rmeta: PathBuf) -> ParsedRustcArgs {
        ParsedRustcArgs {
            crate_name: "demo".to_owned(),
            crate_types: vec!["lib".to_owned()],
            edition: None,
            features: BTreeSet::default(),
            cfgs: BTreeSet::default(),
            cfg_args: Vec::new(),
            check_cfgs: Vec::new(),
            emit: BTreeSet::default(),
            json: BTreeSet::default(),
            error_format: None,
            color: None,
            diagnostic_width: None,
            verbose: false,
            unused_externs_lint_flags: Vec::new(),
            cap_lints: Vec::new(),
            lint_flags: Vec::new(),
            input_path: None,
            target: Some("aarch64-apple-darwin".to_owned()),
            c_metadata: Some("consumer".to_owned()),
            c_metadata_values: vec!["consumer".to_owned()],
            out_dir: Some(temp_dir.join("consumer")),
            extra_filename: "-consumer".to_owned(),
            opt_level: None,
            debuginfo: None,
            panic_strategy: None,
            debug_assertions: None,
            overflow_checks: None,
            strip: None,
            native_search_paths: Vec::new(),
            native_link_search_dirs: Vec::new(),
            library_search_paths: Vec::new(),
            link_libs: Vec::new(),
            bundled_static_libs: Vec::new(),
            build_script_out_dir: None,
            cargo_bin_name: false,
            extern_crates: vec![ParsedExternCrate {
                crate_name: "colorchoice".to_owned(),
                path: dependency_rmeta,
            }],
            extern_proc_macro: false,
            bare_externs: Vec::new(),
            uncacheable_flags: Vec::new(),
            unrecognized_flags: Vec::new(),
            embed_metadata: None,
            embed_bitcode: false,
            deployment: stow_types::node_profile::DeploymentTargets::EMPTY,
            extra_codegen: Vec::new(),
            link_options: Vec::new(),
            virtual_path_remaps: Vec::new(),
        }
    }

    /// A `CachedArtifactBundle` in the remote-provenance row shape
    /// `record_materialized_bundle_outputs` persists, built from an
    /// `ArtifactBundle` fixture with its lease lock under `temp_dir`.
    fn remote_cached_bundle(
        artifact_bundle: &ArtifactBundle,
        temp_dir: &Path,
    ) -> super::CachedArtifactBundle {
        let lease_path = temp_dir.join("bundle.lock");
        super::CachedArtifactBundle {
            bundle_digest: None,
            target: "aarch64-apple-darwin".to_owned(),
            provenance: super::ArtifactProvenance::Remote,
            reach: stow_types::public_cache::Reach::Public,
            oci_reference: artifact_bundle.manifest.oci_reference.clone(),
            oci_digest: artifact_bundle.manifest.oci_digest.clone(),
            compile_key: artifact_bundle.manifest.config.compile_key.clone(),
            crate_name: artifact_bundle
                .manifest
                .config
                .crate_name
                .as_str()
                .to_owned(),
            crate_version: artifact_bundle.manifest.config.crate_version.to_string(),
            c_metadata: artifact_bundle
                .manifest
                .config
                .c_metadata
                .as_str()
                .to_owned(),
            features_json: artifact_bundle.manifest.config.features_json.raw(),
            dependency_c_metadata_json: artifact_bundle
                .manifest
                .config
                .dependency_c_metadata_json
                .raw(),
            dependency_compile_keys_json: artifact_bundle
                .manifest
                .config
                .dependency_compile_keys_json
                .clone(),
            dependency_instances_json: "[]".to_owned(),
            env_deps: artifact_bundle.manifest.config.env_deps.clone(),
            native: artifact_bundle.manifest.config.native.clone().map(Box::new),
            local_fingerprint: String::new(),
            rustc_vv: String::new(),
            min_glibc: None,
            diagnostics: crate::daemon::wrapper::RustcDiagnostics::default(),
            compile_millis: artifact_bundle.manifest.config.compile_millis,
            size_bytes: 0,
            profile: artifact_bundle.manifest.config.profile.clone(),
            emit: artifact_bundle.manifest.config.emit.clone(),
            kind: artifact_bundle.manifest.config.kind.clone(),
            crate_types: artifact_bundle.manifest.config.crate_types.clone(),
            outputs: artifact_bundle.manifest.config.outputs.clone(),
            sigstore_signatures: artifact_bundle.manifest.sigstore_signatures.clone(),
            tier: CacheTier::CratesIo,
            entry_dir: temp_dir.join("bundle-entry"),
            rustc_version: artifact_bundle
                .manifest
                .config
                .rustc_version
                .as_str()
                .to_owned(),
            cache_key: "cache-key".to_owned(),
            verified_marker_version: None,
            verified_marker_policy: None,
            _lease_lock: super::FileLock::shared(
                std::fs::File::create(&lease_path).expect("lease file"),
            )
            .expect("lease lock"),
        }
    }

    /// The dir-only entry the CI consume-store writes and the sandboxed
    /// capture wrapper reads must round-trip: the entry's `manifest.json`
    /// is what marks it loadable, and `parse_bundle` never carries it in
    /// `files` — it has to be written from the parsed manifest.
    #[test]
    fn stored_bundle_entry_dir_loads_back() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let lease_dir = tempfile::tempdir().expect("lease dir");
        let bundle = sample_bundle("aabbccddeeff0011", "libdemo-aabbccddeeff0011.rmeta");
        let entry_dir = tempdir.path().join("compile-key");

        store_bundle_entry_dir(&entry_dir, &bundle).expect("store bundle entry");
        assert!(entry_dir.join("manifest.json").exists());

        let loaded = load_bundle_entry_dir(&entry_dir, lease_dir.path(), "compile-key")
            .expect("load bundle entry")
            .expect("bundle entry present");
        assert_eq!(loaded.compile_key, bundle.manifest.config.compile_key);
        assert_eq!(loaded.crate_name, "demo");
        assert_eq!(loaded.outputs.len(), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn three_tier_eviction_order_evicts_crates_io_then_local_crates_io_then_local() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config(tempdir.path());
        let private_dir = tempdir.path().join("private/deps");
        let public_local_dir = tempdir.path().join("public-local/deps");
        for dir in [&private_dir, &public_local_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let private_meta = "10ca10ca10ca10ca";
        let private_parsed = local_build_parsed("priv", "cargo-priv", private_dir, &["metadata"]);
        std::fs::write(
            private_parsed.output_rmeta_path().expect("priv rmeta"),
            b"private-tier-bytes",
        )
        .expect("write priv rmeta");
        let mut private_build = local_build_artifact(&private_parsed, private_meta);
        private_build.reach = stow_types::public_cache::Reach::LocalOnly;
        private_build.identity.reach = stow_types::public_cache::Reach::LocalOnly;
        let private_key = local_cache_key("aarch64-apple-darwin", private_meta);

        let public_local_meta = "20ca20ca20ca20ca";
        let public_local_parsed = local_build_parsed(
            "pub_local",
            "cargo-pub-local",
            public_local_dir,
            &["metadata"],
        );
        std::fs::write(
            public_local_parsed
                .output_rmeta_path()
                .expect("pub_local rmeta"),
            b"local-crates-io-bytes",
        )
        .expect("write pub_local rmeta");
        let public_local_build = local_build_artifact(&public_local_parsed, public_local_meta);
        let public_local_key = local_cache_key("aarch64-apple-darwin", public_local_meta);

        let remote_request = fetch_request("30ca30ca30ca30ca");
        let remote_bundle = sample_bundle("30ca30ca30ca30ca", "libdemo-30ca30ca30ca30ca.rmeta");
        let trigger1_request = fetch_request("40ca40ca40ca40ca");
        let trigger1_bundle = sample_bundle("40ca40ca40ca40ca", "libdemo-40ca40ca40ca40ca.rmeta");
        let trigger1_size = write_downloaded_bundle_to_entry(
            &tempdir.path().join("scratch-trigger1"),
            &trigger1_bundle,
        )
        .expect("measure trigger1");

        let trigger2_dir = tempdir.path().join("trigger2/deps");
        std::fs::create_dir_all(&trigger2_dir).expect("trigger2 dir");
        let second_trigger_id = "50ca50ca50ca50ca";
        let trigger2_parsed =
            local_build_parsed("trigger2", "cargo-trigger2", trigger2_dir, &["metadata"]);
        let second_output = trigger2_parsed.output_rmeta_path().expect("trigger2 rmeta");
        std::fs::write(&second_output, b"trigger2").expect("write trigger2");
        let mut trigger2_build = local_build_artifact(&trigger2_parsed, second_trigger_id);
        trigger2_build.reach = stow_types::public_cache::Reach::LocalOnly;
        trigger2_build.identity.reach = stow_types::public_cache::Reach::LocalOnly;
        let trigger2_size = std::fs::metadata(&second_output)
            .expect("trigger2 metadata")
            .len();

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &private_parsed, &private_build).await);
            assert!(store_dependency(&config, &public_local_parsed, &public_local_build).await);
            super::store_downloaded_bundle(&config, &remote_request, &remote_bundle)
                .await
                .expect("store remote");

            clean_build_dirs(tempdir.path(), &["private", "public-local"]);
            let local_pool = connect_tier(&config.cache_dir, CacheTier::Local)
                .await
                .expect("local db");
            let local_crates_io_pool = connect_tier(&config.cache_dir, CacheTier::LocalCratesIo)
                .await
                .expect("local-crates-io db");
            let crates_io_pool = connect_tier(&config.cache_dir, CacheTier::CratesIo)
                .await
                .expect("crates-io db");
            touch_artifact_cache_entry(&local_pool, "1.91.1", &private_key, 1)
                .await
                .expect("oldest stamp on local/");
            touch_artifact_cache_entry(&local_crates_io_pool, "1.91.1", &public_local_key, 2)
                .await
                .expect("middle stamp on local-crates-io/");
            touch_artifact_cache_entry(&crates_io_pool, "1.91.1", &cache_key(&remote_request), 3)
                .await
                .expect("newest stamp on crates-io/");

            let before = list_all_tier_entries(&config, "1.91.1").await;
            let private_size = before.get(&private_key).expect("private").size_bytes;
            let public_local_size = before
                .get(&public_local_key)
                .expect("public_local")
                .size_bytes;

            // Pass 1: `crates-io/` goes first even though it has the newest LRU timestamp.
            config.artifact_cache_max_bytes = private_size + public_local_size + trigger1_size;
            super::store_downloaded_bundle(&config, &trigger1_request, &trigger1_bundle)
                .await
                .expect("store trigger1");
            let after_pass1 = list_all_tier_entries(&config, "1.91.1").await;
            assert!(!after_pass1.contains_key(&cache_key(&remote_request)));
            assert!(after_pass1.contains_key(&public_local_key));
            assert!(after_pass1.contains_key(&private_key));

            // Pass 2: once `crates-io/` is exhausted, `local-crates-io/` goes before `local/`.
            config.artifact_cache_max_bytes = private_size + trigger2_size;
            assert!(store_dependency(&config, &trigger2_parsed, &trigger2_build).await);
            clean_build_dirs(tempdir.path(), &["trigger2"]);
            let after_pass2 = list_all_tier_entries(&config, "1.91.1").await;
            assert!(!after_pass2.contains_key(&cache_key(&trigger1_request)));
            assert!(!after_pass2.contains_key(&public_local_key));
            assert!(
                after_pass2.contains_key(&private_key),
                "local/ outlasts both crates-io/ and local-crates-io/"
            );
        });
    }

    async fn assert_cross_tier_reads_with_busy_writer(
        config: &StowConfig,
        dep_key: &str,
        dependent_key: &str,
    ) {
        // Even with the only local writer checked out, a pass scoped
        // to local-crates-io must find the dependent in local.
        let pools = super::open_tier_pools_for_scope(config, &[CacheTier::LocalCratesIo])
            .await
            .unwrap();
        let writer = config.tier_db_pool(CacheTier::Local).await.unwrap();
        let _busy = writer.acquire().await.unwrap();
        let mut graph = super::ClosureGraph::new(&pools, "1.91.1");
        let victim = (CacheTier::LocalCratesIo, dep_key.to_owned());
        let dependent = (CacheTier::Local, dependent_key.to_owned());
        let protected = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            graph.untouchable_closure(dependent.clone()),
        )
        .await
        .expect("protected graph waited for the writer")
        .unwrap();
        assert_eq!(protected, BTreeSet::from([dependent, victim.clone()]));
        let group = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            graph.victim_group(victim, &BTreeSet::new(), &BTreeSet::new()),
        )
        .await
        .expect("graph reads waited for the writer")
        .unwrap()
        .unwrap();
        assert!(group.contains(&(CacheTier::Local, dependent_key.to_owned())));
    }

    #[test]
    fn evicting_local_crates_io_dependency_evicts_cross_tier_local_dependent() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dep_dir = tempdir.path().join("dep/deps");
        let dependent_dir = tempdir.path().join("dependent/deps");
        let leaf_dir = tempdir.path().join("leaf/deps");
        for dir in [&dep_dir, &dependent_dir, &leaf_dir] {
            std::fs::create_dir_all(dir).expect("create out dir");
        }

        let dep_stable = "5edec0de5edec0de";
        let dep = local_build_parsed("serde_core", "cargo-meta-dep", dep_dir, &["metadata"]);
        let dep_rmeta = dep.output_rmeta_path().expect("dep rmeta");
        std::fs::write(&dep_rmeta, b"dep-rmeta").expect("write dep");
        let dep_build = local_build_artifact(&dep, dep_stable);

        let dependent_stable = "70a170a170a170a1";
        let dependent = toml_dependent(&dependent_dir, dep_rmeta);
        let mut dependent_build = local_build_artifact(&dependent, dependent_stable);
        dependent_build.reach = stow_types::public_cache::Reach::LocalOnly;
        dependent_build.identity.reach = stow_types::public_cache::Reach::LocalOnly;

        let leaf_stable = "1eaf1eaf1eaf1eaf";
        let leaf = local_build_parsed("priv_leaf", "cargo-leaf", leaf_dir, &["metadata"]);
        std::fs::write(leaf.output_rmeta_path().expect("leaf rmeta"), b"leaf-rmeta")
            .expect("write leaf");
        let mut leaf_build = local_build_artifact(&leaf, leaf_stable);
        leaf_build.reach = stow_types::public_cache::Reach::LocalOnly;
        leaf_build.identity.reach = stow_types::public_cache::Reach::LocalOnly;

        let dep_key = local_cache_key("aarch64-apple-darwin", dep_stable);
        let dependent_key = local_cache_key("aarch64-apple-darwin", dependent_stable);
        let leaf_key = local_cache_key("aarch64-apple-darwin", leaf_stable);

        run_async(async {
            prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare cache");
            assert!(store_dependency(&config, &dep, &dep_build).await);
            let deps = match super::resolve_dependency_c_metadata_json(&config, &dependent)
                .await
                .expect("resolve deps")
            {
                super::DependencyCMetadataResolution::Resolved(mut resolved) => {
                    resolved.reach = stow_types::public_cache::Reach::LocalOnly;
                    resolved
                }
                super::DependencyCMetadataResolution::Unrecorded(_) => {
                    panic!("expected resolved deps")
                }
            };
            dependent_build.dependencies = deps;
            assert!(
                super::store_local_build_outputs(
                    &config,
                    &dependent,
                    &dependent_build,
                    "aarch64-apple-darwin",
                )
                .await
                .expect("store local/ dependent")
                .is_some()
            );
            assert!(store_dependency(&config, &leaf, &leaf_build).await);
            clean_build_dirs(tempdir.path(), &["dep", "dependent", "leaf"]);

            assert_cross_tier_reads_with_busy_writer(&config, &dep_key, &dependent_key).await;

            super::evict_tier_to_max_bytes(&config, CacheTier::LocalCratesIo, 0)
                .await
                .expect("cap local-crates-io to 0");

            let index = list_all_tier_entries(&config, "1.91.1").await;
            assert!(!index.contains_key(&dep_key));
            assert!(
                !index.contains_key(&dependent_key),
                "cross-tier dependent in local/ must be evicted with its local-crates-io/ dependency"
            );
            assert!(
                index.contains_key(&leaf_key),
                "unrelated local/ entry stays untouched"
            );
            assert_closure_complete(&index);
        });
    }

    #[test]
    fn restoring_only_local_or_local_and_local_crates_io_serves_self_contained_tiers() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let full_config = test_config(&tempdir.path().join("full"));
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("out dir");

        let pub_meta = "aaaa1111bbbb2222";
        let pub_parsed = local_build_parsed("pub_unit", "cargo-pub", out_dir.clone(), &["link"]);
        std::fs::write(pub_parsed.output_rlib_path().expect("rlib"), b"pub-rlib").expect("write");
        let pub_build = local_build_artifact(&pub_parsed, pub_meta);

        let priv_meta = "cccc3333dddd4444";
        let priv_parsed = local_build_parsed("priv_unit", "cargo-priv", out_dir, &["link"]);
        std::fs::write(priv_parsed.output_rlib_path().expect("rlib"), b"priv-rlib").expect("write");
        let mut priv_build = local_build_artifact(&priv_parsed, priv_meta);
        priv_build.reach = stow_types::public_cache::Reach::LocalOnly;
        priv_build.identity.reach = stow_types::public_cache::Reach::LocalOnly;

        let remote_meta = "eeee5555ffff6666";
        let remote_bundle = sample_bundle(remote_meta, "libdemo-eeee5555ffff6666.rmeta");

        run_async(async {
            prepare_local_cache(&full_config, "1.91.1")
                .await
                .expect("prepare full cache");
            super::store_downloaded_bundle(
                &full_config,
                &fetch_request(remote_meta),
                &remote_bundle,
            )
            .await
            .expect("store remote");
            assert!(store_dependency(&full_config, &pub_parsed, &pub_build).await);
            assert!(store_dependency(&full_config, &priv_parsed, &priv_build).await);
            full_config.state_db.checkpoint_and_close().await;

            // Case 1: restore ONLY `local/` (no `crates-io/`, no `local-crates-io/`, no `state-v3.sqlite3`).
            let local_only_root = tempdir.path().join("restored-local");
            copy_tree(
                &full_config.tier_dir(CacheTier::Local),
                &local_only_root.join(".stow/local"),
            );
            let local_only_config = test_config(&local_only_root);
            let priv_entry = local_entry_key(priv_meta);
            let pub_entry = local_entry_key(pub_meta);
            let served_priv = load_cached_bundle(&local_only_config, &fetch_request(&priv_entry))
                .await
                .expect("load restored local/")
                .expect("local/ entry must hit");
            assert_eq!(served_priv.tier, CacheTier::Local);
            assert!(
                load_cached_bundle(&local_only_config, &fetch_request(&pub_entry))
                    .await
                    .expect("lookup absent local-crates-io/")
                    .is_none()
            );
            assert!(
                load_cached_bundle(&local_only_config, &fetch_request(remote_meta))
                    .await
                    .expect("lookup absent crates-io/")
                    .is_none()
            );

            // Case 2: restore `local/` + `local-crates-io/` (no `crates-io/`, no `state-v3.sqlite3`).
            let two_tier_root = tempdir.path().join("restored-two");
            copy_tree(
                &full_config.tier_dir(CacheTier::Local),
                &two_tier_root.join(".stow/local"),
            );
            copy_tree(
                &full_config.tier_dir(CacheTier::LocalCratesIo),
                &two_tier_root.join(".stow/local-crates-io"),
            );
            let two_tier_config = test_config(&two_tier_root);
            assert_eq!(
                load_cached_bundle(&two_tier_config, &fetch_request(&priv_entry))
                    .await
                    .expect("load local/")
                    .expect("local/ hit")
                    .tier,
                CacheTier::Local
            );
            assert_eq!(
                load_cached_bundle(&two_tier_config, &fetch_request(&pub_entry))
                    .await
                    .expect("load local-crates-io/")
                    .expect("local-crates-io/ hit")
                    .tier,
                CacheTier::LocalCratesIo
            );
            assert!(
                load_cached_bundle(&two_tier_config, &fetch_request(remote_meta))
                    .await
                    .expect("lookup absent crates-io/")
                    .is_none()
            );
        });
    }

    #[test]
    fn store_local_build_outputs_persists_immutable_diagnostics_and_distinct_fingerprints() {
        let tempdir = tempfile::tempdir().expect("temp dir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("out");
        std::fs::create_dir_all(&out_dir).expect("create out dir");

        let parsed = local_build_parsed("demo", "cargo123", out_dir.clone(), &["metadata", "link"]);
        std::fs::write(out_dir.join("libdemo-cargo123.rlib"), b"rlib-bytes").expect("write rlib");
        std::fs::write(out_dir.join("libdemo-cargo123.rmeta"), b"rmeta-bytes")
            .expect("write rmeta");

        let fp_one = "1111111111111111111111111111111111111111111111111111111111111111";
        let fp_two = "2222222222222222222222222222222222222222222222222222222222222222";
        let mut build_one = local_build_artifact(&parsed, "stable0000000001");
        build_one.local_fingerprint = fp_one.to_owned();
        build_one.diagnostics = crate::daemon::wrapper::RustcDiagnostics {
            stdout: b"stdout-one\n".to_vec(),
            stderr: b"warning: first diagnostic\n".to_vec(),
        };

        let mut build_two = local_build_artifact(&parsed, "stable0000000001");
        build_two.local_fingerprint = fp_two.to_owned();
        build_two.diagnostics = crate::daemon::wrapper::RustcDiagnostics {
            stdout: Vec::new(),
            stderr: br#"{"$message_type":"unused_extern","lint_level":"force-warn","unused_extern_names":[]}"#
                .to_vec(),
        };

        let key_one = super::LocalEntryKey::fingerprinted("stable0000000001", fp_one);
        let key_two = super::LocalEntryKey::fingerprinted("stable0000000001", fp_two);

        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            let stored_one = super::store_local_build_outputs(
                &config,
                &parsed,
                &build_one,
                "aarch64-apple-darwin",
            )
            .await
            .expect("store build one")
            .expect("build one stored");
            assert_eq!(stored_one.entry_key, key_one);

            // Storing a second invocation with a different `local_fingerprint`
            // creates a distinct immutable entry and never mutates entry one.
            let stored_two = super::store_local_build_outputs(
                &config,
                &parsed,
                &build_two,
                "aarch64-apple-darwin",
            )
            .await
            .expect("store build two")
            .expect("build two stored");
            assert_eq!(stored_two.entry_key, key_two);
            assert_ne!(stored_one.entry_key, stored_two.entry_key);

            // Attempting to re-store build_one with different diagnostics under
            // the same key is a no-op (entries are immutable; no in-place update).
            let mut mutated = local_build_artifact(&parsed, "stable0000000001");
            mutated.local_fingerprint = fp_one.to_owned();
            mutated.diagnostics = crate::daemon::wrapper::RustcDiagnostics {
                stdout: b"stdout-one\n".to_vec(),
                stderr: b"attempted overwrite\n".to_vec(),
            };
            let duplicate = super::store_local_build_outputs(
                &config,
                &parsed,
                &mutated,
                "aarch64-apple-darwin",
            )
            .await
            .expect("duplicate store");
            assert!(duplicate.is_none());

            let loaded_one = super::load_cached_bundle(
                &config,
                &FetchRequest {
                    target: "aarch64-apple-darwin",
                    rustc_version: "1.91.1",
                    c_metadata: key_one.as_str(),
                },
            )
            .await
            .expect("load one")
            .expect("entry one present");
            assert_eq!(loaded_one.local_fingerprint, fp_one);
            assert_eq!(loaded_one.diagnostics, build_one.diagnostics);

            let loaded_two = super::load_cached_bundle(
                &config,
                &FetchRequest {
                    target: "aarch64-apple-darwin",
                    rustc_version: "1.91.1",
                    c_metadata: key_two.as_str(),
                },
            )
            .await
            .expect("load two")
            .expect("entry two present");
            assert_eq!(loaded_two.local_fingerprint, fp_two);
            assert_eq!(loaded_two.diagnostics, build_two.diagnostics);
        });
    }

    #[test]
    fn validated_entry_relative_dir_rejects_path_traversal() {
        for bad_target in [
            "/abs/custom.json",
            "../escape",
            "foo/bar",
            r"foo\bar",
            ".",
            "..",
            "",
        ] {
            assert!(
                super::validated_entry_relative_dir(bad_target, "0123456789abcdef").is_err(),
                "expected target `{bad_target}` to be rejected"
            );
        }
        assert!(
            super::validated_entry_relative_dir("x86_64-unknown-linux-gnu", "../evil").is_err()
        );
        assert!(
            super::validated_entry_relative_dir("x86_64-unknown-linux-gnu", "0123456789abcdef")
                .is_ok()
        );
    }

    #[test]
    fn restored_mtime_cannot_rebind_an_extern_to_its_old_instance() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let dependency = parsed_rustc_args(
            "colorchoice",
            "abc123",
            dir.path().to_owned(),
            Vec::new(),
            vec!["lib".to_owned()],
        );
        let path = dependency.output_rmeta_path().unwrap();
        std::fs::write(&path, b"first").unwrap();
        let build = local_build_artifact(&dependency, "stable-colorchoice");
        let consumer = consumer_parsed_args(dir.path(), path.clone());
        run_async(async {
            super::record_materialized_local_build_outputs(
                &config,
                &dependency,
                &build,
                "aarch64-apple-darwin",
            )
            .await
            .unwrap();
            let resolve = || super::resolve_dependency_c_metadata_json(&config, &consumer);
            assert!(matches!(
                resolve().await.unwrap(),
                super::DependencyCMetadataResolution::Resolved(_)
            ));
            crate::inject::tests::rewrite_with_preserved_mtime(&path, b"other");
            assert!(matches!(
                resolve().await.unwrap(),
                super::DependencyCMetadataResolution::Unrecorded(_)
            ));
        });
    }

    #[test]
    fn materialized_outputs_detects_external_overwrite_and_deletion() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps dir");

        let dependency = parsed_rustc_args(
            "colorchoice",
            "abc123",
            out_dir,
            Vec::new(),
            vec!["lib".to_owned()],
        );
        let rmeta_path = dependency
            .output_rmeta_path()
            .expect("dependency rmeta path");
        std::fs::write(&rmeta_path, b"stow-materialized-bytes").expect("write original rmeta");
        let build = local_build_artifact(&dependency, "stable-colorchoice");
        let consumer = consumer_parsed_args(tempdir.path(), rmeta_path.clone());

        run_async(async {
            super::record_materialized_local_build_outputs(
                &config,
                &dependency,
                &build,
                "aarch64-apple-darwin",
            )
            .await
            .expect("record outputs");

            assert!(matches!(
                super::resolve_dependency_c_metadata_json(&config, &consumer)
                    .await
                    .expect("resolve untouched"),
                super::DependencyCMetadataResolution::Resolved(_)
            ));

            // External overwrite (e.g. plain `cargo` or `rust-analyzer` writing
            // different bytes or replacing the file via rename) invalidates the row.
            let replacement = rmeta_path.with_extension("rmeta.tmp");
            std::fs::write(&replacement, b"plain-cargo-rewritten-artifact-bytes")
                .expect("write replacement");
            std::fs::rename(&replacement, &rmeta_path).expect("replace rmeta");

            let after_overwrite = super::resolve_dependency_c_metadata_json(&config, &consumer)
                .await
                .expect("resolve after overwrite");
            assert!(
                matches!(
                    after_overwrite,
                    super::DependencyCMetadataResolution::Unrecorded(ref path)
                        if path == rmeta_path.to_str().expect("utf8 path")
                ),
                "external overwrite must return Unrecorded"
            );

            // Delayed bookkeeping for the original build cannot claim
            // a file that another process has already replaced.
            super::record_materialized_local_build_outputs(
                &config,
                &dependency,
                &build,
                "aarch64-apple-darwin",
            )
            .await
            .expect("re-record outputs");
            assert!(matches!(
                super::resolve_dependency_c_metadata_json(&config, &consumer)
                    .await
                    .unwrap(),
                super::DependencyCMetadataResolution::Unrecorded(_)
            ));
            let rebuilt = local_build_artifact(&dependency, "stable-colorchoice");
            super::record_materialized_local_build_outputs(
                &config,
                &dependency,
                &rebuilt,
                "aarch64-apple-darwin",
            )
            .await
            .unwrap();
            assert!(matches!(
                super::resolve_dependency_c_metadata_json(&config, &consumer)
                    .await
                    .expect("resolve re-recorded"),
                super::DependencyCMetadataResolution::Resolved(_)
            ));

            std::fs::remove_file(&rmeta_path).expect("delete rmeta");
            let after_delete = super::resolve_dependency_c_metadata_json(&config, &consumer)
                .await
                .expect("resolve after delete");
            assert!(
                matches!(
                    after_delete,
                    super::DependencyCMetadataResolution::Unrecorded(ref path)
                        if path == rmeta_path.to_str().expect("utf8 path")
                ),
                "deleted materialized output must return Unrecorded"
            );
        });
    }

    /// Issue #1881 (Part A.6): when `must_build_locally` triggers a recompile
    /// (`replace_existing = true`), `store_local_build_outputs_with_mode`
    /// atomically replaces the existing stale L1 entry instead of skipping it.
    #[test]
    fn store_local_build_outputs_replace_existing_atomically_replaces_stale_entry() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let out_dir = tempdir.path().join("deps");
        std::fs::create_dir_all(&out_dir).expect("create deps dir");
        let parsed = local_build_parsed("replace_demo", "rep123", out_dir, &["metadata", "link"]);
        let rlib_path = parsed.output_rlib_path().expect("rlib");
        let rmeta_path = parsed.output_rmeta_path().expect("rmeta");
        std::fs::write(&rlib_path, b"stale-rlib-bytes").expect("write stale rlib");
        std::fs::write(&rmeta_path, b"stale-rmeta-bytes").expect("write stale rmeta");

        let fp = "a".repeat(64);
        let stable = "stable0000replace";
        let entry_key = super::LocalEntryKey::fingerprinted(stable, &fp);

        let mut stale_build = local_build_artifact(&parsed, stable);
        stale_build.local_fingerprint = fp.clone();
        stale_build.diagnostics = crate::daemon::wrapper::RustcDiagnostics {
            stdout: Vec::new(),
            stderr: b"stale-warning\n".to_vec(),
        };

        run_async(async {
            let stored = super::store_local_build_outputs(
                &config,
                &parsed,
                &stale_build,
                "aarch64-apple-darwin",
            )
            .await
            .expect("store stale")
            .expect("stale stored");
            assert_eq!(stored.entry_key, entry_key);

            // Rewrite outputs with fresh bytes + diagnostics.
            std::fs::write(&rlib_path, b"fresh-rlib-bytes-v2").expect("write fresh rlib");
            std::fs::write(&rmeta_path, b"fresh-rmeta-bytes-v2").expect("write fresh rmeta");
            let mut fresh_build = local_build_artifact(&parsed, stable);
            fresh_build.local_fingerprint = fp.clone();
            fresh_build.diagnostics = crate::daemon::wrapper::RustcDiagnostics {
                stdout: Vec::new(),
                stderr: b"fresh-warning\n".to_vec(),
            };

            // Default `replace_existing = false` preserves the existing entry.
            assert!(
                super::store_local_build_outputs(
                    &config,
                    &parsed,
                    &fresh_build,
                    "aarch64-apple-darwin",
                )
                .await
                .expect("skip without replace")
                .is_none()
            );

            // `replace_existing = true` atomically swaps in the fresh entry.
            fresh_build.replace_existing = true;
            let replaced = super::store_local_build_outputs(
                &config,
                &parsed,
                &fresh_build,
                "aarch64-apple-darwin",
            )
            .await
            .expect("replace existing")
            .expect("replacement stored");
            assert_eq!(replaced.entry_key, entry_key);

            let loaded = super::load_cached_bundle(
                &config,
                &FetchRequest {
                    target: "aarch64-apple-darwin",
                    rustc_version: "1.91.1",
                    c_metadata: entry_key.as_str(),
                },
            )
            .await
            .expect("load replaced")
            .expect("replaced entry present");
            assert_eq!(loaded.diagnostics.stderr, b"fresh-warning\n");
            let rlib_file = loaded
                .outputs
                .iter()
                .find(|file| {
                    std::path::Path::new(&file.file_name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("rlib"))
                })
                .expect("rlib file in bundle");
            assert_eq!(
                std::fs::read(loaded.entry_dir.join("files").join(&rlib_file.file_name))
                    .expect("read cached rlib"),
                b"fresh-rlib-bytes-v2"
            );
        });
    }

    /// Issue #1881 (Part A.7): an orphaned artifact directory on disk whose
    /// SQLite catalog row is missing (e.g. crash between rename and commit)
    /// is removed under exclusive lock and returned as a clean miss (`Ok(None)`).
    #[test]
    fn load_cached_bundle_recovers_from_orphan_entry_dir_without_db_row() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let target = "aarch64-apple-darwin";
        let orphan_key = "orphan000011112222";
        run_async(async {
            let _lock = super::prepare_local_cache(&config, "1.91.1")
                .await
                .expect("prepare local cache");
            let orphan_dir = config
                .tier_version_dir(CacheTier::Local, "1.91.1")
                .join(super::validated_entry_relative_dir(target, orphan_key).expect("rel dir"));
            std::fs::create_dir_all(&orphan_dir).expect("create orphan dir");
            std::fs::write(orphan_dir.join("stale.rlib"), b"orphaned").expect("write orphan file");
            assert!(orphan_dir.exists());

            let loaded = super::load_cached_bundle_in_tier(
                &config,
                CacheTier::Local,
                &FetchRequest {
                    target,
                    rustc_version: "1.91.1",
                    c_metadata: orphan_key,
                },
            )
            .await
            .expect("orphan dir must recover as clean miss, not error");
            assert!(loaded.is_none());
            assert!(
                !orphan_dir.exists(),
                "orphan artifact directory must be removed during recovery"
            );
        });
    }

    /// Issue #1880: two fingerprinted / env-scoped local cache entries sharing
    /// the same `c_metadata` produce distinct per-entry-key alias filenames in
    /// `deps/` and never clobber each other when materialized into the same
    /// output directory.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn local_stable_aliases_isolate_variants_sharing_c_metadata_by_entry_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = test_config(dir.path());
        let target = "aarch64-apple-darwin";
        let rustc_version = "1.91.1";
        let stable_meta = "0123456789abcdef";

        let src_a = dir.path().join("build-a");
        let src_b = dir.path().join("build-b");
        std::fs::create_dir_all(&src_a).expect("src_a");
        std::fs::create_dir_all(&src_b).expect("src_b");

        let parse_in = |out_dir: &Path, cargo_meta: &str| {
            ParsedRustcArgs::parse(&[
                std::ffi::OsString::from("--crate-name"),
                std::ffi::OsString::from("demo"),
                std::ffi::OsString::from("--crate-type"),
                std::ffi::OsString::from("rlib"),
                std::ffi::OsString::from("--emit=dep-info,metadata,link"),
                std::ffi::OsString::from("-C"),
                std::ffi::OsString::from(format!("metadata={cargo_meta}")),
                std::ffi::OsString::from("-C"),
                std::ffi::OsString::from(format!("extra-filename=-{cargo_meta}")),
                std::ffi::OsString::from("--out-dir"),
                out_dir.as_os_str().to_os_string(),
            ])
            .expect("parse")
        };
        let parsed_a = parse_in(&src_a, "cargoaaaa");
        let parsed_b = parse_in(&src_b, "cargobbbb");

        std::fs::write(parsed_a.output_rlib_path().unwrap(), b"variant-A-rlib").unwrap();
        std::fs::write(parsed_a.output_rmeta_path().unwrap(), b"variant-A-rmeta").unwrap();
        std::fs::write(parsed_b.output_rlib_path().unwrap(), b"variant-B-rlib").unwrap();
        std::fs::write(parsed_b.output_rmeta_path().unwrap(), b"variant-B-rmeta").unwrap();

        let make_build = |parsed: &ParsedRustcArgs, fp: &str, env_val: &str| {
            let identity = stow_types::public_cache::StableUnitIdentity {
                compile_key: format!("{stable_meta}{stable_meta}"),
                c_metadata: stable_meta.to_owned(),
                extra_filename: format!("-{stable_meta}"),
                crate_name: "demo".to_owned(),
                version: String::new(),
                source: stow_types::public_cache::UnitSource::Path {
                    source_digest: "deadbeef".to_owned(),
                },
                reach: stow_types::public_cache::Reach::LocalOnly,
            };
            let stable_parsed = crate::inject::parsed_with_stable_identity(
                parsed,
                &identity.c_metadata,
                &identity.extra_filename,
            );
            let mut outputs =
                super::local_build_output_specs(parsed, &stable_parsed, target).expect("specs");
            super::hash_local_build_outputs_sync(&mut outputs).expect("hash");
            super::LocalBuildArtifact {
                target: target.to_owned(),
                rustc_version: rustc_version.to_owned(),
                identity,
                reach: stow_types::public_cache::Reach::LocalOnly,
                features_json: "[]".to_owned(),
                dependencies: super::ResolvedDependencies {
                    c_metadata_json: "[]".to_owned(),
                    externs: Vec::new(),
                    reach: stow_types::public_cache::Reach::LocalOnly,
                },
                outputs,
                env_deps: vec![stow_types::rustc::EnvDep {
                    name: "MODE".to_owned(),
                    value: Some(env_val.to_owned()),
                }],
                local_fingerprint: fp.to_owned(),
                rustc_vv: "rustc 1.91.1 (test)\n".to_owned(),
                min_glibc: None,
                diagnostics: crate::daemon::wrapper::RustcDiagnostics::default(),
                bucket_eligible: false,
                replace_existing: false,
                compile_millis: 5,
                resolved_entry_key: None,
                dep_info_snapshot: None,
            }
        };

        let fp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut build_a = make_build(&parsed_a, fp, "alpha");
        let mut build_b = make_build(&parsed_b, fp, "beta");

        let key_a = super::store_local_build_outputs(&config, &parsed_a, &build_a, target)
            .await
            .expect("store a")
            .expect("stored entry a")
            .entry_key;
        let key_b = super::store_local_build_outputs(&config, &parsed_b, &build_b, target)
            .await
            .expect("store b")
            .expect("stored entry b")
            .entry_key;
        assert_ne!(
            key_a, key_b,
            "distinct env-deps must yield distinct entry keys"
        );
        build_a.resolved_entry_key = Some(key_a.clone());
        build_b.resolved_entry_key = Some(key_b.clone());

        let req_a = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata: key_a.as_str(),
        };
        let req_b = crate::fetch::FetchRequest {
            target,
            rustc_version,
            c_metadata: key_b.as_str(),
        };
        let bundle_a = super::load_cached_bundle_in_tiers(&config, &req_a, &[CacheTier::Local])
            .await
            .expect("load a")
            .expect("bundle a");
        let bundle_b = super::load_cached_bundle_in_tiers(&config, &req_b, &[CacheTier::Local])
            .await
            .expect("load b")
            .expect("bundle b");

        assert_eq!(
            format!("-{}", bundle_a.stable_alias_identity().expect("alias a")),
            build_a.alias_extra_filename()
        );
        assert_eq!(
            format!("-{}", bundle_b.stable_alias_identity().expect("alias b")),
            build_b.alias_extra_filename()
        );

        // Materialize both into the same `deps/` directory: distinct per-entry-key
        // aliases must coexist without overwriting each other.
        let shared_deps = dir.path().join("shared-deps");
        std::fs::create_dir_all(&shared_deps).expect("shared_deps");
        let target_a = parse_in(&shared_deps, "targetaaa");
        let target_b = parse_in(&shared_deps, "targetbbb");
        crate::inject::write_artifacts(&target_a, &bundle_a, target)
            .await
            .expect("write a");
        crate::inject::write_artifacts(&target_b, &bundle_b, target)
            .await
            .expect("write b");

        let alias_rlib_a = shared_deps.join(format!("libdemo-{}.rlib", key_a.as_str()));
        let alias_rlib_b = shared_deps.join(format!("libdemo-{}.rlib", key_b.as_str()));
        assert_eq!(
            std::fs::read(&alias_rlib_a).expect("read alias a"),
            b"variant-A-rlib"
        );
        assert_eq!(
            std::fs::read(&alias_rlib_b).expect("read alias b"),
            b"variant-B-rlib"
        );
        assert!(
            !shared_deps
                .join(format!("libdemo-{stable_meta}.rlib"))
                .exists(),
            "local fingerprinted variants must not write an un-isolated shared c_metadata alias"
        );
    }

    fn copy_tree(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).expect("create dst dir");
        for entry in walkdir::WalkDir::new(src) {
            let entry = entry.expect("walk src");
            let rel = entry.path().strip_prefix(src).expect("strip prefix");
            if rel.as_os_str().is_empty() {
                continue;
            }
            let target = dst.join(rel);
            if entry.file_type().is_dir() {
                std::fs::create_dir_all(&target).expect("create subdir");
            } else {
                std::fs::copy(entry.path(), &target).expect("copy file");
            }
        }
    }
}
