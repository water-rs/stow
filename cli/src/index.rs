//! The locally cached, signature-verified artifact index (stow#194).
//!
//! Each `(target, rustc_version)` slice is published to the OCI registry as
//! `index.<target>.<rustc>` by `.github/workflows/index-publish.yml`. The
//! wrapper pulls the slice's manifest and single zstd layer, verifies the
//! cosign signature against the index-publish workflow identity, and caches
//! the verified blob under `cache_dir/index/<target>/<rustc_version>/`: the
//! blob named by manifest digest plus a `current.json` pointer carrying
//! `{manifest_digest, fetched_at, row_count}`. A `slice.lock` beside them
//! orders every process's reads and commits of the slice.
//!
//! Refresh policy: a pointer younger than `index_refresh_interval`
//! short-circuits the network entirely; past it, one manifest request
//! re-validates the digest and only a moved digest costs a download and
//! re-verification. Network failure with a cached slice logs at `info` and
//! serves it — except on the build prefetch's path, which takes only the
//! registry's answer; no cached slice and no reachable registry is a hard
//! error naming the tag — resolution then proceeds only from signed bytes.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_lite::StreamExt as _;
use serde::{Deserialize, Serialize};
use stow_types::error::Context;
use stow_types::identity::{TargetTriple, WireRustcVersion};
use stow_types::index::{ArtifactIndex, ArtifactIndexRow, IndexChannel, STOW_INDEX_MEDIA_TYPE};
use stow_types::registry::{CacheRepository, cache_repository};

use crate::config::StowConfig;
use crate::file_lock::FileLock;
use crate::verify;

/// The pointer file inside each slice directory.
const POINTER_FILE: &str = "current.json";

/// The lock file inside each slice directory (see [`LockedSlice`]).
const LOCK_FILE: &str = "slice.lock";

/// The cached-slice pointer: which verified blob `current` selects, when
/// the registry last confirmed it, and the row count it decoded to so
/// `stow index status` never pays a decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SlicePointer {
    blob_hash: String,
    manifest_digest: String,
    fetched_at: u64,
    row_count: u64,
}

impl SlicePointer {
    // The digest identifies the verified manifest. The pointer counts all
    // signed rows, while the in-memory table only holds eligible libraries.
    fn names(&self, slice: &IndexSlice) -> bool {
        slice.manifest_digest.as_deref() == Some(self.manifest_digest.as_str())
    }
}

/// Why a slice fetch produced nothing usable, with the one class the
/// build's circuit trips on: `transport` marks a request the registry
/// never answered — connect, TLS or body-read failure — as opposed to a
/// refusal it sent (stow#977).
#[derive(Debug)]
pub struct SliceFetchError {
    error: stow_types::error::Error,
    transport: bool,
}

impl SliceFetchError {
    /// Whether the fetch failed in transport — the registry answered
    /// nothing, so the outage is reachability rather than a verdict.
    #[must_use]
    pub const fn is_transport(&self) -> bool {
        self.transport
    }

    /// A `RegistryError` with its context kept, the transport class
    /// carried over from the session's own classification.
    fn registry(context: impl std::fmt::Display, error: &stow_oci::RegistryError) -> Self {
        Self {
            transport: error.is_transport(),
            error: stow_types::stow_error!("{context}: {error}"),
        }
    }
}

impl std::fmt::Display for SliceFetchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(formatter)
    }
}

impl std::error::Error for SliceFetchError {}

/// A slice-fetch failure that is not a registry answer — local I/O,
/// verification, decode. None of them is a transport outage.
impl From<stow_types::error::Error> for SliceFetchError {
    fn from(error: stow_types::error::Error) -> Self {
        Self {
            error,
            transport: false,
        }
    }
}

/// A verified index slice: the decoded rows plus the manifest digest that
/// carried them, so callers can report what they resolved against.
#[derive(Debug, Clone)]
pub struct IndexSlice {
    /// `sha256:…` of the OCI manifest the blob came from — `None` when the
    /// slice is the empty index of a package that does not exist yet,
    /// which has no manifest to name.
    pub manifest_digest: Option<String>,
    /// The decoded index — header identity already checked against the
    /// requested `(target, rustc_version)`, reference-counted so sharing a
    /// verified slice across `HeldSlices`, `SliceFetches` and analysis stages
    /// never clones the row table.
    pub index: Arc<ArtifactIndex>,
}

impl IndexSlice {
    pub(crate) fn compatible_index(&self, compiler: &str) -> Option<&ArtifactIndex> {
        crate::index_slice_matches_toolchain(&self.index.header, compiler).then_some(&self.index)
    }

    /// A mismatched compiler can report which manifest it saw but cannot
    /// use either positive coverage or negative evidence from that manifest.
    pub(crate) fn consumer_view(mut self, compiler: &str) -> Self {
        if self.compatible_index(compiler).is_none() {
            self.index = Arc::new(ArtifactIndex {
                header: stow_types::index::ArtifactIndexHeader {
                    row_count: 0,
                    ..self.index.header.clone()
                },
                outputs: stow_types::index::TaskOutputs::default(),
                rows: Vec::new(),
                build_scripts: Vec::new(),
                local_programs: Vec::new(),
            });
        }
        self
    }
}

/// One decoded index slice plus the lookup tables the per-invocation exact,
/// semantic, and closure lookups need — built once per verified generation
/// and shared across sessions through [`HeldSlices`].
#[derive(Debug)]
pub struct SliceIndex {
    /// The decoded slice rows.
    pub(crate) slice: IndexSlice,
    /// `c_metadata` → row position inside `slice.index.rows` followed by
    /// `slice.index.build_scripts`: a build script is an output of its
    /// crate's node, so only this exact lookup reads those.
    exact: HashMap<String, Vec<usize>>,
    /// `(crate_name, version)` → row positions inside `slice.index.rows`,
    /// eliminating full-slice scans on semantic lookup and glibc refusal
    /// checks (stow#650).
    by_crate_version: HashMap<(String, semver::Version), Vec<usize>>,
}

/// A host and target unit can publish distinct outputs at one rustc key.
#[derive(Clone, Copy, Debug)]
pub struct UnitPreference {
    pub side: Option<stow_types::public_cache::UnitSide>,
    pub invocation: stow_types::public_cache::UnitInvocation,
}

impl UnitPreference {
    /// Use the same ordering for speculative downloads and live lookups.
    pub(crate) fn rank(self, row: &ArtifactIndexRow) -> impl Ord + '_ {
        (
            self.side == Some(row.unit_shape.side),
            self.invocation == row.unit_shape.invocation,
            row.output_preference(),
        )
    }
}

impl SliceIndex {
    pub(crate) fn new(slice: IndexSlice) -> Self {
        let rows_len = slice.index.rows.len();
        let total = rows_len + slice.index.build_scripts.len();
        let mut exact = HashMap::<String, Vec<usize>>::with_capacity(total);
        let mut by_crate_version = HashMap::<(String, semver::Version), Vec<usize>>::new();
        for (position, row) in slice.index.rows.iter().enumerate() {
            exact
                .entry(row.c_metadata.to_string())
                .or_default()
                .push(position);
            by_crate_version
                .entry((
                    row.crate_name.as_str().to_owned(),
                    row.version.as_semver().clone(),
                ))
                .or_default()
                .push(position);
        }
        for (offset, row) in slice.index.build_scripts.iter().enumerate() {
            exact
                .entry(row.c_metadata.to_string())
                .or_default()
                .push(rows_len + offset);
        }
        Self {
            slice,
            exact,
            by_crate_version,
        }
    }

    /// The row at `c_metadata`, if the slice carries one.
    pub(crate) fn preferred_row(
        &self,
        c_metadata: &str,
        unit: UnitPreference,
    ) -> Option<&ArtifactIndexRow> {
        self.exact_rows(c_metadata).max_by_key(|row| unit.rank(row))
    }

    pub(crate) fn preferred_instance(&self, row: &ArtifactIndexRow, unit: UnitPreference) -> bool {
        self.preferred_row(row.c_metadata.as_str(), unit)
            .is_some_and(|selected| {
                selected.compile_key == row.compile_key
                    && selected.output_instance == row.output_instance
            })
    }

    pub(crate) fn exact_rows(&self, c_metadata: &str) -> impl Iterator<Item = &ArtifactIndexRow> {
        self.exact
            .get(c_metadata)
            .into_iter()
            .flatten()
            .map(|&position| {
                let rows = &self.slice.index.rows;
                rows.get(position)
                    .unwrap_or_else(|| &self.slice.index.build_scripts[position - rows.len()])
            })
    }

    /// Rows in `slice.index.rows` matching `(crate_name, version)` (stow#650).
    pub(crate) fn semantic_rows(
        &self,
        crate_name: &str,
        version: &semver::Version,
    ) -> impl Iterator<Item = &ArtifactIndexRow> {
        // Look up via a short-lived key — only called per-unit on semantic fallback.
        let positions = self
            .by_crate_version
            .get(&(crate_name.to_owned(), version.clone()))
            .map_or(&[][..], Vec::as_slice);
        positions
            .iter()
            .map(|&position| &self.slice.index.rows[position])
    }

    /// A parent binds a specific output. Another side or a later publication
    /// can share the key without supplying the required bytes.
    pub(crate) fn dependency_row(
        &self,
        compile_key: &str,
        instance: &str,
    ) -> stow_types::error::Result<Option<&ArtifactIndexRow>> {
        let metadata = stow_types::public_cache::stable_c_metadata_for_compile_key(compile_key)?;
        Ok(self
            .exact_rows(&metadata)
            .filter(|row| {
                row.artifact_kind != stow_types::artifact::ArtifactKind::BuildScript
                    && row.compile_key == compile_key
                    && row.output_instance.as_deref() == Some(instance)
            })
            .max_by_key(|row| &row.bundle_digest))
    }

    /// Whether this verified public index slice names the exact local compiler.
    pub(crate) fn matches_toolchain(&self, local_full_version: &str) -> bool {
        crate::index_slice_matches_toolchain(&self.slice.index.header, local_full_version)
    }
}

/// Drop `arc`'s inner value on a blocking thread if `arc` was the last strong
/// reference: a full target slice carries hundreds of thousands of rows and
/// freeing it on a Tokio worker thread stalls concurrent wrapper requests and
/// heartbeats.
pub fn drop_arc_off_worker<T: Send + Sync + 'static>(arc: Arc<T>) {
    let Some(inner) = Arc::into_inner(arc) else {
        return;
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(move || drop(inner)));
    } else {
        drop(inner);
    }
}

fn drop_held_entry_off_worker(entry: HeldEntry) {
    if let Some(indexed) = entry.indexed {
        drop_arc_off_worker(indexed);
    }
    drop_arc_off_worker(entry.slice.index);
}

/// One cached slice's status, surfaced by `stow index status`.
#[derive(Debug, Clone)]
pub struct CachedSliceStatus {
    /// Compilation target triple of the slice.
    pub target: String,
    /// Stable rustc version of the slice.
    pub rustc_version: String,
    /// `sha256:…` of the manifest the cached blob came from.
    pub manifest_digest: String,
    /// Unix seconds at which the registry last confirmed the digest.
    pub fetched_at: u64,
    /// Number of rows the slice carries.
    pub row_count: u64,
}

/// The slice every resolution path consumes: serve the verified cache while
/// it is fresh, re-validate against the registry past the refresh interval,
/// and fall back to the cache when the registry is unreachable. With no
/// cached slice, a registry failure is the error the caller surfaces — the
/// resolver never runs against unsigned or absent data.
///
/// A build's one-shot callers (`stow setup`, `check-artifact`, …) fetch
/// once and keep nothing; a build that asks for the same slice from
/// several places holds a [`SliceFetches`] instead.
///
/// # Errors
///
/// Returns an error when no usable slice can be produced — a
/// [`SliceFetchError`] whose `is_transport` marks the registry having
/// answered nothing (stow#977).
pub async fn ensure_slice(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
) -> Result<IndexSlice, SliceFetchError> {
    fetch_slice(
        config,
        target,
        rustc_version,
        IndexChannel::Live,
        None,
        Revalidation::PastInterval,
        false,
        None,
    )
    .await
}

/// Like [`ensure_slice`], using the patient registry transport policy so
/// one-shot setup rides out transient connect stalls instead of failing on
/// a single 2 s connect timeout (stow#1478).
///
/// # Errors
///
/// Returns the same errors as [`ensure_slice`].
pub async fn ensure_slice_patient(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
) -> Result<IndexSlice, SliceFetchError> {
    fetch_slice(
        config,
        target,
        rustc_version,
        IndexChannel::Live,
        None,
        Revalidation::PastInterval,
        true,
        None,
    )
    .await
}

/// The slices one build has fetched, by `(target, rustc_version)`: a
/// build holds one index, and every caller after the first consumes the
/// memoized rows rather than paying the pull and the signature
/// verification again (stow#347). One value is created per build and
/// handed to every analysis that build runs, so a slice the driver's
/// analysis fetched is not read from disk again by the in-build
/// enrichment. Clones share the memo. The memo belongs to one
/// configuration: its key names the slice, not the registry it came from.
///
/// A failed fetch is not memoized: the next caller retries it.
#[derive(Debug, Clone, Default)]
pub struct SliceFetches {
    cells: Arc<std::sync::Mutex<BTreeMap<SliceKey, SliceCell>>>,
    /// Verified on-disk slices decoded by filesystem-only pre-Cargo paths
    /// (`try_stow_resolver`, `analyze_workspace_prediction_lite`) so later
    /// pre-Cargo stages and `ensure` never decompress the same slice twice in
    /// one build.
    cached_cells: Arc<std::sync::Mutex<BTreeMap<SliceKey, CachedSliceCell>>>,
    /// The slices earlier builds on the same cache directory fetched, for a
    /// process that outlives builds.
    held: Option<HeldSlices>,
}

/// One slice's fetch, shared by every caller that asks for it.
type SliceCell = Arc<tokio::sync::OnceCell<IndexSlice>>;

/// One slice's filesystem-only cached decode, shared across pre-Cargo stages.
type CachedSliceCell = Arc<tokio::sync::OnceCell<Option<IndexSlice>>>;

pub type SliceKey = (String, String, String);

pub fn slice_key(config: &StowConfig, target: &str, rustc_version: &str) -> SliceKey {
    (
        verify::index_cache_namespace(config),
        target.to_owned(),
        rustc_version.to_owned(),
    )
}

type SliceLoaderMap = BTreeMap<SliceKey, Arc<tokio::sync::Mutex<()>>>;

/// The verified slices a long-lived process holds across builds of one
/// cache directory, by `(target, rustc_version)`.
///
/// A held slice serves a later build as long as the on-disk slice pointer's
/// `manifest_digest` still matches what this process holds AND — on the
/// driver's refresh path — that pointer's `fetched_at` is still inside
/// `index_refresh_interval` (the same freshness rule [`fetch_slice`] uses).
/// The wrapper lookup path ([`Self::cached_slice_index`]) reuses the built
/// [`SliceIndex`] whenever the on-disk `manifest_digest` matches, coalescing
/// concurrent cold decodes per `(target, rustc_version)` and dropping replaced
/// slices off Tokio worker threads.
#[derive(Debug, Clone, Default)]
pub struct HeldSlices {
    slices: Arc<std::sync::Mutex<BTreeMap<SliceKey, HeldEntry>>>,
    loaders: Arc<std::sync::Mutex<SliceLoaderMap>>,
}

/// A held slice, when this process observed it (used only when no on-disk
/// pointer exists, i.e. an empty slice for an unindexed target), and the
/// lazily built wrapper lookup table over the same decoded rows.
#[derive(Debug, Clone)]
struct HeldEntry {
    obtained: std::time::Instant,
    slice: IndexSlice,
    indexed: Option<Arc<SliceIndex>>,
}

impl HeldSlices {
    fn get(&self, key: &SliceKey) -> Option<HeldEntry> {
        let slices = self
            .slices
            .lock()
            .expect("the held slices' lock is never held across a panic");
        slices.get(key).cloned()
    }

    fn loader(&self, key: &SliceKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut loaders = self
            .loaders
            .lock()
            .expect("the held slice loaders' lock is never held across a panic");
        Arc::clone(loaders.entry(key.clone()).or_default())
    }

    fn hold(&self, key: SliceKey, slice: IndexSlice) {
        let replaced = {
            let mut slices = self
                .slices
                .lock()
                .expect("the held slices' lock is never held across a panic");
            let preserved_index = slices.get(&key).and_then(|existing| {
                (existing.slice.manifest_digest == slice.manifest_digest
                    && Arc::ptr_eq(&existing.slice.index, &slice.index))
                .then(|| existing.indexed.clone())
                .flatten()
            });
            slices.insert(
                key,
                HeldEntry {
                    obtained: std::time::Instant::now(),
                    slice,
                    indexed: preserved_index,
                },
            )
        };
        if let Some(old) = replaced {
            drop_held_entry_off_worker(old);
        }
    }

    fn hold_indexed(&self, key: SliceKey, indexed: Arc<SliceIndex>) {
        let replaced = {
            let mut slices = self
                .slices
                .lock()
                .expect("the held slices' lock is never held across a panic");
            let slice = indexed.slice.clone();
            slices.insert(
                key,
                HeldEntry {
                    obtained: std::time::Instant::now(),
                    slice,
                    indexed: Some(indexed),
                },
            )
        };
        if let Some(old) = replaced {
            drop_held_entry_off_worker(old);
        }
    }

    /// A concurrent build may have accepted a replacement since the
    /// caller built its lookup table. Compare manifests without disk I/O.
    pub(crate) fn replaced(&self, key: &SliceKey, digest: Option<&str>) -> bool {
        self.slices
            .lock()
            .expect("held slices mutex")
            .get(key)
            .is_some_and(|entry| entry.slice.manifest_digest.as_deref() != digest)
    }

    /// Return the currently held [`IndexSlice`] for `key` from memory without
    /// touching disk.
    pub(crate) fn held_slice(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
    ) -> Option<IndexSlice> {
        self.get(&slice_key(config, target, rustc_version))
            .map(|entry| entry.slice)
    }

    /// Return the verified [`IndexSlice`] currently committed on disk under
    /// `(target, rustc_version)`, reusing the daemon-held slice whenever the
    /// on-disk `current.json` pointer's `manifest_digest` still matches and
    /// coalescing concurrent cold decodes per `(target, rustc_version)`.
    pub(crate) async fn cached_slice(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
    ) -> stow_types::error::Result<Option<IndexSlice>> {
        let dir = slice_dir_in(config, target, rustc_version, IndexChannel::Live)?;
        let Some(pointer) = read_pointer(&dir).await? else {
            return Ok(None);
        };
        let key = slice_key(config, target, rustc_version);
        if let Some(entry) = self.get(&key)
            && pointer.names(&entry.slice)
        {
            return Ok(Some(entry.slice));
        }

        let loader = self.loader(&key);
        let _guard = loader.lock().await;

        let Some(pointer) = read_pointer(&dir).await? else {
            return Ok(None);
        };
        if let Some(entry) = self.get(&key)
            && pointer.names(&entry.slice)
        {
            return Ok(Some(entry.slice));
        }

        let Some(slice) = load_cached(&dir, IndexChannel::Live, None).await? else {
            return Ok(None);
        };
        self.hold(key, slice.clone());
        Ok(Some(slice))
    }

    /// Return the built [`SliceIndex`] for the slice currently committed on
    /// disk under `(target, rustc_version)`, reusing the daemon-held table
    /// whenever the on-disk `current.json` pointer's `manifest_digest` still
    /// matches and coalescing concurrent decodes per `(target, rustc_version)`.
    pub(crate) async fn cached_slice_index(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
    ) -> stow_types::error::Result<Option<Arc<SliceIndex>>> {
        let dir = slice_dir_in(config, target, rustc_version, IndexChannel::Live)?;
        let Some(pointer) = read_pointer(&dir).await? else {
            return Ok(None);
        };
        let key = slice_key(config, target, rustc_version);
        if let Some(entry) = self.get(&key)
            && pointer.names(&entry.slice)
            && let Some(indexed) = entry.indexed
        {
            return Ok(Some(indexed));
        }

        let loader = self.loader(&key);
        let _guard = loader.lock().await;

        let Some(pointer) = read_pointer(&dir).await? else {
            return Ok(None);
        };
        if let Some(entry) = self.get(&key)
            && pointer.names(&entry.slice)
        {
            if let Some(indexed) = entry.indexed {
                return Ok(Some(indexed));
            }
            let slice = entry.slice;
            let built = Arc::new(smol::unblock(move || SliceIndex::new(slice)).await);
            self.hold_indexed(key, Arc::clone(&built));
            return Ok(Some(built));
        }

        let Some(slice) = load_cached(&dir, IndexChannel::Live, None).await? else {
            return Ok(None);
        };
        let built = Arc::new(smol::unblock(move || SliceIndex::new(slice)).await);
        self.hold_indexed(key, Arc::clone(&built));
        Ok(Some(built))
    }
}

impl SliceFetches {
    /// A memo for one build whose fetches also read and fill `held`.
    #[must_use]
    pub fn backed_by(held: HeldSlices) -> Self {
        Self {
            held: Some(held),
            ..Self::default()
        }
    }

    /// [`cached_slice`], memoized for one build: reuses an already-ensured or
    /// already-decoded on-disk slice without decompressing it again.
    ///
    /// # Errors
    ///
    /// Returns what [`cached_slice`] returns.
    pub async fn cached(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
    ) -> stow_types::error::Result<Option<IndexSlice>> {
        let key = slice_key(config, target, rustc_version);
        let ensured = {
            let cells = self
                .cells
                .lock()
                .expect("the slice memo's lock is never held across a panic");
            cells.get(&key).and_then(|cell| cell.get().cloned())
        };
        if let Some(slice) = ensured {
            return Ok(Some(slice));
        }
        let cell = {
            let mut cached = self
                .cached_cells
                .lock()
                .expect("the slice memo's lock is never held across a panic");
            Arc::clone(cached.entry(key).or_default())
        };
        cell.get_or_try_init(|| async {
            if let Some(held) = &self.held {
                held.cached_slice(config, target, rustc_version).await
            } else {
                cached_slice(config, target, rustc_version).await
            }
        })
        .await
        .cloned()
    }

    // Fetches run outside the wrapper loader. A table build or another
    // driver can win while we await the registry, so select the committed
    // manifest only after joining the same per-slice install queue.
    async fn install(
        &self,
        config: &StowConfig,
        key: SliceKey,
        candidate: IndexSlice,
    ) -> Result<IndexSlice, SliceFetchError> {
        let Some(held) = &self.held else {
            return Ok(candidate);
        };
        let loader = held.loader(&key);
        let _guard = loader.lock().await;
        let dir = slice_dir(config, &key.1, &key.2)?;
        let selected = if let Some(pointer) = read_pointer(&dir).await? {
            if pointer.names(&candidate) {
                candidate
            } else if let Some(entry) = held.get(&key)
                && pointer.names(&entry.slice)
            {
                return Ok(entry.slice);
            } else {
                load_cached(&dir, IndexChannel::Live, None)
                    .await?
                    .ok_or_else(|| {
                        stow_types::stow_error!(
                            "replacement index slice {} is unavailable",
                            dir.display()
                        )
                    })?
            }
        } else if candidate.manifest_digest.is_none() {
            candidate
        } else {
            empty_slice(&key.1, &key.2, IndexChannel::Live, None)?
        };
        held.hold(key, selected.clone());
        Ok(selected)
    }

    /// [`ensure_slice`], memoized: concurrent callers for one slice share
    /// the one fetch, and fetches of different slices run side by side.
    ///
    /// # Errors
    ///
    /// Returns what [`ensure_slice`] returns.
    pub async fn ensure(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
    ) -> Result<IndexSlice, SliceFetchError> {
        let key = slice_key(config, target, rustc_version);
        let cell = {
            let mut cells = self
                .cells
                .lock()
                .expect("the slice memo's lock is never held across a panic");
            Arc::clone(cells.entry(key.clone()).or_default())
        };
        cell.get_or_try_init(|| async {
            let mut reusable_for_confirm = None;
            let predecoded = {
                let cached = self
                    .cached_cells
                    .lock()
                    .expect("the slice memo's lock is never held across a panic");
                cached
                    .get(&key)
                    .and_then(|cell| cell.get().and_then(Clone::clone))
            };
            if let Some(held) = &self.held
                && let Some(entry) = held.get(&key)
            {
                let pointer = read_pointer(&slice_dir(config, target, rustc_version)?).await?;
                let reusable = match (&entry.slice.manifest_digest, pointer.as_ref()) {
                    (_, Some(pointer)) => {
                        let same_digest = pointer.names(&entry.slice);
                        if same_digest && !config.index_refresh_interval.is_zero() {
                            reusable_for_confirm = Some(entry.slice.clone());
                        }
                        same_digest && pointer_is_fresh(pointer, config.index_refresh_interval)
                    }
                    (None, None) => entry.obtained.elapsed() < config.index_refresh_interval,
                    _ => false,
                };
                if reusable {
                    return Ok(entry.slice);
                }
            }
            if let Some(decoded) = predecoded {
                let pointer = read_pointer(&slice_dir(config, target, rustc_version)?).await?;
                if let Some(pointer) = pointer.as_ref()
                    && pointer.names(&decoded)
                {
                    if pointer_is_fresh(pointer, config.index_refresh_interval) {
                        return self.install(config, key, decoded).await;
                    }
                    if reusable_for_confirm.is_none() && !config.index_refresh_interval.is_zero() {
                        reusable_for_confirm = Some(decoded);
                    }
                }
            }
            let slice = fetch_slice(
                config,
                target,
                rustc_version,
                IndexChannel::Live,
                None,
                Revalidation::PastInterval,
                false,
                reusable_for_confirm.as_ref(),
            )
            .await?;
            self.install(config, key, slice).await
        })
        .await
        .cloned()
    }
}

/// The wrapper's slice source: the verified cache only, never the network.
/// Freshness is the driver's job — `cargo`-side analysis calls
/// [`ensure_slice`] once per build — so a per-invocation wrapper that paid
/// a manifest revalidation would put a registry round trip on every rustc
/// call. `None` means "no verified slice is cached": the caller treats it
/// as a cache miss, not an error.
///
/// # Errors
///
/// Returns an error when the slice cannot be locked or the cached bytes
/// cannot be read or decoded — corruption is surfaced, absence and
/// foreign formats are not errors.
pub async fn cached_slice(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<Option<IndexSlice>> {
    load_cached(
        &slice_dir_in(config, target, rustc_version, IndexChannel::Live)?,
        IndexChannel::Live,
        None,
    )
    .await
}

/// The cached slice's manifest digest from `current.json` without reading or
/// decompressing the slice blob (`None` when no cached slice pointer exists).
///
/// # Errors
///
/// Returns an error when `current.json` exists and cannot be read or parsed.
pub async fn cached_slice_pointer_digest(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<Option<String>> {
    Ok(read_pointer(&slice_dir(config, target, rustc_version)?)
        .await?
        .map(|pointer| pointer.manifest_digest))
}

/// `stow index refresh` — hit the registry even when the pointer is fresh.
///
/// # Errors
///
/// Returns an error when the registry is unreachable and no cached slice
/// exists, when the fetched artifact fails signature or digest
/// verification, or when the cached bytes cannot be decoded.
pub async fn refresh_slice(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
) -> Result<IndexSlice, SliceFetchError> {
    fetch_slice(
        config,
        target,
        rustc_version,
        IndexChannel::Live,
        None,
        Revalidation::Always,
        true,
        None,
    )
    .await
}

/// Verified decodes owned by one builder stage. Only the decoded rows are
/// shared. Even a warm lookup must get its own current registry answer.
#[derive(Debug, Default)]
pub struct ConfirmedSlices {
    live: HeldSlices,
    provisional: HeldSlices,
}

impl ConfirmedSlices {
    /// A pre-release lookup always carries its full compiler identity.
    pub(crate) async fn fetch(
        &self,
        config: &StowConfig,
        target: &str,
        rustc_version: &str,
        expected_provisional: Option<&str>,
    ) -> Result<IndexSlice, SliceFetchError> {
        let (channel, held) = match expected_provisional {
            None => (IndexChannel::Live, &self.live),
            Some(_) => (IndexChannel::Provisional, &self.provisional),
        };
        let key = slice_key(config, target, rustc_version);
        // Coalesce a cold fill. Once the first member has installed a
        // verified slice, sibling HEAD requests can proceed concurrently.
        let loader = held.loader(&key);
        let guard = loader.lock().await;
        let previous = held.get(&key);
        if previous.is_some() {
            drop(guard);
        }
        let slice = fetch_slice(
            config,
            target,
            rustc_version,
            channel,
            expected_provisional,
            Revalidation::Required,
            true,
            previous.as_ref().map(|entry| &entry.slice),
        )
        .await?;
        if previous.is_none_or(|old| !Arc::ptr_eq(&old.slice.index, &slice.index)) {
            held.hold(key, slice.clone());
        }
        Ok(slice)
    }
}

/// How much of the cached slice [`fetch_slice`] may serve without the
/// registry confirming it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revalidation {
    /// A pointer inside `index_refresh_interval` serves as-is; past it the
    /// registry is asked, and the cached slice serves when it cannot
    /// answer.
    PastInterval,
    /// The registry is always asked, and the cached slice serves when it
    /// cannot answer.
    Always,
    /// The registry is always asked, and only its answer serves.
    Required,
}

/// Every cached slice under `cache_dir/index/`, for `stow index status`.
///
/// # Errors
///
/// Returns an error when the index directory cannot be traversed or a
/// slice cannot be locked.
pub async fn cached_slices(
    config: &StowConfig,
) -> stow_types::error::Result<Vec<CachedSliceStatus>> {
    let root = config
        .cache_dir
        .join("index")
        .join(verify::index_cache_namespace(config));
    let mut slices = Vec::new();
    let Ok(mut targets) = async_fs::read_dir(&root).await else {
        return Ok(slices);
    };
    while let Some(target_entry) = targets
        .next()
        .await
        .transpose()
        .wrap_err_with(|| format!("traverse index cache {}", root.display()))?
    {
        if !target_entry
            .file_type()
            .await
            .is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let target = target_entry.file_name().to_string_lossy().into_owned();
        let mut versions = async_fs::read_dir(target_entry.path())
            .await
            .wrap_err_with(|| format!("read index dir {}", target_entry.path().display()))?;
        while let Some(version_entry) = versions
            .next()
            .await
            .transpose()
            .wrap_err_with(|| format!("traverse index dir {}", target_entry.path().display()))?
        {
            if !version_entry
                .file_type()
                .await
                .is_ok_and(|kind| kind.is_dir())
            {
                continue;
            }
            let Some(pointer) = read_pointer(&version_entry.path()).await? else {
                continue;
            };
            slices.push(CachedSliceStatus {
                target: target.clone(),
                rustc_version: version_entry.file_name().to_string_lossy().into_owned(),
                manifest_digest: pointer.manifest_digest,
                fetched_at: pointer.fetched_at,
                row_count: pointer.row_count,
            });
        }
    }
    slices.sort_by(|a, b| {
        a.target
            .cmp(&b.target)
            .then_with(|| a.rustc_version.cmp(&b.rustc_version))
    });
    Ok(slices)
}

/// An absence is authoritative only for the pointer observed before the
/// request. A concurrent fill needs revalidation even on an initially cold read.
async fn retire_pointer(
    dir: &Path,
    observed: Option<SlicePointer>,
) -> stow_types::error::Result<bool> {
    let Some(observed) = observed else {
        return Ok(read_pointer(dir).await?.is_none());
    };
    write_slice(dir, move |slice| {
        let Some(current) = slice.pointer() else {
            return Ok(true);
        };
        if current != observed {
            return Ok(false);
        }
        std::fs::remove_file(slice.dir.join(POINTER_FILE))
            .wrap_err("retire missing index package")?;
        Ok(true)
    })
    .await
}

#[expect(clippy::too_many_arguments, reason = "internal slice fetch parameters")]
async fn fetch_slice(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
    expected_rustc_full_version: Option<&str>,
    revalidation: Revalidation,
    patient: bool,
    held_slice: Option<&IndexSlice>,
) -> Result<IndexSlice, SliceFetchError> {
    let dir = slice_dir_in(config, target, rustc_version, channel)?;
    let mut pointer = read_pointer(&dir).await?;
    // A commit landing between the pointer read and the load serves its
    // newer generation, which is at least as fresh.
    if revalidation == Revalidation::PastInterval
        && let Some(pointer) = &pointer
        && pointer_is_fresh(pointer, config.index_refresh_interval)
        && let Some(slice) = load_cached(&dir, channel, expected_rustc_full_version).await?
    {
        return Ok(slice);
    }
    // A cached blob of another index format is exactly a stale slice: a
    // format bump republishes every slice, so the tag's manifest digest
    // has moved and the revalidation below picks the new one.

    let tag = channel.index_tag(target, rustc_version);
    let base = stow_oci::RegistryBase::parse(&config.registry_base_url)?;
    let http = if patient {
        config.patient_registry_http().await?
    } else {
        config.registry_http().await?
    };
    let repository = cache_repository(
        &WireRustcVersion::parse(rustc_version)
            .map_err(|error| stow_types::stow_error!("rustc version {rustc_version}: {error}"))?,
    );
    let session = base.session(&repository, &http);
    let reference = session.reference(&tag)?;

    let mut conflict = None;
    loop {
        let mut missing = false;
        // With a cached pointer the freshness check is one `HEAD`; without one
        // there is nothing to compare, so the manifest pull itself answers the
        // digest — the `HEAD` would be a wasted round trip before every cold
        // fetch (stow#347).
        if pointer.is_some() {
            match session.fetch_manifest_digest(&reference).await {
                // The package itself is absent — the registry's definitive
                // answer is an empty index; even a cached slice names
                // artifacts a package reset took away.
                Err(error) if error.is_package_missing() => missing = true,
                Ok(remote_digest) => {
                    if let Some(slice) = confirm_cached(
                        &dir,
                        remote_digest,
                        held_slice,
                        channel,
                        expected_rustc_full_version,
                    )
                    .await?
                    {
                        return Ok(slice);
                    }
                }
                Err(error) if conflict.is_some() || revalidation == Revalidation::Required => {
                    return Err(SliceFetchError::registry(
                        format!("revalidate index slice {tag}"),
                        &error,
                    ));
                }
                Err(error) => {
                    tracing::info!(
                        error = %error,
                        tag = %tag,
                        "index refresh failed; serving cached slice"
                    );
                    if let Some(slice) =
                        load_cached(&dir, channel, expected_rustc_full_version).await?
                    {
                        return Ok(slice);
                    }
                }
            }
        }

        let download = if missing {
            None
        } else {
            download_verified_slice(
                config,
                &session,
                &repository,
                &reference,
                &tag,
                target,
                rustc_version,
                channel,
                expected_rustc_full_version,
                pointer.is_some(),
            )
            .await?
        };
        if let Some(download) = download {
            if let Some(slice) = commit_download(&dir, pointer, download).await? {
                return Ok(slice);
            }
        } else if retire_pointer(&dir, pointer).await? {
            return empty_slice(target, rustc_version, channel, expected_rustc_full_version)
                .map_err(Into::into);
        }

        // Another refresh won. Confirm its pointer against the registry before
        // returning anything, including an empty index on a late 404.
        if conflict
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            >= config.request_timeout
        {
            return Err(
                stow_types::stow_error!("index slice {tag} kept changing during refresh").into(),
            );
        }
        pointer = read_pointer(&dir).await?;
    }
}

async fn confirm_cached(
    dir: &Path,
    remote_digest: String,
    held_slice: Option<&IndexSlice>,
    channel: IndexChannel,
    expected_rustc_full_version: Option<&str>,
) -> stow_types::error::Result<Option<IndexSlice>> {
    if let Some(held) = held_slice
        && held.manifest_digest.as_deref() == Some(remote_digest.as_str())
    {
        // One provisional tag may serve several pre-release compilers
        // over time. The caller must match this signed header on every hit.
        validate_slice_channel(
            &held.index.header,
            &remote_digest,
            channel,
            expected_rustc_full_version,
        )?;
        let confirmed = write_slice(dir, {
            let remote_digest = remote_digest.clone();
            move |slice| slice.confirm_held(&remote_digest)
        })
        .await?;
        if confirmed {
            return Ok(Some(held.clone()));
        }
    }
    if let Some((pointer, blob)) =
        write_slice(dir, move |slice| slice.confirm(&remote_digest)).await?
        && let Some(slice) = decode_cached(
            dir,
            pointer.manifest_digest,
            blob,
            channel,
            expected_rustc_full_version,
        )
        .await?
    {
        return Ok(Some(slice));
    }
    Ok(None)
}

fn verified_slice(manifest_digest: String, index: ArtifactIndex) -> IndexSlice {
    IndexSlice {
        manifest_digest: Some(manifest_digest),
        index: Arc::new(index),
    }
}

/// The slice an unindexed `(target, rustc)` resolves to when nothing has been
/// published for it yet: no published manifest, zero rows — every lookup
/// misses. Both a missing `stow-cache-v2-<rustc>` package and a newly created
/// package whose `index.<target>.<rustc>` tag has not landed yet read the same
/// until the first slice publish lands.
fn empty_slice(
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
    expected_rustc_full_version: Option<&str>,
) -> stow_types::error::Result<IndexSlice> {
    Ok(IndexSlice {
        manifest_digest: None,
        index: Arc::new(ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: stow_types::index::ArtifactIndexHeader {
                format_version: stow_types::index::ARTIFACT_INDEX_FORMAT_VERSION,
                target: TargetTriple::parse(target)
                    .map_err(|error| stow_types::stow_error!("index target {target}: {error}"))?,
                rustc_version: WireRustcVersion::parse(rustc_version).map_err(|error| {
                    stow_types::stow_error!("rustc version {rustc_version}: {error}")
                })?,
                rustc_full_version: expected_rustc_full_version.map(str::to_owned),
                provisional: channel.is_provisional(),
                generated_at: String::new(),
                generation: 0,
                row_count: 0,
            },
            rows: Vec::new(),
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        }),
    })
}

/// Pull, verify, and decode the index artifact `tag` resolves to. Any
/// failure — manifest shape, blob digest, signature, slice identity —
/// aborts before a byte is cached.
///
/// The three network legs that do not depend on each other run
/// concurrently: the trust root (its own TUF repository download on a
/// cold sigstore cache) starts before the manifest pull, and the blob and
/// the signature materials fetch together once the manifest names them
/// (stow#347).
#[expect(clippy::too_many_arguments, reason = "internal slice pull parameters")]
async fn download_verified_slice(
    config: &StowConfig,
    session: &stow_oci::RegistrySession,
    repository: &CacheRepository,
    reference: &oci_client::Reference,
    tag: &str,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
    expected_rustc_full_version: Option<&str>,
    has_cached_pointer: bool,
) -> Result<Option<(Vec<u8>, String, ArtifactIndex)>, SliceFetchError> {
    let trust = verify::spawn_trust(config);
    // A package that does not exist is always the registry's answer of "empty
    // index". When no verified slice has ever been cached locally
    // (`!has_cached_pointer`), an absent `index.<target>.<rustc>` tag on an
    // existing `stow-cache-v2-<rustc>` package (after the first `build-crate`
    // run pushed `records-<rustc>-*`, before `index-publish` has published
    // this target's slice) means the same thing; once a pointer is cached, a
    // missing tag on an existing package stays an error so a deleted tag never
    // downgrades a known generation to empty.
    let (bytes, manifest_digest) = match session.pull_manifest(reference).await {
        Ok(pulled) => pulled,
        Err(error)
            if error.is_package_missing()
                || (!has_cached_pointer && error.is_manifest_unknown()) =>
        {
            return Ok(None);
        }
        Err(error) => {
            return Err(SliceFetchError::registry(
                format!("pull manifest {reference}"),
                &error,
            ));
        }
    };
    let manifest: oci_client::manifest::OciImageManifest = serde_json::from_slice(&bytes)
        .wrap_err_with(|| format!("parse manifest for {reference}"))?;
    let [layer] = manifest.layers.as_slice() else {
        return Err(stow_types::stow_error!(
            "index manifest {reference} carries {} layers, expected exactly one",
            manifest.layers.len()
        )
        .into());
    };
    if layer.media_type != STOW_INDEX_MEDIA_TYPE {
        return Err(stow_types::stow_error!(
            "index manifest {reference} layer is {}, expected {STOW_INDEX_MEDIA_TYPE}",
            layer.media_type
        )
        .into());
    }
    let (blob, materials) = tokio::try_join!(
        stow_oci::pull_blob_verified(session, layer),
        stow_oci::pull_signature_materials(session, reference, &manifest_digest),
    )?;
    // The signer binds the canonical GHCR reference, not whichever
    // transport base the pull came through.
    let identity_reference = repository.reference(tag);
    let trust = trust
        .await
        .map_err(|error| stow_types::stow_error!("join sigstore trust task: {error}"))??;
    verify::verify_index_signature_with_trust(
        trust,
        &identity_reference,
        &manifest_digest,
        &materials,
    )
    .await?;
    // A slice decodes every row the index publishes for the target, so
    // the decode runs on a blocking thread (stow#624).
    let (index, blob) = smol::unblock(move || {
        ArtifactIndex::decode(&blob)
            .wrap_err("decode index slice")
            .map(|index| (index, blob))
    })
    .await?;
    if index.header.target.as_str() != target
        || index.header.rustc_version.as_str() != rustc_version
    {
        return Err(stow_types::stow_error!(
            "index slice {tag} was published for {}@{}",
            index.header.target.as_str(),
            index.header.rustc_version.as_str()
        )
        .into());
    }
    validate_slice_channel(&index.header, tag, channel, expected_rustc_full_version)?;
    if !has_output_bindings(&index) {
        return Err(
            stow_types::stow_error!("index slice {tag} lacks signed output bindings").into(),
        );
    }
    Ok(Some((blob, manifest_digest, index)))
}

/// Enforce provisional isolation (stow#282): live consumer reads refuse any
/// slice marked `provisional`, and provisional CI reads require both
/// `provisional == true` and an exact `rustc_full_version` match.
fn validate_slice_channel(
    header: &stow_types::index::ArtifactIndexHeader,
    label: &str,
    channel: IndexChannel,
    expected_rustc_full_version: Option<&str>,
) -> stow_types::error::Result<()> {
    match channel {
        IndexChannel::Live => {
            if header.provisional {
                return Err(stow_types::stow_error!(
                    "refusing to serve provisional pre-release index slice {label}"
                ));
            }
        }
        IndexChannel::Provisional => {
            if !header.provisional {
                return Err(stow_types::stow_error!(
                    "provisional index slice {label} is not marked provisional"
                ));
            }
            let expected = expected_rustc_full_version.ok_or_else(|| {
                stow_types::stow_error!(
                    "provisional index slice {label} requires an expected rustc_full_version"
                )
            })?;
            if header.rustc_full_version.as_deref() != Some(expected) {
                return Err(stow_types::stow_error!(
                    "provisional index slice {label} was built with {:?}, expected {:?}",
                    header.rustc_full_version,
                    expected
                ));
            }
        }
    }
    Ok(())
}

/// Never let a late response undo a competing commit or retirement.
/// A matching digest already names the same verified manifest, so both
/// refreshers can finish without another round trip.
async fn commit_download(
    dir: &Path,
    observed: Option<SlicePointer>,
    (blob, digest, index): (Vec<u8>, String, ArtifactIndex),
) -> stow_types::error::Result<Option<IndexSlice>> {
    let manifest_digest = digest.clone();
    let row_count = index.rows.len() as u64;
    let committed = write_slice(dir, move |slice| {
        if slice.pointer() != observed {
            return slice.confirm_held(&manifest_digest);
        }
        slice.commit(&manifest_digest, &blob, row_count)?;
        Ok(true)
    })
    .await?;
    Ok(committed.then(|| verified_slice(digest, index)))
}

#[cfg(test)]
/// What a refresh writes once its download verified, under the slice's
/// exclusive lock: the blob, the pointer naming it, then the eviction of
/// every other file.
async fn commit_slice(
    dir: &Path,
    manifest_digest: &str,
    blob: Vec<u8>,
    row_count: u64,
) -> stow_types::error::Result<()> {
    let manifest_digest = manifest_digest.to_owned();
    write_slice(dir, move |slice| {
        slice.commit(&manifest_digest, &blob, row_count)
    })
    .await
}

/// The pointer `dir` holds, read under the slice's shared lock; `None`
/// when nothing is cached there.
async fn read_pointer(dir: &Path) -> stow_types::error::Result<Option<SlicePointer>> {
    Ok(read_slice(dir, |slice| Ok(slice.pointer()))
        .await?
        .flatten())
}

/// The cached slice `dir` holds: the pointer and the blob it names, read
/// together under the slice's shared lock so no commit lands between
/// them, then decoded off the lock.
async fn load_cached(
    dir: &Path,
    channel: IndexChannel,
    expected_rustc_full_version: Option<&str>,
) -> stow_types::error::Result<Option<IndexSlice>> {
    let Some(Some((pointer, blob))) = read_slice(dir, LockedSlice::load).await? else {
        return Ok(None);
    };
    decode_cached(
        dir,
        pointer.manifest_digest,
        blob,
        channel,
        expected_rustc_full_version,
    )
    .await
}

fn has_output_bindings(index: &ArtifactIndex) -> bool {
    let policy = stow_types::records::Withdrawals::default();
    index
        .rows
        .iter()
        .chain(&index.build_scripts)
        .all(|row| !policy.excludes_row(row))
}

/// A cached slice may predate a format or eligibility check. Refuse
/// its rows and let the fetch path verify a fresh download. Keep the
/// pointer so a missing tag cannot discard an existing generation.
async fn decode_cached(
    dir: &Path,
    manifest_digest: String,
    blob: Vec<u8>,
    channel: IndexChannel,
    expected_rustc_full_version: Option<&str>,
) -> stow_types::error::Result<Option<IndexSlice>> {
    match smol::unblock(move || ArtifactIndex::decode(&blob)).await {
        Ok(index) => {
            if dir.file_name() != Some(std::ffi::OsStr::new(index.header.rustc_version.as_str()))
                || dir.parent().and_then(Path::file_name)
                    != Some(std::ffi::OsStr::new(index.header.target.as_str()))
            {
                return Err(stow_types::stow_error!(
                    "cached index slice {} has wrong target or compiler",
                    dir.display()
                ));
            }
            validate_slice_channel(
                &index.header,
                &manifest_digest,
                channel,
                expected_rustc_full_version,
            )?;
            if !has_output_bindings(&index) {
                return Ok(None);
            }
            Ok(Some(verified_slice(manifest_digest, index)))
        }
        Err(stow_types::index::IndexDecodeError::Format { .. }) => Ok(None),
        Err(error @ stow_types::index::IndexDecodeError::Evidence(_)) => {
            tracing::warn!(%error, %manifest_digest, "rejecting cached index with inconsistent local build evidence");
            Ok(None)
        }
        Err(error) => Err(error).wrap_err("decode cached index slice"),
    }
}

/// Run `read` on a blocking thread under the slice's shared lock. `None`
/// when the slice directory does not exist: nothing was ever cached
/// there, and a read never creates it.
async fn read_slice<T, F>(dir: &Path, read: F) -> stow_types::error::Result<Option<T>>
where
    T: Send + 'static,
    F: FnOnce(&LockedSlice<Shared>) -> stow_types::error::Result<T> + Send + 'static,
{
    let dir = dir.to_path_buf();
    smol::unblock(move || {
        LockedSlice::shared(&dir)?
            .map(|slice| read(&slice))
            .transpose()
    })
    .await
}

/// Run `write` on a blocking thread under the slice's exclusive lock,
/// creating the slice directory.
async fn write_slice<T, F>(dir: &Path, write: F) -> stow_types::error::Result<T>
where
    T: Send + 'static,
    F: FnOnce(&LockedSlice<Exclusive>) -> stow_types::error::Result<T> + Send + 'static,
{
    let dir = dir.to_path_buf();
    smol::unblock(move || write(&LockedSlice::exclusive(&dir)?)).await
}

/// A slice directory held under its lock file: [`Shared`] while a reader
/// reads the pointer and the blob it names, [`Exclusive`] while a commit
/// replaces them and evicts the previous generation. Every access to a
/// slice's files goes through one, and only on a blocking thread whose
/// closure owns the lock, so the lock is released after the last file
/// handle closes even when the awaiting future is dropped. The release is
/// an explicit unlock ([`FileLock`]), never the lock file's close, which a
/// child spawned meanwhile would delay (stow#1003).
///
/// Refreshes of one slice share its directory — two `stow` processes on
/// one `cache_dir`, every local CI build of one target — and run at once
/// exactly when a new generation lands (stow#817). Without the lock that
/// is only POSIX-correct: on Windows a rename over a file another handle
/// holds open fails with `ERROR_ACCESS_DENIED`, and so does a rename over
/// or a delete of a name an earlier delete left pending because a reader
/// still had it open. Under it, a commit never meets another handle on
/// the files it replaces or deletes, so every delete completes before it
/// returns and no name is ever left pending.
struct LockedSlice<Mode> {
    dir: PathBuf,
    _lock: FileLock,
    _mode: PhantomData<Mode>,
}

/// The lock mode readers share.
struct Shared;

/// The lock mode a commit holds, excluding every reader and every other
/// commit.
struct Exclusive;

impl<Mode> LockedSlice<Mode> {
    fn open_lock(dir: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(LOCK_FILE))
    }

    fn pointer(&self) -> Option<SlicePointer> {
        let bytes = std::fs::read(self.dir.join(POINTER_FILE)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// The pointer and the blob it names. `None` when there is no
    /// pointer, or when its blob is gone — a cache an unlocked refresh
    /// left behind, whose eviction could remove the blob another
    /// refresh's pointer named (stow#817) — so the fetch pulls over it.
    fn load(&self) -> stow_types::error::Result<Option<(SlicePointer, Vec<u8>)>> {
        let Some(pointer) = self.pointer() else {
            return Ok(None);
        };
        let path = self.dir.join(blob_name(&pointer.manifest_digest));
        match std::fs::read(&path) {
            Ok(blob) if blake3::hash(&blob).to_hex().as_str() == pointer.blob_hash => {
                Ok(Some((pointer, blob)))
            }
            Ok(_) => Err(stow_types::stow_error!(
                "cached index blob {} differs from verified content",
                path.display()
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => {
                Err(error).wrap_err_with(|| format!("read cached index {}", path.display()))
            }
        }
    }
}

impl LockedSlice<Shared> {
    fn shared(dir: &Path) -> stow_types::error::Result<Option<Self>> {
        let lock = match Self::open_lock(dir) {
            Ok(lock) => lock,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .wrap_err_with(|| format!("open index slice lock in {}", dir.display()));
            }
        };
        let lock = FileLock::shared(lock)
            .wrap_err_with(|| format!("lock index slice {} shared", dir.display()))?;
        Ok(Some(Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            _mode: PhantomData,
        }))
    }
}

impl LockedSlice<Exclusive> {
    fn exclusive(dir: &Path) -> stow_types::error::Result<Self> {
        std::fs::create_dir_all(dir)
            .wrap_err_with(|| format!("create index dir {}", dir.display()))?;
        let lock = Self::open_lock(dir)
            .wrap_err_with(|| format!("open index slice lock in {}", dir.display()))?;
        let lock = FileLock::exclusive(lock)
            .wrap_err_with(|| format!("lock index slice {} exclusive", dir.display()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            _mode: PhantomData,
        })
    }

    /// Swap a verified generation in: the blob under its digest-named
    /// slot, the pointer naming it, then every other file out, so one
    /// slice dir never holds two generations. Nothing else writes here
    /// while the lock is held, so any other file is a stale blob or a
    /// staging file a crashed write left. The pointer lands before the
    /// eviction: a write that dies in between leaves a stale blob for the
    /// next commit, never a pointer naming a deleted one.
    fn commit(
        &self,
        manifest_digest: &str,
        blob: &[u8],
        row_count: u64,
    ) -> stow_types::error::Result<()> {
        let keep = blob_name(manifest_digest);
        self.commit_file("blob", &keep, blob)?;
        self.write_pointer(&SlicePointer {
            blob_hash: blake3::hash(blob).to_hex().to_string(),
            manifest_digest: manifest_digest.to_owned(),
            fetched_at: now_secs(),
            row_count,
        })?;
        for entry in std::fs::read_dir(&self.dir)
            .wrap_err_with(|| format!("read index dir {}", self.dir.display()))?
        {
            let entry =
                entry.wrap_err_with(|| format!("traverse index dir {}", self.dir.display()))?;
            let name = entry.file_name();
            if name == POINTER_FILE || name == LOCK_FILE || name == keep.as_str() {
                continue;
            }
            std::fs::remove_file(entry.path())
                .wrap_err_with(|| format!("evict stale index file {}", entry.path().display()))?;
        }
        Ok(())
    }

    /// Re-stamp `fetched_at` without re-reading the blob when the on-disk
    /// pointer still names `remote_digest` and its blob is still present.
    fn confirm_held(&self, remote_digest: &str) -> stow_types::error::Result<bool> {
        let Some(pointer) = self.pointer() else {
            return Ok(false);
        };
        if pointer.manifest_digest != remote_digest {
            return Ok(false);
        }
        if !self.dir.join(blob_name(&pointer.manifest_digest)).is_file() {
            return Ok(false);
        }
        let pointer = SlicePointer {
            fetched_at: now_secs(),
            ..pointer
        };
        self.write_pointer(&pointer)?;
        Ok(true)
    }

    /// Re-stamp the pointer as confirmed when it still names
    /// `remote_digest`, returning it with its blob. `None` when it names
    /// another generation — a sibling committed one since the caller's
    /// read — or when nothing usable is cached.
    fn confirm(
        &self,
        remote_digest: &str,
    ) -> stow_types::error::Result<Option<(SlicePointer, Vec<u8>)>> {
        let Some((pointer, blob)) = self.load()? else {
            return Ok(None);
        };
        if pointer.manifest_digest != remote_digest {
            return Ok(None);
        }
        let pointer = SlicePointer {
            fetched_at: now_secs(),
            ..pointer
        };
        self.write_pointer(&pointer)?;
        Ok(Some((pointer, blob)))
    }

    fn write_pointer(&self, pointer: &SlicePointer) -> stow_types::error::Result<()> {
        self.commit_file(POINTER_FILE, POINTER_FILE, &serde_json::to_vec(pointer)?)
    }

    /// Write `bytes` as `name` atomically: staged under a `.<hint>.tmp-*`
    /// name, then renamed over `name`. A write that fails removes its
    /// staging file.
    fn commit_file(&self, hint: &str, name: &str, bytes: &[u8]) -> stow_types::error::Result<()> {
        let committed = self.dir.join(name);
        let mut staged = tempfile::Builder::new()
            .prefix(&format!(".{hint}.tmp-"))
            .make_in(&self.dir, |staged| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(staged)
            })
            .wrap_err_with(|| format!("create index staging file in {}", self.dir.display()))?;
        staged
            .write_all(bytes)
            .wrap_err_with(|| format!("write index staging file {}", staged.path().display()))?;
        crate::inject::place_staged(staged, &committed)
            .wrap_err_with(|| format!("commit {}", committed.display()))?;
        Ok(())
    }
}

/// `sha256:<hex>` → `sha256_<hex>` — the on-disk blob name for a manifest
/// digest (a `:` cannot appear in a file name on every platform).
fn blob_name(manifest_digest: &str) -> String {
    manifest_digest.replace(':', "_")
}

fn validate_slice_path_component(value: &str, label: &str) -> stow_types::error::Result<()> {
    let mut components = Path::new(value).components();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(_)), None)
            if !value.contains('/') && !value.contains('\\') =>
        {
            Ok(())
        }
        _ => Err(stow_types::stow_error!(
            "invalid index slice {label} `{value}`: must be a single path component"
        )),
    }
}

fn slice_dir(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<PathBuf> {
    slice_dir_in(config, target, rustc_version, IndexChannel::Live)
}

fn slice_dir_in(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
    channel: IndexChannel,
) -> stow_types::error::Result<PathBuf> {
    validate_slice_path_component(target, "target")?;
    validate_slice_path_component(rustc_version, "rustc_version")?;
    let subdir = match channel {
        IndexChannel::Live => "index",
        IndexChannel::Provisional => "provisional-index",
    };
    Ok(config
        .cache_dir
        .join(subdir)
        .join(verify::index_cache_namespace(config))
        .join(target)
        .join(rustc_version))
}

/// The one freshness rule for a cached slice pointer: inside
/// `index_refresh_interval` it serves as-is (an interval of 0
/// revalidates every call); absent or past it, `fetch_slice` will
/// consult the registry. Readers that must know whether the in-build
/// fetch can still change their answer share this rule (stow#788).
fn pointer_is_fresh(pointer: &SlicePointer, interval: std::time::Duration) -> bool {
    now_secs().saturating_sub(pointer.fetched_at) < interval.as_secs()
}

/// Whether the next `fetch_slice` for this `(target, rustc)` will
/// consult the registry — no usable pointer, or one that aged out.
/// `cached_slice`'s "absent" is not the same question: a readable stale
/// slice still exists, but the fetch it precedes can change every
/// answer derived from it.
///
/// # Errors
///
/// Returns an error when the slice cannot be locked.
pub async fn slice_fetch_pending(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
) -> stow_types::error::Result<bool> {
    Ok(read_pointer(&slice_dir(config, target, rustc_version)?)
        .await?
        .is_none_or(|pointer| !pointer_is_fresh(&pointer, config.index_refresh_interval)))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Write `index` as the cached slice for `(target, rustc_version)` in the
/// same shape `fetch_slice` leaves it — blob plus `current.json` pointer —
/// so a test lands a slice without a registry (stow#735). Returns the
/// manifest digest the pointer names.
#[cfg(test)]
pub async fn write_cached_test_slice(
    config: &StowConfig,
    target: &str,
    rustc_version: &str,
    index: &ArtifactIndex,
) -> stow_types::error::Result<String> {
    let dir = slice_dir(config, target, rustc_version)?;
    let blob = stow_shim::encode_index(index)
        .map_err(|error| stow_types::stow_error!("encode test index slice: {error}"))?;
    let digest = format!(
        "sha256:{}",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&blob))
    );
    commit_slice(&dir, &digest, blob, index.rows.len() as u64).await?;
    Ok(digest)
}

/// A syntactically valid index row keyed by `c_metadata` — the
/// slice-memo tests need a row whose key a lookup can name (stow#797).
#[cfg(test)]
pub fn index_test_row(c_metadata: &str) -> stow_types::index::ArtifactIndexRow {
    use semver::Version;
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, FeaturesJson,
    };
    use stow_types::index::ArtifactIndexRow;
    use stow_types::platform::{PanicStrategy, Profile, StripLevel};
    use stow_types::public_cache::{UnitInvocation, UnitKind, UnitShape, UnitSide};

    ArtifactIndexRow {
        output_instance: Some(
            crate::artifact_cache::tests::sample_bundle(c_metadata, "sample.rmeta")
                .manifest
                .config
                .output_instance(),
        ),
        dependency_task_ids: Vec::new(),
        crate_name: CrateName::parse("serde").expect("crate name"),
        version: CrateVersion::new(Version::new(1, 0, 219)),
        features_json: FeaturesJson::canonicalize(vec!["default".to_owned()]).expect("features"),
        dependency_c_metadata_json: DependencyCMetadataJson::default(),
        c_metadata: CMetadata::parse(c_metadata).expect("c_metadata"),
        compile_key: format!("{c_metadata}{c_metadata}"),
        bundle_digest: format!("sha256:{c_metadata:0>64}"),
        bundle_size: 1234,
        compile_millis: 0,
        artifact_kind: ArtifactKind::Rlib,
        crate_types: vec![RustCrateType::Rlib],
        profile: Profile {
            opt_level: "3".to_owned(),
            debuginfo: 0,
            debug_assertions: false,
            overflow_checks: false,
            panic: PanicStrategy::Unwind,
            strip: StripLevel::None,
        },
        emit: vec!["link".to_owned(), "metadata".to_owned()],
        min_glibc: None,
        unit_shape: UnitShape {
            side: UnitSide::Target,
            invocation: UnitInvocation::Native,
            kind: UnitKind::Linked,
        },
        node_profile: stow_types::node_profile::NodeProfile::Dev,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use stow_types::identity::{TargetTriple, WireRustcVersion};
    use stow_types::index::{ARTIFACT_INDEX_FORMAT_VERSION, ArtifactIndexHeader, ArtifactIndexRow};

    use super::*;
    use crate::config::VerifyMode;

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const RUSTC: &str = "1.91.1";

    fn test_config(cache_dir: &Path) -> StowConfig {
        StowConfig {
            cache: crate::config::CacheLayers::default(),
            edge_url: "http://127.0.0.1:8787".to_owned(),
            registry_base_url: "http://127.0.0.1:8787".to_owned(),
            cache_dir: cache_dir.to_path_buf(),
            request_timeout: std::time::Duration::from_secs(15),
            negative_cache_ttl: std::time::Duration::from_mins(5),
            circuit_reset_after: std::time::Duration::from_mins(1),
            circuit_trip_threshold: 5,
            artifact_cache_max_bytes: 1024,
            index_refresh_interval: std::time::Duration::from_mins(10),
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

    fn test_row(c_metadata: &str) -> ArtifactIndexRow {
        index_test_row(c_metadata)
    }

    #[test]
    fn old_leaves_cannot_enter_any_index_lookup() {
        let mut row = test_row("aaaa1111");
        row.output_instance = None;
        let mut index = test_index(vec![row]);
        assert!(!super::has_output_bindings(&index));
        index.build_scripts = std::mem::take(&mut index.rows);
        assert!(!super::has_output_bindings(&index));
    }

    fn test_index(rows: Vec<ArtifactIndexRow>) -> ArtifactIndex {
        ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: ArtifactIndexHeader {
                format_version: ARTIFACT_INDEX_FORMAT_VERSION,
                target: TargetTriple::parse(TARGET).expect("target"),
                rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
                rustc_full_version: None,
                provisional: false,
                generated_at: "2026-09-24T12:00:00Z".to_owned(),
                generation: 1,
                row_count: rows.len() as u64,
            },
            rows,
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        }
    }

    #[tokio::test]
    async fn signed_observations_reuse_the_verified_manifest_across_builds() {
        use stow_types::eligibility::{GeneratedConflict, Observation};
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        let kept = test_row("1111111111111111");
        let mut full = test_index(vec![kept.clone()]);
        let compiler = "rustc 1.91.1 (ed61e7d7e 2025-11-07)";
        full.header.rustc_full_version = Some(compiler.into());
        let mut excluded = test_row("2222222222222222");
        excluded.crate_name = stow_types::identity::CrateName::parse("local").unwrap();
        let id = full.row_task_id(&excluded).unwrap();
        let task = stow_types::api::BuildTaskPayload {
            task_id: id.clone(),
            attempt: 1,
            crate_name: excluded.crate_name,
            version: excluded.version,
            features_json: excluded.features_json,
            target: full.header.target.clone(),
            rustc_version: full.header.rustc_version.clone(),
            preserve_lockfile: false,
            host_side: false,
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
            profile: excluded.node_profile,
        };
        let proof = GeneratedConflict::from_observation(
            &task,
            compiler,
            stow_types::public_cache::UnitInvocation::Native,
            std::collections::BTreeSet::new(),
            Some("d".repeat(64)),
            Observation::Embedded {
                output_sha256: "e".repeat(64),
                compile_key: "2".repeat(64),
            },
        )
        .unwrap();
        full.outputs.local_builds.insert(id.clone(), proof.clone());
        write_cached_test_slice(&config, TARGET, RUSTC, &full)
            .await
            .unwrap();
        let dir = slice_dir(&config, TARGET, RUSTC).unwrap();
        assert_eq!(
            super::read_pointer(&dir).await.unwrap().unwrap().row_count,
            1
        );

        let held = HeldSlices::default();
        let first = held
            .cached_slice_index(&config, TARGET, RUSTC)
            .await
            .unwrap()
            .unwrap();
        assert!(first.exact_rows("1111111111111111").next().is_some());
        assert!(first.exact_rows("2222222222222222").next().is_none());
        let second = held
            .cached_slice_index(&config, TARGET, RUSTC)
            .await
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let cached = held
            .cached_slice(&config, TARGET, RUSTC)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cached.index.rows, vec![kept]);
        assert_eq!(cached.index.outputs.local_builds[&id], proof);
        let policy = crate::SlicePolicy::from_slice(&cached, compiler);
        assert_eq!(
            policy.local,
            std::collections::BTreeSet::from(["2".repeat(64)])
        );
        assert!(Arc::ptr_eq(&first.slice.index, &cached.index));
        let next = SliceFetches::backed_by(held)
            .ensure(&config, TARGET, RUSTC)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&next.index, &cached.index));

        let fetches = SliceFetches::default();
        let decoded = fetches
            .cached(&config, TARGET, RUSTC)
            .await
            .unwrap()
            .unwrap();
        let ensured = fetches.ensure(&config, TARGET, RUSTC).await.unwrap();
        assert!(Arc::ptr_eq(&decoded.index, &ensured.index));
        assert_eq!(decoded.index.outputs.local_builds[&id], proof);
    }

    #[tokio::test]
    async fn cached_slices_are_bound_to_their_registry_and_target() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let mut other = config.clone();
        other.registry_base_url = "http://127.0.0.1:8788".to_owned();
        let mut index = test_index(vec![test_row("aaaa")]);
        write_cached_test_slice(&config, TARGET, RUSTC, &index)
            .await
            .unwrap();
        let fetches = SliceFetches::backed_by(HeldSlices::default());
        assert!(
            fetches
                .cached(&config, TARGET, RUSTC)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            fetches
                .cached(&other, TARGET, RUSTC)
                .await
                .unwrap()
                .is_none()
        );
        index.header.target = TargetTriple::parse("wasm32-unknown-unknown").unwrap();
        write_cached_test_slice(&other, TARGET, RUSTC, &index)
            .await
            .unwrap();
        assert!(cached_slice(&other, TARGET, RUSTC).await.is_err());
    }

    #[tokio::test]
    async fn consumer_cached_slice_refuses_provisional_index() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let mut provisional = test_index(vec![test_row("aaaa")]);
        provisional.header.provisional = true;
        provisional.header.rustc_full_version =
            Some("rustc 1.91.1 (a1b2c3d4e 2026-08-17)".to_owned());
        write_cached_test_slice(&config, TARGET, RUSTC, &provisional)
            .await
            .expect("write cached slice");
        let error = cached_slice(&config, TARGET, RUSTC)
            .await
            .expect_err("consumer path must refuse provisional slices");
        assert!(error.to_string().contains("provisional"), "{error}");
    }

    /// stow#624: a build's slice fetches — the early one and the full
    /// analysis's, which runs on the enrichment's own clone of the
    /// config — draw their sessions from one client, built once.
    #[tokio::test]
    async fn every_clone_of_a_config_shares_one_registry_client() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let enrichment = config.clone();
        let (early, full) = tokio::join!(config.registry_http(), enrichment.registry_http());
        assert!(
            early
                .expect("build the registry client")
                .same_client(&full.expect("share the registry client"))
        );
    }

    #[tokio::test]
    async fn required_registry_reads_share_a_separate_client() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let other = config.clone();
        let (first, second, interactive) = tokio::join!(
            config.patient_registry_http(),
            other.patient_registry_http(),
            config.registry_http()
        );
        let first = first.expect("required index client");
        assert!(first.same_client(&second.expect("required bundle client")));
        assert!(!first.same_client(&interactive.expect("interactive client")));
    }

    #[test]
    fn blob_name_sanitizes_digest_colon() {
        assert_eq!(blob_name("sha256:ab12"), "sha256_ab12");
    }

    /// Overwrite the pointer under the slice's exclusive lock, the only
    /// way the module writes one.
    async fn write_test_pointer(dir: &Path, mut pointer: SlicePointer) {
        if let Ok(blob) = std::fs::read(dir.join(blob_name(&pointer.manifest_digest))) {
            pointer.blob_hash = blake3::hash(&blob).to_hex().to_string();
        }
        write_slice(dir, move |slice| slice.write_pointer(&pointer))
            .await
            .expect("write pointer");
    }

    fn slice_dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn cached_consumer_of_a_local_program_requires_a_verified_refresh() {
        let temp = tempfile::tempdir().unwrap();
        let config = unindexed_registry(temp.path(), false);
        let dir = slice_dir(&config, TARGET, RUSTC).unwrap();
        let mut slice = test_index(vec![test_row("bbbb")]);
        let mut host = test_row("aaaaaaaaaaaaaaaa");
        host.crate_name = stow_types::identity::CrateName::parse("local-macro").unwrap();
        host.unit_shape.side = stow_types::public_cache::UnitSide::Host;
        let program = stow_types::records::LocalProcMacro {
            node: slice.row_node(&host),
            dependency_task_ids: host.dependency_task_ids,
            dependency_c_metadata_json: host.dependency_c_metadata_json,
            compile_key: "a".repeat(64),
            c_metadata: host.c_metadata,
            unit_shape: host.unit_shape,
        };
        slice.rows[0]
            .dependency_task_ids
            .push(program.verified_task_id().unwrap());
        slice.local_programs.push(program);
        let blob = stow_shim::encode_index(&slice).unwrap();
        let digest = generation_digest(1);
        commit_slice(&dir, &digest, blob, 1).await.unwrap();

        assert!(
            load_cached(&dir, IndexChannel::Live, None)
                .await
                .unwrap()
                .is_none()
        );
        let missing = ensure_slice(&config, TARGET, RUSTC).await.unwrap_err();
        assert!(!missing.is_transport());
        assert!(missing.to_string().contains("pull manifest"), "{missing}");
        let previous = read_pointer(&dir).await.unwrap();
        assert_eq!(previous.as_ref().unwrap().manifest_digest, digest);

        let (next, blob) = generation_slice(2);
        let index = ArtifactIndex::decode(&blob).unwrap();
        commit_download(&dir, previous, (blob, next.clone(), index))
            .await
            .unwrap()
            .unwrap();
        let fetched = ensure_slice(&config, TARGET, RUSTC).await.unwrap();
        assert_eq!(fetched.manifest_digest, Some(next));
        assert_eq!(fetched.index.header.generation, 2);
    }

    #[tokio::test]
    async fn commit_then_load_cached_round_trips() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let index = test_index(vec![test_row("aaaa"), test_row("bbbb")]);
        let blob = stow_shim::encode_index(&index).expect("encode");
        let digest = "sha256:deadbeef".to_owned();

        commit_slice(&dir, &digest, blob, 2).await.expect("commit");

        let pointer = read_pointer(&dir)
            .await
            .expect("read pointer")
            .expect("pointer");
        assert_eq!(pointer.manifest_digest, digest);
        assert_eq!(pointer.row_count, 2);
        let loaded = load_cached(&dir, IndexChannel::Live, None)
            .await
            .expect("load cached")
            .expect("readable format");
        assert_eq!(loaded.manifest_digest.as_deref(), Some(digest.as_str()));
        assert_eq!(*loaded.index, index);
    }

    /// A cached blob of another index format decodes to no slice — the
    /// fetch path then treats it as stale and re-pulls through the
    /// ordinary refresh.
    #[tokio::test]
    async fn load_cached_returns_none_on_a_foreign_format() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let mut index = test_index(vec![test_row("aaaa")]);
        index.header.format_version += 1;
        let blob = stow_shim::encode_index(&index).expect("encode");
        commit_slice(&dir, "sha256:aaaa", blob, 1)
            .await
            .expect("commit");

        assert!(
            load_cached(&dir, IndexChannel::Live, None)
                .await
                .expect("load cached")
                .is_none(),
            "a foreign format reads as an absent slice, not an error"
        );
    }

    /// A commit leaves its own generation and nothing else: the previous
    /// blob and a staging file a crashed write left are both evicted,
    /// since nothing else writes while the commit holds the lock.
    #[tokio::test]
    async fn a_commit_evicts_stale_blobs_and_leftover_staging_files() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let blob = stow_shim::encode_index(&test_index(vec![test_row("aaaa")])).expect("encode");

        commit_slice(&dir, "sha256:aaaa", blob.clone(), 1)
            .await
            .expect("first commit");
        std::fs::write(dir.join(".blob.tmp-crashed"), b"partial").expect("leftover staging");
        commit_slice(&dir, "sha256:bbbb", blob, 1)
            .await
            .expect("second commit");

        assert_eq!(
            slice_dir_names(&dir),
            vec!["current.json", "sha256_bbbb", LOCK_FILE]
        );
        assert_eq!(
            read_pointer(&dir)
                .await
                .expect("read pointer")
                .expect("pointer")
                .manifest_digest,
            "sha256:bbbb"
        );
    }

    /// Readers share a slice's lock and a commit excludes them — the
    /// property that keeps a commit from ever renaming over or deleting a
    /// file another handle holds open, which Windows refuses (stow#817).
    /// A read of a slice never cached creates nothing.
    #[test]
    fn readers_share_a_slice_and_a_commit_excludes_them() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        assert!(
            LockedSlice::shared(&dir)
                .expect("lock an absent slice")
                .is_none()
        );
        assert!(!dir.exists(), "a read never creates the slice directory");

        let blob = stow_shim::encode_index(&test_index(vec![test_row("aaaa")])).expect("encode");
        smol::block_on(commit_slice(&dir, "sha256:aaaa", blob, 1)).expect("commit");
        let probe = std::fs::File::open(dir.join(LOCK_FILE)).expect("open the lock file");

        let reader = LockedSlice::shared(&dir).expect("lock").expect("cached");
        let sibling = LockedSlice::shared(&dir).expect("lock").expect("cached");
        assert!(
            matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            "a commit waits while a reader holds the slice"
        );
        drop((reader, sibling));

        let writer = LockedSlice::exclusive(&dir).expect("lock");
        assert!(
            matches!(
                probe.try_lock_shared(),
                Err(std::fs::TryLockError::WouldBlock)
            ),
            "a read waits while a commit holds the slice"
        );
        drop(writer);
        let acquired = FileLock::try_exclusive(probe)
            .expect("probe the released slice lock")
            .expect("the slice is free once both release it");
        drop(acquired);
    }

    #[tokio::test]
    async fn cached_slices_reports_pointer_fields() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let index = test_index(vec![test_row("aaaa")]);
        let blob = stow_shim::encode_index(&index).expect("encode");
        commit_slice(&dir, "sha256:aaaa", blob, 1)
            .await
            .expect("commit");
        write_test_pointer(
            &dir,
            SlicePointer {
                blob_hash: String::new(),
                manifest_digest: "sha256:aaaa".to_owned(),
                fetched_at: 4242,
                row_count: 1,
            },
        )
        .await;

        let slices = cached_slices(&config).await.expect("cached slices");
        assert_eq!(slices.len(), 1);
        let slice = &slices[0];
        assert_eq!(slice.target, TARGET);
        assert_eq!(slice.rustc_version, RUSTC);
        assert_eq!(slice.manifest_digest, "sha256:aaaa");
        assert_eq!(slice.fetched_at, 4242);
        assert_eq!(slice.row_count, 1);
    }

    #[tokio::test]
    async fn cached_slices_empty_without_cache() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        assert!(
            cached_slices(&config)
                .await
                .expect("cached slices")
                .is_empty()
        );
    }

    /// stow#788: "will the enrichment fetch" is `fetch_slice`'s own
    /// freshness rule — an absent pointer, one older than the refresh
    /// interval, and a zero interval all mean the next fetch consults
    /// the registry; a pointer inside the interval is final.
    #[tokio::test]
    async fn slice_fetch_pending_is_the_fetchs_freshness_rule() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let pending = |config: &StowConfig| {
            let config = config.clone();
            async move {
                slice_fetch_pending(&config, TARGET, RUSTC)
                    .await
                    .expect("slice fetch pending")
            }
        };
        assert!(pending(&config).await, "no pointer: the fetch runs");

        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let pointer = SlicePointer {
            blob_hash: String::new(),
            manifest_digest: "sha256:aaaa".to_owned(),
            fetched_at: now_secs(),
            row_count: 1,
        };
        write_test_pointer(&dir, pointer.clone()).await;
        assert!(
            !pending(&config).await,
            "a pointer inside the interval serves as-is"
        );

        write_test_pointer(
            &dir,
            SlicePointer {
                fetched_at: 0,
                ..pointer
            },
        )
        .await;
        assert!(
            pending(&config).await,
            "a pointer older than the interval revalidates"
        );

        let mut eager = test_config(tempdir.path());
        eager.index_refresh_interval = std::time::Duration::ZERO;
        assert!(
            pending(&eager).await,
            "a zero interval revalidates every call"
        );
    }

    /// A memo fetches a slice once and answers every later call and every
    /// clone from it; a second memo is a second build and fetches again,
    /// so one build's answer never outlives it.
    #[tokio::test]
    async fn two_slice_memos_each_fetch_once() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let seed = |digest: &'static str, c_metadata: &'static str| {
            let dir = dir.clone();
            async move {
                let blob = stow_shim::encode_index(&test_index(vec![test_row(c_metadata)]))
                    .expect("encode");
                commit_slice(&dir, digest, blob, 1).await.expect("commit");
                // A pointer inside the refresh interval serves from disk
                // without asking the registry.
                write_test_pointer(
                    &dir,
                    SlicePointer {
                        blob_hash: String::new(),
                        manifest_digest: digest.to_owned(),
                        fetched_at: now_secs(),
                        row_count: 1,
                    },
                )
                .await;
            }
        };

        seed("sha256:aaaa", "aaaa").await;
        let first = SliceFetches::default();
        let fetched = first.ensure(&config, TARGET, RUSTC).await.expect("fetch");
        assert_eq!(fetched.manifest_digest.as_deref(), Some("sha256:aaaa"));

        seed("sha256:bbbb", "bbbb").await;
        let memoized = first
            .clone()
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("memoized");
        assert_eq!(
            memoized.manifest_digest.as_deref(),
            Some("sha256:aaaa"),
            "the first memo answers from what it fetched, through a clone too"
        );

        let second = SliceFetches::default();
        let refetched = second.ensure(&config, TARGET, RUSTC).await.expect("fetch");
        assert_eq!(
            refetched.manifest_digest.as_deref(),
            Some("sha256:bbbb"),
            "a second memo fetches for itself"
        );
    }

    /// A process that outlives builds holds the slice one build fetched:
    /// the next build reuses the held `Arc` inside the refresh interval when
    /// the on-disk pointer still names the same manifest digest, picks up an
    /// out-of-process refresh (`stow index refresh`) immediately when the
    /// pointer moves, and bypasses the held entry when the interval is zero.
    #[tokio::test]
    async fn a_held_slice_serves_the_next_build_until_pointer_moves_or_interval_expires() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let seed = |digest: &'static str, c_metadata: &'static str| {
            let dir = dir.clone();
            async move {
                let blob = stow_shim::encode_index(&test_index(vec![test_row(c_metadata)]))
                    .expect("encode");
                commit_slice(&dir, digest, blob, 1).await.expect("commit");
                write_test_pointer(
                    &dir,
                    SlicePointer {
                        blob_hash: String::new(),
                        manifest_digest: digest.to_owned(),
                        fetched_at: now_secs(),
                        row_count: 1,
                    },
                )
                .await;
            }
        };

        let held = HeldSlices::default();
        seed("sha256:aaaa", "aaaa").await;
        let first = SliceFetches::backed_by(held.clone())
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("fetch");
        assert_eq!(first.manifest_digest.as_deref(), Some("sha256:aaaa"));

        // With the on-disk pointer unchanged, the next build reuses the exact
        // held Arc without re-reading or decoding the slice blob.
        let reused = SliceFetches::backed_by(held.clone())
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("held");
        assert!(
            Arc::ptr_eq(&first.index, &reused.index),
            "unchanged pointer must reuse the held Arc without re-decoding"
        );

        // An out-of-process `stow index refresh` commits a new pointer digest
        // to disk; the next build through the resident daemon must observe it
        // immediately rather than serving the stale held slice until TTL.
        seed("sha256:bbbb", "bbbb").await;
        let after_refresh = SliceFetches::backed_by(held.clone())
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("reloaded after refresh");
        assert_eq!(
            after_refresh.manifest_digest.as_deref(),
            Some("sha256:bbbb"),
            "an updated on-disk pointer must invalidate the stale held slice"
        );
        assert!(!Arc::ptr_eq(&first.index, &after_refresh.index));

        // Subsequent builds with the new pointer unchanged reuse the new Arc.
        let reused_after_refresh = SliceFetches::backed_by(held.clone())
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("held after refresh");
        assert!(Arc::ptr_eq(
            &after_refresh.index,
            &reused_after_refresh.index
        ));

        // A zero interval never short-circuits on the held entry.
        let mut eager = test_config(tempdir.path());
        eager.index_refresh_interval = Duration::ZERO;
        let refetched = SliceFetches::backed_by(held)
            .ensure(&eager, TARGET, RUSTC)
            .await
            .expect("refetch");
        assert_eq!(
            refetched.manifest_digest.as_deref(),
            Some("sha256:bbbb"),
            "a zero interval holds nothing past the build that fetched it"
        );
        assert!(!Arc::ptr_eq(&after_refresh.index, &refetched.index));
    }

    /// Loading an existing slice from disk into `HeldSlices` must not restart
    /// its freshness interval from the load time: expiry tracks the on-disk
    /// pointer's `fetched_at`, and a stale fallback after a registry error is
    /// not held as fresh either.
    #[tokio::test]
    async fn a_held_slice_expires_at_the_pointers_fetched_at_not_the_load_time() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tempdir = tempfile::tempdir().expect("tempdir");
        let registry_hits = Arc::new(AtomicUsize::new(0));
        let registry = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = registry.local_addr().expect("local addr");
        let hits_clone = Arc::clone(&registry_hits);
        std::thread::spawn(move || {
            for stream in registry.incoming() {
                let mut stream = stream.expect("accept");
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let read = std::io::Read::read(&mut stream, &mut buffer).expect("read");
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }
                hits_clone.fetch_add(1, Ordering::SeqCst);
                stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .expect("respond");
            }
        });

        let mut config = StowConfig {
            cache: crate::config::CacheLayers::default(),
            registry_base_url: format!("http://{address}"),
            index_refresh_interval: Duration::from_secs(600),
            ..test_config(tempdir.path())
        };
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let blob = stow_shim::encode_index(&test_index(vec![test_row("aaaa")])).expect("encode");
        commit_slice(&dir, "sha256:aaaa", blob, 1)
            .await
            .expect("commit");
        write_test_pointer(
            &dir,
            SlicePointer {
                blob_hash: String::new(),
                manifest_digest: "sha256:aaaa".to_owned(),
                fetched_at: now_secs().saturating_sub(540),
                row_count: 1,
            },
        )
        .await;

        // First build loads the 9-minute-old slice from disk without hitting
        // the registry; a second build inside the remaining 1-minute window
        // reuses the held Arc.
        let held = HeldSlices::default();
        let first = SliceFetches::backed_by(held.clone())
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("load fresh disk slice");
        let second = SliceFetches::backed_by(held.clone())
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("reuse held slice inside remaining window");
        assert!(Arc::ptr_eq(&first.index, &second.index));
        assert_eq!(registry_hits.load(Ordering::SeqCst), 0);

        // Once the pointer's `fetched_at` is past `index_refresh_interval`,
        // the daemon must revalidate even though `HeldSlices::hold` ran just
        // moments ago.
        config.index_refresh_interval = Duration::from_secs(500);
        let after_expiry = SliceFetches::backed_by(held.clone())
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("revalidate and fall back to cached slice on 404");
        assert_eq!(after_expiry.manifest_digest.as_deref(), Some("sha256:aaaa"));
        assert!(!Arc::ptr_eq(&first.index, &after_expiry.index));
        let hits_after_first_expiry = registry_hits.load(Ordering::SeqCst);
        assert!(
            hits_after_first_expiry > 0,
            "expired on-disk pointer must trigger registry revalidation"
        );

        // Because revalidation failed and left `fetched_at` stale on disk, a
        // subsequent build must not treat the fallback slice as freshly held.
        let after_fallback = SliceFetches::backed_by(held)
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("retry revalidation after stale fallback");
        assert!(
            registry_hits.load(Ordering::SeqCst) > hits_after_first_expiry,
            "stale fallback must not suppress the next build's revalidation"
        );
        assert!(!Arc::ptr_eq(&after_expiry.index, &after_fallback.index));
    }

    /// stow#817: with a cached slice and a registry that cannot confirm
    /// it, `stow index refresh` serves the cache, while the build prefetch
    /// fails naming the slice — a cached slice may predate the publish its
    /// task was dispatched on.
    #[tokio::test]
    async fn the_build_slice_never_falls_back_to_the_cache() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tempdir = tempfile::tempdir().expect("tempdir");
        // A registry that answers every request `404` — a refusal, which
        // the client does not retry, unlike a dropped connection.
        let registry = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = registry.local_addr().expect("local addr");
        std::thread::spawn(move || {
            for stream in registry.incoming() {
                let mut stream = stream.expect("accept");
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let read = std::io::Read::read(&mut stream, &mut buffer).expect("read");
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .expect("respond");
            }
        });
        let config = StowConfig {
            cache: crate::config::CacheLayers::default(),
            registry_base_url: format!("http://{address}"),
            ..test_config(tempdir.path())
        };
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let blob = stow_shim::encode_index(&test_index(vec![test_row("aaaa")])).expect("encode");
        commit_slice(&dir, "sha256:aaaa", blob, 1)
            .await
            .expect("seed the cache");

        let refreshed = refresh_slice(&config, TARGET, RUSTC)
            .await
            .expect("refresh serves the cached slice");
        assert_eq!(refreshed.manifest_digest.as_deref(), Some("sha256:aaaa"));
        let config = StowConfig {
            registry_http: Arc::default(),
            ..config
        };
        let error = ConfirmedSlices::default()
            .fetch(&config, TARGET, RUSTC, None)
            .await
            .expect_err("the build path takes only the registry's answer");
        config.registry_http.assert_only_patient_used();
        ConfirmedSlices::default()
            .fetch(&config, TARGET, RUSTC, Some("rustc 1.91.1"))
            .await
            .expect_err("provisional reads also require confirmation");
        config.registry_http.assert_only_patient_used();
        assert!(
            error.to_string().contains(&format!(
                "revalidate index slice {}",
                stow_types::index::index_tag(TARGET, RUSTC)
            )),
            "names the slice: {error}"
        );
    }

    /// stow#844: a registry whose `stow-cache-v2-<rustc>` package does not
    /// exist answers the anonymous token exchange `403 DENIED` — the
    /// slice it resolves to is the empty index, not an error, on every
    /// pull path.
    #[tokio::test]
    async fn missing_package_response_cannot_retire_a_concurrent_refresh() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = tempdir.path();
        let blob = stow_shim::encode_index(&test_index(vec![test_row("aaaa")])).unwrap();
        commit_slice(dir, "sha256:aaaa", blob.clone(), 1)
            .await
            .unwrap();
        let observed = super::read_pointer(dir).await.unwrap();
        commit_slice(dir, "sha256:bbbb", blob, 1).await.unwrap();
        assert!(!super::retire_pointer(dir, observed).await.unwrap());
        assert_eq!(
            super::read_pointer(dir)
                .await
                .unwrap()
                .unwrap()
                .manifest_digest,
            "sha256:bbbb"
        );
    }

    #[tokio::test]
    async fn a_missing_package_serves_the_empty_index() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tempdir = tempfile::tempdir().expect("tempdir");
        // A registry that answers the challenge then refuses the token
        // exchange the way GHCR does for a package that does not exist.
        let registry = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = registry.local_addr().expect("local addr");
        let realm = format!("http://{address}/token");
        std::thread::spawn(move || {
            for stream in registry.incoming() {
                let mut stream = stream.expect("accept");
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let read = std::io::Read::read(&mut stream, &mut buffer).expect("read");
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }
                let path = request
                    .split(|byte| *byte == b' ')
                    .nth(1)
                    .unwrap_or_default()
                    .to_vec();
                let response = if path == b"/v2/" {
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"{realm}\",service=\"mock\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    let body = r#"{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}"#;
                    format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                stream.write_all(response.as_bytes()).expect("respond");
            }
        });
        let config = StowConfig {
            cache: crate::config::CacheLayers::default(),
            registry_base_url: format!("http://{address}"),
            ..test_config(tempdir.path())
        };

        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice");
        let blob = stow_shim::encode_index(&test_index(vec![test_row("aaaa")])).expect("encode");
        commit_slice(&dir, "sha256:aaaa", blob, 1)
            .await
            .expect("first generation");
        let now = refresh_slice(&config, TARGET, RUSTC)
            .await
            .expect("refresh");
        assert_eq!(now.index.rows.len(), 0);
        let after = ensure_slice(&config, TARGET, RUSTC)
            .await
            .expect("next build");
        assert_eq!(
            after.index.rows.len(),
            0,
            "registry returned empty but next build saw old rows"
        );
        let slice = refresh_slice(&config, TARGET, RUSTC)
            .await
            .expect("a missing package serves the empty index");
        assert_eq!(slice.index.rows.len(), 0);
        assert_eq!(slice.manifest_digest, None);
        let slice = ConfirmedSlices::default()
            .fetch(&config, TARGET, RUSTC, None)
            .await
            .expect("the build path takes the registry's empty answer");
        assert_eq!(slice.index.rows.len(), 0);
    }

    fn unindexed_registry(cache_dir: &Path, fill: bool) -> StowConfig {
        let mut filled = false;
        manifest_registry(cache_dir, move |dir, request| {
            if filled && request.starts_with(b"HEAD ") {
                return (Some(2), true);
            }
            if fill {
                assert!(!filled && request.starts_with(b"GET "));
                let (digest, blob) = generation_slice(2);
                smol::block_on(commit_slice(dir, &digest, blob, 1)).expect("concurrent fill");
                filled = true;
            }
            (None, false)
        })
    }

    fn manifest_response(generation: Option<usize>) -> String {
        let Some(generation) = generation else {
            let body = r#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}"#;
            return format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        };
        format!(
            "HTTP/1.1 200 OK\r\nDocker-Content-Digest: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            generation_digest(generation)
        )
    }

    fn manifest_registry(
        cache_dir: &Path,
        mut answer: impl FnMut(&Path, &[u8]) -> (Option<usize>, bool) + Send + 'static,
    ) -> StowConfig {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let registry = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = registry.local_addr().expect("local addr");
        let realm = format!("http://{address}/token");
        let config = StowConfig {
            cache: crate::config::CacheLayers::default(),
            registry_base_url: format!("http://{address}"),
            ..test_config(cache_dir)
        };

        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        std::thread::spawn(move || {
            for stream in registry.incoming() {
                let mut stream = stream.expect("accept");
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let read = std::io::Read::read(&mut stream, &mut buffer).expect("read");
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }
                let path = request
                    .split(|byte| *byte == b' ')
                    .nth(1)
                    .unwrap_or_default()
                    .to_vec();
                let mut done = false;
                let response = if path == b"/v2/" {
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"{realm}\",service=\"mock\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else if path.starts_with(b"/token") {
                    let body = r#"{"token":"anon-ok"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let (generation, last) = answer(&dir, &request);
                    done = last;
                    manifest_response(generation)
                };
                stream.write_all(response.as_bytes()).expect("respond");
                if done {
                    break;
                }
            }
        });
        config
    }

    fn confirmations<const N: usize>(
        cache_dir: &Path,
        responses: [Option<usize>; N],
    ) -> StowConfig {
        let mut responses = responses.into_iter();
        manifest_registry(cache_dir, move |_, request| {
            assert!(request.starts_with(b"HEAD "));
            (
                responses.next().expect("unexpected registry request"),
                responses.len() == 0,
            )
        })
    }

    #[tokio::test]
    async fn rebuild_members_share_decodes_but_each_requires_current_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let config = confirmations(dir.path(), [Some(1), Some(1), Some(2), None]);
        let path = slice_dir(&config, TARGET, RUSTC).unwrap();
        let (digest, blob) = generation_slice(1);
        commit_slice(&path, &digest, blob, 1).await.unwrap();
        let held = ConfirmedSlices::default();
        let fetch = || held.fetch(&config, TARGET, RUSTC, None);
        let (one, two) = tokio::try_join!(fetch(), fetch()).unwrap();
        assert!(Arc::ptr_eq(&one.index, &two.index));
        let (digest, blob) = generation_slice(2);
        commit_slice(&path, &digest, blob, 1).await.unwrap();
        let replacement = fetch().await.unwrap();
        assert_eq!(replacement.index.header.generation, 2);
        assert!(!Arc::ptr_eq(&one.index, &replacement.index));
        fetch()
            .await
            .expect_err("a held slice cannot mask a deleted tag");
    }

    #[tokio::test]
    async fn rebuild_members_recheck_each_provisional_compiler_and_separate_live_slices() {
        let dir = tempfile::tempdir().unwrap();
        let config = confirmations(dir.path(), [Some(1), Some(2), Some(2), Some(1)]);
        let held = ConfirmedSlices::default();
        let live = slice_dir(&config, TARGET, RUSTC).unwrap();
        let preview = slice_dir_in(&config, TARGET, RUSTC, IndexChannel::Provisional).unwrap();
        let (digest, blob) = generation_slice(1);
        commit_slice(&live, &digest, blob, 1).await.unwrap();
        let compiler = "rustc 1.91.1 (ed61e7d7e 2025-11-07)";
        let mut other = test_index(vec![test_row("bbbb")]);
        other.header.provisional = true;
        other.header.rustc_full_version = Some(compiler.to_owned());
        commit_slice(
            &preview,
            &generation_digest(2),
            stow_shim::encode_index(&other).unwrap(),
            1,
        )
        .await
        .unwrap();
        let first = held.fetch(&config, TARGET, RUSTC, None).await.unwrap();
        let second = held
            .fetch(&config, TARGET, RUSTC, Some(compiler))
            .await
            .unwrap();
        assert!(second.index.header.provisional);
        let requested = "rustc 1.91.1 (other)";
        let error = held
            .fetch(&config, TARGET, RUSTC, Some(requested))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(compiler) && error.contains(requested),
            "{error}"
        );
        let last = held.fetch(&config, TARGET, RUSTC, None).await.unwrap();
        assert!(Arc::ptr_eq(&last.index, &first.index));
    }

    #[tokio::test]
    async fn an_unavailable_replacement_cannot_authorize_a_held_generation() {
        let dir = tempfile::tempdir().unwrap();
        let mut responses = [
            (b"HEAD ".as_slice(), Some(1)),
            (b"HEAD ", Some(2)),
            (b"GET ", None),
        ]
        .into_iter();
        let config = manifest_registry(dir.path(), move |_, request| {
            let (method, generation) = responses.next().unwrap();
            assert!(request.starts_with(method));
            (generation, responses.len() == 0)
        });
        let path = slice_dir(&config, TARGET, RUSTC).unwrap();
        let (digest, blob) = generation_slice(1);
        commit_slice(&path, &digest, blob, 1).await.unwrap();
        let held = ConfirmedSlices::default();
        let first = held.fetch(&config, TARGET, RUSTC, None).await.unwrap();
        assert_eq!(first.index.header.generation, 1);
        let error = held.fetch(&config, TARGET, RUSTC, None).await.unwrap_err();
        assert!(error.to_string().contains("pull manifest"), "{error}");
    }

    #[tokio::test]
    async fn late_missing_manifest_revalidates_a_concurrent_fill() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = unindexed_registry(tempdir.path(), true);
        let slice = ConfirmedSlices::default()
            .fetch(&config, TARGET, RUSTC, None)
            .await
            .expect("confirm concurrent fill");
        assert_eq!(slice.manifest_digest, Some(generation_digest(2)));
        assert_eq!(slice.index.header.generation, 2);
    }

    /// stow#1736: once the first `build-crate` run for a new stable `rustc`
    /// pushes `records-<rustc>-*`, `stow-cache-v2-<rustc>` exists (token
    /// exchange returns `200`), while targets whose `index.<target>.<rustc>`
    /// tag has not been published yet answer `404 MANIFEST_UNKNOWN`. Before
    /// any generation is cached locally, that `404` resolves to the empty
    /// index; once a verified pointer is cached, `404` on an existing package
    /// stays an error for the builder and serves the cached slice on
    /// `refresh_slice`.
    #[tokio::test]
    async fn an_unindexed_target_on_an_existing_package_serves_empty_only_when_cold() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = unindexed_registry(tempdir.path(), false);
        let cold = ensure_slice(&config, TARGET, RUSTC)
            .await
            .expect("cold missing tag serves empty index");
        assert_eq!(cold.index.rows.len(), 0);
        assert_eq!(cold.manifest_digest, None);
        let cold_confirmed = ConfirmedSlices::default()
            .fetch(&config, TARGET, RUSTC, None)
            .await
            .expect("cold build prefetch serves empty index");
        assert_eq!(cold_confirmed.index.rows.len(), 0);

        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let blob = stow_shim::encode_index(&test_index(vec![test_row("aaaa")])).expect("encode");
        commit_slice(&dir, "sha256:aaaa", blob, 1)
            .await
            .expect("seed verified generation");

        let refreshed = refresh_slice(&config, TARGET, RUSTC)
            .await
            .expect("warm refresh keeps cached slice on 404");
        assert_eq!(refreshed.manifest_digest.as_deref(), Some("sha256:aaaa"));
        ConfirmedSlices::default()
            .fetch(&config, TARGET, RUSTC, None)
            .await
            .expect_err("a warm builder refuses a missing tag on an existing package");
    }

    fn generation_digest(generation: usize) -> String {
        format!("sha256:{generation:064x}")
    }

    fn generation_slice(generation: usize) -> (String, Vec<u8>) {
        let mut index = test_index(vec![test_row("aaaa")]);
        index.header.generation = i64::try_from(generation).expect("generation");
        let blob = stow_shim::encode_index(&index).expect("encode");
        (generation_digest(generation), blob)
    }

    #[tokio::test]
    async fn late_downloads_cannot_replace_a_concurrent_fill_or_undo_retirement() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let put = async |observed, generation| {
            let (digest, blob) = generation_slice(generation);
            let index = super::ArtifactIndex::decode(&blob).unwrap();
            super::commit_download(dir, observed, (blob, digest, index))
                .await
                .unwrap()
                .is_some()
        };
        assert!(put(None, 2).await);
        assert!(!put(None, 1).await);
        assert!(!super::retire_pointer(dir, None).await.unwrap());
        let base = super::read_pointer(dir).await.unwrap();
        assert!(put(base.clone(), 4).await);
        assert!(!put(base.clone(), 3).await);
        assert!(put(base, 4).await);
        let latest = super::read_pointer(dir).await.unwrap().unwrap();
        assert_eq!(latest.manifest_digest, generation_digest(4));
        assert!(
            super::retire_pointer(dir, Some(latest.clone()))
                .await
                .unwrap()
        );
        assert!(!put(Some(latest), 5).await);
        assert!(super::read_pointer(dir).await.unwrap().is_none());
    }

    /// One refresher's turn at `generation`: commit it, then re-confirm
    /// it as an unchanged-digest revalidation does.
    fn refresh_to(dir: &Path, generation: usize) -> Vec<String> {
        let (digest, blob) = generation_slice(generation);
        let mut failures = Vec::new();
        if let Err(error) = smol::block_on(commit_slice(dir, &digest, blob, 1)) {
            failures.push(format!("refresh to generation {generation}: {error:#}"));
        }
        match smol::block_on(write_slice(dir, move |slice| slice.confirm(&digest))) {
            Ok(Some(_)) => {}
            Ok(None) => failures.push(format!(
                "confirm generation {generation}: the pointer moved"
            )),
            Err(error) => failures.push(format!("confirm generation {generation}: {error:#}")),
        }
        failures
    }

    /// One read while `generation` lands: the previous or the new
    /// generation, whole, under its own digest.
    fn read_during(config: &StowConfig, generation: usize) -> Option<String> {
        match smol::block_on(cached_slice(config, TARGET, RUSTC)) {
            Err(error) => Some(format!("read during generation {generation}: {error:#}")),
            Ok(None) => Some(format!(
                "read during generation {generation}: no slice cached"
            )),
            Ok(Some(slice)) => {
                let served = usize::try_from(slice.index.header.generation).expect("generation");
                (slice.manifest_digest.as_deref() != Some(generation_digest(served).as_str())
                    || !(generation - 1..=generation).contains(&served))
                .then(|| {
                    format!(
                        "read during generation {generation} served generation {served} under pointer {:?}",
                        slice.manifest_digest
                    )
                })
            }
        }
    }

    /// stow#817: refreshes that share one slice directory — two `stow`
    /// processes on one `cache_dir`, every local CI build of one target —
    /// all commit the same new generation at once when it lands, then
    /// re-confirm it as an unchanged-digest revalidation does, while
    /// readers keep reading. Every refresh succeeds, every read serves
    /// the previous or the new generation whole, and each generation
    /// leaves exactly its own blob.
    ///
    /// On Windows, without the slice lock, a commit renames over a blob
    /// or `current.json` a reader holds open and evicts a blob a reader
    /// holds open, leaving its name delete-pending for a sibling's
    /// eviction and a reader's open: each fails with
    /// `ERROR_ACCESS_DENIED`, and lands here as a refresh or read failure.
    #[test]
    fn concurrent_refreshes_across_generation_changes_all_succeed() {
        const REFRESHES: usize = 6;
        const READERS: usize = 2;
        const GENERATIONS: usize = 40;
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        let (digest, blob) = generation_slice(0);
        smol::block_on(commit_slice(&dir, &digest, blob, 1)).expect("seed generation 0");

        // Each thread records its failures and keeps meeting the barrier:
        // a thread that panicked mid-generation would strand the rest.
        let barrier = std::sync::Barrier::new(REFRESHES + READERS);
        let committed = AtomicUsize::new(0);
        let failures = std::thread::scope(|scope| {
            let refreshes = (0..REFRESHES).map(|_| {
                scope.spawn(|| {
                    let mut failures = Vec::new();
                    for generation in 1..=GENERATIONS {
                        barrier.wait();
                        failures.extend(refresh_to(&dir, generation));
                        committed.fetch_add(1, Ordering::SeqCst);
                        barrier.wait();
                    }
                    failures
                })
            });
            // Readers read until every refresh of the generation has
            // committed, so reads land all over the window in which a
            // commit replaces the pointer and evicts the blob it named.
            let readers = (0..READERS).map(|_| {
                scope.spawn(|| {
                    let mut failures = Vec::new();
                    for generation in 1..=GENERATIONS {
                        barrier.wait();
                        loop {
                            let generation_committed =
                                committed.load(Ordering::SeqCst) >= REFRESHES * generation;
                            failures.extend(read_during(&config, generation));
                            if generation_committed {
                                break;
                            }
                        }
                        barrier.wait();
                    }
                    failures
                })
            });
            refreshes
                .collect::<Vec<_>>()
                .into_iter()
                .chain(readers.collect::<Vec<_>>())
                .flat_map(|thread| thread.join().expect("refresh thread"))
                .collect::<Vec<_>>()
        });
        assert!(
            failures.is_empty(),
            "{} failures across {} refreshes:\n{}",
            failures.len(),
            REFRESHES * GENERATIONS,
            failures.join("\n")
        );
        assert_eq!(
            slice_dir_names(&dir),
            vec![
                "current.json".to_owned(),
                blob_name(&generation_digest(GENERATIONS)),
                LOCK_FILE.to_owned(),
            ],
            "the last generation's blob and pointer, no stale blob or staging file"
        );
    }

    #[test]
    fn slice_dir_rejects_path_traversal_components() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        for bad_target in [
            "../escape",
            "/abs/custom.json",
            "a/b",
            r"a\b",
            ".",
            "..",
            "",
        ] {
            assert!(
                slice_dir(&config, bad_target, RUSTC).is_err(),
                "expected slice_dir to reject target `{bad_target}`"
            );
        }
        assert!(slice_dir(&config, TARGET, "../1.91.1").is_err());
    }

    /// Daemon-shared `HeldSlices::cached_slice_index` reuses the exact built
    /// `Arc<SliceIndex>` across sessions while `current.json`'s digest is
    /// unchanged, and reloads immediately when a new generation commits.
    #[tokio::test]
    async fn held_slices_cached_slice_index_reuses_and_reloads_on_digest_change() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let held = HeldSlices::default();

        let mut index_v1 = test_index(vec![test_row("1111111111111111")]);
        index_v1.header.row_count = 1;
        write_cached_test_slice(&config, TARGET, RUSTC, &index_v1)
            .await
            .expect("commit v1");

        let first = held
            .cached_slice_index(&config, TARGET, RUSTC)
            .await
            .expect("load v1")
            .expect("v1 slice");
        let second = held
            .cached_slice_index(&config, TARGET, RUSTC)
            .await
            .expect("reuse v1")
            .expect("v1 slice reused");
        assert!(
            Arc::ptr_eq(&first, &second),
            "unchanged digest must reuse the built SliceIndex Arc without re-decoding"
        );
        assert!(first.exact_rows("1111111111111111").next().is_some());

        let mut index_v2 = test_index(vec![
            test_row("1111111111111111"),
            test_row("2222222222222222"),
        ]);
        index_v2.header.row_count = 2;
        write_cached_test_slice(&config, TARGET, RUSTC, &index_v2)
            .await
            .expect("commit v2");

        let reloaded = held
            .cached_slice_index(&config, TARGET, RUSTC)
            .await
            .expect("load v2")
            .expect("v2 slice");
        assert!(!Arc::ptr_eq(&first, &reloaded));
        assert!(reloaded.exact_rows("2222222222222222").next().is_some());
    }

    #[tokio::test]
    async fn late_driver_waits_for_wrapper_and_keeps_replacement_table() {
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        let key = slice_key(&config, TARGET, RUSTC);
        let held = HeldSlices::default();
        let driver = SliceFetches::backed_by(held.clone());
        let old = test_index(vec![test_row("1111111111111111")]);
        write_cached_test_slice(&config, TARGET, RUSTC, &old)
            .await
            .unwrap();
        let stale = cached_slice(&config, TARGET, RUSTC).await.unwrap().unwrap();

        let loader = held.loader(&key);
        let wrapper = loader.lock().await;
        let mut late = std::pin::pin!(driver.install(&config, key.clone(), stale));
        assert!(futures_util::poll!(&mut late).is_pending());
        let digest = write_cached_test_slice(&config, TARGET, RUSTC, &test_index(vec![]))
            .await
            .unwrap();
        let replacement = cached_slice(&config, TARGET, RUSTC).await.unwrap().unwrap();
        let table = Arc::new(SliceIndex::new(replacement));
        held.hold_indexed(key.clone(), table.clone());
        drop(wrapper);

        let selected = late.await.unwrap();
        assert_eq!(selected.manifest_digest, Some(digest));
        assert_eq!(
            selected.index.rows,
            [] as [stow_types::index::ArtifactIndexRow; 0]
        );
        assert!(Arc::ptr_eq(
            &table,
            &held.get(&key).unwrap().indexed.unwrap()
        ));
    }

    #[tokio::test]
    async fn late_driver_follows_disk_replacement_and_retirement() {
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        let key = slice_key(&config, TARGET, RUSTC);
        let held = HeldSlices::default();
        let driver = SliceFetches::backed_by(held.clone());
        let old = test_index(vec![test_row("1111111111111111")]);
        write_cached_test_slice(&config, TARGET, RUSTC, &old)
            .await
            .unwrap();
        let stale = held
            .cached_slice(&config, TARGET, RUSTC)
            .await
            .unwrap()
            .unwrap();
        let digest = write_cached_test_slice(&config, TARGET, RUSTC, &test_index(vec![]))
            .await
            .unwrap();
        let selected = driver.install(&config, key.clone(), stale).await.unwrap();
        assert_eq!(selected.manifest_digest.as_ref(), Some(&digest));
        assert_eq!(
            selected.index.rows,
            [] as [stow_types::index::ArtifactIndexRow; 0]
        );
        assert!(!held.replaced(&key, Some(&digest)));

        let dir = slice_dir(&config, TARGET, RUSTC).unwrap();
        assert!(
            retire_pointer(&dir, read_pointer(&dir).await.unwrap())
                .await
                .unwrap()
        );
        let retired = driver
            .install(&config, key.clone(), selected)
            .await
            .unwrap();
        assert!(retired.manifest_digest.is_none());
        assert!(held.replaced(&key, Some(&digest)));
        assert!(held.get(&key).unwrap().slice.manifest_digest.is_none());
    }

    /// `HeldSlices::cached_slice` decodes once per on-disk `manifest_digest`
    /// and never touches the slice blob again while `current.json` stays on
    /// that digest, while still reloading cleanly when a newer digest commits.
    #[tokio::test]
    async fn held_slices_cached_slice_reuses_without_rereading_blob_and_reloads_on_digest_change() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let held = HeldSlices::default();

        let mut index_v1 = test_index(vec![test_row("1111111111111111")]);
        index_v1.header.row_count = 1;
        write_cached_test_slice(&config, TARGET, RUSTC, &index_v1)
            .await
            .expect("commit v1");

        let first = held
            .cached_slice(&config, TARGET, RUSTC)
            .await
            .expect("load v1")
            .expect("v1 slice");
        let digest_v1 = first.manifest_digest.clone().expect("v1 digest");

        // Corrupt the blob file while keeping `current.json` intact: a second
        // `cached_slice` call must hit memory and never read or decode the blob.
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        std::fs::write(dir.join(blob_name(&digest_v1)), b"corrupted-not-zstd")
            .expect("corrupt cached blob");

        let second = held
            .cached_slice(&config, TARGET, RUSTC)
            .await
            .expect("reuse v1 without reading blob")
            .expect("v1 slice reused");
        assert!(
            Arc::ptr_eq(&first.index, &second.index),
            "unchanged pointer digest must reuse the held IndexSlice without touching disk blob"
        );

        let mut index_v2 = test_index(vec![
            test_row("1111111111111111"),
            test_row("2222222222222222"),
        ]);
        index_v2.header.row_count = 2;
        write_cached_test_slice(&config, TARGET, RUSTC, &index_v2)
            .await
            .expect("commit v2");

        let reloaded = held
            .cached_slice(&config, TARGET, RUSTC)
            .await
            .expect("load v2")
            .expect("v2 slice");
        assert!(!Arc::ptr_eq(&first.index, &reloaded.index));
        assert_eq!(reloaded.index.rows.len(), 2);
    }

    /// `SliceFetches::cached` decodes a cached on-disk slice once per build
    /// and shares that decoded `Arc<ArtifactIndex>` with both subsequent
    /// `cached()` calls and `ensure()` while the pointer is fresh.
    #[tokio::test]
    async fn slice_fetches_cached_shares_decoded_slice_with_ensure_without_redecoding() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = test_config(tempdir.path());
        let slices = SliceFetches::default();

        let mut index_v1 = test_index(vec![test_row("1111111111111111")]);
        index_v1.header.row_count = 1;
        write_cached_test_slice(&config, TARGET, RUSTC, &index_v1)
            .await
            .expect("commit v1");

        let first = slices
            .cached(&config, TARGET, RUSTC)
            .await
            .expect("cached load")
            .expect("cached slice");
        let digest = first.manifest_digest.clone().expect("digest");

        // Corrupt the on-disk blob while keeping `current.json` fresh: both a
        // repeat `cached()` call and `ensure()` must reuse the in-memory Arc
        // rather than re-reading or re-decompressing the zstd blob.
        let dir = slice_dir(&config, TARGET, RUSTC).expect("slice dir");
        std::fs::write(dir.join(blob_name(&digest)), b"corrupted-not-zstd")
            .expect("corrupt cached blob");

        let second = slices
            .cached(&config, TARGET, RUSTC)
            .await
            .expect("cached reuse")
            .expect("cached slice reused");
        let ensured = slices
            .ensure(&config, TARGET, RUSTC)
            .await
            .expect("ensure reuses predecoded fresh slice");
        assert!(Arc::ptr_eq(&first.index, &second.index));
        assert!(Arc::ptr_eq(&first.index, &ensured.index));
    }
}
