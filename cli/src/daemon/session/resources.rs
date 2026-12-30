//! What sessions on one cache directory share, and what outlives a build.
//!
//! A config that crossed a process boundary carries none of the handles an
//! opened one holds (they are not data), so the process that runs the
//! session hands it its own. One set per cache directory: the state
//! database is one pool per directory, and two sessions with different
//! cache directories must never share a pool. The verified index slices a
//! session fetched are held here too, so the next build on the directory
//! reuses them in memory as long as the on-disk slice pointer still matches.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::OnceCell;

use crate::artifact_cache::SharedVersionLeases;
use crate::bucket_cache::BucketCacheHandles;
use crate::build_script_cache::{BuildScriptDaemonCache, BuildScriptRuntime};
use crate::config::{NonAdditiveCache, StowConfig, TierStaging, default_tier_staging};
#[cfg(target_os = "linux")]
use crate::fuse_cow::FuseMount;
use crate::index::{HeldSlices, SliceFetches};
use crate::state_db::StateDb;
use crate::stats::StatsDelta;

/// The handles of one cache directory.
#[derive(Debug, Clone)]
pub struct CacheDirHandles {
    state_db: StateDb,
    pub(super) collection: super::collection::Collection,
    trust_material: Arc<OnceCell<Arc<crate::verify::TrustMaterial>>>,
    registry_http: Arc<crate::config::RegistryClients>,
    artifact_cache_staging: TierStaging,
    version_leases: SharedVersionLeases,
    slices: HeldSlices,
    bucket_handles: BucketCacheHandles,
    #[cfg(target_os = "linux")]
    fuse_mount: Arc<tokio::sync::Mutex<Option<FuseMount>>>,
    cc_cache: crate::cc::CcDaemonCache,
    build_script_cache: BuildScriptDaemonCache,
    non_additive_cache: NonAdditiveCache,
    stats_buffer: Arc<std::sync::Mutex<StatsDelta>>,
    inflight_prefetches: crate::prefetch::InflightPrefetches,
}

impl Default for CacheDirHandles {
    fn default() -> Self {
        Self::new(Arc::default())
    }
}

impl CacheDirHandles {
    fn new(runtime: Arc<BuildScriptRuntime>) -> Self {
        Self {
            state_db: StateDb::default(),
            collection: super::collection::Collection::default(),
            trust_material: Arc::default(),
            registry_http: Arc::default(),
            artifact_cache_staging: default_tier_staging(),
            version_leases: SharedVersionLeases::default(),
            slices: HeldSlices::default(),
            bucket_handles: BucketCacheHandles::default(),
            #[cfg(target_os = "linux")]
            fuse_mount: Arc::default(),
            cc_cache: crate::cc::CcDaemonCache::with_compilers(runtime.compilers.clone()),
            build_script_cache: BuildScriptDaemonCache::new(runtime),
            non_additive_cache: Arc::default(),
            stats_buffer: Arc::default(),
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
        }
    }

    /// Give `config` these handles in place of its own.
    pub fn install(&self, config: &mut StowConfig) {
        config.state_db = self.state_db.clone();
        config.trust_material = Arc::clone(&self.trust_material);
        config.registry_http = Arc::clone(&self.registry_http);
        config.artifact_cache_staging = Arc::clone(&self.artifact_cache_staging);
        config.version_leases = self.version_leases.clone();
        config.bucket_handles = self.bucket_handles.clone();
        config.non_additive_cache = Arc::clone(&self.non_additive_cache);
        config.stats_buffer = Some(Arc::clone(&self.stats_buffer));
        config.inflight_prefetches = self.inflight_prefetches.clone();
        config.exec_write_gate = self.exec_write_gate().clone();
    }

    /// Flush buffered local usage statistics for this cache directory to
    /// `<cache_dir>/stats.json`.
    ///
    /// # Errors
    ///
    /// Whatever flushing `stats.json` fails with.
    pub async fn flush_stats(&self, cache_dir: &Path) -> stow_types::error::Result<()> {
        crate::stats::flush_stats_buffer(cache_dir, &self.stats_buffer).await
    }

    /// Mount the Linux FUSE virtual copy-on-write layer over
    /// `<cache_dir>/build-dir/` when enabled and not yet mounted.
    #[cfg(target_os = "linux")]
    pub async fn ensure_fuse_mounted(&self, cache_dir: &Path, enabled: bool) {
        if !enabled {
            return;
        }
        // Only one session may migrate and mount this directory. A deferred
        // mount (e.g. Cargo holds its lock) must remain retryable.
        let mut current = self.fuse_mount.lock().await;
        if current.as_mut().is_some_and(FuseMount::is_running) {
            return;
        }
        let cache_dir = cache_dir.to_path_buf();
        let gate = self.exec_write_gate().clone();
        let mount = tokio::task::spawn_blocking(move || {
            crate::fuse_cow::ensure_mounted_with_gate(&cache_dir, &gate)
        })
        .await
        .expect("FUSE mount task failed");
        *current = mount;
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_async, clippy::unused_self)]
    pub async fn ensure_fuse_mounted(&self, _cache_dir: &Path, _enabled: bool) {}

    /// A slice memo for one build, backed by the slices this directory's
    /// earlier builds fetched.
    #[must_use]
    pub fn slice_fetches(&self) -> SliceFetches {
        SliceFetches::backed_by(self.slices.clone())
    }

    /// The daemon-shared verified index slices and built lookup tables for
    /// this cache directory, reused across sessions as long as `current.json`
    /// still names the same manifest digest.
    #[must_use]
    pub fn held_slices(&self) -> HeldSlices {
        self.slices.clone()
    }

    /// Daemon-shared C/C++ compiler fingerprint cache and header-hash memo for
    /// this cache directory.
    #[must_use]
    pub const fn cc_cache(&self) -> &crate::cc::CcDaemonCache {
        &self.cc_cache
    }

    /// Daemon-shared build-script binary/header hash and `rustc -vV` memo for
    /// this cache directory.
    #[must_use]
    pub const fn build_script_cache(&self) -> &BuildScriptDaemonCache {
        &self.build_script_cache
    }

    pub(crate) fn compilers(&self) -> &crate::toolchain::CompilerContext {
        self.build_script_cache.compilers()
    }

    /// Process-wide daemon gate coordinating executable writes with subprocess
    /// spawns on Unix.
    #[must_use]
    pub fn exec_write_gate(&self) -> &crate::wrapper_shim::ExecWriteGate {
        self.build_script_cache.exec_write_gate()
    }
}

/// Every cache directory's handles, created on first use. Owned by one
/// task, which hands each opening session a clone of its directory's
/// handles.
#[derive(Debug, Default)]
pub struct Resources {
    by_cache_dir: HashMap<PathBuf, CacheDirHandles>,
    runtime: Arc<BuildScriptRuntime>,
}

impl Resources {
    pub(crate) fn compilers(&self) -> crate::toolchain::CompilerContext {
        self.runtime.compilers.clone()
    }

    /// The handles of `cache_dir`, created the first time it is asked for.
    pub fn handles_for(&mut self, cache_dir: &Path) -> CacheDirHandles {
        self.by_cache_dir
            .entry(cache_dir.to_owned())
            .or_insert_with(|| CacheDirHandles::new(Arc::clone(&self.runtime)))
            .clone()
    }

    /// Drain pending remote bucket uploads, flush buffered local usage
    /// statistics, unmount any active FUSE copy-on-write layers, then
    /// checkpoint, truncate WALs, and close every opened state/tier database.
    pub async fn checkpoint_and_close_all(&mut self) {
        use futures_util::StreamExt as _;

        // Each directory owns its pools. A slow sweep in one need not
        // delay the checkpoint of another. Bound concurrent closes by the host.
        let parallelism =
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        futures_util::stream::iter(self.by_cache_dir.drain())
            .for_each_concurrent(parallelism, |(cache_dir, handle)| async move {
                let started = Instant::now();
                let (uploads, collection) = tokio::join!(
                    async {
                        handle.bucket_handles.drain().await;
                        started.elapsed()
                    },
                    async {
                        handle.collection.drain().await;
                        started.elapsed()
                    }
                );
                let flushing = Instant::now();
                if let Err(error) = handle.flush_stats(&cache_dir).await {
                    tracing::warn!(
                        cache_dir = %cache_dir.display(),
                        error = %error,
                        "failed to flush buffered local usage statistics on shutdown"
                    );
                }
                #[cfg(target_os = "linux")]
                {
                    let mount = handle.fuse_mount.lock().await.take();
                    if let Some(mount) = mount {
                        mount.unmount().await;
                    }
                }
                let closing = Instant::now();
                handle.state_db.checkpoint_and_close().await;
                tracing::info!(
                    cache_dir = %cache_dir.display(),
                    ?uploads, ?collection,
                    flush_and_unmount = ?(closing - flushing),
                    catalogs = ?closing.elapsed(),
                    "cache directory closed"
                );
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::Resources;

    /// Two cache directories get two pools, and one directory always gets
    /// the same one: a database is opened for the first directory a handle
    /// is asked about and reused for whatever directory is passed after.
    #[tokio::test]
    async fn two_cache_dirs_open_their_own_state_databases() {
        let first = tempfile::tempdir().expect("first cache dir");
        let second = tempfile::tempdir().expect("second cache dir");
        let mut resources = Resources::default();
        let first_handles = resources.handles_for(first.path());
        let second_handles = resources.handles_for(second.path());
        first_handles
            .state_db
            .pool(first.path())
            .await
            .expect("open the first database");
        second_handles
            .state_db
            .pool(second.path())
            .await
            .expect("open the second database");
        assert!(crate::state_db::state_db_path(first.path()).is_file());
        assert!(crate::state_db::state_db_path(second.path()).is_file());
        // The same directory again is the same handle: it opens nothing.
        let again = resources.handles_for(first.path());
        let pool = again
            .state_db
            .pool(first.path())
            .await
            .expect("reuse the first database");
        pool.acquire().await.expect("the shared pool is open");
        first_handles.state_db.close().await;
        second_handles.state_db.close().await;
    }
}
