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

use tokio::sync::OnceCell;

use crate::artifact_cache::SharedVersionLeases;
use crate::bucket_cache::BucketCacheHandles;
use crate::config::{NonAdditiveCache, StowConfig, TierStaging, default_tier_staging};
use crate::fuse_cow::FuseMount;
use crate::index::{HeldSlices, SliceFetches};
use crate::state_db::StateDb;
use crate::stats::StatsDelta;

/// The handles of one cache directory.
#[derive(Debug, Clone)]
pub struct CacheDirHandles {
    state_db: StateDb,
    trust_material: Arc<OnceCell<Arc<crate::verify::TrustMaterial>>>,
    registry_http: Arc<OnceCell<stow_oci::RegistryHttp>>,
    artifact_cache_staging: TierStaging,
    version_leases: SharedVersionLeases,
    slices: HeldSlices,
    bucket_handles: BucketCacheHandles,
    fuse_mount: Arc<std::sync::Mutex<Option<Arc<FuseMount>>>>,
    cc_cache: crate::cc::CcDaemonCache,
    build_script_cache: crate::build_script_cache::BuildScriptDaemonCache,
    toolchain_hashes: crate::toolchain::ToolchainFileHashCache,
    non_additive_cache: NonAdditiveCache,
    stats_buffer: Arc<std::sync::Mutex<StatsDelta>>,
    inflight_prefetches: crate::prefetch::InflightPrefetches,
    exec_write_gate: crate::wrapper_shim::ExecWriteGate,
}

impl Default for CacheDirHandles {
    fn default() -> Self {
        Self::with_exec_write_gate(crate::wrapper_shim::ExecWriteGate::default())
    }
}

impl CacheDirHandles {
    /// Create handles for one cache directory sharing the daemon's
    /// process-wide `exec_write_gate`.
    #[must_use]
    pub fn with_exec_write_gate(exec_write_gate: crate::wrapper_shim::ExecWriteGate) -> Self {
        Self {
            state_db: StateDb::default(),
            trust_material: Arc::default(),
            registry_http: Arc::default(),
            artifact_cache_staging: default_tier_staging(),
            version_leases: SharedVersionLeases::default(),
            slices: HeldSlices::default(),
            bucket_handles: BucketCacheHandles::default(),
            fuse_mount: Arc::default(),
            cc_cache: crate::cc::CcDaemonCache::with_exec_write_gate(exec_write_gate.clone()),
            build_script_cache:
                crate::build_script_cache::BuildScriptDaemonCache::with_exec_write_gate(
                    exec_write_gate.clone(),
                ),
            toolchain_hashes: crate::toolchain::ToolchainFileHashCache::default(),
            non_additive_cache: Arc::default(),
            stats_buffer: Arc::default(),
            inflight_prefetches: crate::prefetch::InflightPrefetches::default(),
            exec_write_gate,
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
        config.exec_write_gate = self.exec_write_gate.clone();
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
    pub async fn ensure_fuse_mounted(&self, cache_dir: &Path, enabled: bool) {
        if !enabled {
            return;
        }
        {
            let guard = self
                .fuse_mount
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_some() {
                return;
            }
        }
        let cache_dir = cache_dir.to_path_buf();
        let gate = self.exec_write_gate.clone();
        let mount = tokio::task::spawn_blocking(move || {
            crate::fuse_cow::ensure_mounted_with_gate(&cache_dir, enabled, gate)
        })
        .await
        .ok()
        .flatten();
        if let Some(mount) = mount {
            let mut guard = self
                .fuse_mount
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_none() {
                *guard = Some(mount);
            }
        }
    }

    /// Unmount any FUSE virtual copy-on-write layer held for this cache directory.
    async fn unmount_fuse(&self) {
        let mount = self
            .fuse_mount
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mount) = mount {
            let _ = tokio::task::spawn_blocking(move || drop(mount)).await;
        }
    }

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
    pub const fn build_script_cache(&self) -> &crate::build_script_cache::BuildScriptDaemonCache {
        &self.build_script_cache
    }

    /// Daemon-shared BLAKE3 file-hash memo for toolchain executables (`rustc`,
    /// `clippy-driver`) and sysroot shared libraries.
    #[must_use]
    pub const fn toolchain_hashes(&self) -> &crate::toolchain::ToolchainFileHashCache {
        &self.toolchain_hashes
    }

    /// Process-wide daemon gate coordinating executable writes with subprocess
    /// spawns on Unix.
    #[must_use]
    pub const fn exec_write_gate(&self) -> &crate::wrapper_shim::ExecWriteGate {
        &self.exec_write_gate
    }
}

/// Every cache directory's handles, created on first use. Owned by one
/// task, which hands each opening session a clone of its directory's
/// handles.
#[derive(Debug, Default)]
pub struct Resources {
    by_cache_dir: HashMap<PathBuf, CacheDirHandles>,
    exec_write_gate: crate::wrapper_shim::ExecWriteGate,
}

impl Resources {
    /// Create a resource table sharing `exec_write_gate` across every cache
    /// directory opened inside this daemon process.
    #[must_use]
    pub fn with_exec_write_gate(exec_write_gate: crate::wrapper_shim::ExecWriteGate) -> Self {
        Self {
            by_cache_dir: HashMap::new(),
            exec_write_gate,
        }
    }

    /// The handles of `cache_dir`, created the first time it is asked for.
    pub fn handles_for(&mut self, cache_dir: &Path) -> CacheDirHandles {
        let gate = self.exec_write_gate.clone();
        self.by_cache_dir
            .entry(cache_dir.to_owned())
            .or_insert_with(|| CacheDirHandles::with_exec_write_gate(gate))
            .clone()
    }

    /// Drain pending remote bucket uploads, flush buffered local usage
    /// statistics, unmount any active FUSE copy-on-write layers, then
    /// checkpoint, truncate WALs, and close every opened state/tier database.
    pub async fn checkpoint_and_close_all(&mut self) {
        let handles: Vec<(PathBuf, CacheDirHandles)> = self.by_cache_dir.drain().collect();
        futures_util::future::join_all(
            handles
                .iter()
                .map(|(_, handle)| handle.bucket_handles.drain()),
        )
        .await;
        futures_util::future::join_all(handles.iter().map(|(cache_dir, handle)| async move {
            if let Err(error) = handle.flush_stats(cache_dir).await {
                tracing::warn!(
                    cache_dir = %cache_dir.display(),
                    error = %error,
                    "failed to flush buffered local usage statistics on shutdown"
                );
            }
            handle.unmount_fuse().await;
            handle.state_db.checkpoint_and_close().await;
        }))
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
