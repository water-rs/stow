use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use futures_util::{StreamExt, stream};

use crate::artifact_cache::{
    StagedPrefetchBundle, artifact_cache_key, commit_staged_prefetched_bundles,
    evict_entries_after_prefetch, filter_locally_cached_keys, prepare_local_cache,
    stage_prefetched_bundle_files,
};
use crate::budget::{CacheBudget, MAX_BUDGET};
use crate::config::StowConfig;
use crate::fetch::{self, BundleRef, FetchError};
use crate::index::{HeldSlices, SliceIndex};
use crate::verify;

/// Identity of a remote bundle currently being prefetched or downloaded into
/// the local `crates-io` cache.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InflightPrefetchKey {
    pub target: String,
    pub rustc_version: String,
    pub c_metadata: String,
    pub bundle_digest: String,
}

impl InflightPrefetchKey {
    #[must_use]
    pub fn new(target: &str, rustc_version: &str, c_metadata: &str, bundle_digest: &str) -> Self {
        Self {
            target: target.to_owned(),
            rustc_version: rustc_version.to_owned(),
            c_metadata: c_metadata.to_owned(),
            bundle_digest: bundle_digest.to_owned(),
        }
    }
}

/// Lifecycle state of an in-flight bundle download/prefetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InflightState {
    InFlight,
    Stored,
    Failed,
}

/// Outcome of claiming an in-flight bundle download slot.
#[derive(Debug)]
pub enum InflightSlot {
    /// Caller owns the download and must call [`InflightGuard::mark_stored`]
    /// once committed to SQLite (or drop it on failure/cancellation).
    Owner(InflightGuard),
    /// Another prefetch or wrapper is already downloading this exact key.
    Wait(tokio::sync::watch::Receiver<InflightState>),
}

/// RAII guard for an owned in-flight prefetch entry. Dropping without calling
/// [`Self::mark_stored`] marks the entry failed and wakes every waiter.
#[derive(Debug)]
pub struct InflightGuard {
    table: InflightPrefetches,
    key: InflightPrefetchKey,
    tx: tokio::sync::watch::Sender<InflightState>,
    settled: bool,
}

impl InflightGuard {
    /// Mark the bundle as committed to local SQLite and wake all waiting
    /// wrappers so they can serve straight from local cache.
    pub fn mark_stored(mut self) {
        self.settled = true;
        self.table.remove_if_same(&self.key, &self.tx);
        let _ = self.tx.send(InflightState::Stored);
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.table.remove_if_same(&self.key, &self.tx);
            let _ = self.tx.send(InflightState::Failed);
        }
    }
}

/// Cache-dir-scoped table of in-flight remote bundle fetches shared between
/// background prefetches and wrapper lookups through [`StowConfig`].
#[derive(Debug, Clone, Default)]
pub struct InflightPrefetches {
    entries: Arc<
        std::sync::Mutex<HashMap<InflightPrefetchKey, tokio::sync::watch::Sender<InflightState>>>,
    >,
}

impl InflightPrefetches {
    /// Claim `key` for fetching or subscribe to an already-active fetch for
    /// `key`.
    #[must_use]
    pub fn try_begin(&self, key: InflightPrefetchKey) -> InflightSlot {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = entries.get(&key) {
            return InflightSlot::Wait(existing.subscribe());
        }
        let (tx, _rx) = tokio::sync::watch::channel(InflightState::InFlight);
        entries.insert(key.clone(), tx.clone());
        drop(entries);
        InflightSlot::Owner(InflightGuard {
            table: self.clone(),
            key,
            tx,
            settled: false,
        })
    }

    /// Subscribe to an in-flight fetch for `key` if one is currently active.
    #[must_use]
    pub fn subscribe(
        &self,
        key: &InflightPrefetchKey,
    ) -> Option<tokio::sync::watch::Receiver<InflightState>> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.get(key).map(tokio::sync::watch::Sender::subscribe)
    }

    fn remove_if_same(
        &self,
        key: &InflightPrefetchKey,
        tx: &tokio::sync::watch::Sender<InflightState>,
    ) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entries
            .get(key)
            .is_some_and(|existing| existing.same_channel(tx))
        {
            entries.remove(key);
        }
    }
}

// One edge byte-path GET per artifact, no batch envelope: the index already
// resolved every key, so concurrency is the throughput knob — and eight was
// turning it down. A 41-crate graph is 79 artifacts and 317MB; on a 1Gbps
// link, eight in flight fetched it in 6.6s and 7.1s, thirty-two in 2.5s and
// 3.1s. That is 42MB/s against 115MB/s: the link, not the server, is
// supposed to be the limit. Sixteen and forty-eight measured inside the
// noise of thirty-two, so the curve is flat above the point where the link
// saturates; this sits in the middle of that flat.
//
// The requests are multiplexed over one HTTP/2 or HTTP/3 connection to the
// edge, so the cost of another one in flight is a stream, not a socket.
const PREFETCH_CONCURRENCY: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct PrefetchArtifact {
    pub crate_name: String,
    pub c_metadata: String,
    /// `sha256:…` digest the signed index pins for the bundle bytes.
    pub bundle_digest: String,
    pub target: String,
    pub rustc_version: String,
    pub depth: usize,
    /// Only the graph-selected target superset may widen a feature request.
    pub superset: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PrefetchSummary {
    pub already_local: usize,
    pub downloaded: usize,
    pub misses: usize,
    pub failed: usize,
    pub request_ms: u128,
    pub unpack_ms: u128,
    pub parse_ms: u128,
    pub verify_ms: u128,
    pub store_ms: u128,
}

impl PrefetchSummary {
    pub const fn total(self) -> usize {
        self.already_local + self.downloaded + self.misses + self.failed
    }
}

/// The compiler and the slices this project's verified plan can use.
/// Predictions cannot authorize an additional target or toolchain.
pub struct Scope {
    pub target: String,
    pub host: Option<String>,
    pub rustc_version: String,
    pub compiler: String,
}

impl Scope {
    fn validate(&self, requests: &[PrefetchArtifact]) -> stow_types::error::Result<()> {
        for request in requests {
            if request.target != self.target && self.host.as_ref() != Some(&request.target) {
                return Err(stow_types::stow_error!(
                    "prefetch target {} outside project {} and host {:?}",
                    request.target,
                    self.target,
                    self.host,
                ));
            }
            if request.rustc_version != self.rustc_version {
                return Err(stow_types::stow_error!(
                    "prefetch rustc mismatch: expected {}, got {}",
                    self.rustc_version,
                    request.rustc_version
                ));
            }
        }
        Ok(())
    }

    async fn index(
        &self,
        config: &StowConfig,
        held: &HeldSlices,
        missing: &[PrefetchArtifact],
        target: Option<&str>,
    ) -> stow_types::error::Result<Option<Arc<SliceIndex>>> {
        let Some(target) = target.filter(|t| missing.iter().any(|r| r.target == *t)) else {
            return Ok(None);
        };
        let index = held
            .cached_slice_index(config, target, &self.rustc_version)
            .await?;
        if let Some(index) = index {
            if index.matches_toolchain(&self.compiler) {
                return Ok(Some(index));
            }
            crate::index::drop_arc_off_worker(index);
        }
        Ok(None)
    }
}

/// Both sides share the version lease, download budget and commit queue.
struct Owners([Option<Arc<SliceIndex>>; 2]);

impl Owners {
    fn get(&self, target: &str) -> Option<&SliceIndex> {
        self.0
            .iter()
            .flatten()
            .find(|index| index.slice.index.header.target == target)
            .map(AsRef::as_ref)
    }
}

impl Drop for Owners {
    fn drop(&mut self) {
        for index in self.0.iter_mut().filter_map(Option::take) {
            crate::index::drop_arc_off_worker(index);
        }
    }
}

#[tracing::instrument(name = "stow.prefetch.warm_exact_artifacts", skip_all, fields(requests = requests.len()))]
pub async fn warm_exact_artifacts(
    config: &StowConfig,
    held: &HeldSlices,
    requests: &[PrefetchArtifact],
    budget: &CacheBudget,
    scope: &Scope,
) -> stow_types::error::Result<PrefetchSummary> {
    if requests.is_empty() {
        return Ok(PrefetchSummary::default());
    }

    scope.validate(requests)?;
    config.ensure_dirs().await?;
    let rustc_version = scope.rustc_version.as_str();
    let _version_cache_lease = prepare_local_cache(config, rustc_version).await?;
    let started = Instant::now();
    let (already_local, missing_local) =
        partition_local_requests(config, requests, rustc_version).await?;
    let missing_count = missing_local.len();
    let mut summary = PrefetchSummary {
        already_local,
        ..PrefetchSummary::default()
    };
    if missing_count > 0 {
        // A prediction can outlive the slice it was computed from. Only
        // download entries still named by the verified index.
        let (target, host) = tokio::join!(
            scope.index(config, held, &missing_local, Some(&scope.target)),
            scope.index(config, held, &missing_local, scope.host.as_deref()),
        );
        let owners = Owners([target?, host?]);
        if owners.0.iter().all(Option::is_none) {
            summary.misses = missing_count;
            return Ok(summary);
        }
        let outcome = drain_prefetch(config, &owners, missing_local, budget).await?;
        merge_summary(&mut summary, outcome);
    }
    if summary.downloaded > 0
        && let Err(error) = evict_entries_after_prefetch(config, rustc_version).await
    {
        tracing::warn!(
            error = %error,
            rustc_version = %rustc_version,
            "post-prefetch cache eviction failed"
        );
    }

    tracing::info!(
        target = %scope.target,
        rustc_version = %rustc_version,
        total = summary.total(),
        already_local = summary.already_local,
        downloaded = summary.downloaded,
        misses = summary.misses,
        failed = summary.failed,
        request_ms = summary.request_ms,
        unpack_ms = summary.unpack_ms,
        parse_ms = summary.parse_ms,
        verify_ms = summary.verify_ms,
        store_ms = summary.store_ms,
        elapsed_ms = started.elapsed().as_millis(),
        "prefetched exact stow artifacts for dependency graph"
    );

    Ok(summary)
}

/// Split already-local artifacts from missing ones with a single indexed
/// query. The pre-pass only needs a yes/no per request — loading each bundle
/// to answer it (file lock + LRU write + five SELECTs, serially) dominated
/// the whole prefetch phase on a warm cache. Returns the count already
/// local and the parsed identities still to fetch.
async fn partition_local_requests(
    config: &StowConfig,
    requests: &[PrefetchArtifact],
    rustc_version: &str,
) -> stow_types::error::Result<(usize, Vec<PrefetchArtifact>)> {
    let cache_keys = requests
        .iter()
        .map(|request| {
            (
                artifact_cache_key(&request.target, &request.c_metadata),
                request.bundle_digest.clone(),
            )
        })
        .collect::<Vec<_>>();
    let locally_cached = filter_locally_cached_keys(config, rustc_version, &cache_keys).await?;

    let mut already_local = 0;
    let mut missing_local = Vec::new();
    for (request, cache_key) in requests.iter().zip(&cache_keys) {
        if locally_cached.contains(cache_key) {
            already_local += 1;
            continue;
        }
        missing_local.push(request.clone());
    }
    Ok((already_local, missing_local))
}

/// Run the per-artifact pulls with the trust root loading beside them.
/// Pulls that miss the deadline are fetched on demand by the per-rustc
/// wrapper instead, where the latency overlaps cargo's own compilation
/// parallelism. The shared budget — not a private timer — is what keeps the
/// resolver, graph analysis, and prefetch from outlasting the build they
/// accelerate together.
struct PrefetchCommitJob {
    staged: StagedPrefetchBundle,
    guard: InflightGuard,
    done: tokio::sync::oneshot::Sender<stow_types::error::Result<u128>>,
}

/// Drain staged prefetched bundles and commit each ready micro-batch into
/// SQLite in a single transaction, waking waiting wrappers immediately upon
/// commit.
async fn run_prefetch_committer(
    config: StowConfig,
    mut rx: tokio::sync::mpsc::Receiver<PrefetchCommitJob>,
) {
    while let Some(first) = rx.recv().await {
        let mut jobs = Vec::with_capacity(PREFETCH_CONCURRENCY);
        jobs.push(first);
        while jobs.len() < PREFETCH_CONCURRENCY {
            match rx.try_recv() {
                Ok(job) => jobs.push(job),
                Err(_) => break,
            }
        }
        let commit_started = Instant::now();
        let mut staged = Vec::with_capacity(jobs.len());
        let mut waiters = Vec::with_capacity(jobs.len());
        for job in jobs {
            staged.push(job.staged);
            waiters.push((job.guard, job.done));
        }
        let results = commit_staged_prefetched_bundles(&config, staged).await;
        let commit_ms = commit_started.elapsed().as_millis();
        for ((guard, done), (_key, result)) in waiters.into_iter().zip(results) {
            match result {
                Ok(()) => {
                    guard.mark_stored();
                    let _ = done.send(Ok(commit_ms));
                }
                Err(error) => {
                    drop(guard);
                    let _ = done.send(Err(error));
                }
            }
        }
    }
}

async fn drain_prefetch(
    config: &StowConfig,
    owners: &Owners,
    missing_local: Vec<PrefetchArtifact>,
    budget: &CacheBudget,
) -> stow_types::error::Result<PrefetchSummary> {
    let missing_count = missing_local.len();
    let (commit_tx, commit_rx) =
        tokio::sync::mpsc::channel::<PrefetchCommitJob>(PREFETCH_CONCURRENCY * 2);
    let committer = tokio::spawn(run_prefetch_committer(config.clone(), commit_rx));
    let outcome = {
        let config_for_pulls = config.clone();
        let pulls = stream::iter(missing_local.into_iter().map(move |request| {
            process_prefetched_artifact(
                config_for_pulls.clone(),
                owners.get(&request.target),
                request,
                commit_tx.clone(),
            )
        }))
        .buffer_unordered(PREFETCH_CONCURRENCY);

        drain_pulls(
            pulls,
            async { verify::resolve_trust(config).await.map(|_| ()) },
            missing_count,
            budget,
        )
        .await
    };
    // Wait for any already-staged batch currently committing to SQLite so
    // files on disk are not left unrecorded when the prefetch budget ends.
    let _ = committer.await;
    outcome
}

/// Drive `pulls` beside the trust root's load. The pulls start at once and
/// the trust root loads beside their requests, so the wall time before the
/// first verification is the slower of the two instead of their sum. The
/// per-artifact allowance starts counting when the trust root is loaded:
/// that load is a one-time cost unrelated to how many artifacts this build
/// warms, and charging it to an allowance of 150ms per artifact spent the
/// allowance on setup. A trust root that cannot be loaded ends the prefetch
/// with its error, since no pull could be verified, and one that has not
/// loaded within the budget's ceiling ends it the same way: the load is a
/// network round trip, and nothing before cargo waits on one without a
/// bound (stow#701).
async fn drain_pulls<P, T>(
    mut pulls: P,
    trust: T,
    missing_count: usize,
    budget: &CacheBudget,
) -> stow_types::error::Result<PrefetchSummary>
where
    P: futures_util::Stream<Item = stow_types::error::Result<PrefetchOutcome>> + Unpin,
    T: std::future::Future<Output = stow_types::error::Result<()>>,
{
    let allowance = budget.remaining();
    let mut summary = PrefetchSummary::default();
    tokio::pin!(trust);
    let trust_deadline = tokio::time::sleep(MAX_BUDGET);
    tokio::pin!(trust_deadline);
    loop {
        tokio::select! {
            biased;
            next = pulls.next() => match next {
                Some(outcome) => record_pull(&mut summary, outcome),
                // Every pull ended without the trust root: none of them had
                // a signature to check, so nothing waits for it.
                None => return Ok(summary),
            },
            loaded = &mut trust => {
                loaded?;
                break;
            }
            () = &mut trust_deadline => {
                return Err(stow_types::stow_error!(
                    "the Sigstore trust root did not load within {}s; no prefetched artifact could be verified",
                    MAX_BUDGET.as_secs()
                ));
            }
        }
    }
    let deadline = tokio::time::Instant::now() + allowance;
    loop {
        // Explicit clock check in addition to `timeout_at`: under sustained
        // CPU saturation (dozens of verify/unpack tasks) the timer wheel can
        // fire late, but the wall clock cannot.
        if tokio::time::Instant::now() >= deadline {
            warn_deadline(&summary, missing_count, budget);
            break;
        }
        match tokio::time::timeout_at(deadline, pulls.next()).await {
            Ok(Some(outcome)) => record_pull(&mut summary, outcome),
            Ok(None) => break,
            Err(_elapsed) => {
                warn_deadline(&summary, missing_count, budget);
                break;
            }
        }
    }
    Ok(summary)
}

/// Fold one finished pull into the prefetch summary.
fn record_pull(summary: &mut PrefetchSummary, outcome: stow_types::error::Result<PrefetchOutcome>) {
    match outcome {
        Ok(PrefetchOutcome::Stored(metrics)) => {
            tracing::debug!(
                crate_name = %metrics.crate_name,
                c_metadata = %metrics.c_metadata,
                "prefetched stow artifact stored locally"
            );
            summary.parse_ms += metrics.parse_ms;
            summary.verify_ms += metrics.verify_ms;
            summary.store_ms += metrics.store_ms;
            summary.downloaded += 1;
        }
        Ok(PrefetchOutcome::Absent) => summary.misses += 1,
        Err(error) => {
            // Per artifact: `summary.failed` is what the driver warns
            // with, once per build (stow#633).
            tracing::debug!(error = %error, "prefetched stow artifact processing failed");
            summary.failed += 1;
        }
    }
}

/// Warn that the prefetch deadline cut the run short. `missing` is how many
/// artifacts were queued for download; the per-item outcomes already in
/// `summary` say how many of them actually ran, so the difference is what
/// the deadline skipped.
fn warn_deadline(summary: &PrefetchSummary, missing: usize, budget: &CacheBudget) {
    let skipped = missing.saturating_sub(summary.downloaded + summary.misses + summary.failed);
    tracing::warn!(
        skipped,
        deadline_ms = budget.total().as_millis(),
        "prefetch deadline reached; remaining artifacts will be fetched on demand"
    );
}

#[derive(Debug)]
struct PrefetchedArtifactMetrics {
    crate_name: String,
    c_metadata: String,
    parse_ms: u128,
    verify_ms: u128,
    store_ms: u128,
}

const fn merge_summary(summary: &mut PrefetchSummary, delta: PrefetchSummary) {
    summary.downloaded += delta.downloaded;
    summary.misses += delta.misses;
    summary.failed += delta.failed;
    summary.request_ms += delta.request_ms;
    summary.unpack_ms += delta.unpack_ms;
    summary.parse_ms += delta.parse_ms;
    summary.verify_ms += delta.verify_ms;
    summary.store_ms += delta.store_ms;
}

/// What one prefetched artifact came to: stored locally, or absent on the
/// edge (the index is ahead of a pruned catalog row — the wrapper's own
/// lookup will record the miss).
#[derive(Debug)]
enum PrefetchOutcome {
    Stored(PrefetchedArtifactMetrics),
    Absent,
}

/// Stream one bundle through the edge byte path, digest-checked against
/// the index, then run the same parse → identity-validate →
/// signature-verify → store pipeline the per-invocation download path
/// uses.
async fn await_coexisting_inflight(
    mut rx: tokio::sync::watch::Receiver<InflightState>,
    request: &PrefetchArtifact,
) -> stow_types::error::Result<PrefetchOutcome> {
    let state = rx
        .wait_for(|state| *state != InflightState::InFlight)
        .await
        .map_or(InflightState::Failed, |state| *state);
    match state {
        InflightState::Stored => Ok(PrefetchOutcome::Stored(PrefetchedArtifactMetrics {
            crate_name: request.crate_name.clone(),
            c_metadata: request.c_metadata.clone(),
            parse_ms: 0,
            verify_ms: 0,
            store_ms: 0,
        })),
        InflightState::Failed | InflightState::InFlight => Err(stow_types::stow_error!(
            "co-existing in-flight fetch for {} {} did not store",
            request.crate_name,
            request.c_metadata
        )),
    }
}

async fn process_prefetched_artifact(
    config: StowConfig,
    index: Option<&SliceIndex>,
    request: PrefetchArtifact,
    commit_tx: tokio::sync::mpsc::Sender<PrefetchCommitJob>,
) -> stow_types::error::Result<PrefetchOutcome> {
    let Some(index) = index else {
        return Ok(PrefetchOutcome::Absent);
    };
    let mut rows = index
        .exact_rows(&request.c_metadata)
        .filter(|row| row.bundle_digest == request.bundle_digest);
    let Some(row) = rows.next() else {
        return Ok(PrefetchOutcome::Absent);
    };
    let target = request.target.as_str();
    let rustc_version = request.rustc_version.as_str();
    let inflight_key = InflightPrefetchKey::new(
        target,
        rustc_version,
        &request.c_metadata,
        &request.bundle_digest,
    );
    let guard = match config.inflight_prefetches.try_begin(inflight_key) {
        InflightSlot::Owner(guard) => guard,
        InflightSlot::Wait(rx) => return await_coexisting_inflight(rx, &request).await,
    };
    let bundle_ref = BundleRef::from_index_row(target, rustc_version, row);
    let bytes = match fetch::download_bundle_bytes(&config, &bundle_ref).await {
        Ok(bytes) => bytes,
        Err(FetchError::NotFound) => {
            tracing::debug!(
                crate_name = %request.crate_name,
                c_metadata = %request.c_metadata,
                "prefetched stow artifact absent on the edge"
            );
            return Ok(PrefetchOutcome::Absent);
        }
        Err(error) => {
            return Err(stow_types::stow_error!(
                "fetch prefetched bundle for {} {} ({}): {error}",
                request.crate_name,
                request.c_metadata,
                request.bundle_digest
            ));
        }
    };
    let parse_started = Instant::now();
    let bundle = fetch::parse_downloaded_bundle(bytes, &request.bundle_digest)
        .await
        .map_err(|error| {
            stow_types::stow_error!(
                "parse prefetched bundle for {} {}: {error}",
                request.crate_name,
                request.c_metadata
            )
        })?;
    let parse_ms = parse_started.elapsed().as_millis();
    fetch::validate_bundle_identity(
        &bundle,
        &request.crate_name,
        &request.c_metadata,
        target,
        rustc_version,
    )
    .map_err(|error| {
        stow_types::stow_error!(
            "validate prefetched bundle for {} {}: {error}",
            request.crate_name,
            request.c_metadata
        )
    })?;
    let verify_started = Instant::now();
    verify::verify_bundle_signature(&config, &bundle)
        .await
        .map_err(|error| {
            stow_types::stow_error!(
                "verify prefetched bundle for {} {}: {error}",
                request.crate_name,
                request.c_metadata
            )
        })?;
    for invocation in std::iter::once(row).chain(rows) {
        invocation.verify_config(&bundle.manifest.config)?;
    }
    let verify_ms = verify_started.elapsed().as_millis();
    let store_ms = stage_and_commit_prefetched_bundle(
        &config,
        &bundle_ref,
        &request,
        bundle,
        guard,
        commit_tx,
    )
    .await?;
    Ok(PrefetchOutcome::Stored(PrefetchedArtifactMetrics {
        crate_name: request.crate_name,
        c_metadata: request.c_metadata,
        parse_ms,
        verify_ms,
        store_ms,
    }))
}

async fn stage_and_commit_prefetched_bundle(
    config: &StowConfig,
    bundle_ref: &BundleRef<'_>,
    request: &PrefetchArtifact,
    bundle: fetch::ArtifactBundle,
    guard: InflightGuard,
    commit_tx: tokio::sync::mpsc::Sender<PrefetchCommitJob>,
) -> stow_types::error::Result<u128> {
    let fetch_request = bundle_ref.fetch_request();
    let (marker_version, marker_policy) = verify::trust_marker_for(config);
    let stage_started = Instant::now();
    let staged = stage_prefetched_bundle_files(
        config,
        &fetch_request,
        bundle,
        marker_version,
        marker_policy,
    )
    .await
    .map_err(|error| {
        stow_types::stow_error!(
            "stage prefetched bundle for {} {}: {error}",
            request.crate_name,
            request.c_metadata
        )
    })?;
    let stage_ms = stage_started.elapsed().as_millis();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    commit_tx
        .send(PrefetchCommitJob {
            staged,
            guard,
            done: done_tx,
        })
        .await
        .map_err(|_| {
            stow_types::stow_error!(
                "prefetch committer stopped before storing {} {}",
                request.crate_name,
                request.c_metadata
            )
        })?;
    let commit_ms = done_rx
        .await
        .map_err(|_| {
            stow_types::stow_error!(
                "prefetch committer dropped result for {} {}",
                request.crate_name,
                request.c_metadata
            )
        })?
        .map_err(|error| {
            stow_types::stow_error!(
                "commit prefetched bundle for {} {}: {error}",
                request.crate_name,
                request.c_metadata
            )
        })?;
    Ok(stage_ms + commit_ms)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    #[test]
    fn only_identical_downloads_share_an_inflight_slot() {
        let table = super::InflightPrefetches::default();
        let key = |bytes| {
            super::InflightPrefetchKey::new(
                "aarch64-apple-darwin",
                "1.91.1",
                "0123456789abcdef",
                &stow_types::registry::sha256_digest(bytes),
            )
        };
        let first = table.try_begin(key(b"host"));
        assert!(matches!(first, super::InflightSlot::Owner(_)));
        assert!(matches!(
            table.try_begin(key(b"target")),
            super::InflightSlot::Owner(_)
        ));
        assert!(matches!(
            table.try_begin(key(b"host")),
            super::InflightSlot::Wait(_)
        ));
    }

    use futures_util::{StreamExt as _, stream};

    use crate::session_env::SessionEnv;

    use super::{
        CacheBudget, MAX_BUDGET, PREFETCH_CONCURRENCY, PrefetchOutcome, PrefetchedArtifactMetrics,
        drain_pulls,
    };

    type Pull =
        futures_util::future::BoxFuture<'static, stow_types::error::Result<PrefetchOutcome>>;

    fn stored(crate_name: &str) -> PrefetchOutcome {
        PrefetchOutcome::Stored(PrefetchedArtifactMetrics {
            crate_name: crate_name.to_owned(),
            c_metadata: "0123456789abcdef".to_owned(),
            parse_ms: 0,
            verify_ms: 0,
            store_ms: 0,
        })
    }

    fn pull(after: Duration, outcome: stow_types::error::Result<PrefetchOutcome>) -> Pull {
        Box::pin(async move {
            tokio::time::sleep(after).await;
            outcome
        })
    }

    fn pulls(
        pulls: Vec<Pull>,
    ) -> impl futures_util::Stream<Item = stow_types::error::Result<PrefetchOutcome>> + Unpin {
        stream::iter(pulls).buffer_unordered(PREFETCH_CONCURRENCY)
    }

    #[tokio::test(start_paused = true)]
    async fn no_pulls_never_touch_the_trust_root() {
        let summary = drain_pulls(
            pulls(Vec::new()),
            async { panic!("the trust root was loaded for a prefetch that downloads nothing") },
            0,
            &CacheBudget::for_covered_units(0, &SessionEnv::for_tests([])),
        )
        .await
        .expect("an empty prefetch drains");
        assert_eq!(summary.total(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn pulls_that_need_no_trust_root_do_not_wait_for_it() {
        let summary = drain_pulls(
            pulls(vec![
                pull(Duration::from_millis(50), Ok(PrefetchOutcome::Absent)),
                pull(Duration::from_millis(50), Ok(PrefetchOutcome::Absent)),
            ]),
            std::future::pending(),
            2,
            &CacheBudget::for_covered_units(2, &SessionEnv::for_tests([])),
        )
        .await
        .expect("absent pulls drain");
        assert_eq!(summary.misses, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_allowance_starts_when_the_trust_root_is_loaded() {
        let summary = drain_pulls(
            pulls(vec![pull(Duration::from_millis(1100), Ok(stored("demo")))]),
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(())
            },
            1,
            &CacheBudget::for_covered_units(1, &SessionEnv::for_tests([])),
        )
        .await
        .expect("the pull inside the allowance drains");
        assert_eq!(summary.downloaded, 1);
    }

    /// A pull the way a real one runs: its request takes 900ms, then its
    /// verification waits for the trust root. One after the other, the two
    /// would end at 1.9s.
    #[tokio::test(start_paused = true)]
    async fn pulls_run_while_the_trust_root_loads() {
        let entered = tokio::time::Instant::now();
        let loaded = std::sync::Arc::new(tokio::sync::Notify::new());
        let verified = std::sync::Arc::clone(&loaded);
        let requested_then_verified: Pull = Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(900)).await;
            verified.notified().await;
            Ok(stored("demo"))
        });
        let summary = drain_pulls(
            pulls(vec![requested_then_verified]),
            async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                loaded.notify_one();
                Ok(())
            },
            1,
            &CacheBudget::for_covered_units(1, &SessionEnv::for_tests([])),
        )
        .await
        .expect("the pull drains beside the trust load");
        let elapsed = entered.elapsed();
        assert_eq!(summary.downloaded, 1);
        assert!(
            elapsed >= Duration::from_secs(1),
            "the driver returned at {elapsed:?}, before the trust root's 1s load"
        );
        assert!(
            elapsed < Duration::from_secs(1) + Duration::from_millis(150),
            "the driver returned at {elapsed:?}, past the allowance after the trust load"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_pull_past_the_allowance_is_left_to_the_wrappers() {
        let entered = tokio::time::Instant::now();
        let summary = drain_pulls(
            pulls(vec![pull(Duration::from_secs(10), Ok(stored("demo")))]),
            async { Ok(()) },
            1,
            &CacheBudget::for_covered_units(1, &SessionEnv::for_tests([])),
        )
        .await
        .expect("the deadline drains");
        assert_eq!(summary.total(), 0);
        assert!(
            entered.elapsed() < Duration::from_secs(1),
            "the driver waited on a pull past its allowance"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_trust_root_that_never_loads_ends_the_prefetch_at_the_ceiling() {
        let entered = tokio::time::Instant::now();
        let error = drain_pulls(
            pulls(vec![pull(Duration::from_secs(600), Ok(stored("demo")))]),
            std::future::pending(),
            1,
            &CacheBudget::for_covered_units(1, &SessionEnv::for_tests([])),
        )
        .await
        .expect_err("a trust load without an answer ends the prefetch");
        assert_eq!(entered.elapsed(), MAX_BUDGET);
        assert!(
            error.to_string().contains("did not load"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_trust_root_that_cannot_load_ends_the_prefetch() {
        let error = drain_pulls(
            pulls(vec![pull(Duration::from_secs(10), Ok(stored("demo")))]),
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Err(stow_types::stow_error!("no trust root"))
            },
            1,
            &CacheBudget::for_covered_units(1, &SessionEnv::for_tests([])),
        )
        .await
        .expect_err("a failed trust load ends the prefetch");
        assert!(
            error.to_string().contains("no trust root"),
            "unexpected error: {error}"
        );
    }
}
