//! Scheduler in-flight reconciliation and read-only published-state drift
//! reporting (stow#526).
//!
//! Runs inside the existing watchdog cycle and feeds the `edge.reconcile_drift`
//! `Effect::Alert` signal — no separate cron, recurring DO timer, or alert
//! channel.
//!
//! In-flight reconciliation reads only `AdminStatus::in_flight`, probes each
//! persisted `github_run_id` directly under [`RECONCILE_CONCURRENCY`], binds
//! every applied completion to the row's claimed dispatch `generation`, and
//! requires full Sigstore/TUF/Fulcio/Rekor verification of the signed records
//! manifest under `TrustedWorkflow::BUILD` before applying any success.
//!
//! Published-state drift checks verified GHCR index slices (`TrustedWorkflow::INDEX`)
//! using a bounded per-slice cursor ([`PUBLISHED_DRIFT_SLICE_LIMIT`]) and probes
//! only those named `task_ids` via `GET /api/v1/admin/queue?task_ids=...`. It
//! is strictly read-only and never auto-repairs the published catalog.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize};
use stow_oci::verify::{ReleaseIdentity, Trust};
use stow_types::api::{
    AdminInFlight, AdminIndexSlice, AdminStatus, QueueSelector, QueueTask, QueueTaskStatus,
    WorkflowRunComplete,
};
use stow_types::identity::{TargetTriple, WireRustcVersion};
use stow_types::index::{ArtifactIndex, ArtifactIndexRow, index_tag};
use stow_types::records::{BuildRun, missing_records_error, records_tag};
use stow_types::registry::cache_repository;
use stow_types::transient::Backoff;
use stow_types::trusted_builder::{INDEX_WORKFLOW_FILE, ReleaseTag, TrustedWorkflow};
use time::OffsetDateTime;
#[cfg(test)]
use time::format_description::well_known::Rfc3339;
use zenwave::{Client, ResponseExt};

use crate::{Edge, github, index_cmd, queue};

/// Stated concurrency bound for direct workflow run probes, records checks,
/// and per-slice published-drift probes.
pub const RECONCILE_CONCURRENCY: usize = 16;

/// Give the scheduler alarm time to bind a new claim and settle a fresh
/// completion. A long-running build can have an old claim and a new result.
pub const RECONCILE_IN_FLIGHT_MIN_AGE: Duration = Duration::from_secs(120);

/// Maximum rows sampled per verified GHCR index slice in one watchdog cycle.
pub const PUBLISHED_DRIFT_SLICE_LIMIT: usize = 64;

/// Maximum age of an `in_progress` `index-publish.yml` run considered healthy
/// when deferring a `+1` GHCR-ahead-of-scheduler generation observation.
/// Normal publish runs finish in a few minutes; anything older than 45 minutes
/// is treated as stuck so real drift is never masked.
pub const ACTIVE_INDEX_PUBLISH_MAX_AGE: Duration = Duration::from_mins(45);

const BUILD_WORKFLOW_PATH: &str = ".github/workflows/build-crate.yml";
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const CURSOR_FILE_NAME: &str = "reconcile-published-cursor.json";

/// Direct lookup result for `GET /repos/{repo}/actions/runs/{id}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Workflow run record returned with HTTP 200.
    Found(WireRunDetails),
    /// Workflow run does not exist (HTTP 404).
    Missing,
    /// Authentication or authorization failure (HTTP 401/403 non-rate-limit).
    AuthError(String),
    /// GitHub API rate limit reached (HTTP 429 or exhausted rate-limit header).
    RateLimited(String),
    /// Any other non-2xx GitHub API error.
    ApiError { status: u16, message: String },
    /// Network, timeout, or response decode failure.
    TransportError(String),
}

/// Cryptographic records verification outcome for a successful build run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordsCheckOutcome {
    /// Records manifest exists and verified under the pinned build workflow identity.
    Verified { signed_digest: String },
    /// Records tag returned 404 (run succeeded without pushing records).
    Missing,
    /// Signature, Fulcio identity, Rekor entry, digest, or task identity check failed.
    VerificationFailed(String),
    /// Transient registry/network error while fetching records.
    TransportError(String),
}

/// Classification of one drift or error finding surfaced through `edge.reconcile_drift`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DriftKind {
    MissingRun,
    RunAuthError,
    RunRateLimited,
    RunApiError,
    RunTransportError,
    RunIdentityMismatch,
    InvalidClaimTime,
    RecordsVerificationFailed,
    RecordsTransportError,
    CompletionApplyFailed,
    IndexSliceVerificationFailed,
    IndexGenerationDrift,
    PublishedQueueDrift,
}

/// One actionable finding for the `edge.reconcile_drift` alert evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftFinding {
    pub kind: DriftKind,
    pub summary: String,
}

/// Combined outcome of one in-flight + published-state reconciliation pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub in_flight_checked: usize,
    pub applied: Vec<String>,
    pub still_active: usize,
    pub slices_checked: usize,
    pub rows_sampled: usize,
    pub findings: Vec<DriftFinding>,
}

/// Bounded per-slice cursor state for read-only published-state drift sampling.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedDriftCursor {
    pub offsets: BTreeMap<String, usize>,
}

impl PublishedDriftCursor {
    /// Select at most `limit` rows from `rows` for `slice_key` and advance
    /// the cursor for the next pass, wrapping cleanly to `0` at the end.
    pub fn select_batch<'a>(
        &mut self,
        slice_key: &str,
        rows: &'a [ArtifactIndexRow],
        limit: usize,
    ) -> &'a [ArtifactIndexRow] {
        if rows.is_empty() || limit == 0 {
            self.offsets.insert(slice_key.to_owned(), 0);
            return &[];
        }
        let start = self.offsets.get(slice_key).copied().unwrap_or(0) % rows.len();
        let end = start.saturating_add(limit).min(rows.len());
        let next = if end >= rows.len() { 0 } else { end };
        self.offsets.insert(slice_key.to_owned(), next);
        &rows[start..end]
    }

    fn load_from(path: &std::path::Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    fn save_to(&self, path: &std::path::Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_vec(self) {
            let _ = std::fs::write(path, json);
        }
    }
}

fn cursor_path() -> PathBuf {
    if let Ok(cache_dir) = std::env::var("STOW_CACHE_DIR")
        && !cache_dir.trim().is_empty()
    {
        return PathBuf::from(cache_dir).join(CURSOR_FILE_NAME);
    }
    std::env::temp_dir().join(format!("stow-admin-{CURSOR_FILE_NAME}"))
}

/// Direct workflow-run prober (by exact numeric run id only).
pub trait RunProber: Sync {
    fn probe_run(&self, run_id: u64) -> impl Future<Output = ProbeOutcome> + Send;
}

/// Cryptographic records verifier for successful build runs.
pub trait RecordsVerifier: Sync {
    fn verify_records(
        &self,
        rustc_version: &WireRustcVersion,
        task_id: &str,
        build: BuildRun,
    ) -> impl Future<Output = RecordsCheckOutcome> + Send;
}

/// Applies verified, generation-fenced completions back to the scheduler.
pub trait CompletionApplier: Sync {
    fn apply_completion(
        &self,
        report: &WorkflowRunComplete,
    ) -> impl Future<Output = stow_types::error::Result<()>> + Send;
}

/// Loads and cryptographically verifies a published GHCR index slice.
pub trait IndexSliceSource: Sync {
    fn load_verified_slice(
        &self,
        target: &TargetTriple,
        rustc_version: &WireRustcVersion,
    ) -> impl Future<Output = Result<Option<ArtifactIndex>, String>> + Send;
}

/// Read-only point probe of named task ids in the scheduler queue.
pub trait QueueProbe: Sync {
    fn probe_tasks(
        &self,
        task_ids: &[String],
    ) -> impl Future<Output = stow_types::error::Result<Vec<QueueTask>>> + Send;
}

/// Checks whether `index-publish.yml` currently has a fresh `in_progress` run.
pub trait IndexPublishProbe: Sync {
    fn has_active_index_publish(
        &self,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, String>> + Send;
}

/// Pure verification of a pulled records artifact against a Sigstore trust root
/// and the pinned [`TrustedWorkflow::BUILD`] identity.
#[must_use]
pub fn verify_pulled_records(
    pulled: &stow_oci::PulledRecords,
    trust: &Trust,
    rustc_version: &WireRustcVersion,
    task_id: &str,
    build: BuildRun,
) -> RecordsCheckOutcome {
    if pulled.task_id != task_id {
        return RecordsCheckOutcome::VerificationFailed(format!(
            "records task_id mismatch: expected {task_id}, got {}",
            pulled.task_id
        ));
    }
    let tag = records_tag(rustc_version.as_str(), task_id, build);
    let identity_reference = cache_repository(rustc_version).reference(&tag);
    match pulled.verify(
        trust,
        &identity_reference,
        &ReleaseIdentity::new(TrustedWorkflow::BUILD),
    ) {
        Ok(()) => RecordsCheckOutcome::Verified {
            signed_digest: pulled.signed_digest.clone(),
        },
        Err(error) => RecordsCheckOutcome::VerificationFailed(error.to_string()),
    }
}

/// Production direct GitHub Actions run prober (`GET /repos/{repo}/actions/runs/{id}`).
pub struct GitHubRunProber {
    api_base: String,
    token: String,
}

impl GitHubRunProber {
    pub const fn new(api_base: String, token: String) -> Self {
        Self { api_base, token }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireRunDetails {
    #[serde(with = "time::serde::rfc3339")]
    updated_at: OffsetDateTime,
    id: u64,
    display_title: String,
    status: String,
    conclusion: Option<String>,
    run_attempt: u32,
    path: String,
    event: String,
    head_branch: String,
    html_url: Option<String>,
}

impl RunProber for GitHubRunProber {
    async fn probe_run(&self, run_id: u64) -> ProbeOutcome {
        let url = format!(
            "{}/repos/{}/actions/runs/{run_id}",
            self.api_base.trim_end_matches('/'),
            github::REPO
        );
        let mut client = zenwave::client().timeout(PROBE_TIMEOUT);
        let request = match client
            .get(&url)
            .and_then(|req| req.header("Authorization", format!("Bearer {}", self.token)))
            .and_then(|req| req.header("Accept", "application/vnd.github+json"))
            .and_then(|req| req.header("User-Agent", github::USER_AGENT))
        {
            Ok(req) => req,
            Err(error) => return ProbeOutcome::TransportError(error.to_string()),
        };
        let response = match request.await {
            Ok(response) => response,
            Err(error) => return ProbeOutcome::TransportError(error.to_string()),
        };
        let status = response.status().as_u16();
        let rate_limited_header = response
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "0")
            || response.headers().contains_key("retry-after");
        let body = match response.into_bytes().await {
            Ok(bytes) => bytes,
            Err(error) => return ProbeOutcome::TransportError(error.to_string()),
        };
        match status {
            200 => match serde_json::from_slice::<WireRunDetails>(&body) {
                Ok(wire) if wire.id != run_id => ProbeOutcome::TransportError(format!(
                    "GitHub returned run {} when probing {run_id}",
                    wire.id
                )),
                Ok(wire) if wire.run_attempt == 0 => ProbeOutcome::TransportError(format!(
                    "GitHub returned invalid run_attempt 0 for run {run_id}"
                )),
                Ok(wire) => ProbeOutcome::Found(wire),
                Err(error) => {
                    ProbeOutcome::TransportError(format!("decode run {run_id} JSON: {error}"))
                }
            },
            404 => ProbeOutcome::Missing,
            429 => ProbeOutcome::RateLimited(format!(
                "HTTP 429: {}",
                String::from_utf8_lossy(&body).trim()
            )),
            401 | 403 if rate_limited_header => ProbeOutcome::RateLimited(format!(
                "HTTP {status} rate limit: {}",
                String::from_utf8_lossy(&body).trim()
            )),
            401 | 403 => ProbeOutcome::AuthError(format!(
                "HTTP {status}: {}",
                String::from_utf8_lossy(&body).trim()
            )),
            other => ProbeOutcome::ApiError {
                status: other,
                message: String::from_utf8_lossy(&body).trim().to_owned(),
            },
        }
    }
}

#[derive(Deserialize)]
struct ActivePublishRun {
    status: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    run_started_at: Option<OffsetDateTime>,
}

fn is_fresh_active_publish_run(
    status: &str,
    started_at: OffsetDateTime,
    now: OffsetDateTime,
    max_age: Duration,
) -> bool {
    if status != "in_progress" {
        return false;
    }
    let max_age = time::Duration::try_from(max_age).unwrap_or(time::Duration::MAX);
    (now - started_at) <= max_age
}

impl IndexPublishProbe for GitHubRunProber {
    async fn has_active_index_publish(&self, now: OffsetDateTime) -> Result<bool, String> {
        let path = format!(
            "/repos/{}/actions/workflows/{INDEX_WORKFLOW_FILE}/runs?status=in_progress&per_page=5",
            github::REPO
        );
        let page: github::RunsPage<ActivePublishRun> = github::get_at(
            self.api_base.trim_end_matches('/'),
            &self.token,
            &path,
            Backoff::new(),
        )
        .await
        .map_err(|error| error.to_string())?;
        Ok(page.workflow_runs.iter().any(|run| {
            let started_at = run.run_started_at.unwrap_or(run.created_at);
            is_fresh_active_publish_run(&run.status, started_at, now, ACTIVE_INDEX_PUBLISH_MAX_AGE)
        }))
    }
}

/// Production GHCR records & index verifier backed by Sigstore TUF trust root.
///
/// Reuses one [`stow_oci::RegistrySession`] per cache repository so all
/// concurrent records and slice pulls for the same rustc share one registry
/// challenge and bearer token mint (stow#1817).
pub struct OciReconcileSource {
    base: stow_oci::RegistryBase,
    http: stow_oci::RegistryHttp,
    trust: Trust,
    sessions: Mutex<HashMap<String, Arc<stow_oci::RegistrySession>>>,
}

impl OciReconcileSource {
    pub async fn live() -> stow_types::error::Result<Self> {
        let base = index_cmd::registry_base()?;
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
        let trust = stow_oci::verify::records_trust().await?;
        Ok(Self {
            base,
            http,
            trust,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    fn session_for(&self, rustc_version: &WireRustcVersion) -> Arc<stow_oci::RegistrySession> {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = Arc::clone(
            sessions
                .entry(rustc_version.as_str().to_owned())
                .or_insert_with(|| {
                    let repository = cache_repository(rustc_version);
                    Arc::new(self.base.session(&repository, &self.http))
                }),
        );
        drop(sessions);
        session
    }
}

impl RecordsVerifier for OciReconcileSource {
    async fn verify_records(
        &self,
        rustc_version: &WireRustcVersion,
        task_id: &str,
        build: BuildRun,
    ) -> RecordsCheckOutcome {
        let session = self.session_for(rustc_version);
        let tag = records_tag(rustc_version.as_str(), task_id, build);
        match stow_oci::pull_optional_records_by_tag(&session, &tag).await {
            Ok(None) => RecordsCheckOutcome::Missing,
            Ok(Some(pulled)) => {
                verify_pulled_records(&pulled, &self.trust, rustc_version, task_id, build)
            }
            Err(error) => RecordsCheckOutcome::TransportError(error.to_string()),
        }
    }
}

impl IndexSliceSource for OciReconcileSource {
    async fn load_verified_slice(
        &self,
        target: &TargetTriple,
        rustc_version: &WireRustcVersion,
    ) -> Result<Option<ArtifactIndex>, String> {
        let repository = cache_repository(rustc_version);
        let session = self.session_for(rustc_version);
        let tag = index_tag(target.as_str(), rustc_version.as_str());
        let Some(pulled) = stow_oci::pull_index(&session, target.as_str(), rustc_version.as_str())
            .await
            .map_err(|error| format!("pull index {tag}: {error}"))?
        else {
            return Ok(None);
        };
        let reference = session
            .reference(&tag)
            .map_err(|error| format!("index reference {tag}: {error}"))?;
        index_cmd::verify_artifact(
            &session,
            &self.trust,
            &reference,
            &repository.reference(&tag),
            &pulled.manifest_digest,
            TrustedWorkflow::INDEX,
        )
        .await
        .map_err(|error| format!("verify index {tag}: {error}"))?;
        let index = index_cmd::decode_published_slice(&reference, rustc_version, &pulled.bytes)
            .map_err(|error| format!("decode index {tag}: {error}"))?;
        Ok(Some(index))
    }
}

/// Edge adapter for applying reconciled completions and probing named task ids.
pub struct EdgeReconcileClient<'a>(pub &'a Edge);

impl CompletionApplier for EdgeReconcileClient<'_> {
    async fn apply_completion(
        &self,
        report: &WorkflowRunComplete,
    ) -> stow_types::error::Result<()> {
        self.0
            .post_unit("/api/v1/admin/queue/complete-run", report)
            .await
    }
}

impl QueueProbe for EdgeReconcileClient<'_> {
    async fn probe_tasks(&self, task_ids: &[String]) -> stow_types::error::Result<Vec<QueueTask>> {
        if task_ids.is_empty() {
            return Ok(Vec::new());
        }
        let selector = QueueSelector {
            task_ids: task_ids.to_vec(),
            status: None,
            target: None,
            crate_name: None,
            rustc_version: None,
            older_than_secs: None,
            limit: None,
        };
        let path = queue::selector_path(&selector)?;
        self.0.get_json(&path).await
    }
}

fn conclusion_error(run: &WireRunDetails) -> String {
    format!(
        "workflow run concluded `{}`{}",
        run.conclusion.as_deref().unwrap_or("<none>"),
        run.html_url
            .as_deref()
            .map_or_default(|url| format!(" ({url})"))
    )
}

enum InFlightStep {
    Unbound,
    StillActive,
    Applied(String),
    Finding(DriftFinding),
}

async fn settle_completed_run(
    row: &AdminInFlight,
    run: &WireRunDetails,
    verifier: &impl RecordsVerifier,
    applier: &impl CompletionApplier,
    dry_run: bool,
) -> InFlightStep {
    let run_id = run.id;
    let completion = match run.conclusion.as_deref() {
        conclusion if stow_types::rebuild::requires_records(&run.display_title, conclusion) => {
            let build = BuildRun {
                run_id,
                run_attempt: run.run_attempt,
            };
            match verifier
                .verify_records(&row.rustc_version, &row.task_id, build)
                .await
            {
                RecordsCheckOutcome::Verified { .. } => WorkflowRunComplete {
                    task_id: row.task_id.clone(),
                    success: true,
                    error: None,
                    cancelled: false,
                    github_run_id: run_id.to_string(),
                    github_run_attempt: run.run_attempt,
                    source_failure: None,
                    generation: Some(row.generation),
                },
                RecordsCheckOutcome::Missing => WorkflowRunComplete {
                    task_id: row.task_id.clone(),
                    success: false,
                    error: Some(if conclusion == Some("success") {
                        missing_records_error(&row.task_id)
                    } else {
                        conclusion_error(run)
                    }),
                    cancelled: conclusion == Some("cancelled"),
                    github_run_id: run_id.to_string(),
                    github_run_attempt: run.run_attempt,
                    source_failure: None,
                    generation: Some(row.generation),
                },
                RecordsCheckOutcome::VerificationFailed(reason) => {
                    return InFlightStep::Finding(DriftFinding {
                        kind: DriftKind::RecordsVerificationFailed,
                        summary: format!(
                            "task {} (gen {}) run {run_id} records verification failed (left unapplied): {reason}",
                            row.task_id, row.generation
                        ),
                    });
                }
                RecordsCheckOutcome::TransportError(error) => {
                    return InFlightStep::Finding(DriftFinding {
                        kind: DriftKind::RecordsTransportError,
                        summary: format!(
                            "task {} (gen {}) run {run_id} records fetch error (left unapplied): {error}",
                            row.task_id, row.generation
                        ),
                    });
                }
            }
        }
        Some("cancelled") => WorkflowRunComplete {
            task_id: row.task_id.clone(),
            success: false,
            error: Some(conclusion_error(run)),
            cancelled: true,
            github_run_id: run_id.to_string(),
            github_run_attempt: run.run_attempt,
            source_failure: None,
            generation: Some(row.generation),
        },
        _ => WorkflowRunComplete {
            task_id: row.task_id.clone(),
            success: false,
            error: Some(conclusion_error(run)),
            cancelled: false,
            github_run_id: run_id.to_string(),
            github_run_attempt: run.run_attempt,
            source_failure: None,
            generation: Some(row.generation),
        },
    };

    if !dry_run && let Err(error) = applier.apply_completion(&completion).await {
        return InFlightStep::Finding(DriftFinding {
            kind: DriftKind::CompletionApplyFailed,
            summary: format!(
                "task {} (gen {}) run {run_id} failed to apply completion: {error}",
                row.task_id, row.generation
            ),
        });
    }
    InFlightStep::Applied(row.task_id.clone())
}

fn title_matches_or_pending(run: &WireRunDetails, row: &AdminInFlight) -> bool {
    // GitHub can return the workflow name before rendering run-name.
    // Defer the title check without renewing or settling the binding.
    if run.display_title == stow_types::trusted_builder::WORKFLOW_NAME {
        return matches!(
            run.status.as_str(),
            "queued" | "waiting" | "pending" | "requested"
        );
    }
    stow_types::rebuild::matches_claim(&run.display_title, row.rustc_version.as_str(), &row.task_id)
}

async fn check_one_in_flight(
    row: &AdminInFlight,
    prober: &impl RunProber,
    verifier: &impl RecordsVerifier,
    applier: &impl CompletionApplier,
    dry_run: bool,
    cutoff: OffsetDateTime,
) -> InFlightStep {
    let Some(raw_run_id) = row.github_run_id.as_deref() else {
        // Unbound dispatch: never guess or search by title/time window.
        return InFlightStep::Unbound;
    };
    let Ok(run_id) = raw_run_id.parse::<u64>() else {
        return InFlightStep::Finding(DriftFinding {
            kind: DriftKind::RunIdentityMismatch,
            summary: format!(
                "task {} (gen {}) carries non-numeric github_run_id `{raw_run_id}`",
                row.task_id, row.generation
            ),
        });
    };
    let run = match prober.probe_run(run_id).await {
        ProbeOutcome::Found(run) => run,
        ProbeOutcome::Missing => {
            return InFlightStep::Finding(DriftFinding {
                kind: DriftKind::MissingRun,
                summary: format!(
                    "task {} (gen {}) workflow run {run_id} returned 404 (not found)",
                    row.task_id, row.generation
                ),
            });
        }
        ProbeOutcome::AuthError(message) => {
            return InFlightStep::Finding(DriftFinding {
                kind: DriftKind::RunAuthError,
                summary: format!(
                    "task {} (gen {}) run {run_id} auth error: {message}",
                    row.task_id, row.generation
                ),
            });
        }
        ProbeOutcome::RateLimited(message) => {
            return InFlightStep::Finding(DriftFinding {
                kind: DriftKind::RunRateLimited,
                summary: format!(
                    "task {} (gen {}) run {run_id} rate-limited: {message}",
                    row.task_id, row.generation
                ),
            });
        }
        ProbeOutcome::ApiError { status, message } => {
            return InFlightStep::Finding(DriftFinding {
                kind: DriftKind::RunApiError,
                summary: format!(
                    "task {} (gen {}) run {run_id} GitHub API HTTP {status}: {message}",
                    row.task_id, row.generation
                ),
            });
        }
        ProbeOutcome::TransportError(message) => {
            return InFlightStep::Finding(DriftFinding {
                kind: DriftKind::RunTransportError,
                summary: format!(
                    "task {} (gen {}) run {run_id} transport error: {message}",
                    row.task_id, row.generation
                ),
            });
        }
    };

    if run.id != run_id
        || run.path != BUILD_WORKFLOW_PATH
        || run.event != "workflow_dispatch"
        || run.head_branch.parse::<ReleaseTag>().is_err()
        || !title_matches_or_pending(&run, row)
    {
        return InFlightStep::Finding(DriftFinding {
            kind: DriftKind::RunIdentityMismatch,
            summary: format!(
                "task {} (gen {}) run {run_id} failed identity check (path={}, event={}, head_branch={}, title={:?})",
                row.task_id,
                row.generation,
                run.path,
                run.event,
                run.head_branch,
                run.display_title
            ),
        });
    }

    match run.status.as_str() {
        "queued" | "in_progress" | "waiting" | "pending" | "requested" => InFlightStep::StillActive,
        "completed" if run.updated_at > cutoff => InFlightStep::StillActive,
        "completed" => settle_completed_run(row, &run, verifier, applier, dry_run).await,
        other => InFlightStep::Finding(DriftFinding {
            kind: DriftKind::RunIdentityMismatch,
            summary: format!(
                "task {} (gen {}) run {run_id} has unexpected status `{other}`",
                row.task_id, row.generation
            ),
        }),
    }
}

/// Reconcile ONLY the current `in_flight` rows directly by persisted run id
/// under [`RECONCILE_CONCURRENCY`].
#[cfg(test)]
pub async fn reconcile_in_flight(
    in_flight: &[AdminInFlight],
    prober: &impl RunProber,
    verifier: &impl RecordsVerifier,
    applier: &impl CompletionApplier,
    dry_run: bool,
    report: &mut ReconcileReport,
) {
    reconcile_in_flight_at(
        in_flight,
        prober,
        verifier,
        applier,
        dry_run,
        OffsetDateTime::now_utc(),
        Duration::ZERO,
        report,
    )
    .await;
}

/// Reconcile `in_flight` rows whose `claimed_at` is at least `min_age` older
/// than `now`, treating younger bound rows as still active without probing
/// GitHub or GHCR. Leave recent completions to normal batch settlement.
#[expect(
    clippy::too_many_arguments,
    reason = "reconciliation takes explicit seams and clock/grace parameters for deterministic tests"
)]
pub async fn reconcile_in_flight_at(
    in_flight: &[AdminInFlight],
    prober: &impl RunProber,
    verifier: &impl RecordsVerifier,
    applier: &impl CompletionApplier,
    dry_run: bool,
    now: OffsetDateTime,
    min_age: Duration,
    report: &mut ReconcileReport,
) {
    let cutoff = now - min_age;
    let mut eligible = Vec::with_capacity(in_flight.len());
    for row in in_flight {
        if row.github_run_id.is_none() {
            continue;
        }
        // The scheduler's format_utc emits a SQLite timestamp in UTC.
        let Ok(claimed) = time::PrimitiveDateTime::parse(
            &row.claimed_at,
            time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]"),
        ) else {
            report.findings.push(DriftFinding {
                kind: DriftKind::InvalidClaimTime,
                summary: format!(
                    "task {} has invalid claim time {:?}",
                    row.task_id, row.claimed_at
                ),
            });
            continue;
        };
        if claimed.assume_utc() > cutoff {
            report.still_active += 1;
            continue;
        }
        eligible.push(row);
    }

    let results: Vec<InFlightStep> = futures_util::stream::iter(eligible)
        .map(|row| check_one_in_flight(row, prober, verifier, applier, dry_run, cutoff))
        .buffer_unordered(RECONCILE_CONCURRENCY)
        .collect()
        .await;

    for step in results {
        match step {
            InFlightStep::Unbound => {}
            InFlightStep::StillActive => {
                report.in_flight_checked += 1;
                report.still_active += 1;
            }
            InFlightStep::Applied(task_id) => {
                report.in_flight_checked += 1;
                report.applied.push(task_id);
            }
            InFlightStep::Finding(finding) => {
                report.in_flight_checked += 1;
                report.findings.push(finding);
            }
        }
    }
}

struct PublishedProbe {
    slice_key: String,
    task_ids: Vec<String>,
    index: ArtifactIndex,
}

impl PublishedProbe {
    // A sampled row selects a task. Its other required shapes can be
    // anywhere in the same signed slice, including outside this batch.
    fn covered_tasks<'a>(
        &self,
        tasks: &'a [QueueTask],
    ) -> stow_types::error::Result<Vec<&'a QueueTask>> {
        let held: HashMap<_, _> = tasks
            .iter()
            .filter(|task| {
                task.status != QueueTaskStatus::Completed
                    && !self.index.outputs.missing.contains_key(&task.task_id)
            })
            .map(|task| (task.task_id.as_str(), task))
            .collect();
        if held.is_empty() {
            return Ok(Vec::new());
        }
        let names: std::collections::HashSet<_> =
            held.values().map(|task| &task.crate_name).collect();
        let covered = crate::manual::covered_slice_nodes(
            self.index
                .rows
                .iter()
                .filter(|row| names.contains(&row.crate_name)),
            &self.index.header.target,
            &self.index.header.rustc_version,
            |id| held.get(id).map_or_default(|task| task.explicit_spelling),
            self.index
                .local_programs
                .iter()
                .filter(|program| names.contains(&program.node.crate_name)),
        )?;
        Ok(covered
            .iter()
            .filter_map(|id| held.get(id.as_str()).copied())
            .collect())
    }
}

fn fold_published_probe_results(
    pending_probes: Vec<PublishedProbe>,
    probe_results: Vec<stow_types::error::Result<Vec<QueueTask>>>,
    report: &mut ReconcileReport,
) {
    for (probe, result) in pending_probes.into_iter().zip(probe_results) {
        let slice_key = &probe.slice_key;
        match result {
            Ok(tasks) => match probe.covered_tasks(&tasks) {
                Ok(covered) => {
                    for task in covered {
                        report.findings.push(DriftFinding {
                            kind: DriftKind::PublishedQueueDrift,
                            summary: format!(
                                "{slice_key}: published task {} is still `{}` in scheduler queue",
                                task.task_id,
                                task.status.as_str()
                            ),
                        });
                    }
                }
                Err(error) => report.findings.push(DriftFinding {
                    kind: DriftKind::IndexSliceVerificationFailed,
                    summary: format!("{slice_key}: invalid published coverage: {error}"),
                }),
            },
            Err(error) => {
                report.findings.push(DriftFinding {
                    kind: DriftKind::IndexSliceVerificationFailed,
                    summary: format!("{slice_key}: queue probe failed: {error}"),
                });
            }
        }
    }
}

async fn should_defer_plus_one_generation(
    ghcr_gen: i64,
    scheduler_gen: i64,
    active_index_publish: &mut Option<bool>,
    index_publish_probe: &impl IndexPublishProbe,
    now: OffsetDateTime,
) -> bool {
    if scheduler_gen
        .checked_add(1)
        .is_none_or(|next| ghcr_gen != next)
    {
        return false;
    }
    if let Some(active) = *active_index_publish {
        return active;
    }
    let active = match index_publish_probe.has_active_index_publish(now).await {
        Ok(active) => active,
        Err(error) => {
            tracing::warn!(
                %error,
                "active index-publish.yml probe failed; reporting +1 generation drift"
            );
            false
        }
    };
    *active_index_publish = Some(active);
    active
}

/// Read-only published-state drift report against verified GHCR index slices
/// using a bounded per-slice cursor (`slice_limit` rows per slice).
///
/// Slice verification and queue probes run concurrently under
/// [`RECONCILE_CONCURRENCY`] while cursor advances and findings stay in the
/// input slice order. When GHCR is ahead of the scheduler by exactly `+1`
/// generation, `index_publish_probe` is checked lazily (at most once per pass)
/// and that `+1` delta is deferred while a fresh `index-publish.yml` run is
/// actively `in_progress`.
#[expect(
    clippy::too_many_arguments,
    reason = "reconciliation takes explicit seams and clock parameters for deterministic tests"
)]
pub async fn reconcile_published_drift(
    slices: &[AdminIndexSlice],
    slice_source: &impl IndexSliceSource,
    queue_probe: &impl QueueProbe,
    index_publish_probe: &impl IndexPublishProbe,
    now: OffsetDateTime,
    cursor: &mut PublishedDriftCursor,
    slice_limit: usize,
    report: &mut ReconcileReport,
) {
    let loaded: Vec<Result<Option<ArtifactIndex>, String>> = futures_util::stream::iter(slices)
        .map(|slice| slice_source.load_verified_slice(&slice.target, &slice.rustc_version))
        .buffered(RECONCILE_CONCURRENCY)
        .collect()
        .await;

    let mut active_index_publish: Option<bool> = None;
    let mut pending_probes = Vec::new();
    for (slice, outcome) in slices.iter().zip(loaded) {
        let slice_key = format!("{}/{}", slice.target, slice.rustc_version);
        if let Some(staged) = slice.staged_generation {
            report.findings.push(DriftFinding {
                kind: DriftKind::IndexGenerationDrift,
                summary: format!(
                    "{slice_key}: staged full-report generation {staged} pending (live generation {})",
                    slice.generation
                ),
            });
        }
        let index = match outcome {
            Ok(Some(index)) => index,
            Ok(None) => {
                if slice.generation > 0 {
                    report.findings.push(DriftFinding {
                        kind: DriftKind::IndexGenerationDrift,
                        summary: format!(
                            "{slice_key}: GHCR index slice missing while scheduler reports generation {}",
                            slice.generation
                        ),
                    });
                }
                continue;
            }
            Err(error) => {
                report.findings.push(DriftFinding {
                    kind: DriftKind::IndexSliceVerificationFailed,
                    summary: format!("{slice_key}: {error}"),
                });
                continue;
            }
        };
        report.slices_checked += 1;
        let ghcr_gen = index.header.generation;
        if ghcr_gen != slice.generation {
            if should_defer_plus_one_generation(
                ghcr_gen,
                slice.generation,
                &mut active_index_publish,
                index_publish_probe,
                now,
            )
            .await
            {
                tracing::info!(
                    slice = %slice_key,
                    ghcr_gen,
                    scheduler_gen = slice.generation,
                    "deferring +1 index generation delta while index-publish.yml is in progress"
                );
            } else {
                report.findings.push(DriftFinding {
                    kind: DriftKind::IndexGenerationDrift,
                    summary: format!(
                        "{slice_key}: GHCR generation {ghcr_gen} != scheduler generation {}",
                        slice.generation
                    ),
                });
            }
        }

        let batch = cursor.select_batch(&slice_key, &index.rows, slice_limit);
        let mut task_ids = Vec::with_capacity(batch.len());
        for row in batch {
            match index.row_task_id(row) {
                Ok(task_id) => task_ids.push(task_id),
                Err(error) => report.findings.push(DriftFinding {
                    kind: DriftKind::IndexSliceVerificationFailed,
                    summary: format!("{slice_key}: malformed index row: {error}"),
                }),
            }
        }
        report.rows_sampled += task_ids.len();
        if !task_ids.is_empty() {
            pending_probes.push(PublishedProbe {
                slice_key,
                task_ids,
                index,
            });
        }
    }

    let probe_results: Vec<stow_types::error::Result<Vec<QueueTask>>> =
        futures_util::stream::iter(&pending_probes)
            .map(|probe| queue_probe.probe_tasks(&probe.task_ids))
            .buffered(RECONCILE_CONCURRENCY)
            .collect()
            .await;

    fold_published_probe_results(pending_probes, probe_results, report);
}

/// Run the watchdog's full in-flight + published-state reconciliation pass.
///
/// # Errors
/// Fails only if the GitHub API base or Sigstore trust root cannot be initialized.
pub async fn run_watchdog_reconcile(
    edge: &Edge,
    gh_token: &str,
    status: &AdminStatus,
    now: OffsetDateTime,
    dry_run: bool,
) -> stow_types::error::Result<ReconcileReport> {
    let api_base = github::api_base()?;
    let prober = GitHubRunProber::new(api_base, gh_token.to_owned());
    let oci = OciReconcileSource::live().await?;
    let edge_client = EdgeReconcileClient(edge);
    let path = cursor_path();
    let mut cursor = PublishedDriftCursor::load_from(&path);
    let mut in_flight_report = ReconcileReport::default();
    let mut published_report = ReconcileReport::default();

    futures_util::future::join(
        reconcile_in_flight_at(
            &status.in_flight,
            &prober,
            &oci,
            &edge_client,
            dry_run,
            now,
            RECONCILE_IN_FLIGHT_MIN_AGE,
            &mut in_flight_report,
        ),
        reconcile_published_drift(
            &status.index_slices,
            &oci,
            &edge_client,
            &prober,
            now,
            &mut cursor,
            PUBLISHED_DRIFT_SLICE_LIMIT,
            &mut published_report,
        ),
    )
    .await;

    if !dry_run {
        cursor.save_to(&path);
    }

    let mut report = in_flight_report;
    report.slices_checked = published_report.slices_checked;
    report.rows_sampled = published_report.rows_sampled;
    report.findings.extend(published_report.findings);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    use base64::Engine as _;
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
        PublicKeyData as _, SanType,
    };
    use sha2::{Digest as _, Sha256};
    use stow_oci::PulledRecords;
    use stow_oci::verify::{Trust, TrustMaterial};
    use stow_types::api::{
        AdminInFlight, AdminIndexSlice, QueueTask, QueueTaskStatus, TaskLane, WorkflowRunComplete,
    };
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, FeaturesJson, TargetTriple,
        WireRustcVersion,
    };
    use stow_types::index::{
        ARTIFACT_INDEX_FORMAT_VERSION, ArtifactIndex, ArtifactIndexHeader, ArtifactIndexRow,
    };
    use stow_types::node_profile::NodeProfile;
    use stow_types::platform::Profile;
    use stow_types::public_cache::{UnitInvocation, UnitKind, UnitShape, UnitSide};
    use stow_types::records::{
        BuildRecords, BuildRun, RECORDS_ARTIFACT_TYPE, RECORDS_CONFIG_MEDIA_TYPE,
        RECORDS_TASK_ID_ANNOTATION, RecordsSignature, RecordsSignatureEnvelope, records_tag,
    };
    use stow_types::registry::{cache_repository, sha256_digest};
    use stow_types::trusted_builder::CERTIFICATE_ISSUER;
    const RELEASE_TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));

    use super::*;

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const RUSTC: &str = "1.99.0";
    const NOT_BEFORE: i64 = 1_760_000_000;
    const NOT_AFTER: i64 = 1_760_000_600;
    const REKOR_LOG_ID: &str = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d";

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct RekorPayload {
        body: String,
        integrated_time: i64,
        #[serde(rename = "logID")]
        log_id: String,
        log_index: i64,
    }

    struct MiniSigstore {
        trust: Trust,
        ca: CertifiedIssuer<'static, KeyPair>,
        rekor_key: KeyPair,
    }

    impl MiniSigstore {
        fn new() -> Self {
            let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ca key");
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            ca_params.not_before =
                time::OffsetDateTime::from_unix_timestamp(NOT_BEFORE - 86_400).expect("nb");
            ca_params.not_after =
                time::OffsetDateTime::from_unix_timestamp(NOT_AFTER + 86_400).expect("na");
            let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca");
            let rekor_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("rekor key");
            let trust = TrustMaterial::from_mock_sigstore(
                &[ca.der().clone().into_owned()],
                &[(REKOR_LOG_ID.to_owned(), rekor_key.subject_public_key_info())],
            )
            .expect("mock trust");
            Self {
                trust: Trust::GithubCi(std::sync::Arc::new(trust)),
                ca,
                rekor_key,
            }
        }

        fn issue_leaf(&self, san_uri: &str, issuer: &str) -> (KeyPair, String) {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
            params.subject_alt_names = vec![SanType::URI(san_uri.try_into().expect("uri"))];
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
            params.custom_extensions = vec![CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 1],
                issuer.as_bytes().to_vec(),
            )];
            params.not_before = time::OffsetDateTime::from_unix_timestamp(NOT_BEFORE).expect("nb");
            params.not_after = time::OffsetDateTime::from_unix_timestamp(NOT_AFTER).expect("na");
            let cert = params.signed_by(&key, &self.ca).expect("sign leaf");
            (key, cert.pem())
        }

        fn sign_pulled_records(
            &self,
            rustc_version: &WireRustcVersion,
            task_id: &str,
            build: BuildRun,
            san_uri: &str,
            signed_digest_override: Option<&str>,
            tamper_signature: bool,
        ) -> PulledRecords {
            let (leaf_key, leaf_pem) = self.issue_leaf(san_uri, CERTIFICATE_ISSUER);
            let signed_manifest = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "artifactType": RECORDS_ARTIFACT_TYPE,
                "config": {
                    "mediaType": RECORDS_CONFIG_MEDIA_TYPE,
                    "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
                    "size": 2
                },
                "layers": [{
                    "mediaType": RECORDS_ARTIFACT_TYPE,
                    "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 16
                }],
                "annotations": {
                    RECORDS_TASK_ID_ANNOTATION: task_id
                }
            })
            .to_string();
            let actual_digest = sha256_digest(signed_manifest.as_bytes());
            let payload_digest = signed_digest_override.unwrap_or(&actual_digest);
            let tag = records_tag(rustc_version.as_str(), task_id, build);
            let oci_ref = cache_repository(rustc_version).reference(&tag);
            let payload = serde_json::to_vec(&serde_json::json!({
                "critical": {
                    "type": "cosign container image signature",
                    "image": { "docker-manifest-digest": payload_digest },
                    "identity": { "docker-reference": oci_ref }
                },
                "optional": null
            }))
            .expect("payload");
            let mut sig = rcgen::SigningKey::sign(&leaf_key, &payload).expect("sign");
            let body = serde_json::json!({
                "apiVersion": "0.0.1",
                "kind": "hashedrekord",
                "spec": {
                    "data": { "hash": { "algorithm": "sha256", "value": hex::encode(Sha256::digest(&payload)) } },
                    "signature": {
                        "content": b64(&sig),
                        "publicKey": { "content": b64(leaf_pem.as_bytes()) }
                    }
                }
            });
            // Keys in exact alphabetical order for canonical JSON SET signing.
            let rekor_payload = RekorPayload {
                body: b64(body.to_string().as_bytes()),
                integrated_time: NOT_BEFORE + 30,
                log_id: REKOR_LOG_ID.to_owned(),
                log_index: 1,
            };
            let canonical = serde_json::to_vec(&rekor_payload).expect("canonical");
            let set = rcgen::SigningKey::sign(&self.rekor_key, &canonical).expect("set");
            let rekor_bundle_json = serde_json::json!({
                "SignedEntryTimestamp": b64(&set),
                "Payload": rekor_payload,
            })
            .to_string();
            if tamper_signature {
                sig[0] ^= 0xff;
            }
            let envelope = RecordsSignatureEnvelope {
                signed_manifest,
                signatures: vec![RecordsSignature {
                    payload: String::from_utf8(payload).expect("utf8 payload"),
                    signature: b64(&sig),
                    certificate_pem: leaf_pem,
                    rekor_bundle_json: Some(rekor_bundle_json),
                }],
            };
            PulledRecords {
                records: BuildRecords::default(),
                oci_reference: oci_ref,
                manifest_digest: actual_digest.clone(),
                signed_digest: actual_digest,
                task_id: task_id.to_owned(),
                envelope,
            }
        }
    }

    fn in_flight_row(
        task_id: &str,
        run_id: Option<u64>,
        generation: u64,
        claimed_at: &str,
    ) -> AdminInFlight {
        AdminInFlight {
            task_id: task_id.to_owned(),
            crate_name: CrateName::parse("serde").expect("crate"),
            version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            target: TARGET.parse().expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            status: QueueTaskStatus::Running,
            attempt: 1,
            dispatch_attempts: 1,
            claimed_at: claimed_at.to_owned(),
            github_run_id: run_id.map(|id| id.to_string()),
            generation,
        }
    }

    fn run_details(
        run_id: u64,
        task_id: &str,
        status: &str,
        conclusion: Option<&str>,
    ) -> WireRunDetails {
        WireRunDetails {
            updated_at: OffsetDateTime::UNIX_EPOCH,
            id: run_id,
            display_title: format!("{RUSTC}-{task_id}"),
            status: status.to_owned(),
            conclusion: conclusion.map(str::to_owned),
            run_attempt: 1,
            path: BUILD_WORKFLOW_PATH.to_owned(),
            event: "workflow_dispatch".to_owned(),
            head_branch: RELEASE_TAG.to_owned(),
            html_url: Some(format!(
                "https://github.com/water-rs/stow/actions/runs/{run_id}"
            )),
        }
    }

    struct StubProber {
        outcomes: HashMap<u64, ProbeOutcome>,
        probed_ids: Mutex<Vec<u64>>,
    }

    impl StubProber {
        fn new(outcomes: HashMap<u64, ProbeOutcome>) -> Self {
            Self {
                outcomes,
                probed_ids: Mutex::new(Vec::new()),
            }
        }
    }

    impl RunProber for StubProber {
        fn probe_run(&self, run_id: u64) -> impl Future<Output = ProbeOutcome> + Send {
            self.probed_ids.lock().expect("lock").push(run_id);
            std::future::ready(
                self.outcomes
                    .get(&run_id)
                    .cloned()
                    .unwrap_or(ProbeOutcome::Missing),
            )
        }
    }

    struct StubVerifier {
        outcomes: HashMap<String, RecordsCheckOutcome>,
    }

    impl RecordsVerifier for StubVerifier {
        fn verify_records(
            &self,
            _rustc_version: &WireRustcVersion,
            task_id: &str,
            _build: BuildRun,
        ) -> impl Future<Output = RecordsCheckOutcome> + Send {
            std::future::ready(
                self.outcomes
                    .get(task_id)
                    .cloned()
                    .unwrap_or(RecordsCheckOutcome::Missing),
            )
        }
    }

    struct RecordingApplier {
        applied: Mutex<Vec<WorkflowRunComplete>>,
    }

    impl RecordingApplier {
        fn new() -> Self {
            Self {
                applied: Mutex::new(Vec::new()),
            }
        }

        fn take(&self) -> Vec<WorkflowRunComplete> {
            self.applied.lock().expect("lock").clone()
        }
    }

    impl CompletionApplier for RecordingApplier {
        fn apply_completion(
            &self,
            report: &WorkflowRunComplete,
        ) -> impl Future<Output = stow_types::error::Result<()>> + Send {
            self.applied.lock().expect("lock").push(report.clone());
            std::future::ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_pending_workflow_name_cannot_settle_a_completed_claim() {
        let row = in_flight_row("member", Some(101), 1, "2026-01-01 00:00:00");
        for status in ["queued", "completed"] {
            let mut run = run_details(101, "member", status, None);
            run.display_title = stow_types::trusted_builder::WORKFLOW_NAME.into();
            let prober = StubProber::new(HashMap::from([(101, ProbeOutcome::Found(run))]));
            let verifier = StubVerifier {
                outcomes: HashMap::new(),
            };
            let applier = RecordingApplier::new();
            let mut report = ReconcileReport::default();
            reconcile_in_flight(
                std::slice::from_ref(&row),
                &prober,
                &verifier,
                &applier,
                false,
                &mut report,
            )
            .await;
            assert!(applier.take().is_empty());
            assert_eq!(report.findings.is_empty(), status == "queued");
            assert_eq!(report.still_active, usize::from(status == "queued"));
        }
    }

    #[tokio::test]
    async fn shared_rebuild_settles_only_the_members_with_proven_outcomes() {
        use base64::Engine as _;
        let ids = ["good", "missing", "unverified", "unrelated"];
        let claims = ids.map(|id| in_flight_row(id, Some(101), 1, "2026-01-01 00:00:00"));
        let keys = ids[..3]
            .iter()
            .flat_map(|id| stow_types::rebuild::key(id))
            .collect::<Vec<_>>();
        let title = format!(
            "rb-x86_64_unknown_linux_gnu-{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(keys)
        );
        let verifier = StubVerifier {
            outcomes: HashMap::from([
                (
                    "good".into(),
                    RecordsCheckOutcome::Verified {
                        signed_digest: "sha256:1".into(),
                    },
                ),
                (
                    "unverified".into(),
                    RecordsCheckOutcome::VerificationFailed("signature".into()),
                ),
            ]),
        };
        for conclusion in ["success", "failure", "cancelled"] {
            let run = run_details(101, &title, "completed", Some(conclusion));
            let prober = StubProber::new(HashMap::from([(101, ProbeOutcome::Found(run))]));
            let applier = RecordingApplier::new();
            let mut report = ReconcileReport::default();
            reconcile_in_flight(&claims, &prober, &verifier, &applier, false, &mut report).await;
            let results = applier.take();
            assert_eq!(results.len(), 2);
            assert!(
                results
                    .iter()
                    .any(|r| r.task_id == "good" && r.success && !r.cancelled)
            );
            assert!(results.iter().any(|r| r.task_id == "missing"
                && !r.success
                && r.cancelled == (conclusion == "cancelled")));
            assert_eq!(report.findings.len(), 2);
            for kind in [
                DriftKind::RecordsVerificationFailed,
                DriftKind::RunIdentityMismatch,
            ] {
                assert!(report.findings.iter().any(|f| f.kind == kind));
            }
        }
    }

    /// Regression: mixed-age tasks (hours old + seconds old) are each probed
    /// directly by persisted run id with no global time window.
    #[tokio::test]
    async fn mixed_age_in_flight_tasks_reconcile_independently_by_run_id() {
        let old_task = "serde-1.0.0-old-x86_64_unknown_linux_gnu-1_99_0-d0";
        let young_task = "serde-1.0.0-young-x86_64_unknown_linux_gnu-1_99_0-d1";
        let in_flight = vec![
            in_flight_row(old_task, Some(101), 1, "2026-01-01 00:00:00"),
            in_flight_row(young_task, Some(102), 2, "2026-11-29 23:59:00"),
        ];
        let prober = StubProber::new(HashMap::from([
            (
                101,
                ProbeOutcome::Found(run_details(101, old_task, "completed", Some("success"))),
            ),
            (
                102,
                ProbeOutcome::Found(run_details(102, young_task, "completed", Some("success"))),
            ),
        ]));
        let verifier = StubVerifier {
            outcomes: HashMap::from([
                (
                    old_task.to_owned(),
                    RecordsCheckOutcome::Verified {
                        signed_digest: "sha256:1".to_owned(),
                    },
                ),
                (
                    young_task.to_owned(),
                    RecordsCheckOutcome::Verified {
                        signed_digest: "sha256:2".to_owned(),
                    },
                ),
            ]),
        };
        let applier = RecordingApplier::new();
        let mut report = ReconcileReport::default();

        reconcile_in_flight(&in_flight, &prober, &verifier, &applier, false, &mut report).await;

        assert_eq!(report.in_flight_checked, 2);
        assert_eq!(report.findings, []);
        let recorded = applier.take();
        assert_eq!(recorded.len(), 2);
        let seen_ids: HashSet<u64> = prober
            .probed_ids
            .lock()
            .expect("lock")
            .iter()
            .copied()
            .collect();
        assert_eq!(seen_ids, HashSet::from([101, 102]));
    }

    /// Regression: two dispatches of one task bind any completion strictly to
    /// the current generation; a prior completed run is never probed or applied
    /// against the later retry.
    #[tokio::test]
    async fn two_dispatches_of_one_task_bind_completion_to_generation() {
        let task_id = "serde-1.0.0-retry-x86_64_unknown_linux_gnu-1_99_0-d2";
        // Generation 1 (run 501) finished earlier; generation 2 (run 502) is live.
        let in_flight = vec![in_flight_row(task_id, Some(502), 2, "2026-11-29 12:00:00")];
        let prober = StubProber::new(HashMap::from([
            (
                501,
                ProbeOutcome::Found(run_details(501, task_id, "completed", Some("failure"))),
            ),
            (
                502,
                ProbeOutcome::Found(run_details(502, task_id, "completed", Some("success"))),
            ),
        ]));
        let verifier = StubVerifier {
            outcomes: HashMap::from([(
                task_id.to_owned(),
                RecordsCheckOutcome::Verified {
                    signed_digest: "sha256:ok".to_owned(),
                },
            )]),
        };
        let applier = RecordingApplier::new();
        let mut report = ReconcileReport::default();

        reconcile_in_flight(&in_flight, &prober, &verifier, &applier, false, &mut report).await;

        assert_eq!(*prober.probed_ids.lock().expect("lock"), vec![502]);
        let recorded = applier.take();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].github_run_id, "502");
        assert_eq!(recorded[0].generation, Some(2));
        assert!(recorded[0].success);
    }

    /// Regression: delayed completion stays active on pass 1 and applies once
    /// the workflow finishes on pass 2.
    #[tokio::test]
    async fn delayed_completion_waits_while_active_then_applies() {
        let task_id = "serde-1.0.0-delay-x86_64_unknown_linux_gnu-1_99_0-d3";
        let in_flight = vec![in_flight_row(task_id, Some(601), 7, "2026-11-29 12:00:00")];
        let verifier = StubVerifier {
            outcomes: HashMap::from([(
                task_id.to_owned(),
                RecordsCheckOutcome::Verified {
                    signed_digest: "sha256:ok".to_owned(),
                },
            )]),
        };
        let applier = RecordingApplier::new();

        // Pass 1: still running.
        let prober_active = StubProber::new(HashMap::from([(
            601,
            ProbeOutcome::Found(run_details(601, task_id, "in_progress", None)),
        )]));
        let mut report1 = ReconcileReport::default();
        reconcile_in_flight(
            &in_flight,
            &prober_active,
            &verifier,
            &applier,
            false,
            &mut report1,
        )
        .await;
        assert_eq!(report1.still_active, 1);
        assert_eq!(report1.applied, [] as [String; 0]);
        assert_eq!(report1.findings, []);

        // Pass 2: delayed completion lands.
        let prober_done = StubProber::new(HashMap::from([(
            601,
            ProbeOutcome::Found(run_details(601, task_id, "completed", Some("success"))),
        )]));
        let mut report2 = ReconcileReport::default();
        reconcile_in_flight(
            &in_flight,
            &prober_done,
            &verifier,
            &applier,
            false,
            &mut report2,
        )
        .await;
        assert_eq!(report2.applied, vec![task_id.to_owned()]);
        assert_eq!(report2.findings, []);
        assert_eq!(applier.take()[0].generation, Some(7));
    }

    /// Regression: missing runs (404), auth errors (401/403), API errors (500),
    /// and transport errors are distinguished cleanly and never trigger title/window
    /// fallback while independent runs still reconcile.
    #[tokio::test]
    async fn missing_runs_and_api_errors_are_distinguished_and_isolated() {
        let t_missing = "serde-1.0.0-404-x86_64_unknown_linux_gnu-1_99_0-d4";
        let t_auth = "serde-1.0.0-401-x86_64_unknown_linux_gnu-1_99_0-d5";
        let t_api = "serde-1.0.0-500-x86_64_unknown_linux_gnu-1_99_0-d6";
        let t_net = "serde-1.0.0-net-x86_64_unknown_linux_gnu-1_99_0-d7";
        let t_ok = "serde-1.0.0-ok-x86_64_unknown_linux_gnu-1_99_0-d8";
        let in_flight = vec![
            in_flight_row(t_missing, Some(701), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_auth, Some(702), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_api, Some(703), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_net, Some(704), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_ok, Some(705), 1, "2026-11-29 10:00:00"),
        ];
        let prober = StubProber::new(HashMap::from([
            (701, ProbeOutcome::Missing),
            (
                702,
                ProbeOutcome::AuthError("HTTP 401: Bad credentials".to_owned()),
            ),
            (
                703,
                ProbeOutcome::ApiError {
                    status: 500,
                    message: "Internal Server Error".to_owned(),
                },
            ),
            (
                704,
                ProbeOutcome::TransportError("connection reset".to_owned()),
            ),
            (
                705,
                ProbeOutcome::Found(run_details(705, t_ok, "completed", Some("success"))),
            ),
        ]));
        let verifier = StubVerifier {
            outcomes: HashMap::from([(
                t_ok.to_owned(),
                RecordsCheckOutcome::Verified {
                    signed_digest: "sha256:ok".to_owned(),
                },
            )]),
        };
        let applier = RecordingApplier::new();
        let mut report = ReconcileReport::default();

        reconcile_in_flight(&in_flight, &prober, &verifier, &applier, false, &mut report).await;

        assert_eq!(report.applied, vec![t_ok.to_owned()]);
        let kinds: HashSet<DriftKind> = report.findings.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            HashSet::from([
                DriftKind::MissingRun,
                DriftKind::RunAuthError,
                DriftKind::RunApiError,
                DriftKind::RunTransportError,
            ])
        );
    }

    /// Regressions exercising the real Sigstore Fulcio+Rekor verifier (`PulledRecords::verify`):
    /// valid signed records pass; invalid/tampered/unsigned records, wrong builder identity,
    /// wrong digest, and wrong `task_id` are all rejected and left unapplied while siblings finish.
    #[expect(
        clippy::too_many_lines,
        reason = "covers all 7 cryptographic verification cases in one pass"
    )]
    #[tokio::test]
    async fn cryptographic_records_verification_gates_completion_under_fulcio_and_rekor() {
        let sigstore = MiniSigstore::new();
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let build_san = format!(
            "https://github.com/water-rs/stow/.github/workflows/build-crate.yml@refs/tags/{RELEASE_TAG}"
        );
        let index_san = format!(
            "https://github.com/water-rs/stow/.github/workflows/index-publish.yml@refs/tags/{RELEASE_TAG}"
        );
        let impostor_san = format!(
            "https://github.com/evil/stow/.github/workflows/build-crate.yml@refs/tags/{RELEASE_TAG}"
        );

        let t_valid = "serde-1.0.0-valid-x86_64_unknown_linux_gnu-1_99_0-e0";
        let t_tampered = "serde-1.0.0-tampered-x86_64_unknown_linux_gnu-1_99_0-e1";
        let t_unsigned = "serde-1.0.0-unsigned-x86_64_unknown_linux_gnu-1_99_0-e2";
        let t_wrong_workflow = "serde-1.0.0-wrongwf-x86_64_unknown_linux_gnu-1_99_0-e3";
        let t_impostor = "serde-1.0.0-impostor-x86_64_unknown_linux_gnu-1_99_0-e4";
        let t_wrong_digest = "serde-1.0.0-wrongdig-x86_64_unknown_linux_gnu-1_99_0-e5";
        let t_wrong_task = "serde-1.0.0-wrongtask-x86_64_unknown_linux_gnu-1_99_0-e6";

        let valid_pulled = sigstore.sign_pulled_records(
            &rustc,
            t_valid,
            BuildRun {
                run_id: 801,
                run_attempt: 1,
            },
            &build_san,
            None,
            false,
        );
        let tampered_pulled = sigstore.sign_pulled_records(
            &rustc,
            t_tampered,
            BuildRun {
                run_id: 802,
                run_attempt: 1,
            },
            &build_san,
            None,
            true,
        );
        let mut unsigned_pulled = sigstore.sign_pulled_records(
            &rustc,
            t_unsigned,
            BuildRun {
                run_id: 803,
                run_attempt: 1,
            },
            &build_san,
            None,
            false,
        );
        unsigned_pulled.envelope.signatures.clear();

        let wrong_wf_pulled = sigstore.sign_pulled_records(
            &rustc,
            t_wrong_workflow,
            BuildRun {
                run_id: 804,
                run_attempt: 1,
            },
            &index_san,
            None,
            false,
        );
        let impostor_pulled = sigstore.sign_pulled_records(
            &rustc,
            t_impostor,
            BuildRun {
                run_id: 805,
                run_attempt: 1,
            },
            &impostor_san,
            None,
            false,
        );
        let wrong_digest_pulled = sigstore.sign_pulled_records(
            &rustc,
            t_wrong_digest,
            BuildRun {
                run_id: 806,
                run_attempt: 1,
            },
            &build_san,
            Some("sha256:0000000000000000000000000000000000000000000000000000000000000000"),
            false,
        );
        let mut wrong_task_pulled = sigstore.sign_pulled_records(
            &rustc,
            t_wrong_task,
            BuildRun {
                run_id: 807,
                run_attempt: 1,
            },
            &build_san,
            None,
            false,
        );
        wrong_task_pulled.task_id = "other-task-id".to_owned();

        let verifier = StubVerifier {
            outcomes: HashMap::from([
                (
                    t_valid.to_owned(),
                    verify_pulled_records(
                        &valid_pulled,
                        &sigstore.trust,
                        &rustc,
                        t_valid,
                        BuildRun {
                            run_id: 801,
                            run_attempt: 1,
                        },
                    ),
                ),
                (
                    t_tampered.to_owned(),
                    verify_pulled_records(
                        &tampered_pulled,
                        &sigstore.trust,
                        &rustc,
                        t_tampered,
                        BuildRun {
                            run_id: 802,
                            run_attempt: 1,
                        },
                    ),
                ),
                (
                    t_unsigned.to_owned(),
                    verify_pulled_records(
                        &unsigned_pulled,
                        &sigstore.trust,
                        &rustc,
                        t_unsigned,
                        BuildRun {
                            run_id: 803,
                            run_attempt: 1,
                        },
                    ),
                ),
                (
                    t_wrong_workflow.to_owned(),
                    verify_pulled_records(
                        &wrong_wf_pulled,
                        &sigstore.trust,
                        &rustc,
                        t_wrong_workflow,
                        BuildRun {
                            run_id: 804,
                            run_attempt: 1,
                        },
                    ),
                ),
                (
                    t_impostor.to_owned(),
                    verify_pulled_records(
                        &impostor_pulled,
                        &sigstore.trust,
                        &rustc,
                        t_impostor,
                        BuildRun {
                            run_id: 805,
                            run_attempt: 1,
                        },
                    ),
                ),
                (
                    t_wrong_digest.to_owned(),
                    verify_pulled_records(
                        &wrong_digest_pulled,
                        &sigstore.trust,
                        &rustc,
                        t_wrong_digest,
                        BuildRun {
                            run_id: 806,
                            run_attempt: 1,
                        },
                    ),
                ),
                (
                    t_wrong_task.to_owned(),
                    verify_pulled_records(
                        &wrong_task_pulled,
                        &sigstore.trust,
                        &rustc,
                        t_wrong_task,
                        BuildRun {
                            run_id: 807,
                            run_attempt: 1,
                        },
                    ),
                ),
            ]),
        };

        let in_flight = vec![
            in_flight_row(t_valid, Some(801), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_tampered, Some(802), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_unsigned, Some(803), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_wrong_workflow, Some(804), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_impostor, Some(805), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_wrong_digest, Some(806), 1, "2026-11-29 10:00:00"),
            in_flight_row(t_wrong_task, Some(807), 1, "2026-11-29 10:00:00"),
        ];
        let prober = StubProber::new(HashMap::from([
            (
                801,
                ProbeOutcome::Found(run_details(801, t_valid, "completed", Some("success"))),
            ),
            (
                802,
                ProbeOutcome::Found(run_details(802, t_tampered, "completed", Some("success"))),
            ),
            (
                803,
                ProbeOutcome::Found(run_details(803, t_unsigned, "completed", Some("success"))),
            ),
            (
                804,
                ProbeOutcome::Found(run_details(
                    804,
                    t_wrong_workflow,
                    "completed",
                    Some("success"),
                )),
            ),
            (
                805,
                ProbeOutcome::Found(run_details(805, t_impostor, "completed", Some("success"))),
            ),
            (
                806,
                ProbeOutcome::Found(run_details(
                    806,
                    t_wrong_digest,
                    "completed",
                    Some("success"),
                )),
            ),
            (
                807,
                ProbeOutcome::Found(run_details(807, t_wrong_task, "completed", Some("success"))),
            ),
        ]));
        let applier = RecordingApplier::new();
        let mut report = ReconcileReport::default();

        reconcile_in_flight(&in_flight, &prober, &verifier, &applier, false, &mut report).await;

        assert_eq!(
            report.applied,
            vec![t_valid.to_owned()],
            "findings: {:?}",
            report.findings
        );
        assert_eq!(report.findings.len(), 6);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.kind == DriftKind::RecordsVerificationFailed),
            "all 6 bad records must report RecordsVerificationFailed: {:?}",
            report.findings
        );
    }

    struct StubSliceSource {
        slices: HashMap<(String, String), Result<Option<ArtifactIndex>, String>>,
    }

    impl IndexSliceSource for StubSliceSource {
        fn load_verified_slice(
            &self,
            target: &TargetTriple,
            rustc_version: &WireRustcVersion,
        ) -> impl Future<Output = Result<Option<ArtifactIndex>, String>> + Send {
            std::future::ready(
                self.slices
                    .get(&(
                        target.as_str().to_owned(),
                        rustc_version.as_str().to_owned(),
                    ))
                    .cloned()
                    .unwrap_or(Ok(None)),
            )
        }
    }

    struct StubQueueProbe {
        rows: HashMap<String, QueueTask>,
        batches: Mutex<Vec<Vec<String>>>,
    }

    impl QueueProbe for StubQueueProbe {
        fn probe_tasks(
            &self,
            task_ids: &[String],
        ) -> impl Future<Output = stow_types::error::Result<Vec<QueueTask>>> + Send {
            self.batches.lock().expect("lock").push(task_ids.to_vec());
            let found = task_ids
                .iter()
                .filter_map(|id| self.rows.get(id).cloned())
                .collect();
            std::future::ready(Ok(found))
        }
    }

    fn sample_index(generation: i64, count: usize) -> ArtifactIndex {
        let mut rows = Vec::with_capacity(count);
        for i in 0..count {
            let meta = format!("{i:016x}");
            rows.push(ArtifactIndexRow {
                output_instance: None,
                crate_name: CrateName::parse(format!("crate{i}")).expect("crate"),
                version: CrateVersion::new(semver::Version::new(1, 0, 0)),
                features_json: FeaturesJson::from_sorted(Vec::new()).expect("features"),
                dependency_c_metadata_json: DependencyCMetadataJson::from_sorted(Vec::new())
                    .expect("deps"),
                dependency_task_ids: Vec::new(),
                c_metadata: CMetadata::parse(&meta).expect("c_metadata"),
                compile_key: format!("key-{i}"),
                bundle_digest: format!("sha256:{i:064x}"),
                bundle_size: 1024,
                artifact_kind: ArtifactKind::Rlib,
                crate_types: vec![RustCrateType::Lib],
                profile: Profile {
                    opt_level: "0".to_owned(),
                    debuginfo: 2,
                    debug_assertions: true,
                    overflow_checks: true,
                    panic: stow_types::platform::PanicStrategy::Unwind,
                    strip: stow_types::platform::StripLevel::None,
                },
                node_profile: NodeProfile::Dev,
                emit: vec!["metadata".to_owned(), "link".to_owned()],
                unit_shape: UnitShape {
                    side: UnitSide::Target,
                    invocation: UnitInvocation::Native,
                    kind: UnitKind::Linked,
                },
                min_glibc: None,
                compile_millis: 0,
            });
        }
        ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: ArtifactIndexHeader {
                format_version: ARTIFACT_INDEX_FORMAT_VERSION,
                target: TARGET.parse().expect("target"),
                rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
                rustc_full_version: None,
                provisional: false,
                generated_at: "2026-11-29T00:00:00Z".to_owned(),
                generation,
                row_count: count as u64,
            },
            rows,
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        }
    }

    fn sample_queue_task(task_id: &str, status: QueueTaskStatus) -> QueueTask {
        QueueTask {
            task_id: task_id.to_owned(),
            crate_name: CrateName::parse("crate0").expect("crate"),
            version: CrateVersion::new(semver::Version::new(1, 0, 0)),
            features_json: FeaturesJson::from_sorted(Vec::new()).expect("features"),
            target: TARGET.parse().expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            lane: TaskLane::Miss,
            status,
            attempt: 1,
            error: String::new(),
            downloads: 100,
            dispatch_attempts: 1,
            preserve_lockfile: false,
            github_run_id: None,
            first_requested_at: "2026-11-29 00:00:00".to_owned(),
            created_at: "2026-11-29 00:00:00".to_owned(),
            updated_at: "2026-11-29 00:00:00".to_owned(),
            blocked_by: None,
            host_side: false,
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::KeysAsNative,
            value: "1.0".to_owned(),
            demand: 0,
        }
    }

    #[test]
    fn partial_withdrawals_are_not_published_queue_drift() {
        let index = sample_index(1, 1);
        let id = index.row_task_id(&index.rows[0]).unwrap();
        let mut task = sample_queue_task(&id, QueueTaskStatus::Pending);
        let mut probe = PublishedProbe {
            slice_key: TARGET.into(),
            task_ids: vec![id],
            index,
        };
        let served = |probe: &PublishedProbe, task: &QueueTask| {
            probe.covered_tasks(std::slice::from_ref(task)).unwrap() == [task]
        };
        assert!(!served(&probe, &task));
        let mut row = probe.index.rows[0].clone();
        row.unit_shape.kind = UnitKind::Unlinked;
        probe.index.rows.push(row.clone());
        assert!(served(&probe, &task));
        task.explicit_spelling = stow_types::public_cache::ExplicitSpelling::KeysApart;
        assert!(!served(&probe, &task));
        row.unit_shape.invocation = UnitInvocation::Target;
        probe.index.rows.push(row.clone());
        row.unit_shape.kind = UnitKind::Linked;
        probe.index.rows.push(row);
        assert!(served(&probe, &task));
        probe.index.rows.remove(0);
        assert!(!served(&probe, &task));
    }

    /// Regression: published-state drift is strictly read-only, uses a bounded
    /// per-slice cursor that advances and wraps, and reports generation drift
    /// and still-pending published rows without scanning the full queue.
    #[tokio::test]
    async fn published_state_drift_is_read_only_with_bounded_per_slice_cursor() {
        let mut index = sample_index(12, 5);
        for at in [1, 3] {
            index.rows[at].crate_name = index.rows[at + 1].crate_name.clone();
            index.rows[at].unit_shape.kind = UnitKind::Unlinked;
        }
        let id0 = index.row_task_id(&index.rows[0]).expect("id0");
        let id2 = index.row_task_id(&index.rows[2]).expect("id2");
        let id4 = index.row_task_id(&index.rows[4]).expect("id4");

        let slice_source = StubSliceSource {
            slices: HashMap::from([((TARGET.to_owned(), RUSTC.to_owned()), Ok(Some(index)))]),
        };
        let queue_probe = StubQueueProbe {
            rows: HashMap::from([
                (
                    id0.clone(),
                    sample_queue_task(&id0, QueueTaskStatus::Completed),
                ),
                (
                    id2.clone(),
                    QueueTask {
                        crate_name: CrateName::parse("crate2").unwrap(),
                        ..sample_queue_task(&id2, QueueTaskStatus::Pending)
                    },
                ),
                (
                    id4.clone(),
                    QueueTask {
                        crate_name: CrateName::parse("crate4").unwrap(),
                        ..sample_queue_task(&id4, QueueTaskStatus::Failed)
                    },
                ),
            ]),
            batches: Mutex::new(Vec::new()),
        };
        let slices = vec![AdminIndexSlice {
            target: TARGET.parse().expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            generation: 10, // drifted from GHCR 12!
            staged_generation: Some(11),
        }];
        let mut cursor = PublishedDriftCursor::default();

        let now = OffsetDateTime::parse("2026-12-03T12:00:00Z", &Rfc3339).expect("now");
        let publish_probe = StubIndexPublishProbe::idle();
        let count_kind = |report: &ReconcileReport, kind: DriftKind| {
            report.findings.iter().filter(|f| f.kind == kind).count()
        };

        // Row 1 is complete with row 2, outside the sample. Row 0 is completed.
        let mut r1 = ReconcileReport::default();
        reconcile_published_drift(
            &slices,
            &slice_source,
            &queue_probe,
            &publish_probe,
            now,
            &mut cursor,
            2,
            &mut r1,
        )
        .await;
        assert_eq!(r1.rows_sampled, 2);
        assert_eq!(count_kind(&r1, DriftKind::IndexGenerationDrift), 2);
        assert_eq!(count_kind(&r1, DriftKind::PublishedQueueDrift), 1);

        // Rows 2 and 3 each have their other shape outside the sample.
        let mut r2 = ReconcileReport::default();
        reconcile_published_drift(
            &slices,
            &slice_source,
            &queue_probe,
            &publish_probe,
            now,
            &mut cursor,
            2,
            &mut r2,
        )
        .await;
        assert_eq!(r2.rows_sampled, 2);
        assert_eq!(count_kind(&r2, DriftKind::PublishedQueueDrift), 2);

        // Pass 3: samples row [4] and wraps cursor back to 0. id4 is Failed -> PublishedQueueDrift!
        let mut r3 = ReconcileReport::default();
        reconcile_published_drift(
            &slices,
            &slice_source,
            &queue_probe,
            &publish_probe,
            now,
            &mut cursor,
            2,
            &mut r3,
        )
        .await;
        assert_eq!(r3.rows_sampled, 1);
        assert_eq!(count_kind(&r3, DriftKind::PublishedQueueDrift), 1);
        assert_eq!(cursor.offsets.get(&format!("{TARGET}/{RUSTC}")), Some(&0));

        // Verify every probe batch stayed bounded at <= 2 task_ids (never full queue scan).
        let batches = queue_probe.batches.lock().expect("lock");
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0].len(), 2);
        assert_eq!(batches[1].len(), 2);
        assert_eq!(batches[2].len(), 1);
    }

    #[tokio::test]
    async fn in_flight_grace_window_skips_fresh_claims_and_reconciles_older_ones() {
        let now = OffsetDateTime::parse("2026-12-02T17:00:00Z", &Rfc3339).expect("now");
        let fresh_task = "fresh-task";
        let old_task = "old-task";
        let bad_ts_task = "bad-ts-task";
        let mut recent = run_details(104, "recent", "completed", Some("success"));
        recent.updated_at = now - time::Duration::seconds(9);
        let mut boundary = run_details(102, old_task, "completed", Some("success"));
        boundary.updated_at = now - RECONCILE_IN_FLIGHT_MIN_AGE;
        let in_flight = vec![
            in_flight_row("recent", Some(104), 4, "2026-12-02 16:45:00"),
            in_flight_row(fresh_task, Some(101), 1, "2026-12-02 16:59:00"),
            in_flight_row(old_task, Some(102), 2, "2026-12-02 16:57:00"),
            in_flight_row(bad_ts_task, Some(103), 3, "not-a-timestamp"),
        ];
        let prober = StubProber::new(HashMap::from([
            (102, ProbeOutcome::Found(boundary)),
            (104, ProbeOutcome::Found(recent)),
        ]));
        let verifier = StubVerifier {
            outcomes: HashMap::from([(
                old_task.to_owned(),
                RecordsCheckOutcome::Verified {
                    signed_digest: "sha256:aaa".to_owned(),
                },
            )]),
        };
        let applier = RecordingApplier::new();
        let mut report = ReconcileReport::default();

        reconcile_in_flight_at(
            &in_flight,
            &prober,
            &verifier,
            &applier,
            false,
            now,
            RECONCILE_IN_FLIGHT_MIN_AGE,
            &mut report,
        )
        .await;

        assert_eq!(report.still_active, 2);
        assert_eq!(report.in_flight_checked, 2);
        assert_eq!(report.applied, [old_task]);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].kind, DriftKind::InvalidClaimTime);
        let mut checked_ids = prober.probed_ids.lock().unwrap().clone();
        checked_ids.sort_unstable();
        assert_eq!(checked_ids, [102, 104]);
        let completions = applier.take();
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].task_id, old_task);
    }

    #[tokio::test]
    async fn oci_reconcile_source_reuses_session_per_rustc_repository() {
        let sigstore = MiniSigstore::new();
        let source = OciReconcileSource {
            base: stow_oci::RegistryBase::parse("http://127.0.0.1:5000").expect("base"),
            http: stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
                .await
                .expect("http"),
            trust: sigstore.trust,
            sessions: Mutex::new(HashMap::new()),
        };
        let r1 = WireRustcVersion::parse("1.100.0").expect("r1");
        let r2 = WireRustcVersion::parse("1.100.1").expect("r2");

        let s1a = source.session_for(&r1);
        let s1b = source.session_for(&r1);
        let s2 = source.session_for(&r2);

        assert!(Arc::ptr_eq(&s1a, &s1b));
        assert!(!Arc::ptr_eq(&s1a, &s2));
    }

    /// Scale regression (stow#1820): 200 in-flight rows spanning 3 rustc
    /// versions skip fresh claims inside `RECONCILE_IN_FLIGHT_MIN_AGE` (120s)
    /// and reconcile older claims concurrently under `RECONCILE_CONCURRENCY`.
    #[tokio::test]
    async fn scale_200_in_flight_rows_respects_grace_window_and_bounded_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ConcurrencyTrackingProber {
            runs: HashMap<u64, WireRunDetails>,
            active: AtomicUsize,
            max_active: AtomicUsize,
            probed: Mutex<Vec<u64>>,
        }

        impl RunProber for ConcurrencyTrackingProber {
            async fn probe_run(&self, run_id: u64) -> ProbeOutcome {
                let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_active.fetch_max(current, Ordering::SeqCst);
                self.probed.lock().expect("lock").push(run_id);
                tokio::time::sleep(Duration::from_millis(5)).await;
                self.active.fetch_sub(1, Ordering::SeqCst);
                self.runs
                    .get(&run_id)
                    .cloned()
                    .map_or(ProbeOutcome::Missing, ProbeOutcome::Found)
            }
        }

        let now = OffsetDateTime::parse("2026-12-02T17:00:00Z", &Rfc3339).expect("now");
        let rustcs = ["1.99.0", "1.100.0", "1.101.0"];
        let mut in_flight = Vec::with_capacity(200);
        let mut runs = HashMap::with_capacity(200);
        let mut outcomes = HashMap::with_capacity(100);

        for i in 0..200_u64 {
            let task_id = format!("scale-task-{i:03}");
            let run_id = 10_000 + i;
            let rustc = rustcs[(i % 3) as usize];
            let claimed_at = if i < 100 {
                // 60s old -> inside the 120s grace window.
                "2026-12-02 16:59:00"
            } else {
                // 300s old -> eligible for reconciliation.
                "2026-12-02 16:55:00"
            };
            let mut row = in_flight_row(&task_id, Some(run_id), i + 1, claimed_at);
            row.rustc_version = WireRustcVersion::parse(rustc).expect("rustc");
            in_flight.push(row);

            let mut details = run_details(run_id, &task_id, "completed", Some("success"));
            details.display_title = format!("{rustc}-{task_id}");
            runs.insert(run_id, details);

            if i >= 100 {
                outcomes.insert(
                    task_id,
                    RecordsCheckOutcome::Verified {
                        signed_digest: format!("sha256:{i:064x}"),
                    },
                );
            }
        }

        let prober = ConcurrencyTrackingProber {
            runs,
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            probed: Mutex::new(Vec::new()),
        };
        let verifier = StubVerifier { outcomes };
        let applier = RecordingApplier::new();
        let mut report = ReconcileReport::default();

        reconcile_in_flight_at(
            &in_flight,
            &prober,
            &verifier,
            &applier,
            false,
            now,
            RECONCILE_IN_FLIGHT_MIN_AGE,
            &mut report,
        )
        .await;

        assert_eq!(report.still_active, 100);
        assert_eq!(report.in_flight_checked, 100);
        assert_eq!(report.applied.len(), 100);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(prober.probed.lock().expect("lock").len(), 100);
        let peak = prober.max_active.load(Ordering::SeqCst);
        assert!(
            peak > 1 && peak <= RECONCILE_CONCURRENCY,
            "expected bounded concurrency in 2..={RECONCILE_CONCURRENCY}, got {peak}"
        );
    }

    struct ConcurrentSliceSource {
        slices: HashMap<(String, String), ArtifactIndex>,
        active: std::sync::atomic::AtomicUsize,
        max_active: std::sync::atomic::AtomicUsize,
    }

    impl IndexSliceSource for ConcurrentSliceSource {
        async fn load_verified_slice(
            &self,
            target: &TargetTriple,
            rustc_version: &WireRustcVersion,
        ) -> Result<Option<ArtifactIndex>, String> {
            use std::sync::atomic::Ordering;
            let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(self
                .slices
                .get(&(
                    target.as_str().to_owned(),
                    rustc_version.as_str().to_owned(),
                ))
                .cloned())
        }
    }

    struct ConcurrentQueueProbe {
        active: std::sync::atomic::AtomicUsize,
        max_active: std::sync::atomic::AtomicUsize,
    }

    impl QueueProbe for ConcurrentQueueProbe {
        async fn probe_tasks(
            &self,
            task_ids: &[String],
        ) -> stow_types::error::Result<Vec<QueueTask>> {
            use std::sync::atomic::Ordering;
            let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(task_ids
                .iter()
                .map(|id| sample_queue_task(id, QueueTaskStatus::Completed))
                .collect())
        }
    }

    /// Scale regression (stow#1820): 27 slices (9 targets × 3 rustc versions)
    /// load and probe concurrently under `RECONCILE_CONCURRENCY` while keeping
    /// findings in deterministic slice order.
    #[tokio::test]
    async fn scale_27_slices_runs_concurrently_in_deterministic_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let targets = [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
            "wasm32-unknown-unknown",
            "wasm32-wasip1",
        ];
        let rustcs = ["1.99.0", "1.100.0", "1.101.0"];

        let mut slices = Vec::with_capacity(27);
        let mut slice_map = HashMap::with_capacity(27);
        for (idx, (rustc, target)) in rustcs
            .iter()
            .flat_map(|r| targets.iter().map(move |t| (*r, *t)))
            .enumerate()
        {
            let ghcr_gen = i64::try_from(idx).expect("idx fits i64") + 10;
            let mut index = sample_index(ghcr_gen, 4);
            index.header.target = target.parse().expect("target");
            index.header.rustc_version = WireRustcVersion::parse(rustc).expect("rustc");
            slice_map.insert((target.to_owned(), rustc.to_owned()), index);
            // Trigger generation drift on every 9th slice to verify ordering.
            let reported_gen = if idx % 9 == 0 { ghcr_gen - 1 } else { ghcr_gen };
            slices.push(AdminIndexSlice {
                target: target.parse().expect("target"),
                rustc_version: WireRustcVersion::parse(rustc).expect("rustc"),
                generation: reported_gen,
                staged_generation: None,
            });
        }
        assert_eq!(slices.len(), 27);

        let slice_source = ConcurrentSliceSource {
            slices: slice_map,
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
        };
        let queue_probe = ConcurrentQueueProbe {
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
        };
        let mut cursor = PublishedDriftCursor::default();
        let mut report = ReconcileReport::default();
        let publish_probe = StubIndexPublishProbe::idle();
        let now = OffsetDateTime::parse("2026-12-03T12:00:00Z", &Rfc3339).expect("now");

        reconcile_published_drift(
            &slices,
            &slice_source,
            &queue_probe,
            &publish_probe,
            now,
            &mut cursor,
            4,
            &mut report,
        )
        .await;

        assert_eq!(report.slices_checked, 27);
        assert_eq!(report.rows_sampled, 27 * 4);
        let slice_peak = slice_source.max_active.load(Ordering::SeqCst);
        let probe_peak = queue_probe.max_active.load(Ordering::SeqCst);
        assert!(
            slice_peak > 1 && slice_peak <= RECONCILE_CONCURRENCY,
            "expected slice concurrency in 2..={RECONCILE_CONCURRENCY}, got {slice_peak}"
        );
        assert!(
            probe_peak > 1 && probe_peak <= RECONCILE_CONCURRENCY,
            "expected probe concurrency in 2..={RECONCILE_CONCURRENCY}, got {probe_peak}"
        );
        // The three drifted slices (index 0, 9, 18) must appear in input order.
        let drift_prefixes: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.kind == DriftKind::IndexGenerationDrift)
            .map(|f| f.summary.split(':').next().expect("prefix"))
            .collect();
        assert_eq!(
            drift_prefixes,
            vec![
                "x86_64-unknown-linux-gnu/1.99.0",
                "x86_64-unknown-linux-gnu/1.100.0",
                "x86_64-unknown-linux-gnu/1.101.0",
            ]
        );
    }

    /// Scale regression (stow#1820): 200 in-flight rows and 27 slices spanning
    /// 3 rustc versions create at most 3 cached `RegistrySession`s total.
    #[tokio::test]
    async fn scale_oci_reconcile_source_bounds_sessions_to_three_rustcs() {
        let sigstore = MiniSigstore::new();
        let source = Arc::new(OciReconcileSource {
            base: stow_oci::RegistryBase::parse("http://127.0.0.1:5000").expect("base"),
            http: stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
                .await
                .expect("http"),
            trust: sigstore.trust,
            sessions: Mutex::new(HashMap::new()),
        });
        let rustcs: Vec<WireRustcVersion> = ["1.99.0", "1.100.0", "1.101.0"]
            .into_iter()
            .map(|r| WireRustcVersion::parse(r).expect("rustc"))
            .collect();

        // Simulate 200 in-flight verifications + 27 slice loads concurrently.
        let handles: Vec<_> = (0..227_usize)
            .map(|i| {
                let source = Arc::clone(&source);
                let rustc = rustcs[i % rustcs.len()].clone();
                tokio::spawn(async move { (i % 3, source.session_for(&rustc)) })
            })
            .collect();

        let mut by_bucket: [Option<Arc<stow_oci::RegistrySession>>; 3] = [None, None, None];
        for handle in handles {
            let (bucket, session) = handle.await.expect("join");
            if let Some(existing) = &by_bucket[bucket] {
                assert!(Arc::ptr_eq(existing, &session));
            } else {
                by_bucket[bucket] = Some(session);
            }
        }

        let cached = source.sessions.lock().expect("lock").len();
        assert_eq!(
            cached, 3,
            "expected at most 3 sessions across 227 operations"
        );
    }

    struct StubIndexPublishProbe {
        outcome: Result<bool, String>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl StubIndexPublishProbe {
        const fn idle() -> Self {
            Self {
                outcome: Ok(false),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        const fn active() -> Self {
            Self {
                outcome: Ok(true),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl IndexPublishProbe for StubIndexPublishProbe {
        fn has_active_index_publish(
            &self,
            _now: OffsetDateTime,
        ) -> impl Future<Output = Result<bool, String>> + Send {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(self.outcome.clone())
        }
    }

    /// Regression for stow#1831: `+1` GHCR-ahead-of-scheduler generation is
    /// deferred while `index-publish.yml` is actively `in_progress`, with at
    /// most one lazy probe per pass and zero probes on clean passes.
    #[tokio::test]
    async fn published_drift_defers_plus_one_during_active_index_publish_and_skips_probe_when_clean()
     {
        let now = OffsetDateTime::parse("2026-12-03T12:00:00Z", &Rfc3339).expect("now");
        let targets = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"];
        let mut slice_map = HashMap::new();
        let mut plus_one_slices = Vec::new();
        let mut clean_slices = Vec::new();
        for target in targets {
            let mut idx = sample_index(11, 1);
            idx.header.target = target.parse().expect("target");
            slice_map.insert((target.to_owned(), RUSTC.to_owned()), idx);
            plus_one_slices.push(AdminIndexSlice {
                target: target.parse().expect("target"),
                rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
                generation: 10,
                staged_generation: None,
            });
            clean_slices.push(AdminIndexSlice {
                target: target.parse().expect("target"),
                rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
                generation: 11,
                staged_generation: None,
            });
        }
        let slice_source = ConcurrentSliceSource {
            slices: slice_map,
            active: std::sync::atomic::AtomicUsize::new(0),
            max_active: std::sync::atomic::AtomicUsize::new(0),
        };
        let queue_probe = ConcurrentQueueProbe {
            active: std::sync::atomic::AtomicUsize::new(0),
            max_active: std::sync::atomic::AtomicUsize::new(0),
        };

        // Clean run: zero calls to `has_active_index_publish`.
        let clean_probe = StubIndexPublishProbe::active();
        let mut cursor = PublishedDriftCursor::default();
        let mut clean_report = ReconcileReport::default();
        reconcile_published_drift(
            &clean_slices,
            &slice_source,
            &queue_probe,
            &clean_probe,
            now,
            &mut cursor,
            4,
            &mut clean_report,
        )
        .await;
        assert_eq!(clean_probe.calls(), 0);
        assert_eq!(clean_report.findings, Vec::new());

        // `+1` across two slices while `index-publish.yml` is `in_progress`:
        // probe runs once lazily and both `+1` findings are deferred.
        let active_probe = StubIndexPublishProbe::active();
        let mut active_report = ReconcileReport::default();
        reconcile_published_drift(
            &plus_one_slices,
            &slice_source,
            &queue_probe,
            &active_probe,
            now,
            &mut cursor,
            4,
            &mut active_report,
        )
        .await;
        assert_eq!(active_probe.calls(), 1);
        assert!(
            active_report.findings.is_empty(),
            "expected +1 deferred while publish is active, got {:?}",
            active_report.findings
        );

        // `+1` with NO active `index-publish.yml`: reported immediately.
        let idle_probe = StubIndexPublishProbe::idle();
        let mut idle_report = ReconcileReport::default();
        reconcile_published_drift(
            &plus_one_slices,
            &slice_source,
            &queue_probe,
            &idle_probe,
            now,
            &mut cursor,
            4,
            &mut idle_report,
        )
        .await;
        assert_eq!(idle_probe.calls(), 1);
        assert_eq!(
            idle_report
                .findings
                .iter()
                .filter(|f| f.kind == DriftKind::IndexGenerationDrift)
                .count(),
            2
        );
    }

    /// Regression for stow#1831: `>= +2` and `<` generation drift are NEVER
    /// deferred, even while `index-publish.yml` is actively `in_progress`.
    #[tokio::test]
    async fn published_drift_reports_plus_two_and_behind_even_when_index_publish_is_active() {
        let now = OffsetDateTime::parse("2026-12-03T12:00:00Z", &Rfc3339).expect("now");
        let mut idx_plus_two = sample_index(12, 1);
        idx_plus_two.header.target = "x86_64-unknown-linux-gnu".parse().expect("target");
        let mut idx_behind = sample_index(9, 1);
        idx_behind.header.target = "aarch64-apple-darwin".parse().expect("target");

        let slice_source = ConcurrentSliceSource {
            slices: HashMap::from([
                (
                    ("x86_64-unknown-linux-gnu".to_owned(), RUSTC.to_owned()),
                    idx_plus_two,
                ),
                (
                    ("aarch64-apple-darwin".to_owned(), RUSTC.to_owned()),
                    idx_behind,
                ),
            ]),
            active: std::sync::atomic::AtomicUsize::new(0),
            max_active: std::sync::atomic::AtomicUsize::new(0),
        };
        let queue_probe = ConcurrentQueueProbe {
            active: std::sync::atomic::AtomicUsize::new(0),
            max_active: std::sync::atomic::AtomicUsize::new(0),
        };
        let slices = vec![
            AdminIndexSlice {
                target: "x86_64-unknown-linux-gnu".parse().expect("target"),
                rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
                generation: 10, // +2
                staged_generation: None,
            },
            AdminIndexSlice {
                target: "aarch64-apple-darwin".parse().expect("target"),
                rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
                generation: 10, // < (GHCR 9 < scheduler 10)
                staged_generation: None,
            },
        ];

        let active_probe = StubIndexPublishProbe::active();
        let mut cursor = PublishedDriftCursor::default();
        let mut report = ReconcileReport::default();
        reconcile_published_drift(
            &slices,
            &slice_source,
            &queue_probe,
            &active_probe,
            now,
            &mut cursor,
            4,
            &mut report,
        )
        .await;

        assert_eq!(active_probe.calls(), 0);
        let drift: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.kind == DriftKind::IndexGenerationDrift)
            .map(|f| f.summary.as_str())
            .collect();
        assert_eq!(drift.len(), 2, "{drift:?}");
        assert!(drift[0].contains("GHCR generation 12 != scheduler generation 10"));
        assert!(drift[1].contains("GHCR generation 9 != scheduler generation 10"));
    }

    /// `GitHubRunProber::has_active_index_publish` accepts a fresh `in_progress`
    /// `index-publish.yml` run and ignores an ancient/stuck one (> 45 min).
    #[tokio::test]
    async fn github_run_prober_distinguishes_fresh_and_stuck_index_publish_runs() {
        let now = OffsetDateTime::parse("2026-12-03T12:00:00Z", &Rfc3339).expect("now");
        let server = crate::test_server::Loopback::start(vec![
            crate::test_server::Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"total_count":1,"workflow_runs":[{"status":"in_progress","created_at":"2026-12-03T11:55:00Z","run_started_at":"2026-12-03T11:56:00Z"}]}"#,
            },
            crate::test_server::Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"total_count":1,"workflow_runs":[{"status":"in_progress","created_at":"2026-12-03T11:00:00Z","run_started_at":"2026-12-03T11:05:00Z"}]}"#,
            },
            crate::test_server::Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"total_count":0,"workflow_runs":[]}"#,
            },
        ])
        .await;
        let prober = GitHubRunProber::new(server.url.clone(), "test-token".to_owned());

        assert!(
            prober
                .has_active_index_publish(now)
                .await
                .expect("fresh run check")
        );
        assert!(
            !prober
                .has_active_index_publish(now)
                .await
                .expect("stuck run ignored")
        );
        assert!(
            !prober
                .has_active_index_publish(now)
                .await
                .expect("empty run list")
        );

        let heads = server.join().await;
        assert_eq!(heads.len(), 3);
        assert_eq!(
            heads[0].head.uri.path(),
            "/repos/water-rs/stow/actions/workflows/index-publish.yml/runs"
        );
        assert_eq!(
            heads[0].head.uri.query(),
            Some("status=in_progress&per_page=5")
        );
    }
}
