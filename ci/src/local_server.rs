//! Dev-only local CI dispatch server.
//!
//! Activated via `stow-build serve`. Implements `POST /dispatch` so a
//! locally-running edge worker can dispatch `build-crate` runs (a
//! `BuildTaskPayload`) and `resolve-request` runs (a `RequestDispatch`)
//! for end-to-end tests without touching real GitHub Actions — the
//! GitHub-shaped run endpoints the edge's `LocalCiBuildRuns` drives on
//! the same loopback base (`GET/POST …/actions/runs/{id}` plus the
//! attempt-jobs listing and `…/cancel`), `GET /tasks`, the run-state
//! list the mock e2e polls, the `preheat` event the scheduler's
//! new-stable dispatch posts (stow#880), and the `watchdog` /
//! `preheat-cron` events the edge's Cron Trigger posts (stow#1100),
//! recorded for `GET /periodic`.
//!
//! A run mirrors the production shape exactly: one run id for the task,
//! an event file carrying the dispatch input, a build in one process,
//! a publish stage that lands the task's records artifact in the mock
//! registry, and `build`/`publish` job rows named as GitHub names
//! `build-crate.yml`'s jobs. Completion reaches the edge as one
//! `workflow_run` webhook POST for the run — the same
//! `X-Hub-Signature-256` HMAC GitHub signs with — never a scheduler call.
//!
//! Uses skyzen + skyzen-hyper for routing so the same DSL is shared with the
//! edge worker and there is exactly one HTTP server framework in the
//! workspace. async-net provides a futures-compatible TCP listener so we
//! avoid the tokio-IO / futures-IO bridging dance.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_net::TcpListener;
use executor_core::tokio::TokioGlobal;
use futures_lite::stream;
use futures_util::StreamExt as _;
use skyzen::Server;
use skyzen::extract::Query;
use skyzen::routing::{CreateRouteNode, Params, Route, Router};
use skyzen::utils::{Json, State};
use skyzen::{Body, Response, StatusCode};
use stow_types::api::{BuildTaskPayload, RequestDispatch};
use stow_types::local_ci::{
    LocalCiRun, LocalCiSeededConclusion, LocalCiSeededRun, LocalCiSeededRunIds, LocalCiSeededRuns,
    LocalCiSeededStatus,
};
use stow_types::runs::VERDICT_STEPS;

use crate::runners::{Runner, RunnerPool};

const LOCAL_APP_BOT_LOGIN: &str = "mock-stow-ci[bot]";

/// One task's `build-crate.yml` concurrency group: the run the group
/// runs and the one queued behind it.
#[derive(Debug, Default)]
struct GroupRuns {
    /// The run building or publishing now.
    active: Option<u64>,
    /// The run queued behind `active` — a new dispatch in the group
    /// cancels and replaces it, as GitHub keeps at most one pending run
    /// per `cancel-in-progress: false` group.
    pending: Option<u64>,
}

/// Per-process state injected into every `/dispatch` invocation.
#[derive(Clone)]
pub struct LocalServerState {
    /// Filesystem path to the mock cosign private key.
    pub mock_private_key_path: String,
    /// Root directory the mock OCI registry serves out of.
    pub mock_registry_root: String,
    /// Exercise cache hits independently of the compile-cost deadline.
    pub unmeasured: bool,
    /// Every dispatched run's state, served by `GET /tasks`.
    pub runs: Arc<Mutex<BTreeMap<String, LocalCiRun>>>,
    /// Every run's job rows by run id — the rows GitHub's jobs
    /// API serves for the run.
    jobs: Arc<Mutex<BTreeMap<u64, Vec<RecordedJob>>>>,
    /// Run ids a `POST …/cancel` has landed — a queued task checks it
    /// before starting and the run's conclusion reads it once the
    /// a running task settles.
    cancels: Arc<Mutex<BTreeSet<u64>>>,
    /// Seeded runs recorded `in_progress` that have not ended. No runner
    /// drives them, so their cancel settles them itself
    /// ([`Self::cancel_undriven_run`]).
    undriven: Arc<Mutex<BTreeSet<u64>>>,
    /// `build-crate.yml`'s concurrency group per task id (stow#877):
    /// `build-crate-<task_id>` admits at most one active run and one
    /// pending run behind it — a dispatch arriving while a run of the
    /// same task is live cancels the pending one, exactly as GitHub
    /// does for `cancel-in-progress: false`.
    groups: Arc<Mutex<BTreeMap<String, GroupRuns>>>,
    /// The `inputs.task` payload each run id was dispatched with — a
    /// promoted or superseded run's webhook and job names need it long
    /// after the dispatch handler returned.
    task_payloads: Arc<Mutex<BTreeMap<u64, LocalDispatch>>>,
    /// The periodic workflows the edge's Cron Trigger dispatched
    /// (stow#1100), in arrival order, served by `GET /periodic`.
    periodic: Arc<Mutex<Vec<String>>>,
    /// The local equivalent of GitHub assigning a fresh id to every
    /// workflow dispatch and every job.
    next_id: Arc<AtomicU64>,
    /// The runner pool. A dispatch is accepted at once, as GitHub queues
    /// it, but at most one build or publish per core executes: on Actions
    /// every job has a machine of its own, here they all share one with
    /// the edge under test, and an unbounded wave of builds starves it.
    /// Each runner owns its cargo home, as an Actions runner does, so
    /// concurrent tasks never queue on one package-cache lock.
    runners: RunnerPool,
    /// The bound listen address, filled by `serve` — the `html_url` a
    /// mock run reports.
    pub listen: SocketAddr,
    /// The release flow's mock GitHub (stow#1514), served under
    /// `/api/v3` and `/api/graphql` when a repository root is given.
    pub release: Option<Arc<crate::local_release::ReleaseForge>>,
}

impl std::fmt::Debug for LocalServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalServerState")
            .field("mock_registry_root", &self.mock_registry_root)
            .field("listen", &self.listen)
            .finish_non_exhaustive()
    }
}

impl LocalServerState {
    /// Assemble the state `serve` runs with; `listen` is overwritten by
    /// the bound address once the socket opens.
    pub fn new(
        mock_private_key_path: String,
        mock_registry_root: String,
        runners: RunnerPool,
    ) -> Self {
        Self {
            mock_private_key_path,
            mock_registry_root,
            unmeasured: false,
            runs: Arc::new(Mutex::new(BTreeMap::new())),
            jobs: Arc::new(Mutex::new(BTreeMap::new())),
            cancels: Arc::new(Mutex::new(BTreeSet::new())),
            undriven: Arc::new(Mutex::new(BTreeSet::new())),
            groups: Arc::new(Mutex::new(BTreeMap::new())),
            task_payloads: Arc::new(Mutex::new(BTreeMap::new())),
            periodic: Arc::new(Mutex::new(Vec::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            runners,
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            release: None,
        }
    }

    /// Set the cost once, before the mock signer derives both the bundle
    /// and its record. Zero denotes an unmeasured unit. The consumer
    /// still enforces its HTTP timeout and verifies the signed bytes.
    fn fixture_costs(&self, plan: &mut [stow_types::upload_plan::PlannedArtifact]) {
        if self.unmeasured {
            for artifact in plan {
                artifact.compile_millis = 0;
            }
        }
    }

    /// Serves the release flow's mock GitHub over the bare repositories
    /// under `root`.
    #[must_use]
    pub fn with_release_forge(mut self, root: PathBuf) -> Self {
        self.release = Some(Arc::new(crate::local_release::ReleaseForge::new(root)));
        self
    }

    /// An incremental export skips folded records tags. Keep new runs
    /// above all the builds that survived a local server restart.
    async fn resume_ids(&self) -> stow_types::error::Result<()> {
        let manifests = Path::new(&self.mock_registry_root).join("manifests");
        let next = tokio::task::spawn_blocking(move || next_record_id(&manifests))
            .await
            .map_err(|error| stow_types::stow_error!("scan mock records: {error}"))??;
        self.next_id.fetch_max(next, Ordering::Relaxed);
        Ok(())
    }

    /// A fresh run or job id — GitHub assigns every dispatch and every
    /// job one, including a repeated dispatch of the same task.
    fn allocate_id(&self) -> u64 {
        self.next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .expect("local workflow id space exhausted")
    }

    /// Record a dispatched run under the id GitHub assigned it. The
    /// display title remains the workflow's stable task/request
    /// run-name, so repeated dispatches retain separate records.
    fn mark_run(
        &self,
        workflow_run_id: u64,
        workflow_file: &str,
        display_title: &str,
        status: &'static str,
        conclusion: Option<&'static str>,
    ) {
        let now = unix_millis();
        let mut runs = self.runs.lock().expect("runs mutex poisoned");
        let entry = runs
            .entry(workflow_run_id.to_string())
            .or_insert_with(|| LocalCiRun {
                workflow_run_id,
                display_title: display_title.to_string(),
                status: status.to_owned(),
                conclusion: conclusion.map(str::to_owned),
                html_url: format!("http://{}/tasks/{workflow_run_id}", self.listen),
                path: format!(".github/workflows/{workflow_file}"),
                dispatched_at_ms: now,
                completed_at_ms: None,
                error: None,
                delivery_errors: Vec::new(),
                task_id: None,
                built: false,
                triggering_actor_login: LOCAL_APP_BOT_LOGIN.to_owned(),
            });
        status.clone_into(&mut entry.status);
        entry.conclusion = conclusion.map(str::to_owned);
        if status == "completed" {
            entry.completed_at_ms = Some(now);
        }
        drop(runs);
    }

    /// Record why a run failed.
    fn record_error(&self, workflow_run_id: u64, error: &str) {
        if let Some(run) = self
            .runs
            .lock()
            .expect("runs mutex poisoned")
            .get_mut(&workflow_run_id.to_string())
        {
            run.error = Some(error.to_owned());
        }
    }

    /// Whether a run record exists for `run_id` — the GitHub-shaped
    /// run endpoints' 404 test.
    fn run_exists(&self, run_id: u64) -> bool {
        self.runs
            .lock()
            .expect("runs mutex poisoned")
            .contains_key(&run_id.to_string())
    }

    /// Whether a `POST …/cancel` landed for `run_id`.
    fn cancel_requested(&self, run_id: u64) -> bool {
        self.cancels
            .lock()
            .expect("cancels mutex poisoned")
            .contains(&run_id)
    }

    /// The run's build stage actually spawned `stow-build` — the flag a
    /// harness reads to prove a doubly-submitted task compiled once.
    fn mark_built(&self, workflow_run_id: u64) {
        if let Some(run) = self
            .runs
            .lock()
            .expect("runs mutex poisoned")
            .get_mut(&workflow_run_id.to_string())
        {
            run.built = true;
        }
    }

    /// The task a run id was dispatched with.
    fn task_payload(&self, workflow_run_id: u64) -> Option<LocalDispatch> {
        self.task_payloads
            .lock()
            .expect("task payloads mutex poisoned")
            .get(&workflow_run_id)
            .cloned()
    }

    /// The mock-registry manifest file `tag` would live at — the same
    /// `manifests/<repo>/<tag>` layout `stow-mock-registry` serves.
    fn manifest_path(
        &self,
        rustc_version: &stow_types::identity::WireRustcVersion,
        tag: &str,
    ) -> std::path::PathBuf {
        let repository = stow_types::registry::cache_repository(rustc_version);
        std::path::Path::new(&self.mock_registry_root)
            .join("manifests")
            .join(repository.path().to_string())
            .join(tag)
    }

    async fn mock_layer(
        &self,
        marker: &std::path::Path,
    ) -> stow_types::error::Result<Option<Vec<u8>>> {
        let manifest = match async_fs::read(marker).await {
            Ok(manifest) => manifest,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(stow_types::stow_error!(
                    "read mock manifest {}: {error}",
                    marker.display()
                ));
            }
        };
        let manifest: serde_json::Value = serde_json::from_slice(&manifest)?;
        let digest = manifest["layers"][0]["digest"].as_str().ok_or_else(|| {
            stow_types::stow_error!("mock manifest {} names no records layer", marker.display())
        })?;
        let layer = std::path::Path::new(&self.mock_registry_root)
            .join("blobs")
            .join(digest.replace(':', "_"));
        let bytes = async_fs::read(&layer).await?;
        if stow_types::registry::sha256_digest(&bytes) != digest {
            return Err(stow_types::stow_error!(
                "mock registry layer digest mismatch for {digest}"
            ));
        }
        Ok(Some(bytes))
    }

    async fn previous_records(
        &self,
        rustc: &stow_types::identity::WireRustcVersion,
        id: &str,
    ) -> stow_types::error::Result<Option<stow_types::records::BuildRecords>> {
        let marker = self.manifest_path(
            rustc,
            &stow_types::records::published_tag(rustc.as_str(), id),
        );
        self.mock_layer(&marker)
            .await?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()
            .map_err(Into::into)
    }

    /// The `built-<rustc>-<task_id hash>` marker the publish stage
    /// writes — a run whose task already holds one exits without
    /// building, exactly as `build-crate.yml` short-circuits (stow#877) —
    /// and only when the records it names hold the whole node, by the same
    /// rule production applies (`shapes::published_records_gap`).
    async fn records_exist(&self, task: &BuildTaskPayload) -> stow_types::error::Result<bool> {
        let Some(records) = self
            .previous_records(&task.rustc_version, &task.task_id)
            .await?
        else {
            return Ok(false);
        };
        let policy = stow_types::records::Withdrawals::load()?;
        if records
            .artifacts
            .iter()
            .any(|record| policy.excludes_record(record))
        {
            return Ok(false);
        }
        let gap = crate::shapes::published_records_gap(task, &records)?;
        if let Some(gap) = &gap {
            tracing::warn!(
                task_id = %task.task_id,
                "published records are no proof the node is built: {}",
                gap.refusal(task, "the published records")
            );
        }
        if gap.is_some() {
            return Ok(false);
        }
        let channel = stow_types::index::IndexChannel::Live;
        let tag = channel.index_tag(task.target.as_str(), task.rustc_version.as_str());
        let Some(bytes) = self
            .mock_layer(&self.manifest_path(&task.rustc_version, &tag))
            .await?
        else {
            return Ok(false);
        };
        let index = stow_types::index::ArtifactIndex::decode(&bytes)
            .map_err(|error| stow_types::stow_error!("decode mock index {tag}: {error}"))?;
        crate::marker_supplies_missing_keys(task, &records, &index.header, &index.outputs, channel)
    }

    /// Seed the dispatched run's task — `run_task` flips the row
    /// `queued` → `in_progress` → `completed` as its jobs settle.
    fn seed_task(&self, workflow_run_id: u64, task_id: &str) {
        if let Some(run) = self
            .runs
            .lock()
            .expect("runs mutex poisoned")
            .get_mut(&workflow_run_id.to_string())
        {
            run.task_id = Some(task_id.to_owned());
            "queued".clone_into(&mut run.status);
        }
    }

    /// Flip the task's run `run_id` to `status`/`conclusion` — the row
    /// `GET /tasks` serves. A failure settles with its `error` recorded
    /// on the run itself, so a reader never parses which stage failed
    /// back out of a joined summary.
    fn set_task(
        &self,
        run_id: u64,
        status: &'static str,
        conclusion: Option<&'static str>,
        error: Option<&str>,
    ) {
        if let Some(entry) = self
            .runs
            .lock()
            .expect("runs mutex poisoned")
            .get_mut(&run_id.to_string())
        {
            // Only drive_task ends a shared run. Individual stages still
            // record their own jobs and diagnostics.
            if status != "completed"
                || entry
                    .task_id
                    .as_deref()
                    .is_none_or(|id| stow_types::rebuild::members(id).is_none())
            {
                status.clone_into(&mut entry.status);
                entry.conclusion = conclusion.map(str::to_owned);
            }
            if let Some(error) = error {
                entry.error = Some(error.to_owned());
            }
        }
    }

    /// Open a job row of run `run_id` as `in_progress`, its first step
    /// running and the rest pending — the shape GitHub serves while a
    /// job runs. Returns the job's id.
    fn begin_job(&self, run_id: u64, name: String, steps: &[&str]) -> u64 {
        let job_id = self.allocate_id();
        let job = RecordedJob {
            run_id,
            id: job_id,
            name,
            status: "in_progress",
            conclusion: None,
            started_at: Some(time::OffsetDateTime::now_utc()),
            completed_at: None,
            run_attempt: RUN_ATTEMPT,
            html_url: format!("http://{}/tasks/{run_id}/job/{job_id}", self.listen),
            steps: steps
                .iter()
                .enumerate()
                .map(|(index, name)| RecordedStep {
                    name: (*name).to_owned(),
                    status: if index == 0 { "in_progress" } else { "pending" },
                    conclusion: None,
                })
                .collect(),
        };
        self.jobs
            .lock()
            .expect("jobs mutex poisoned")
            .entry(run_id)
            .or_default()
            .push(job);
        job_id
    }

    /// Settle the job `job_id` of run `run_id`: `conclusion` for the job
    /// and one conclusion per step, in step order.
    fn finish_job(
        &self,
        run_id: u64,
        job_id: u64,
        conclusion: &'static str,
        step_conclusions: &[&'static str],
    ) {
        let mut jobs = self.jobs.lock().expect("jobs mutex poisoned");
        let job = jobs
            .get_mut(&run_id)
            .and_then(|jobs| jobs.iter_mut().find(|job| job.id == job_id))
            .expect("a finished job was begun on its run");
        assert_eq!(
            job.steps.len(),
            step_conclusions.len(),
            "job {:?} settles every step",
            job.name
        );
        job.status = "completed";
        job.conclusion = Some(conclusion);
        job.completed_at = Some(time::OffsetDateTime::now_utc());
        for (step, conclusion) in job.steps.iter_mut().zip(step_conclusions) {
            step.status = "completed";
            step.conclusion = Some(conclusion);
        }
        drop(jobs);
    }

    /// Record a job that never ran — a completed row with no steps,
    /// the conclusion naming why: `skipped` when its `if:` was false,
    /// `cancelled` when the run's cancel beat a runner to it.
    fn close_unstarted_job(&self, run_id: u64, name: String, conclusion: &'static str) {
        let job_id = self.allocate_id();
        let now = time::OffsetDateTime::now_utc();
        self.jobs
            .lock()
            .expect("jobs mutex poisoned")
            .entry(run_id)
            .or_default()
            .push(RecordedJob {
                run_id,
                id: job_id,
                name,
                status: "completed",
                conclusion: Some(conclusion),
                started_at: Some(now),
                completed_at: Some(now),
                run_attempt: RUN_ATTEMPT,
                html_url: format!("http://{}/tasks/{run_id}/job/{job_id}", self.listen),
                steps: Vec::new(),
            });
    }

    /// Record the task's publish job skipped — its `if:` gate failed —
    /// as GitHub serves it: a completed `skipped` row with no steps.
    fn skip_job(&self, run_id: u64) {
        self.close_unstarted_job(run_id, "publish".to_owned(), "skipped");
    }

    /// The id each of `seeded`'s runs is recorded under, in request
    /// order. A named id must sit above every id the server has
    /// allocated, and the allocator moves past the highest, so no later
    /// dispatch or job can take one: GitHub never hands out a run id
    /// twice. An unnamed run takes the allocator's next id, as a
    /// dispatch does. Refused before anything is assigned: an empty
    /// request, a run with no task, or a named id that repeats.
    fn seeded_run_ids(&self, seeded: &LocalCiSeededRuns) -> Result<Vec<u64>, String> {
        if seeded.runs.is_empty() {
            return Err("no runs to seed".to_owned());
        }
        if seeded.runs.iter().any(|run| run.task_id.is_empty()) {
            return Err("a run seeds no task".to_owned());
        }
        let mut named: Vec<u64> = seeded
            .runs
            .iter()
            .filter_map(|run| run.workflow_run_id)
            .collect();
        named.sort_unstable();
        if let Some([twice, _]) = named.array_windows().find(|[a, b]| a == b) {
            return Err(format!("run id {twice} is seeded twice"));
        }
        if let (Some(&lowest), Some(&highest)) = (named.first(), named.last()) {
            let next = highest
                .checked_add(1)
                .ok_or_else(|| format!("run id {highest} leaves no id to allocate after it"))?;
            let previous = self.next_id.fetch_max(next, Ordering::Relaxed);
            if previous > lowest {
                return Err(format!(
                    "run id {lowest} is not above the ids this server already allocated \
                     (next was {previous})"
                ));
            }
        }
        Ok(seeded
            .runs
            .iter()
            .map(|run| run.workflow_run_id.unwrap_or_else(|| self.allocate_id()))
            .collect())
    }

    /// Publish every succeeded run's records artifact for `seeded`, each
    /// run under its id in `ids`, before any run is recorded — a reader
    /// never sees a finished success whose records are missing. The
    /// artifact carries the empty set, as a stubbed dispatched task's
    /// does. The pushes run concurrently, at most one per core, the
    /// bound the runner pool holds dispatched tasks to. `exe` is the
    /// `stow-build` binary the mock registry binary sits beside.
    async fn publish_seeded_records(
        &self,
        seeded: &LocalCiSeededRuns,
        ids: &[u64],
        exe: &Path,
    ) -> stow_types::error::Result<()> {
        let dir = tempfile::tempdir()?;
        let records_path = dir.path().join("records.json");
        async_fs::write(
            &records_path,
            serde_json::to_vec(&stow_types::records::BuildRecords::default())?,
        )
        .await?;
        let pushes: Vec<_> = seeded
            .runs
            .iter()
            .zip(ids)
            .filter(|(run, _)| {
                run.status
                    == LocalCiSeededStatus::Completed {
                        conclusion: LocalCiSeededConclusion::Success,
                    }
            })
            .map(|(run, &run_id)| {
                push_records(
                    self,
                    &run.task_id,
                    run.rustc_version.as_str(),
                    run_id,
                    &records_path,
                    exe,
                )
            })
            .collect();
        let bound = std::thread::available_parallelism()?.get();
        let results: Vec<stow_types::error::Result<()>> = futures_util::stream::iter(pushes)
            .buffer_unordered(bound)
            .collect()
            .await;
        results.into_iter().collect()
    }

    /// One seeded run under `run_id`: its run record at the seeded
    /// status, and the job rows such a run has at that point — the same
    /// rows [`drive_stages`] writes for a run whose build is running,
    /// that succeeded, or that failed its build. A running run joins
    /// [`Self::undriven`], since no runner will finish it.
    fn record_seeded_run(&self, seeded: &LocalCiSeededRun, run_id: u64) {
        let now = unix_millis();
        let (status, conclusion) = match seeded.status {
            LocalCiSeededStatus::InProgress => ("in_progress", None),
            LocalCiSeededStatus::Completed {
                conclusion: LocalCiSeededConclusion::Success,
            } => ("completed", Some("success")),
            LocalCiSeededStatus::Completed {
                conclusion: LocalCiSeededConclusion::Failure,
            } => ("completed", Some("failure")),
        };
        let failed = conclusion == Some("failure");
        self.runs.lock().expect("runs mutex poisoned").insert(
            run_id.to_string(),
            LocalCiRun {
                workflow_run_id: run_id,
                display_title: stow_types::records::run_title(
                    seeded.rustc_version.as_str(),
                    &seeded.task_id,
                ),
                status: status.to_owned(),
                conclusion: conclusion.map(str::to_owned),
                html_url: format!("http://{}/tasks/{run_id}", self.listen),
                path: format!(
                    ".github/workflows/{}",
                    stow_types::trusted_builder::WORKFLOW_FILE
                ),
                dispatched_at_ms: now,
                completed_at_ms: (status == "completed").then_some(now),
                error: failed.then(|| "build: seeded as failed".to_owned()),
                delivery_errors: Vec::new(),
                task_id: Some(seeded.task_id.clone()),
                built: false,
                // A run that exists without a dispatch through this
                // server is an external run — its actor is the
                // operator who dispatched it, not the App (stow#940).
                triggering_actor_login: stow_types::local_ci::SEEDED_RUN_OPERATOR_LOGIN.to_owned(),
            },
        );
        let build = self.begin_job(run_id, format!("build {}", seeded.task_id), BUILD_JOB_STEPS);
        match seeded.status {
            // The build is running; the publish job waits on it, so
            // GitHub lists no row for it yet.
            LocalCiSeededStatus::InProgress => {}
            LocalCiSeededStatus::Completed {
                conclusion: LocalCiSeededConclusion::Success,
            } => {
                self.finish_job(run_id, build, "success", &["success", "success"]);
                let publish = self.begin_job(run_id, "publish".to_owned(), PUBLISH_JOB_STEPS);
                self.finish_job(run_id, publish, "success", &["success"]);
            }
            LocalCiSeededStatus::Completed {
                conclusion: LocalCiSeededConclusion::Failure,
            } => {
                self.finish_job(run_id, build, "failure", &["failure", "success"]);
                self.skip_job(run_id);
            }
        }
        if seeded.status == LocalCiSeededStatus::InProgress {
            self.undriven
                .lock()
                .expect("undriven mutex poisoned")
                .insert(run_id);
        }
    }

    /// Complete the undriven running run `run_id` as `cancelled`, as
    /// GitHub settles a run whose cancel stopped its running jobs: each
    /// running job `cancelled`, its running step `cancelled` and its
    /// pending steps `skipped`; the publish job `skipped`, its `if:`
    /// gate failing as a cancelled build's does; the run `completed`/
    /// `cancelled`, after its job rows, so no reader sees
    /// a finished run whose jobs are not. No `workflow_run` delivery
    /// follows — a seeded run's caller delivers its own.
    fn cancel_undriven_run(&self, run_id: u64) {
        let now = time::OffsetDateTime::now_utc();
        let mut jobs = self.jobs.lock().expect("jobs mutex poisoned");
        for job in jobs
            .get_mut(&run_id)
            .into_iter()
            .flatten()
            .filter(|job| job.status == "in_progress")
        {
            job.status = "completed";
            job.conclusion = Some("cancelled");
            job.completed_at = Some(now);
            for step in &mut job.steps {
                step.conclusion = Some(match step.status {
                    "in_progress" => "cancelled",
                    _ => "skipped",
                });
                step.status = "completed";
            }
        }
        drop(jobs);
        self.skip_job(run_id);
        let mut runs = self.runs.lock().expect("runs mutex poisoned");
        let run = runs
            .get_mut(&run_id.to_string())
            .expect("an undriven run is recorded");
        "completed".clone_into(&mut run.status);
        run.conclusion = Some("cancelled".to_owned());
        run.completed_at_ms = Some(unix_millis());
        drop(runs);
    }
}

/// Every mock run is a fresh dispatch, so attempt 1 — the attempt the
/// records push and the `workflow_run` webhook both name.
const RUN_ATTEMPT: u32 = 1;

/// The `build` job's step rows: the verdict steps that run the crate.
const BUILD_JOB_STEPS: &[&str] = &[VERDICT_STEPS[0], VERDICT_STEPS[1]];
/// The `publish` job's step rows: the trusted stage.
const PUBLISH_JOB_STEPS: &[&str] = &[VERDICT_STEPS[2]];

/// One job row of a run, in the shape of GitHub's job object — the
/// fields `stow_types::runs::RunJobRow` reads.
#[derive(Debug, Clone, serde::Serialize)]
struct RecordedJob {
    run_id: u64,
    id: u64,
    name: String,
    status: &'static str,
    conclusion: Option<&'static str>,
    #[serde(with = "time::serde::rfc3339::option")]
    started_at: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    completed_at: Option<time::OffsetDateTime>,
    run_attempt: u32,
    html_url: String,
    steps: Vec<RecordedStep>,
}

/// One step row of a [`RecordedJob`].
#[derive(Debug, Clone, serde::Serialize)]
struct RecordedStep {
    name: String,
    status: &'static str,
    conclusion: Option<&'static str>,
}

/// The `build` job's name — `build-crate.yml`'s `name:` for the task's
/// build job.
fn build_job_name(task: &BuildTaskPayload) -> String {
    format!(
        "build {} {} ({})",
        task.crate_name, task.version, task.target
    )
}

/// The `publish` job's name — `build-crate.yml`'s `name:` for the
/// trusted publish job.
fn publish_job_name() -> String {
    "publish".to_owned()
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
struct RepositoryDispatchEvent {
    /// The scheduler's `trigger_workflow` discriminator — `build-crate`
    /// or `resolve-request`.
    event_type: String,
    /// The event's payload: a [`BuildTaskPayload`] for `build-crate`,
    /// a `stow_types::api::RequestDispatch` for `resolve-request`.
    client_payload: serde_json::Value,
}

#[derive(Debug, serde::Serialize)]
struct DispatchResponse {
    workflow_run_id: u64,
    run_url: String,
    html_url: String,
}

fn next_record_id(manifests: &Path) -> stow_types::error::Result<u64> {
    use stow_types::error::Context as _;
    use stow_types::records::parse_records_tag;

    if !manifests.try_exists()? {
        return Ok(1);
    }
    let mut highest = 0;
    for entry in walkdir::WalkDir::new(manifests) {
        let entry = entry.wrap_err("read mock registry manifests")?;
        if entry.file_type().is_file()
            && let Some(tag) = entry.file_name().to_str().and_then(parse_records_tag)
            && let Some(build) = tag.build
        {
            highest = highest.max(build.run_id);
        }
    }
    highest
        .checked_add(1)
        .ok_or_else(|| stow_types::stow_error!("mock registry has exhausted local run IDs"))
}

/// Bind and serve the dev dispatch endpoint.
pub async fn serve(
    listen: SocketAddr,
    mut state: LocalServerState,
) -> stow_types::error::Result<()> {
    state.resume_ids().await?;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|error| stow_types::stow_error!("bind local ci server {}: {error}", listen))?;
    state.listen = listener
        .local_addr()
        .map_err(|error| stow_types::stow_error!("read bound address: {error}"))?;
    let router = build_router(state);

    tracing::info!(%listen, "local CI server listening");
    let connections = Box::pin(stream::unfold(listener, |listener| async move {
        let result = listener.accept().await;
        Some((result.map(|(stream, _addr)| stream), listener))
    }));

    skyzen::hyper::Hyper
        .serve(
            TokioGlobal,
            |error| tracing::error!(%error, "local CI server connection error"),
            connections,
            router,
        )
        .await;
    Ok(())
}

fn build_router(state: LocalServerState) -> Router {
    Route::new((
        "/dispatch".post(dispatch),
        "/seeded-runs".post(seed_runs),
        "/tasks".at(list_tasks),
        "/periodic".at(list_periodic),
        // The GitHub Actions control plane the edge's
        // `LocalCiBuildRuns` drives on the loopback base — the same
        // paths and shapes api.github.com serves, for run ids this
        // mock allocated.
        "/repos/{owner}/{repo}/actions/workflows/{workflow}/runs".at(list_workflow_runs),
        "/repos/{owner}/{repo}/actions/runs/{id}".at(get_run),
        "/repos/{owner}/{repo}/actions/runs/{id}/attempts/{attempt}/jobs".at(get_attempt_jobs),
        "/repos/{owner}/{repo}/actions/runs/{id}/cancel".post(cancel_run),
        // The release flow's GitHub (stow#1514): release-plz addresses a
        // non-github.com host under `/api/v3` and `/api/graphql`.
        "/api/v3".route(crate::local_release::routes()),
        "/api/graphql".post(crate::local_release::graphql),
    ))
    .with(State(state))
    .build()
}

/// `GET /tasks` — the run list the mock e2e polls, answering the same
/// shape the GitHub runs API does (`status`/`conclusion`/`display_title`
/// semantics), one row per dispatched task.
/// `GET /periodic` — the periodic workflows dispatched so far, oldest
/// first.
async fn list_periodic(State(state): State<LocalServerState>) -> Response {
    let dispatched = state
        .periodic
        .lock()
        .expect("periodic mutex poisoned")
        .clone();
    json_response(&dispatched, StatusCode::OK)
}

async fn list_tasks(State(state): State<LocalServerState>) -> Response {
    let tasks = state
        .runs
        .lock()
        .expect("runs mutex poisoned")
        .values()
        .cloned()
        .collect();
    json_response(
        &stow_types::local_ci::LocalCiTasks { tasks },
        StatusCode::OK,
    )
}

/// GitHub's not-found envelope — `{"message": "Not Found"}` at 404, the
/// answer an unknown run id gets on every run endpoint.
fn not_found() -> Response {
    json_response(
        &serde_json::json!({ "message": "Not Found" }),
        StatusCode::NOT_FOUND,
    )
}

/// The `{id}` path parameter the run endpoints share — a missing or
/// non-numeric id is a 404, like a run GitHub never heard of.
fn run_id_param(params: &Params) -> Option<u64> {
    params.get("id").ok()?.parse().ok()
}

/// The workflow's `name:` as GitHub serves it on a run object — the
/// file stem of the run's `path`.
fn workflow_name(path: &str) -> &str {
    let file = path.rsplit('/').next().unwrap_or(path);
    file.strip_suffix(".yml").unwrap_or(file)
}

/// `GET /repos/{o}/{r}/actions/runs/{id}` — the run record in GitHub's
/// shape: the `status`/`conclusion`/`run_attempt`/`html_url` the
/// edge's lease check decodes, plus the name and title a reader
/// expects of a real run object.
async fn get_run(State(state): State<LocalServerState>, params: Params) -> Response {
    let Some(run_id) = run_id_param(&params) else {
        return not_found();
    };
    run_response(&state, run_id)
}

/// `GET …/runs/{id}`'s body for a run the mock holds — 404 otherwise.
fn run_response(state: &LocalServerState, run_id: u64) -> Response {
    let Some(run) = state
        .runs
        .lock()
        .expect("runs mutex poisoned")
        .get(&run_id.to_string())
        .cloned()
    else {
        return not_found();
    };
    json_response(&workflow_run_json(&run), StatusCode::OK)
}

fn workflow_run_json(run: &stow_types::local_ci::LocalCiRun) -> serde_json::Value {
    let updated = run.completed_at_ms.unwrap_or(run.dispatched_at_ms);
    let updated = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(updated) * 1_000_000)
        .expect("mock run timestamp")
        .format(&time::format_description::well_known::Rfc3339)
        .expect("mock GitHub updated_at");
    serde_json::json!({
        "id": run.workflow_run_id,
        "updated_at": updated,
        "name": workflow_name(&run.path),
        "display_title": run.display_title,
        "status": run.status,
        "conclusion": run.conclusion,
        "run_attempt": RUN_ATTEMPT,
        "html_url": run.html_url,
        "path": run.path,
        "event": "workflow_dispatch",
        "head_branch": concat!("v", env!("CARGO_PKG_VERSION")),
        "head_repository": {"full_name": stow_types::trusted_builder::REPOSITORY},
        "triggering_actor": {"login": run.triggering_actor_login},
    })
}

/// `status`/`per_page`/`page` of the workflow runs listing — the
/// filters `stow_types::ci::CiInterface::status` sends (`queued`,
/// `in_progress`), GitHub's 30-row default page.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
struct WorkflowRunsQuery {
    /// `queued`, `in_progress` or `completed`; absent lists every run.
    status: Option<String>,
    /// Rows per page — GitHub's default 30, capped at 100.
    per_page: Option<u32>,
    /// 1-based page index — GitHub's default 1.
    page: Option<u32>,
}

/// `GET /repos/{o}/{r}/actions/workflows/{file}/runs` — the listing the
/// CI interface's `status` reads: `build-crate.yml` runs filtered by
/// `status`, paged with the `Link: rel="next"` GitHub emits while a
/// page follows, each row in the run-object shape [`run_response`]
/// serves singly.
async fn list_workflow_runs(
    State(state): State<LocalServerState>,
    params: Params,
    Query(query): Query<WorkflowRunsQuery>,
) -> Response {
    let Some(workflow) = params.get("workflow").ok() else {
        return not_found();
    };
    let wanted_path = format!(".github/workflows/{workflow}");
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(30).clamp(1, 100) as usize;
    let runs: Vec<stow_types::local_ci::LocalCiRun> = state
        .runs
        .lock()
        .expect("runs mutex poisoned")
        .values()
        .filter(|run| run.path == wanted_path)
        .filter(|run| {
            query
                .status
                .as_deref()
                .is_none_or(|status| run.status == status)
        })
        .cloned()
        .collect();
    let total_count = runs.len();
    // GitHub lists newest first; the mock's ids mint in dispatch order,
    // so descending ids stand in for created-descending.
    let mut runs = runs;
    runs.sort_by_key(|run| std::cmp::Reverse(run.workflow_run_id));
    let start = usize::try_from(page - 1).unwrap_or(usize::MAX) * per_page;
    let window: Vec<serde_json::Value> = runs
        .iter()
        .skip(start)
        .take(per_page)
        .map(workflow_run_json)
        .collect();
    let mut response = json_response(
        &serde_json::json!({
            "total_count": total_count,
            "workflow_runs": window,
        }),
        StatusCode::OK,
    );
    if start + per_page < total_count {
        let owner = params.get("owner").unwrap_or_default();
        let repo = params.get("repo").unwrap_or_default();
        let mut next = format!(
            "http://{}/repos/{owner}/{repo}/actions/workflows/{workflow}/runs?per_page={per_page}&page={}",
            state.listen,
            page + 1,
        );
        if let Some(status) = &query.status {
            use std::fmt::Write as _;
            let _ = write!(next, "&status={status}");
        }
        response.headers_mut().insert(
            skyzen::header::LINK,
            skyzen::header::HeaderValue::from_str(&format!("<{next}>; rel=\"next\""))
                .expect("link header value"),
        );
    }
    response
}

/// `per_page`/`page` of the attempt-jobs listing — GitHub defaults a
/// jobs page to 30 rows.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
struct JobsQuery {
    /// Rows per page — GitHub's default 30, capped at 100.
    per_page: Option<u32>,
    /// 1-based page index — GitHub's default 1.
    page: Option<u32>,
}

/// `GET …/runs/{id}/attempts/{n}/jobs` — the run's recorded job rows
/// in GitHub's `{"total_count", "jobs"}` envelope, paged at the
/// request's `per_page` (default 30) with the `Link` header GitHub
/// emits while a page follows, so the edge's pager walks real pages.
async fn get_attempt_jobs(
    State(state): State<LocalServerState>,
    params: Params,
    Query(query): Query<JobsQuery>,
) -> Response {
    let Some(run_id) = run_id_param(&params) else {
        return not_found();
    };
    let Some(attempt) = params
        .get("attempt")
        .ok()
        .and_then(|attempt| attempt.parse::<u32>().ok())
    else {
        return not_found();
    };
    attempt_jobs_response(&state, run_id, attempt, &query)
}

/// `GET …/attempts/{n}/jobs`'s page — 404 on a run the mock does not
/// hold or an attempt it never ran (every mock run is attempt 1).
fn attempt_jobs_response(
    state: &LocalServerState,
    run_id: u64,
    attempt: u32,
    query: &JobsQuery,
) -> Response {
    if attempt != RUN_ATTEMPT || !state.run_exists(run_id) {
        return not_found();
    }
    let jobs = state
        .jobs
        .lock()
        .expect("jobs mutex poisoned")
        .get(&run_id)
        .cloned()
        .unwrap_or_default();
    attempt_jobs_page(state, run_id, attempt, &jobs, query)
}

/// One page of a run's attempt jobs: `jobs` sliced at `query`'s
/// `page`/`per_page`, plus the GitHub `Link` header — `next`/`last`
/// while a page follows, `first`/`prev` once off the first page —
/// whose URLs stay on this server's own origin so the edge's scoped
/// pager follows them.
fn attempt_jobs_page(
    state: &LocalServerState,
    run_id: u64,
    attempt: u32,
    jobs: &[RecordedJob],
    query: &JobsQuery,
) -> Response {
    let per_page = usize::try_from(query.per_page.unwrap_or(30).clamp(1, 100))
        .expect("a clamped page size fits usize");
    let page = usize::try_from(query.page.unwrap_or(1).max(1)).expect("a nonzero page fits usize");
    let start = (page - 1).saturating_mul(per_page);
    let mut response = json_response(
        &serde_json::json!({
            "total_count": jobs.len(),
            "jobs": jobs.iter().skip(start).take(per_page).collect::<Vec<_>>(),
        }),
        StatusCode::OK,
    );
    let page_url = |page: usize| {
        format!(
            "http://{}/repos/{}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page={per_page}&page={page}",
            state.listen,
            stow_types::trusted_builder::REPOSITORY,
        )
    };
    let mut links = Vec::new();
    if start + per_page < jobs.len() {
        links.push(format!("<{}>; rel=\"next\"", page_url(page + 1)));
        links.push(format!(
            "<{}>; rel=\"last\"",
            page_url(jobs.len().div_ceil(per_page))
        ));
    }
    if page > 1 {
        links.push(format!("<{}>; rel=\"first\"", page_url(1)));
        links.push(format!("<{}>; rel=\"prev\"", page_url(page - 1)));
    }
    if !links.is_empty() {
        response.headers_mut().insert(
            "link",
            skyzen::header::HeaderValue::from_str(&links.join(", "))
                .expect("link header values are visible ASCII"),
        );
    }
    response
}

/// `POST …/runs/{id}/cancel` — GitHub's 202. On a dispatched run, a
/// task still queued stops where it is; a running task settles, then
/// `drive_task` reports the run `completed`/`cancelled` through the
/// usual `workflow_run` webhook. A running seeded run, which nothing
/// drives, completes as `cancelled` at once.
async fn cancel_run(State(state): State<LocalServerState>, params: Params) -> Response {
    let Some(run_id) = run_id_param(&params) else {
        return not_found();
    };
    cancel_response(&state, run_id)
}

/// `POST …/cancel`'s answer: record the run's cancel when the mock
/// holds it — 202 as GitHub answers — 404 when it does not. A running
/// seeded run is settled here, since no runner will.
fn cancel_response(state: &LocalServerState, run_id: u64) -> Response {
    let mut response = Response::new(Body::from(Vec::new()));
    *response.status_mut() = if state.run_exists(run_id) {
        state
            .cancels
            .lock()
            .expect("cancels mutex poisoned")
            .insert(run_id);
        let undriven = state
            .undriven
            .lock()
            .expect("undriven mutex poisoned")
            .remove(&run_id);
        if undriven {
            state.cancel_undriven_run(run_id);
        }
        StatusCode::ACCEPTED
    } else {
        StatusCode::NOT_FOUND
    };
    response
}

/// `POST /seeded-runs` — record runs that exist upstream without a
/// dispatch through this server ([`LocalCiSeededRuns`]): 201 with each
/// run's id ([`LocalCiSeededRunIds`]) once every succeeded run's records
/// artifact is published and every run is recorded; 409 when a named id
/// collides with one this server allocated, the request names a run
/// twice or a run with no task; 500 when a records push fails.
async fn seed_runs(
    State(state): State<LocalServerState>,
    Json(seeded): Json<LocalCiSeededRuns>,
) -> Response {
    let ids = match state.seeded_run_ids(&seeded) {
        Ok(ids) => ids,
        Err(error) => return json_response(&bad_request(&error), StatusCode::CONFLICT),
    };
    let published = match std::env::current_exe() {
        Ok(exe) => state.publish_seeded_records(&seeded, &ids, &exe).await,
        Err(error) => Err(error.into()),
    };
    if let Err(error) = published {
        return json_response(
            &bad_request(&format!("publish seeded records: {error}")),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }
    for (run, &run_id) in seeded.runs.iter().zip(&ids) {
        state.record_seeded_run(run, run_id);
    }
    json_response(&LocalCiSeededRunIds { runs: ids }, StatusCode::CREATED)
}

/// `POST /dispatch` — the scheduler's one local fan-out: `build-crate`
/// events run the full simulated task, `resolve-request` events are
/// the request lane's resolve-job dispatch (stow#428).
async fn dispatch(
    State(state): State<LocalServerState>,
    Json(event): Json<RepositoryDispatchEvent>,
) -> Response {
    match event.event_type.as_str() {
        "build-crate" => match LocalDispatch::decode(&event.client_payload) {
            Ok(task) => dispatch_build(state, task),
            Err(error) => json_response(
                &bad_request(&format!("build-crate payload: {error}")),
                StatusCode::BAD_REQUEST,
            ),
        },
        "resolve-request" => {
            match serde_json::from_value::<RequestDispatch>(event.client_payload) {
                Ok(dispatch) => dispatch_resolve(&state, &dispatch),
                Err(error) => json_response(
                    &bad_request(&format!("resolve-request payload: {error}")),
                    StatusCode::BAD_REQUEST,
                ),
            }
        }
        // The scheduler's new-stable preheat dispatch (stow#880): the
        // mock runs no resolver fleet, so the event only needs the
        // POST accepted — the `rustc_version` input is carried for
        // parity with `preheat-admin.yml`.
        "preheat" => {
            match serde_json::from_value::<serde_json::Map<String, serde_json::Value>>(
                event.client_payload,
            ) {
                Ok(inputs)
                    if inputs
                        .get("rustc_version")
                        .is_some_and(serde_json::Value::is_string) =>
                {
                    json_response(&serde_json::json!({ "ok": true }), StatusCode::OK)
                }
                _ => json_response(
                    &bad_request("preheat payload needs a `rustc_version` string"),
                    StatusCode::BAD_REQUEST,
                ),
            }
        }
        // The edge Cron Trigger's periodic dispatch (stow#1100,
        // stow#1121): the mock runs none of these workflows, so the
        // event is only recorded for `GET /periodic`.
        periodic @ ("watchdog"
        | "preheat-cron"
        | "index-publish-cron"
        | "demand-feed"
        | "build-failure-digest"
        | "enterprise-occupancy"
        | "test"
        | "release-gate"
        | "preheat-projects"
        | "preheat-missed") => {
            state
                .periodic
                .lock()
                .expect("periodic mutex poisoned")
                .push(periodic.to_owned());
            json_response(&serde_json::json!({ "ok": true }), StatusCode::OK)
        }
        other => json_response(
            &bad_request(&format!("unknown event_type `{other}`")),
            StatusCode::BAD_REQUEST,
        ),
    }
}

/// Now as Unix milliseconds — the run record's clock.
fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn bad_request(error: &str) -> serde_json::Value {
    serde_json::json!({ "error": error })
}

#[derive(Clone)]
struct LocalDispatch {
    task_id: String,
    members: Vec<BuildTaskPayload>,
}

impl LocalDispatch {
    fn decode(value: &serde_json::Value) -> stow_types::error::Result<Self> {
        let members = stow_types::rebuild::decode(&serde_json::to_string(value)?)?;
        let task_id = value["task_id"]
            .as_str()
            .ok_or_else(|| stow_types::stow_error!("missing dispatch id"))?
            .to_owned();
        Ok(Self { task_id, members })
    }
}

/// A `build-crate` dispatch: one run id for the task, built and
/// published in the background, with the `workflow_run` webhooks a
/// real run emits — `in_progress` when the build starts, `completed`
/// when the publish settles.
fn dispatch_build(state: LocalServerState, task: LocalDispatch) -> Response {
    let workflow_run_id = state.allocate_id();
    let run = task_workflow_run(&state, &task, workflow_run_id);
    state.mark_run(
        workflow_run_id,
        run.workflow_file,
        &run.display_title,
        "queued",
        None,
    );
    state.seed_task(workflow_run_id, &task.task_id);
    state
        .task_payloads
        .lock()
        .expect("task payloads mutex poisoned")
        .insert(workflow_run_id, task.clone());
    // The concurrency group `build-crate.yml` declares: one active run
    // and one pending run per task id; a dispatch while a pending run
    // waits cancels that pending run.
    let start = {
        let mut groups = state.groups.lock().expect("groups mutex poisoned");
        let group = groups.entry(task.task_id.clone()).or_default();
        let start = match (group.active, group.pending.take()) {
            (None, None) => {
                group.active = Some(workflow_run_id);
                true
            }
            (_, superseded) => {
                if let Some(superseded_id) = superseded {
                    cancel_superseded(&state, superseded_id);
                }
                group.pending = Some(workflow_run_id);
                false
            }
        };
        drop(groups);
        start
    };
    let response = dispatch_response(&run);
    if start {
        tokio::spawn(drive_task(state, task, workflow_run_id));
    }
    json_response(&response, StatusCode::ACCEPTED)
}

/// The pending run a newer dispatch in its concurrency group replaced:
/// its jobs never ran, and its `completed`/`cancelled` state is observed
/// by the scheduler's alarm reconciliation so the task is re-queued
/// rather than failed (stow#877, stow#1819).
fn cancel_superseded(state: &LocalServerState, workflow_run_id: u64) {
    let Some(task) = state.task_payload(workflow_run_id) else {
        return;
    };
    state.close_unstarted_job(
        workflow_run_id,
        build_job_name(&task.members[0]),
        "cancelled",
    );
    state.skip_job(workflow_run_id);
    let report = task_workflow_run(state, &task, workflow_run_id);
    state.mark_run(
        workflow_run_id,
        report.workflow_file,
        &report.display_title,
        "completed",
        Some("cancelled"),
    );
}

/// The group's `active` slot frees: the pending run behind it — when
/// one waits — becomes the active run and drives now.
fn promote_pending(state: &LocalServerState, task_id: &str) {
    let next = {
        let mut groups = state.groups.lock().expect("groups mutex poisoned");
        let Some(group) = groups.get_mut(task_id) else {
            return;
        };
        group.active = None;
        if let Some(next) = group.pending.take() {
            group.active = Some(next);
            Some(next)
        } else {
            groups.remove(task_id);
            None
        }
    };
    if let Some(next_id) = next
        && let Some(task) = state.task_payload(next_id)
    {
        tokio::spawn(drive_task(state.clone(), task, next_id));
    }
}

/// Run the dispatched task — deliver `in_progress` as its build starts
/// (the scheduler's `dispatched` → `running` signal), then `completed`:
/// the webhook is delivered before the run reads `completed` in
/// `GET /tasks`, so a caller that sees no build run in progress knows
/// no callback is still in flight (scripts/traffic-cost.sh).
async fn drive_task(state: LocalServerState, task: LocalDispatch, workflow_run_id: u64) {
    let mut failed = false;
    for member in &task.members {
        if state.cancel_requested(workflow_run_id) {
            break;
        }
        failed |= drive_member(&state, member, workflow_run_id).await;
    }
    let conclusion = if state.cancel_requested(workflow_run_id) {
        "cancelled"
    } else if failed {
        "failure"
    } else {
        "success"
    };
    let report = task_workflow_run(&state, &task, workflow_run_id);
    state.mark_run(
        workflow_run_id,
        report.workflow_file,
        &report.display_title,
        "completed",
        Some(conclusion),
    );
    promote_pending(&state, &task.task_id);
}

async fn drive_member(
    state: &LocalServerState,
    task: &BuildTaskPayload,
    workflow_run_id: u64,
) -> bool {
    // A run whose task's signed records already exist exits without
    // building — `build-crate.yml`'s early-exit check, mirrored: the
    // superseding or following run re-tags the manifest that proves the
    // task built and never compiles (stow#877).
    let outcome = match state.records_exist(task).await {
        Ok(true) => {
            return early_exit(state, task, workflow_run_id).await;
        }
        Ok(false) => run_task(state, task, workflow_run_id).await,
        Err(error) => Err(error),
    };
    // `failure` is the run's conclusion cause; `run_error` is only the
    // failure no stage owns.
    let (failure, run_error) = match outcome {
        Ok((root, failure)) => {
            if failure.is_none() {
                // The runner a dispatch stands in for is ephemeral: a
                // landed run leaves nothing behind. A failed run keeps
                // its tree.
                let root_dir = root.clone();
                if let Err(error) =
                    smol::unblock(move || stow_types::fs::remove_dir_all(&root_dir)).await
                {
                    tracing::error!(%error, root = %root.display(), "remove the landed run's directory");
                }
            }
            (failure, None)
        }
        Err(error) => {
            let error = format!("local CI dispatch failed: {error}");
            (Some(error.clone()), Some(error))
        }
    };
    if let Some(error) = &failure {
        tracing::error!(task_id = %task.task_id, %error, "local CI build run failed");
    }
    if let Some(error) = &run_error {
        state.record_error(workflow_run_id, error);
    }
    failure.is_some()
}

/// The early-exit path of [`drive_task`]: the records marker exists, so
/// the run skips its build, re-tags the existing records manifest under
/// its own `records-<…>-<run_id>-<1>` tag, and completes `success` having
/// compiled nothing (`built` stays `false`).
async fn early_exit(
    state: &LocalServerState,
    task: &BuildTaskPayload,
    workflow_run_id: u64,
) -> bool {
    state.set_task(workflow_run_id, "in_progress", None, None);
    state.close_unstarted_job(workflow_run_id, build_job_name(task), "skipped");
    let publish_job = state.begin_job(workflow_run_id, publish_job_name(), PUBLISH_JOB_STEPS);
    // Re-tag AND re-sign — readers bind the signature to the tag they
    // pulled, so the run's own records tag needs a signature layer of
    // its own, exactly as `stow-build publish` does on GHCR (stow#877).
    let error = match retag_records(state, task, workflow_run_id).await {
        Ok(()) => {
            state.finish_job(workflow_run_id, publish_job, "success", &["success"]);
            None
        }
        Err(error) => {
            let error = format!("publish: retag records manifest: {error}");
            state.finish_job(workflow_run_id, publish_job, "failure", &["failure"]);
            Some(error)
        }
    };
    if let Some(error) = error {
        state.record_error(workflow_run_id, &error);
        return true;
    }
    false
}

/// A `resolve-request` dispatch (stow#428): records the run as `in_progress`
/// so the scheduler alarm's `resolve-request.yml` listing observes it
/// (`accepted` → `resolving`) until the operator drives `stow-admin request
/// resolve` to report the outcome.
fn dispatch_resolve(state: &LocalServerState, dispatch: &RequestDispatch) -> Response {
    let workflow_run_id = state.allocate_id();
    let display_title =
        stow_types::records::resolve_run_title(dispatch.attempt, &dispatch.request_id);
    state.mark_run(
        workflow_run_id,
        stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE,
        &display_title,
        "in_progress",
        None,
    );
    let report = WorkflowRunReport {
        workflow_run_id,
        workflow_file: stow_types::trusted_builder::RESOLVE_WORKFLOW_FILE,
        display_title,
        html_url: format!("http://{}/tasks/{workflow_run_id}", state.listen),
    };
    let response = dispatch_response(&report);
    json_response(&response, StatusCode::ACCEPTED)
}

fn dispatch_response(run: &WorkflowRunReport) -> DispatchResponse {
    let workflow_run_id = run.workflow_run_id;
    let url = run.html_url.clone();
    DispatchResponse {
        workflow_run_id,
        run_url: url.clone(),
        html_url: url,
    }
}

pub fn json_response(payload: &impl serde::Serialize, status: StatusCode) -> Response {
    let body = serde_json::to_vec(payload).expect("response always serializes");
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        "content-type",
        skyzen::header::HeaderValue::from_static("application/json"),
    );
    response
}

/// Whether `STOW_LOCAL_CI_STUB` short-circuits the build and publish
/// stages: the dispatch POST — the hop the alarm pass pays per claimed
/// task — is the piece the budget probe and the launch load run
/// measure, and a real cargo build per task is orders of magnitude
/// heavier than either can afford. A stubbed run still completes
/// through the same signed `workflow_run` webhook, so the completion
/// lands and `GET /tasks` reports a finished run; only the
/// post-dispatch build work is stubbed. The task's records artifact is
/// still pushed (empty) first, because the webhook verifies the
/// succeeded run's records artifact before applying a success — the
/// same object production writes for an artifact-less task.
fn stubbed() -> bool {
    std::env::var_os("STOW_LOCAL_CI_STUB").is_some()
}

/// One dispatched task run: the dispatch's shared context.
struct TaskRun {
    state: LocalServerState,
    task: BuildTaskPayload,
    /// The run id allocated for the dispatch.
    workflow_run_id: u64,
    /// Per-run working directory under `.tmp/local-ci-dispatch`.
    root: PathBuf,
    /// The `workflow_dispatch` event file the stages read the task
    /// from (`GITHUB_EVENT_PATH`).
    event_path: PathBuf,
    /// Skip the build and publish work, pushing only the task's empty
    /// records artifact ([`stubbed`]).
    stub: bool,
    /// The `stow-build` binary — the build stage's executable and the
    /// directory the mock registry binary sits in.
    exe: PathBuf,
}

impl TaskRun {
    fn log_stage(&self, stage: &str, started: Instant, succeeded: bool) {
        tracing::info!(
            task_id = %self.task.task_id,
            run_id = self.workflow_run_id,
            stage,
            elapsed_ms = started.elapsed().as_secs_f64() * 1000.0,
            succeeded,
            "local CI stage timing"
        );
    }
}

/// Filesystem layout of the task's working directory: the workspace the
/// build stage unpacks into, the output directory it writes to, and the
/// files the two stages exchange.
struct TaskLayout {
    /// Per-task working directory under the run's.
    root: PathBuf,
    /// `stow-build build --output-dir`: plan and content-addressed blobs.
    output_dir: PathBuf,
    /// Upload plan the build stage writes and `populate` consumes.
    upload_plan_path: PathBuf,
    /// Artifact records `populate` writes for the records-artifact step.
    records_path: PathBuf,
    /// The build stage's stderr — its final error names why it failed.
    build_log_path: PathBuf,
}

impl TaskLayout {
    async fn create(run_root: &Path) -> stow_types::error::Result<Self> {
        let root = run_root.join("task");
        async_fs::create_dir_all(&root).await?;
        let output_dir = root.join("output");
        Ok(Self {
            upload_plan_path: output_dir.join("verified-upload-plan.json"),
            records_path: root.join("records.json"),
            build_log_path: root.join("build-stage.log"),
            root,
            output_dir,
        })
    }
}

/// Create the run's directory under `.tmp/local-ci-dispatch`. The
/// directory names the run, so a repeated dispatch of one task gets its
/// own tree and a failed run's `build-stage.log` survives for diagnosis
/// (stow#773).
async fn create_run_root(
    task: &BuildTaskPayload,
    workflow_run_id: u64,
) -> stow_types::error::Result<PathBuf> {
    let root = std::env::current_dir()?
        .join(".tmp")
        .join("local-ci-dispatch")
        .join(format!("{}-{workflow_run_id}", task.task_id));
    async_fs::create_dir_all(&root).await?;
    Ok(root)
}

/// Run the dispatched task and return the run's directory with the
/// task's error when it failed.
async fn run_task(
    state: &LocalServerState,
    task: &BuildTaskPayload,
    workflow_run_id: u64,
) -> stow_types::error::Result<(PathBuf, Option<String>)> {
    let root = create_run_root(task, workflow_run_id).await?;
    let event_path = root.join("event.json");
    // The event file GitHub writes for a `workflow_dispatch`: the task
    // rides its `inputs.task` as a JSON-encoded string.
    let event = serde_json::json!({ "inputs": { "task": serde_json::to_string(task)? } });
    async_fs::write(&event_path, serde_json::to_vec(&event)?).await?;
    let run = Arc::new(TaskRun {
        state: state.clone(),
        task: task.clone(),
        workflow_run_id,
        root: root.clone(),
        event_path,
        stub: stubbed(),
        exe: std::env::current_exe()?,
    });
    let failure = drive_stages(&run).await.err();
    Ok((root, failure))
}

/// The task's `build` job, then — only when the build succeeded, as
/// `build-crate.yml`'s `publish` job is gated — its `publish` job, each
/// recorded as the job and step rows GitHub would serve. The task's
/// error names the stage it failed in. The run's `in_progress`
/// `workflow_run` delivery goes out as the build starts — the same
/// delivery GitHub sends when a dispatched run's first job begins.
async fn drive_stages(run: &TaskRun) -> Result<(), String> {
    let state = &run.state;
    let workflow_run_id = run.workflow_run_id;

    if state.cancel_requested(workflow_run_id) {
        // A queued job whose run was cancelled never gets a runner:
        // its row reads `cancelled`, and the publish `if:` gate skips
        // exactly as a failed build's does.
        state.close_unstarted_job(workflow_run_id, build_job_name(&run.task), "cancelled");
        state.skip_job(workflow_run_id);
        state.set_task(workflow_run_id, "completed", Some("cancelled"), None);
        return Ok(());
    }
    state.set_task(workflow_run_id, "in_progress", None, None);

    let build_job = state.begin_job(workflow_run_id, build_job_name(&run.task), BUILD_JOB_STEPS);
    let layout = match build_stage(run).await {
        Ok(layout) => {
            state.finish_job(
                workflow_run_id,
                build_job,
                "success",
                &["success", "success"],
            );
            layout
        }
        Err(error) => {
            let error = format!("build: {error}");
            state.finish_job(
                workflow_run_id,
                build_job,
                "failure",
                &["failure", "success"],
            );
            state.skip_job(workflow_run_id);
            if let Err(replay_error) = verify_failure_stage(run).await {
                tracing::warn!(%replay_error, "failed build has no verified source failure");
            }
            state.set_task(workflow_run_id, "completed", Some("failure"), Some(&error));
            return Err(error);
        }
    };

    let publish_job = state.begin_job(workflow_run_id, publish_job_name(), PUBLISH_JOB_STEPS);
    let started = Instant::now();
    let publication = publish_stage(run, &layout).await;
    run.log_stage("publish", started, publication.is_ok());
    match publication {
        Ok(()) => {
            state.finish_job(workflow_run_id, publish_job, "success", &["success"]);
            state.set_task(workflow_run_id, "completed", Some("success"), None);
            Ok(())
        }
        Err(error) => {
            let error = format!("publish: {error}");
            state.finish_job(workflow_run_id, publish_job, "failure", &["failure"]);
            state.set_task(workflow_run_id, "completed", Some("failure"), Some(&error));
            Err(error)
        }
    }
}

/// The task's untrusted build stage.
async fn build_stage(run: &TaskRun) -> stow_types::error::Result<TaskLayout> {
    let layout = TaskLayout::create(&run.root).await?;
    if run.stub {
        return Ok(layout);
    }
    let waiting = Instant::now();
    let runner = run.state.runners.acquire().await;
    run.log_stage("build-runner-wait", waiting, true);
    run.state.mark_built(run.workflow_run_id);
    // The child is the untrusted build stage: it gets the event file and
    // nothing else, exactly as the production build job does.
    let started = Instant::now();
    let result = run_build_stage(run, &runner, &layout).await;
    run.log_stage(
        "build",
        started,
        result.as_ref().is_ok_and(std::process::ExitStatus::success),
    );
    let status = result?;
    if !status.success() {
        return Err(stow_types::stow_error!(
            "stow-build exited with status {status}: {}",
            stage_error(&layout.build_log_path).await
        ));
    }
    Ok(layout)
}

async fn verify_failure_stage(run: &TaskRun) -> stow_types::error::Result<()> {
    let layout = TaskLayout::create(&run.root).await?;
    if !layout
        .output_dir
        .join("failure-candidate.json")
        .try_exists()?
    {
        return Ok(());
    }
    let job = run.state.begin_job(
        run.workflow_run_id,
        stow_types::build_failure::VERIFICATION_JOB_NAME.to_owned(),
        &["Replay without cached artifacts"],
    );
    let waiting = Instant::now();
    let replay = async {
        let runner = run.state.runners.acquire().await;
        run.log_stage("failure-replay-runner-wait", waiting, true);
        let started = Instant::now();
        let result = untrusted_command(run, &runner)
            .arg("verify-failure")
            .arg("--input-dir")
            .arg(&layout.output_dir)
            .arg("--output-dir")
            .arg(layout.root.join("replay"))
            .env(
                "STOW_BUILD_WORKSPACE_ROOT",
                layout.root.join("replay-workspace"),
            )
            .stderr(std::fs::File::create(layout.root.join("replay.log"))?)
            .status()
            .await;
        run.log_stage(
            "failure-replay",
            started,
            result.as_ref().is_ok_and(std::process::ExitStatus::success),
        );
        result
    }
    .await;
    let conclusion = if replay.as_ref().is_ok_and(std::process::ExitStatus::success) {
        "success"
    } else {
        "failure"
    };
    run.state
        .finish_job(run.workflow_run_id, job, conclusion, &[conclusion]);
    let status = replay?;
    if !status.success() {
        return Err(stow_types::stow_error!("source failure replay: {status}"));
    }
    Ok(())
}

/// The task's trusted publish stage: the checks `stow-build publish` makes
/// before its push, then the mock registry standing in for GHCR and the
/// Sigstore signer, then the task's records artifact under `(run_id, 1)`.
async fn publish_stage(run: &TaskRun, layout: &TaskLayout) -> stow_types::error::Result<()> {
    let task = &run.task;
    if !run.stub {
        let waiting = Instant::now();
        let runner = run.state.runners.acquire().await;
        run.log_stage("publish-runner-wait", waiting, true);
        // The task is read back from the event file, as `stow-build
        // publish` reads it, and validated exactly as it validates it:
        // the mock registry below stands in for GHCR and the signer, not for
        // the validation that gates them.
        let event = async_fs::read(&run.event_path).await?;
        let tasks = crate::task_from_event(&event, &run.event_path)?;
        let [dispatched] = tasks.as_slice() else {
            return Err(stow_types::stow_error!("expected an isolated member event"));
        };
        let started = Instant::now();
        let previous = run
            .state
            .previous_records(&dispatched.rustc_version, &dispatched.task_id)
            .await?;
        let inputs = crate::consume::StageInputs::load().await?;
        let result = crate::validated_build_output(
            &inputs,
            dispatched,
            &layout.output_dir,
            runner.cargo_home(),
            previous.as_ref(),
            {
                let state = &run.state;
                move |id: String| async move {
                    state.previous_records(&dispatched.rustc_version, &id).await
                }
            },
        )
        .await
        .map_err(|error| error.wrap_err("publish-stage validation"));
        run.log_stage("publish-validation", started, result.is_ok());
        let records = match result? {
            crate::Publication::Local(records) => records,
            crate::Publication::Outputs(mut output, repairs, retained) => {
                run.state.fixture_costs(&mut output.plan);
                // `stow-build build` exits non-zero when any cargo phase failed —
                // the outcome is binary: a build that reached here ran to
                // completion and whatever it plans is the whole closure. An
                // artifact-less task skips populate but still publishes its
                // (empty) records artifact — the webhook's existence check must
                // find it.
                if !output.plan.is_empty() {
                    async_fs::write(&layout.upload_plan_path, serde_json::to_vec(&output.plan)?)
                        .await?;
                    populate_mock_registry(&run.exe, &run.state, layout).await?;
                }
                let mut records = if layout.records_path.exists() {
                    serde_json::from_slice::<stow_types::records::BuildRecords>(
                        &async_fs::read(&layout.records_path).await?,
                    )?
                } else {
                    stow_types::records::BuildRecords::default()
                };
                records.artifacts.extend(retained);
                repairs.verify(&records.artifacts, &inputs.withdrawals)?;
                records.local_programs = output.programs.completed;
                records.rustc_full_version = Some(output.rustc_full_version);
                records.provisional = crate::task::provisional_build_from_env()?;
                records
            }
        };
        async_fs::write(&layout.records_path, serde_json::to_vec(&records)?).await?;
    }
    push_records(
        &run.state,
        &task.task_id,
        run.task.rustc_version.as_str(),
        run.workflow_run_id,
        &layout.records_path,
        &run.exe,
    )
    .await?;
    // The runner a task stands in for is ephemeral.
    let root = layout.root.clone();
    smol::unblock(move || stow_types::fs::remove_dir_all(&root)).await?;
    Ok(())
}

/// The build stage's own final error: a `stow-build` that fails exits
/// through `main`'s `Err`, which prints `Error: …` last on stderr.
async fn stage_error(build_log_path: &Path) -> String {
    match async_fs::read_to_string(build_log_path).await {
        Ok(log) => log.rfind("Error: ").map_or_else(
            || "no stage error recorded".to_owned(),
            |at| log[at..].trim_end().to_owned(),
        ),
        Err(error) => format!("read {}: {error}", build_log_path.display()),
    }
}

/// Spawn the untrusted `stow-build build` stage. It receives only the
/// dispatch event file and a workspace root — the trusted credentials
/// are removed from its environment, as they are absent from the
/// production build job.
async fn run_build_stage(
    run: &TaskRun,
    runner: &Runner,
    layout: &TaskLayout,
) -> stow_types::error::Result<std::process::ExitStatus> {
    Ok(untrusted_command(run, runner)
        .arg("build")
        .arg("--output-dir")
        .arg(&layout.output_dir)
        .env("STOW_BUILD_WORKSPACE_ROOT", layout.root.join("workspace"))
        .stderr(std::fs::File::create(&layout.build_log_path)?)
        .status()
        .await?)
}

fn untrusted_command(run: &TaskRun, runner: &Runner) -> async_process::Command {
    let mut command = async_process::Command::new(&run.exe);
    for name in [
        "SCHEDULER_URL",
        "STOW_EDGE_URL",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GHCR_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "STOW_OIDC_AUDIENCE",
    ] {
        command.env_remove(name);
    }
    command
        .env("CARGO_HOME", runner.cargo_home())
        .env("GITHUB_EVENT_PATH", &run.event_path)
        .env("GITHUB_RUN_ID", run.workflow_run_id.to_string())
        .env("GITHUB_RUN_ATTEMPT", RUN_ATTEMPT.to_string());
    command
}

/// Populate the mock OCI registry from the upload plan and sign with the
/// mock keys, writing the artifact records the records-artifact step then
/// pushes.
async fn populate_mock_registry(
    exe: &Path,
    state: &LocalServerState,
    layout: &TaskLayout,
) -> stow_types::error::Result<()> {
    let mock_registry_exe = exe
        .parent()
        .ok_or_else(|| {
            stow_types::stow_error!("cannot determine parent directory of stow-build binary")
        })?
        .join(format!(
            "stow-mock-registry{}",
            std::env::consts::EXE_SUFFIX
        ));
    if !mock_registry_exe.exists() {
        return Err(stow_types::stow_error!(
            "mock registry binary not found at {}",
            mock_registry_exe.display()
        ));
    }
    let populate_status = async_process::Command::new(&mock_registry_exe)
        .arg("populate")
        .arg("--upload-plan")
        .arg(&layout.upload_plan_path)
        .arg("--registry-root")
        .arg(PathBuf::from(&state.mock_registry_root))
        .arg("--private-key")
        .arg(PathBuf::from(&state.mock_private_key_path))
        .arg("--records-out")
        .arg(&layout.records_path)
        .status()
        .await?;
    if populate_status.success() {
        return Ok(());
    }
    Err(stow_types::stow_error!(
        "mock registry populate exited with status {populate_status}"
    ))
}

/// Write the build's records artifact into the mock registry — the same
/// object the production publish stage pushes to GHCR under
/// `records-<rustc>-<task_id hash>-<run_id>-<run_attempt>`, signed by the
/// mock key instead of the keyless signer. The run is the dispatch's own
/// `workflow_run_id` at attempt 1 — the run identity the `workflow_run`
/// webhook report below carries, so the edge's records check resolves
/// to this tag.
async fn push_records(
    state: &LocalServerState,
    task_id: &str,
    rustc_version: &str,
    workflow_run_id: u64,
    records_path: &Path,
    exe: &Path,
) -> stow_types::error::Result<()> {
    let mock_registry_exe = exe
        .parent()
        .ok_or_else(|| {
            stow_types::stow_error!("cannot determine parent directory of stow-build binary")
        })?
        .join(format!(
            "stow-mock-registry{}",
            std::env::consts::EXE_SUFFIX
        ));
    // An empty plan leaves no records.json — the records artifact carries
    // the empty BuildRecords value, exactly like production.
    if !records_path.exists() {
        async_fs::write(
            records_path,
            serde_json::to_vec(&stow_types::records::BuildRecords::default())?,
        )
        .await?;
    }
    let status = async_process::Command::new(&mock_registry_exe)
        .arg("push-records")
        .arg("--records")
        .arg(records_path)
        .arg("--task-id")
        .arg(task_id)
        .arg("--rustc-version")
        .arg(rustc_version)
        .arg("--run-id")
        .arg(workflow_run_id.to_string())
        .arg("--run-attempt")
        .arg(RUN_ATTEMPT.to_string())
        .arg("--registry-root")
        .arg(PathBuf::from(&state.mock_registry_root))
        .arg("--private-key")
        .arg(PathBuf::from(&state.mock_private_key_path))
        .status()
        .await?;
    if status.success() {
        return Ok(());
    }
    Err(stow_types::stow_error!(
        "mock registry push-records failed with status {status}"
    ))
}

/// The early-exited run's publish: `stow-mock-registry retag-records`
/// re-tags the `built-` marker's manifest under this run's `records-`
/// tag and appends a mock signature binding it (stow#877).
async fn retag_records(
    state: &LocalServerState,
    task: &BuildTaskPayload,
    workflow_run_id: u64,
) -> stow_types::error::Result<()> {
    let exe = std::env::current_exe()?;
    let mock_registry_exe = exe
        .parent()
        .ok_or_else(|| {
            stow_types::stow_error!("cannot determine parent directory of stow-build binary")
        })?
        .join(format!(
            "stow-mock-registry{}",
            std::env::consts::EXE_SUFFIX
        ));
    let status = async_process::Command::new(&mock_registry_exe)
        .arg("retag-records")
        .arg("--task-id")
        .arg(&task.task_id)
        .arg("--rustc-version")
        .arg(task.rustc_version.as_str())
        .arg("--run-id")
        .arg(workflow_run_id.to_string())
        .arg("--run-attempt")
        .arg(RUN_ATTEMPT.to_string())
        .arg("--registry-root")
        .arg(PathBuf::from(&state.mock_registry_root))
        .arg("--private-key")
        .arg(PathBuf::from(&state.mock_private_key_path))
        .status()
        .await?;
    if status.success() {
        return Ok(());
    }
    Err(stow_types::stow_error!(
        "mock registry retag-records failed with status {status}"
    ))
}

/// The dispatched workflow run identity returned to callers and recorded
/// in the local CI's run listing.
struct WorkflowRunReport {
    /// The id allocated for this dispatch.
    workflow_run_id: u64,
    /// The workflow file — `build-crate.yml` or `resolve-request.yml`.
    workflow_file: &'static str,
    display_title: String,
    /// The run's link — the mock's own `GET /tasks` page.
    html_url: String,
}

/// A dispatched task run's report under `build-crate.yml`'s run-name.
fn task_workflow_run(
    state: &LocalServerState,
    task: &LocalDispatch,
    workflow_run_id: u64,
) -> WorkflowRunReport {
    WorkflowRunReport {
        workflow_run_id,
        workflow_file: stow_types::trusted_builder::WORKFLOW_FILE,
        display_title: stow_types::records::run_title(
            task.members[0].rustc_version.as_str(),
            &task.task_id,
        ),
        html_url: format!("http://{}/tasks/{workflow_run_id}", state.listen),
    }
}

#[cfg(test)]
pub mod tests {
    use skyzen::StatusCode;
    use stow_types::api::BuildTaskPayload;
    use stow_types::local_ci::{
        LocalCiSeededConclusion, LocalCiSeededRun, LocalCiSeededRuns, LocalCiSeededStatus,
    };
    use stow_types::runs::{RunFailure, RunJobRow, RunJobsPage, VERDICT_STEPS, classify_failure};

    use super::{
        BUILD_JOB_STEPS, JobsQuery, LocalServerState, PUBLISH_JOB_STEPS, RUN_ATTEMPT, RecordedJob,
        TaskRun, WorkflowRunReport, attempt_jobs_page, build_job_name, cancel_response,
        dispatch_response, drive_stages, publish_job_name, run_response,
    };
    use super::{PathBuf, Runner, RunnerPool};

    fn state() -> LocalServerState {
        LocalServerState::new(
            String::new(),
            String::new(),
            // Runner directories are never created: these tests run stubbed
            // stages or fake executables that read no cargo home.
            RunnerPool::new(
                (0..4)
                    .map(|index| {
                        Runner::new(PathBuf::from(format!(
                            "/nonexistent/stow-test-runner/{index}/cargo-home"
                        )))
                    })
                    .collect(),
            ),
        )
    }

    fn task() -> BuildTaskPayload {
        crate::task_fixture::task("serde")
    }

    #[test]
    fn repeated_dispatches_keep_distinct_captured_run_ids() {
        let state = state();
        let first = WorkflowRunReport {
            workflow_run_id: state.allocate_id(),
            workflow_file: "build-crate.yml",
            display_title: "1.86.0-abc123".to_owned(),
            html_url: String::new(),
        };
        let first_response = dispatch_response(&first);
        state.mark_run(
            first.workflow_run_id,
            first.workflow_file,
            &first.display_title,
            "in_progress",
            None,
        );

        let second = WorkflowRunReport {
            workflow_run_id: state.allocate_id(),
            workflow_file: first.workflow_file,
            display_title: first.display_title.clone(),
            html_url: String::new(),
        };
        let second_response = dispatch_response(&second);
        state.mark_run(
            second.workflow_run_id,
            second.workflow_file,
            &second.display_title,
            "in_progress",
            None,
        );

        assert_ne!(first.workflow_run_id, second.workflow_run_id);
        assert_eq!(first_response.workflow_run_id, first.workflow_run_id);
        assert_eq!(second_response.workflow_run_id, second.workflow_run_id);
        assert_eq!(
            state.runs.lock().expect("runs mutex poisoned").len(),
            2,
            "repeated task keys retain both run records"
        );
    }

    /// The two jobs' step rows are exactly the verdict steps, so the
    /// classifier sees every step the contract names.
    #[test]
    fn job_steps_cover_the_verdict_steps() {
        let recorded: Vec<&str> = BUILD_JOB_STEPS
            .iter()
            .chain(PUBLISH_JOB_STEPS)
            .copied()
            .collect();
        assert_eq!(recorded, VERDICT_STEPS);
    }

    #[test]
    fn task_job_names_follow_the_workflow_naming() {
        let task = task();
        assert_eq!(
            build_job_name(&task),
            "build serde 1.0.0 (x86_64-unknown-linux-gnu)"
        );
        assert_eq!(publish_job_name(), "publish");
    }

    /// A one-task run for `drive_stages`: `exe` names the build stage
    /// binary and the directory the mock registry binary sits in.
    fn task_run(state: &LocalServerState, exe: &std::path::Path, stub: bool) -> TaskRun {
        let task = task();
        let root = exe.parent().unwrap().join("run");
        std::fs::create_dir_all(&root).unwrap();
        let event_path = root.join("event.json");
        std::fs::write(
            &event_path,
            serde_json::to_vec(&serde_json::json!({
                "inputs": { "task": serde_json::to_string(&task).unwrap() }
            }))
            .unwrap(),
        )
        .unwrap();
        let workflow_run_id = state.allocate_id();
        state.mark_run(
            workflow_run_id,
            "build-crate.yml",
            &stow_types::records::run_title(task.rustc_version.as_str(), &task.task_id),
            "queued",
            None,
        );
        state.seed_task(workflow_run_id, &task.task_id);
        TaskRun {
            state: state.clone(),
            task,
            workflow_run_id,
            root,
            event_path,
            stub,
            exe: exe.to_path_buf(),
        }
    }

    /// An executable shell script at `path` that exits `code`.
    #[cfg(unix)]
    fn script(path: &std::path::Path, code: i32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, format!("#!/bin/sh\nexit {code}\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The run's recorded jobs read the way the edge reads GitHub's jobs
    /// page, classified the way a per-task run's failure is.
    fn classified(state: &LocalServerState, run_id: u64) -> Option<RunFailure> {
        let jobs: Vec<RunJobRow> = serde_json::from_value::<RunJobsPage>(
            serde_json::json!({ "jobs": state.jobs.lock().unwrap()[&run_id] }),
        )
        .unwrap()
        .jobs;
        classify_failure(&jobs, time::OffsetDateTime::now_utc()).unwrap()
    }

    /// A stubbed task whose records push succeeds records two `success`
    /// jobs with every verdict step named.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_landed_task_records_two_successful_jobs() {
        let dir = tempfile::tempdir().unwrap();
        script(&dir.path().join("stow-mock-registry"), 0);
        let state = state();
        let run = task_run(&state, &dir.path().join("stow-build"), true);
        drive_stages(&run).await.unwrap();
        let jobs = state.jobs.lock().unwrap();
        assert!(
            jobs[&run.workflow_run_id]
                .iter()
                .all(|job| job.conclusion == Some("success")),
            "both jobs succeeded"
        );
        let steps: Vec<_> = jobs[&run.workflow_run_id]
            .iter()
            .flat_map(|job| job.steps.iter().map(|step| step.name.as_str()))
            .collect();
        assert_eq!(steps, VERDICT_STEPS);
        drop(jobs);
    }

    /// A cancelled queued task never starts: its build row is
    /// `cancelled`, its publish `skipped`.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_run_stops_work_that_never_started() {
        let dir = tempfile::tempdir().unwrap();
        script(&dir.path().join("stow-mock-registry"), 0);
        let state = state();
        let run = task_run(&state, &dir.path().join("stow-build"), true);
        cancel_response(&state, run.workflow_run_id);
        drive_stages(&run).await.unwrap();
        let jobs = state.jobs.lock().unwrap()[&run.workflow_run_id].clone();
        let conclusions: Vec<_> = jobs.iter().map(|job| job.conclusion).collect();
        assert_eq!(conclusions, [Some("cancelled"), Some("skipped")]);
        let recorded = state.runs.lock().unwrap()[&run.workflow_run_id.to_string()].clone();
        assert_eq!(
            (recorded.status.as_str(), recorded.conclusion.as_deref()),
            ("completed", Some("cancelled"))
        );
    }

    /// A failed build settles as a verdict at its first step and the
    /// publish job is skipped, so nothing publishes records.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_build_is_a_verdict_and_skips_publish() {
        let dir = tempfile::tempdir().unwrap();
        script(&dir.path().join("stow-build"), 1);
        script(&dir.path().join("stow-mock-registry"), 0);
        let state = state();
        let run = task_run(&state, &dir.path().join("stow-build"), false);
        assert!(drive_stages(&run).await.is_err());
        match classified(&state, run.workflow_run_id) {
            Some(RunFailure::Verdict { step, .. }) => assert_eq!(step, VERDICT_STEPS[0]),
            other => panic!("expected a build verdict, got {other:?}"),
        }
        let publish = &state.jobs.lock().unwrap()[&run.workflow_run_id][1];
        assert_eq!(publish.conclusion, Some("skipped"));
    }

    /// A failed publish settles as a verdict on the publish step.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_publish_is_a_verdict_on_the_publish_step() {
        let dir = tempfile::tempdir().unwrap();
        script(&dir.path().join("stow-build"), 0);
        script(&dir.path().join("stow-mock-registry"), 1);
        let state = state();
        let run = task_run(&state, &dir.path().join("stow-build"), false);
        assert!(drive_stages(&run).await.is_err());
        match classified(&state, run.workflow_run_id) {
            Some(RunFailure::Verdict { step, .. }) => assert_eq!(step, VERDICT_STEPS[2]),
            other => panic!("expected a publish verdict, got {other:?}"),
        }
    }

    /// A recorded job row for the paging tests — the page decoder
    /// reads only the envelope and the rows.
    fn recorded_job(id: u64) -> RecordedJob {
        RecordedJob {
            run_id: 1,
            id,
            name: format!("job {id}"),
            status: "completed",
            conclusion: Some("success"),
            started_at: None,
            completed_at: None,
            run_attempt: RUN_ATTEMPT,
            html_url: String::new(),
            steps: Vec::new(),
        }
    }

    /// A jobs page response's row count and raw `Link` header.
    async fn page_parts(response: skyzen::Response) -> (usize, Option<String>) {
        let link = response
            .headers()
            .get("link")
            .map(|value| value.to_str().expect("link is ASCII").to_owned());
        let body: serde_json::Value = serde_json::from_slice(
            &response
                .into_body()
                .into_bytes()
                .await
                .expect("page body reads"),
        )
        .expect("jobs page is JSON");
        (body["jobs"].as_array().expect("jobs array").len(), link)
    }

    /// The jobs page pages at the request's `per_page` — the default 30
    /// gives three pages of 80 and `Link`'s `rel="next"` keeps walking
    /// on the mock's own origin until the last.
    #[tokio::test]
    async fn attempt_jobs_pages_at_the_requested_size() {
        let mut state = state();
        state.listen = "127.0.0.1:28124".parse().unwrap();
        let run_id = state.allocate_id();
        let jobs: Vec<RecordedJob> = (0..80).map(recorded_job).collect();

        let (len, link) = page_parts(attempt_jobs_page(
            &state,
            run_id,
            RUN_ATTEMPT,
            &jobs,
            &JobsQuery {
                per_page: None,
                page: None,
            },
        ))
        .await;
        assert_eq!(len, 30);
        let next = stow_types::runs::link_next(link.as_deref()).expect("page 1 has next");
        assert!(
            next.starts_with(&format!("http://{}/", state.listen)),
            "{next} stays on the mock's origin"
        );
        assert!(next.contains("page=2"), "{next}");

        let (len, link) = page_parts(attempt_jobs_page(
            &state,
            run_id,
            RUN_ATTEMPT,
            &jobs,
            &JobsQuery {
                per_page: Some(30),
                page: Some(2),
            },
        ))
        .await;
        assert_eq!(len, 30);
        let link = link.expect("page 2 links");
        assert!(
            stow_types::runs::link_next(Some(&link))
                .expect("page 2 has next")
                .contains("page=3")
        );
        assert!(link.contains("rel=\"last\""));
        assert!(link.contains("rel=\"first\""));
        assert!(link.contains("rel=\"prev\""));

        let (len, link) = page_parts(attempt_jobs_page(
            &state,
            run_id,
            RUN_ATTEMPT,
            &jobs,
            &JobsQuery {
                per_page: Some(30),
                page: Some(3),
            },
        ))
        .await;
        assert_eq!(len, 20);
        assert!(stow_types::runs::link_next(link.as_deref()).is_none());

        let (len, link) = page_parts(attempt_jobs_page(
            &state,
            run_id,
            RUN_ATTEMPT,
            &jobs,
            &JobsQuery {
                per_page: Some(100),
                page: Some(1),
            },
        ))
        .await;
        assert_eq!(len, 80);
        assert!(link.is_none());
    }

    /// A run the mock never held — or an attempt it never ran — is
    /// GitHub's 404 on every run endpoint.
    #[test]
    fn run_endpoints_404_unknown_runs_and_attempts() {
        let state = state();
        let run_id = state.allocate_id();
        state.mark_run(
            run_id,
            "build-crate.yml",
            "1.99.0-b0123",
            "in_progress",
            None,
        );
        assert_eq!(run_response(&state, run_id).status(), StatusCode::OK);
        assert_eq!(
            run_response(&state, state.allocate_id()).status(),
            StatusCode::NOT_FOUND
        );
    }

    const SUCCESS: LocalCiSeededStatus = LocalCiSeededStatus::Completed {
        conclusion: LocalCiSeededConclusion::Success,
    };
    const FAILURE: LocalCiSeededStatus = LocalCiSeededStatus::Completed {
        conclusion: LocalCiSeededConclusion::Failure,
    };

    fn seeded(run_id: Option<u64>, task_id: &str, status: LocalCiSeededStatus) -> LocalCiSeededRun {
        LocalCiSeededRun {
            workflow_run_id: run_id,
            rustc_version: stow_types::identity::WireRustcVersion::parse("1.86.0".to_owned())
                .unwrap(),
            task_id: task_id.to_owned(),
            status,
        }
    }

    /// `run_id`'s run object as the edge's status check decodes it.
    async fn run_status(state: &LocalServerState, run_id: u64) -> stow_types::runs::RunStatus {
        let response = run_response(state, run_id);
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice(&response.into_body().into_bytes().await.unwrap()).unwrap()
    }

    /// A seeded running run reads as GitHub serves one mid-build — the
    /// run `in_progress` with no conclusion, its build job running at
    /// its first step, no publish job and no records — until its
    /// cancel, which completes it as `cancelled` with the job rows a
    /// cancelled build leaves. A second cancel changes nothing.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_seeded_running_run_stays_in_progress_until_its_cancel() {
        let dir = tempfile::tempdir().unwrap();
        script(&dir.path().join("stow-mock-registry"), 1);
        let state = state();
        let task_id = format!("{:064x}", 63_u64);
        let running = LocalCiSeededRuns {
            runs: vec![seeded(None, &task_id, LocalCiSeededStatus::InProgress)],
        };
        let ids = state.seeded_run_ids(&running).unwrap();
        // A registry that refuses every push: a running run pushes none.
        state
            .publish_seeded_records(&running, &ids, &dir.path().join("stow-build"))
            .await
            .unwrap();
        state.record_seeded_run(&running.runs[0], ids[0]);
        let run_id = ids[0];

        let status = run_status(&state, run_id).await;
        assert_eq!(status.status, "in_progress");
        assert_eq!(status.conclusion, None);
        let recorded = state.runs.lock().unwrap()[&run_id.to_string()].clone();
        assert_eq!(
            (recorded.status.as_str(), recorded.conclusion.as_deref()),
            ("in_progress", None)
        );
        let jobs = state.jobs.lock().unwrap()[&run_id].clone();
        let [build] = &jobs[..] else {
            panic!("one job row while the build runs: {jobs:?}");
        };
        assert_eq!((build.status, build.conclusion), ("in_progress", None));
        let steps: Vec<_> = build.steps.iter().map(|step| step.status).collect();
        assert_eq!(steps, ["in_progress", "pending"]);

        let cancel = || {
            assert_eq!(
                cancel_response(&state, run_id).status(),
                StatusCode::ACCEPTED
            );
        };
        cancel();
        let status = run_status(&state, run_id).await;
        assert_eq!(
            (status.status.as_str(), status.conclusion.as_deref()),
            ("completed", Some("cancelled"))
        );
        let after = |state: &LocalServerState| {
            let jobs = state.jobs.lock().unwrap()[&run_id].clone();
            let recorded = state.runs.lock().unwrap()[&run_id.to_string()].clone();
            (jobs, recorded)
        };
        let (jobs, recorded) = after(&state);
        assert_eq!(
            (recorded.status.as_str(), recorded.conclusion.as_deref()),
            ("completed", Some("cancelled"))
        );
        let conclusions: Vec<_> = jobs.iter().map(|job| job.conclusion).collect();
        assert_eq!(conclusions, [Some("cancelled"), Some("skipped")]);
        let steps: Vec<_> = jobs[0]
            .steps
            .iter()
            .map(|step| (step.status, step.conclusion))
            .collect();
        assert_eq!(
            steps,
            [
                ("completed", Some("cancelled")),
                ("completed", Some("skipped"))
            ]
        );

        cancel();
        assert_eq!(after(&state).0.len(), 2, "a second cancel adds no row");
    }

    /// Assign and record `runs` the way the route does, records aside.
    fn record(state: &LocalServerState, runs: Vec<LocalCiSeededRun>) -> Vec<u64> {
        let seeded = LocalCiSeededRuns { runs };
        let ids = state.seeded_run_ids(&seeded).unwrap();
        for (run, &run_id) in seeded.runs.iter().zip(&ids) {
            state.record_seeded_run(run, run_id);
        }
        ids
    }

    /// The recorded jobs of seeded run `run_id`, classified the way a
    /// finished run's failure is.
    fn seeded_classification(state: &LocalServerState, run_id: u64) -> Option<RunFailure> {
        classified(state, run_id)
    }

    /// A seeded run reads back as a finished `build-crate.yml` run
    /// titled for its task, its jobs page classifies as a success, and
    /// the allocator moves past it.
    #[test]
    fn a_seeded_run_serves_a_successful_jobs_page() {
        let state = state();
        let task_id = format!("{:064x}", 97_502_u64);
        let run = seeded(Some(97_502), &task_id, SUCCESS);
        assert_eq!(record(&state, vec![run]), [97_502]);

        let recorded = state.runs.lock().unwrap()["97502"].clone();
        assert_eq!(
            super::workflow_run_json(&recorded)["head_repository"]["full_name"],
            stow_types::trusted_builder::REPOSITORY
        );
        assert_eq!(
            recorded.display_title,
            stow_types::records::run_title("1.86.0", &task_id)
        );
        assert_eq!(recorded.path, ".github/workflows/build-crate.yml");
        assert_eq!(recorded.conclusion.as_deref(), Some("success"));
        assert_eq!(recorded.task_id.as_deref(), Some(task_id.as_str()));
        assert!(
            state.jobs.lock().unwrap()[&97_502]
                .iter()
                .all(|job| job.conclusion == Some("success")),
            "both jobs succeeded"
        );
        assert!(state.allocate_id() > 97_502);
    }

    /// A run seeded as failed settles at once as a verdict failure of
    /// its build — the step rows are complete, so no settle window
    /// defers it — and its publish job is skipped.
    #[test]
    fn a_seeded_failed_run_serves_a_settled_verdict_failure() {
        let state = state();
        let task_id = format!("{:064x}", 41_u64);
        let [run_id] = record(&state, vec![seeded(None, &task_id, FAILURE)])[..] else {
            panic!("one run seeded");
        };
        assert_eq!(
            state.runs.lock().unwrap()[&run_id.to_string()]
                .conclusion
                .as_deref(),
            Some("failure")
        );
        match seeded_classification(&state, run_id) {
            Some(RunFailure::Verdict { step, .. }) => {
                assert_eq!(step, VERDICT_STEPS[0]);
            }
            other => panic!("expected a build verdict, got {other:?}"),
        }
        let skipped = state.jobs.lock().unwrap()[&run_id]
            .iter()
            .find(|job| job.conclusion == Some("skipped"))
            .cloned()
            .expect("the failed task's publish is skipped");
        assert_eq!(skipped.name, "publish");
    }

    /// An unnamed run takes an id the allocator hands out after every
    /// named one, and a later dispatch's id lands above it.
    #[test]
    fn an_unnamed_seeded_run_is_allocated_above_the_named_ones() {
        let state = state();
        let named = format!("{:064x}", 900_u64);
        let unnamed = format!("{:064x}", 901_u64);
        let ids = record(
            &state,
            vec![
                seeded(None, &unnamed, SUCCESS),
                seeded(Some(900), &named, SUCCESS),
            ],
        );
        assert_eq!(ids[1], 900);
        assert!(ids[0] > 900, "{ids:?}");
        assert!(state.allocate_id() > ids[0]);
    }

    /// Only a succeeded run publishes records: the failed run pushes
    /// nothing, so the mock registry binary is never run for it — a
    /// registry that refuses every push fails only the success.
    #[cfg(unix)]
    #[tokio::test]
    async fn only_succeeded_runs_publish_records() {
        let dir = tempfile::tempdir().unwrap();
        script(&dir.path().join("stow-mock-registry"), 1);
        let exe = dir.path().join("stow-build");
        let state = state();
        let task_id = format!("{:064x}", 77_u64);
        let failed = LocalCiSeededRuns {
            runs: vec![seeded(None, &task_id, FAILURE)],
        };
        let ids = state.seeded_run_ids(&failed).unwrap();
        state
            .publish_seeded_records(&failed, &ids, &exe)
            .await
            .unwrap();
        let succeeded = LocalCiSeededRuns {
            runs: vec![seeded(None, &task_id, SUCCESS)],
        };
        let ids = state.seeded_run_ids(&succeeded).unwrap();
        assert!(
            state
                .publish_seeded_records(&succeeded, &ids, &exe)
                .await
                .is_err()
        );

        // Exercise the successful subprocess handoff too: its input must
        // decode with the same schema the real mock registry reads.
        std::fs::write(
            dir.path().join("stow-mock-registry"),
            include_str!("../tests/fixtures/capture-records.sh"),
        )
        .unwrap();
        state
            .publish_seeded_records(&succeeded, &ids, &exe)
            .await
            .unwrap();
        let records: stow_types::records::BuildRecords = serde_json::from_slice(
            &std::fs::read(dir.path().join("captured-records.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            records.artifacts,
            [] as [stow_types::api::ArtifactRecord; 0]
        );
        assert_eq!(
            records.local_programs,
            [] as [stow_types::records::LocalProcMacro; 0]
        );
    }

    #[test]
    fn only_unmeasured_fixtures_omit_the_compilation_cost() {
        use crate::validate::tests::{NATIVE_SCRIPT, nix_task, own_libraries, records_for, script};
        use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
        let mut state = state();
        let task = nix_task(ExplicitSpelling::KeysAsNative);
        let mut plan = own_libraries(&task);
        plan.push(script(&task, UnitInvocation::Native, NATIVE_SCRIPT));
        for artifact in &mut plan {
            artifact.compile_millis = 234;
        }
        for (unmeasured, expected) in [(false, 234), (true, 0)] {
            state.unmeasured = unmeasured;
            state.fixture_costs(&mut plan);
            let records = records_for(&plan);
            assert_eq!(records.artifacts.len(), plan.len());
            for row in records.artifacts {
                assert_eq!(row.compile_millis, expected);
            }
        }
    }

    fn write_marker_layer(
        state: &LocalServerState,
        root: &std::path::Path,
        task: &stow_types::api::BuildTaskPayload,
        tag: &str,
        bytes: Vec<u8>,
    ) {
        let digest = stow_types::registry::sha256_digest(&bytes);
        let blobs = root.join("blobs");
        std::fs::create_dir_all(&blobs).expect("blobs dir");
        std::fs::write(blobs.join(digest.replace(':', "_")), bytes).expect("layer");
        let path = state.manifest_path(&task.rustc_version, tag);
        std::fs::create_dir_all(path.parent().expect("manifest dir")).expect("manifests dir");
        std::fs::write(
            path,
            serde_json::to_vec(&serde_json::json!({ "layers": [{ "digest": digest }] }))
                .expect("manifest"),
        )
        .expect("marker");
    }

    pub async fn read_marker(
        task: &BuildTaskPayload,
        records: Option<&stow_types::records::BuildRecords>,
        id: String,
    ) -> stow_types::error::Result<Option<stow_types::records::BuildRecords>> {
        let root = tempfile::tempdir()?;
        let mut state = state();
        state.mock_registry_root = root.path().to_string_lossy().into_owned();
        if let Some(records) = records {
            let tag =
                stow_types::records::published_tag(task.rustc_version.as_str(), &task.task_id);
            write_marker_layer(
                &state,
                root.path(),
                task,
                &tag,
                serde_json::to_vec(records)?,
            );
        }
        state.previous_records(&task.rustc_version, &id).await
    }

    /// The early exit the mock mirrors production's: a `built-` marker
    /// over a record set short of a shape the node owes — the build
    /// script's explicit spelling — is no proof, so the run builds; over
    /// a complete set it exits; with no marker it builds.
    #[tokio::test]
    async fn a_marker_over_a_short_record_set_does_not_exit_early() {
        use crate::validate::tests::{
            EXPLICIT_SCRIPT, NATIVE_SCRIPT, nix_task, own_libraries, records_for, script,
        };
        use stow_types::public_cache::{ExplicitSpelling, UnitInvocation};
        let root = tempfile::tempdir().expect("registry root");
        let mut state = state();
        state.mock_registry_root = root.path().to_string_lossy().into_owned();
        let task = nix_task(ExplicitSpelling::KeysAsNative);
        assert!(
            !state.records_exist(&task).await.expect("no marker"),
            "no marker, no early exit"
        );
        let mut plan = own_libraries(&task);
        plan.push(script(&task, UnitInvocation::Native, NATIVE_SCRIPT));
        let layer = |tag: &str, bytes: Vec<u8>| {
            write_marker_layer(&state, root.path(), &task, tag, bytes);
        };
        let marker = |plan: &[stow_types::upload_plan::PlannedArtifact]| {
            layer(
                &stow_types::records::published_tag(task.rustc_version.as_str(), &task.task_id),
                serde_json::to_vec(&records_for(plan)).unwrap(),
            );
        };
        marker(&plan);
        assert!(
            !state.records_exist(&task).await.expect("short marker"),
            "a marker over the native script alone builds"
        );
        plan.push(script(&task, UnitInvocation::Target, EXPLICIT_SCRIPT));
        marker(&plan);
        assert!(!state.records_exist(&task).await.expect("absent slice"));
        let mut index = (*crate::consume::test_support::index_slice(Vec::new()).index).clone();
        index.header.target = task.target.clone();
        index.header.rustc_version = task.rustc_version.clone();
        let tag = index
            .header
            .channel()
            .index_tag(task.target.as_str(), task.rustc_version.as_str());
        let publish = |index: &stow_types::index::ArtifactIndex| {
            layer(&tag, stow_shim::encode_index(index).unwrap());
        };
        publish(&index);
        assert!(state.records_exist(&task).await.expect("complete marker"));
        let records = records_for(&plan);
        let script = records.artifacts.last().unwrap();
        index
            .outputs
            .scripts
            .entry(task.task_id.clone())
            .or_default()
            .insert(
                script.compile_key.clone(),
                stow_types::index::TaskOutput {
                    bundle_digest: stow_types::registry::sha256_digest(b"withdrawn"),
                    invocation: script.unit_shape.invocation,
                },
            );
        for (key, digest, complete) in [
            ("missing".to_owned(), script.bundle_digest.clone(), false),
            (
                script.compile_key.clone(),
                script.bundle_digest.clone(),
                false,
            ),
            (
                script.compile_key.clone(),
                stow_types::registry::sha256_digest(b"withdrawn"),
                true,
            ),
        ] {
            index.outputs.missing.insert(
                task.task_id.clone(),
                [(
                    key,
                    stow_types::index::TaskOutput {
                        bundle_digest: digest,
                        invocation: script.unit_shape.invocation,
                    },
                )]
                .into(),
            );
            publish(&index);
            assert_eq!(state.records_exist(&task).await.unwrap(), complete);
        }
        let mut impostor = records;
        for row in &mut impostor.artifacts {
            row.artifact_kind = stow_types::artifact::ArtifactKind::Rlib;
        }
        assert!(
            !crate::marker_supplies_missing_keys(
                &task,
                &impostor,
                &index.header,
                &index.outputs,
                index.header.channel()
            )
            .unwrap()
        );
    }

    fn write_record_tag(root: &std::path::Path, version: &str, run_id: u64) {
        use stow_types::records::{BuildRun, records_tag};
        use stow_types::registry::GHCR_CACHE_STEM;
        let dir = root
            .join("manifests")
            .join(format!("{GHCR_CACHE_STEM}{version}"));
        std::fs::create_dir_all(&dir).unwrap();
        let tag = records_tag(
            version,
            "itoa",
            BuildRun {
                run_id,
                run_attempt: 2,
            },
        );
        std::fs::write(dir.join(tag), []).unwrap();
    }

    #[tokio::test]
    async fn restarting_with_records_resumes_above_all_compiler_repositories() {
        let root = tempfile::tempdir().unwrap();
        let mut server = state();
        server.mock_registry_root = root.path().to_str().unwrap().to_owned();
        server.resume_ids().await.unwrap();
        assert_eq!(server.allocate_id(), 1);
        write_record_tag(root.path(), "1.99.1", 9);
        write_record_tag(root.path(), "1.100.1", 73);
        let mut restarted = state();
        restarted.mock_registry_root = server.mock_registry_root;
        restarted.resume_ids().await.unwrap();
        let clash = LocalCiSeededRuns {
            runs: vec![seeded(Some(73), "itoa", SUCCESS)],
        };
        assert!(restarted.seeded_run_ids(&clash).is_err());
        assert_eq!(restarted.allocate_id(), 74);
        restarted.resume_ids().await.unwrap();
        assert_eq!(restarted.allocate_id(), 75);
    }

    #[test]
    fn an_exhausted_registry_cannot_restart_at_one() {
        let root = tempfile::tempdir().unwrap();
        write_record_tag(root.path(), "1.100.1", u64::MAX);
        assert!(super::next_record_id(&root.path().join("manifests")).is_err());
    }

    /// A seeded id at or below one the server already allocated, a
    /// repeated id, a taskless run and an empty request are refused
    /// before anything is recorded.
    #[test]
    fn seeding_refuses_ids_the_server_could_reuse() {
        let state = state();
        let task_id = format!("{:064x}", 7_u64);
        let allocated = state.allocate_id();
        let clash = LocalCiSeededRuns {
            runs: vec![seeded(Some(allocated), &task_id, SUCCESS)],
        };
        assert!(state.seeded_run_ids(&clash).is_err());
        let twice = LocalCiSeededRuns {
            runs: vec![
                seeded(Some(50), &task_id, SUCCESS),
                seeded(Some(50), &task_id, SUCCESS),
            ],
        };
        assert!(state.seeded_run_ids(&twice).is_err());
        let taskless = LocalCiSeededRuns {
            runs: vec![seeded(None, "", SUCCESS)],
        };
        assert!(state.seeded_run_ids(&taskless).is_err());
        let empty = LocalCiSeededRuns { runs: Vec::new() };
        assert!(state.seeded_run_ids(&empty).is_err());
        assert!(state.runs.lock().unwrap().is_empty());
    }
}
