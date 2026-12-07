//! The one privileged CI interface (stow#877).
//!
//! Every query of `build-crate.yml` occupancy and every task
//! submission goes through [`CiInterface`], the scheduler's (host and
//! wasm32) — preheat submits trees, it never dispatches (stow#880). It
//! is FIFO and never reorders: submission is one `workflow_dispatch`
//! of `build-crate.yml` per task, in the caller's own order, and
//! priority stays the scheduler's concern.
//!
//! The interface carries no state of its own: the endpoint (real
//! GitHub under an App installation token, or the local CI server the
//! mock stack runs on the same contract) and the caller's transport
//! ([`CiTransport`]) are the whole context. The edge drives it through
//! `CfFetch`; request construction, the
//! GitHub-shaped paths, run-title attribution and every answer decode
//! live here once.

use crate::api::{RunnerFamily, runner_family, task_id_segment};

/// `build-crate.yml` runs `queued` or `in_progress`, per runner family.
///
/// The interface's `status` answer. A run is one runner slot while it
/// lives; `total` counts the slots every family holds together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Occupancy {
    linux: u32,
    linux_arm: u32,
    macos: u32,
    windows: u32,
    unknown: u32,
}

impl Occupancy {
    /// An empty answer — no queued or in-progress run on any family.
    pub const EMPTY: Self = Self {
        linux: 0,
        linux_arm: 0,
        macos: 0,
        windows: 0,
        unknown: 0,
    };

    /// Runs holding a slot on `family`'s runner pool.
    #[must_use]
    pub const fn of(&self, family: RunnerFamily) -> u32 {
        match family {
            RunnerFamily::Linux => self.linux,
            RunnerFamily::LinuxArm => self.linux_arm,
            RunnerFamily::MacOs => self.macos,
            RunnerFamily::Windows => self.windows,
        }
    }

    /// Runs holding a slot on any family.
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.linux + self.linux_arm + self.macos + self.windows + self.unknown
    }

    /// A slot on `family`.
    pub const fn add(&mut self, family: RunnerFamily) {
        match family {
            RunnerFamily::Linux => self.linux += 1,
            RunnerFamily::LinuxArm => self.linux_arm += 1,
            RunnerFamily::MacOs => self.macos += 1,
            RunnerFamily::Windows => self.windows += 1,
        }
    }

    /// A slot whose family the run's title did not name — counted
    /// toward the total budget only.
    pub const fn add_unknown(&mut self) {
        self.unknown += 1;
    }
}

/// The runner family a `build-crate.yml` run occupies, read off its `run-name`.
///
/// The title #876 stamps is `<rustc>-<task_id>` and a task id carries
/// its target as the `-<target>-<rustc>-d<digest>` segment, so the
/// listing alone attributes every run: no per-run
/// `jobs` call is needed.
#[must_use]
pub fn family_of_run_title(title: &str) -> Option<RunnerFamily> {
    let (_, task_id) = crate::records::parse_run_title(title)?;
    family_of_task_id(task_id)
}

/// The runner family a task id's `-<target>-` leg resolves to.
///
/// The leg is [`task_id_segment`] of a [`crate::api::CI_TARGET_TRIPLES`]
/// member — underscored, so a crate leg's own dashes can never spell it.
#[must_use]
pub fn family_of_task_id(task_id: &str) -> Option<RunnerFamily> {
    crate::api::CI_TARGET_TRIPLES.iter().find_map(|target| {
        task_id
            .contains(&format!("-{}-", task_id_segment(target)))
            .then(|| runner_family(target))
            .flatten()
    })
}

/// Which side of the `?status=` split a listed run came back under.
///
/// `queued` waits on a runner, `in_progress` holds one. The scheduler
/// moves its own runs `dispatched` → `running` on this, in place of the
/// `in_progress` delivery (stow#940).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiRunStatus {
    /// `?status=queued` — accepted by GitHub, not yet holding a runner.
    Queued,
    /// `?status=in_progress` — holding a runner.
    InProgress,
}

/// One `build-crate.yml` run the `status` listing reports — its id,
/// the runner family its title attributed (`None` when the title
/// parses to no family's target), and which `?status=` query returned
/// it.
#[derive(Debug)]
pub struct CiRunListing {
    /// The Actions run id.
    pub workflow_run_id: u64,
    /// The run's `display_title` — `<rustc>-<task_id>` for stow's own
    /// dispatches; the post-wake reconcile binds unbound claims by it
    /// (stow#878, review Q6).
    pub title: String,
    /// The family its run-name attributed.
    pub family: Option<RunnerFamily>,
    /// Which `?status=` listing the run came back under.
    pub status: CiRunStatus,
}

/// The run identity a successful submission returns.
///
/// GitHub's `return_run_details` response (`workflow_run_id`,
/// `run_url`, `html_url`); the local-CI mock answers the same fields. The
/// scheduler binds `workflow_run_id` once to the submitted task's
/// queue row, so a `workflow_run` completion resolves only the run
/// that task submitted.
#[derive(Debug)]
pub struct DispatchedRun {
    /// The Actions run id the submission was assigned.
    pub workflow_run_id: u64,
    /// The run's API URL.
    pub run_url: String,
    /// The run's browser URL.
    pub html_url: String,
}

/// Direct probe of one workflow run (`GET /repos/{repo}/actions/runs/{id}`).
///
/// Explicitly distinguishes a missing run (`404`) from authentication,
/// rate-limit, transport, and API failures (`Err(DispatchError)`); neither
/// permits selecting another run by title or a global time window (stow#526).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbedRun {
    /// The run exists and decoded cleanly.
    Found(WorkflowRunDetails),
    /// GitHub answered `404 Not Found` for this exact run id.
    Missing,
}

/// Decoded fields of a single workflow run read from
/// `GET /repos/{repo}/actions/runs/{id}` (stow#526, stow#1071).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowRunDetails {
    /// The Actions workflow run id.
    pub id: u64,
    /// The run's `display_title` (`<rustc>-<task_id>`).
    pub display_title: String,
    /// Workflow file path (`.github/workflows/build-crate.yml`).
    pub path: String,
    /// Trigger event (`workflow_dispatch`).
    pub event: String,
    /// Head branch or release tag the run executed on.
    pub head_branch: String,
    /// Lifecycle status (`queued`, `in_progress`, `completed`, …).
    pub status: String,
    /// Conclusion (`success`, `failure`, `cancelled`, …) once completed.
    pub conclusion: Option<String>,
    /// Positive attempt number (`>= 1`).
    pub run_attempt: u32,
    /// Browser URL for diagnostics.
    pub html_url: Option<String>,
}

/// One prepared call against the Actions control plane.
///
/// The shared layer's whole ask of a transport. `url` is already
/// resolved inside the endpoint's origin; `headers` carry
/// Accept/Authorization as the endpoint spells them.
#[derive(Debug)]
pub struct CiRequest {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// The fully resolved URL.
    pub url: String,
    /// Request headers in order.
    pub headers: Vec<(String, String)>,
    /// The JSON body, when the call carries one.
    pub body: Option<Vec<u8>>,
}

/// A completed response: status, the headers `Link`-driven pagination
/// and rate-limit classification read, and the buffered body.
#[derive(Debug)]
pub struct CiResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers (names lowercased by the transport where the
    /// platform reports them so).
    pub headers: Vec<(String, String)>,
    /// The whole body.
    pub body: Vec<u8>,
}

impl CiResponse {
    /// First value of `name`, case-insensitive on the header name.
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// The per-caller transport [`CiInterface`] drives — one method, every
/// endpoint contract (paths, payloads, pagination, classification)
/// lives above it.
pub trait CiTransport: Sync {
    /// Send one prepared request and buffer its response. The
    /// transport owns connection reuse, retry policy and any outbound
    /// bound; it must not follow URLs other than the one given.
    fn send(
        &self,
        request: CiRequest,
    ) -> impl Future<Output = Result<CiResponse, DispatchError>> + Send;
}

/// Which control plane the interface speaks to — the shapes are the
/// same paths GitHub serves; only the base URL, the dispatch verb and
/// the credentials differ.
#[derive(Debug, Clone)]
pub enum CiEndpoint {
    /// `api.github.com` under a GitHub App installation token.
    GitHub {
        /// `owner/repo` the runs and dispatches address.
        repo: String,
        /// Bearer for `Authorization:`.
        token: String,
    },
    /// The mock stack's local CI server — the same GitHub-shaped run
    /// endpoints on the loopback base, with the `/dispatch` event POST
    /// standing in for `workflow_dispatch`.
    Local {
        /// Base URL, trailing slash trimmed.
        base: String,
    },
}

impl CiEndpoint {
    /// Read complete caller-defined rows through a caller-owned page cache.
    /// Both status chains start together; at most two reads are in flight.
    ///
    /// # Errors
    /// The page reader's failure or a Link outside this endpoint's origin.
    pub async fn status_runs_with<P: CiRunPages>(
        &self,
        queued: &mut P,
        running: &mut P,
    ) -> Result<Vec<(P::Row, CiRunStatus)>, DispatchError> {
        let (queued, running) = futures_lite::future::zip(
            self.status_pages(CiRunStatus::Queued, "queued", queued),
            self.status_pages(CiRunStatus::InProgress, "in_progress", running),
        )
        .await;
        let mut rows = queued?;
        rows.extend(running?);
        Ok(rows)
    }

    async fn status_pages<P: CiRunPages>(
        &self,
        status: CiRunStatus,
        query: &str,
        pages: &mut P,
    ) -> Result<Vec<(P::Row, CiRunStatus)>, DispatchError> {
        let mut url = self.resolve(&format!(
            "repos/{}/actions/workflows/{}/runs?status={query}&per_page=100",
            self.repo(),
            crate::trusted_builder::WORKFLOW_FILE,
        ))?;
        let mut rows = Vec::new();
        loop {
            let (page, next) = pages.get(self.api_request("GET", &url, None)).await?;
            rows.extend(page.workflow_runs.into_iter().map(|row| (row, status)));
            let Some(next) = next else { break };
            url = self.resolve(&next)?;
        }
        Ok(rows)
    }

    fn repo(&self) -> &str {
        match self {
            Self::GitHub { repo, .. } => repo,
            Self::Local { .. } => crate::trusted_builder::REPOSITORY,
        }
    }

    /// Resolve a relative path or a `Link`-returned absolute URL inside
    /// the endpoint's origin — anything else is refused, since a
    /// followed URL carries the endpoint's credentials to a host the
    /// API never named.
    fn resolve(&self, path_or_url: &str) -> Result<String, DispatchError> {
        let base = match self {
            Self::GitHub { .. } => "https://api.github.com",
            Self::Local { base } => base.as_str(),
        };
        scoped_url(base, path_or_url)
    }

    /// One API request against the endpoint — GitHub's bearer headers,
    /// or the local server's unauthenticated POST/GET.
    fn api_request(&self, method: &'static str, url: &str, body: Option<Vec<u8>>) -> CiRequest {
        let mut headers = Vec::new();
        if let Self::GitHub { token, .. } = self {
            headers.extend([
                (
                    "Accept".to_owned(),
                    "application/vnd.github+json".to_owned(),
                ),
                ("X-GitHub-Api-Version".to_owned(), "2022-11-28".to_owned()),
                ("User-Agent".to_owned(), "stow-ci".to_owned()),
                ("Authorization".to_owned(), format!("Bearer {token}")),
            ]);
        }
        if body.is_some() {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
        CiRequest {
            method,
            url: url.to_owned(),
            headers,
            body,
        }
    }
}

/// The privileged CI interface (stow#877).
///
/// One type over endpoint and transport. `status` reports
/// `build-crate.yml` occupancy per runner family; `submit` is one
/// `workflow_dispatch` of `build-crate.yml` for one task. FIFO, never
/// reorders: each call is issued in the order invoked.
#[derive(Debug)]
pub struct CiInterface<T: CiTransport> {
    endpoint: CiEndpoint,
    release_tag: Option<crate::trusted_builder::ReleaseTag>,
    transport: T,
}

impl<T: CiTransport> CiInterface<T> {
    /// An interface against real GitHub under an App installation
    /// token, dispatching production workflows at `release_tag`.
    pub fn github(
        repo: &str,
        token: &str,
        release_tag: crate::trusted_builder::ReleaseTag,
        transport: T,
    ) -> Self {
        Self {
            endpoint: CiEndpoint::GitHub {
                repo: repo.to_owned(),
                token: token.to_owned(),
            },
            release_tag: Some(release_tag),
            transport,
        }
    }

    /// An interface against the local CI server — the mock stack's
    /// `STOW_LOCAL_CI_URL` / `preheat manual --dispatch-url` base.
    pub fn local_ci(base_url: &str, transport: T) -> Self {
        Self {
            endpoint: CiEndpoint::Local {
                base: base_url.trim_end_matches('/').to_owned(),
            },
            release_tag: None,
            transport,
        }
    }

    /// `workflow_dispatch` of `build-crate.yml` with `encoded` — the
    /// [`crate::api::BuildTaskPayload::encode_dispatch_task`] output —
    /// as the `task` input; resolves to the run identity the task
    /// binds.
    ///
    /// # Errors
    ///
    /// [`DispatchError`] — a refused POST classifies as
    /// [`DispatchError::Api`] or [`DispatchError::RateLimited`]; a send
    /// or answer that settled nothing is [`DispatchError::Network`] /
    /// [`DispatchError::Response`].
    pub async fn submit(&self, encoded: &str) -> Result<DispatchedRun, DispatchError> {
        let input = serde_json::from_str::<serde_json::Value>(encoded)
            .map_err(|error| DispatchError::Response(error.to_string()))?;
        let request = self.dispatch_request(
            crate::trusted_builder::WORKFLOW_FILE,
            "build-crate",
            "task",
            &input,
            true,
        )?;
        let response = self.send_checked(request).await?;
        let body = String::from_utf8(response.body)
            .map_err(|error| DispatchError::Response(error.to_string()))?;
        decode_run_details(&body).inspect(|run| {
            tracing::debug!(
                run_id = run.workflow_run_id,
                run_url = %run.run_url,
                "submitted build task"
            );
        })
    }

    /// `workflow_dispatch` of `resolve-request.yml` for an admitted
    /// human request (stow#428). The request lane fences on the
    /// record's `attempt`, so a successful dispatch needs only its
    /// HTTP status — no run-details body is read.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError`] for the call's refusal kinds —
    /// `RateLimited`/`Api` provably did not happen, `Network` may
    /// have landed.
    pub async fn submit_resolve(
        &self,
        dispatch: &crate::api::RequestDispatch,
    ) -> Result<(), DispatchError> {
        let input = serde_json::to_value(dispatch)
            .map_err(|error| DispatchError::Network(error.to_string()))?;
        let request = self.dispatch_request(
            crate::trusted_builder::RESOLVE_WORKFLOW_FILE,
            "resolve-request",
            "request",
            &input,
            false,
        )?;
        self.send_checked(request).await.map(|_| ()).inspect(|()| {
            tracing::debug!(
                request_id = %dispatch.request_id,
                attempt = dispatch.attempt,
                "submitted resolve run"
            );
        })
    }

    /// `workflow_dispatch` of `preheat-admin.yml` for a new stable
    /// rustc (stow#880): the newreleases.io delivery's claimed version
    /// is the run's `rustc_version` input; the workflow confirms it
    /// against the channel manifest before resolving, so a wrong or
    /// forged version costs one manifest check. The dispatch needs
    /// only its HTTP status — no run-details body is read.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError`] for the call's refusal kinds —
    /// `RateLimited`/`Api` provably did not happen, `Network` may
    /// have landed.
    pub async fn submit_preheat(&self, rustc_version: &str) -> Result<(), DispatchError> {
        let inputs = serde_json::json!({ "rustc_version": rustc_version });
        let request = self.plain_dispatch_request(
            crate::trusted_builder::PREHEAT_WORKFLOW_FILE,
            "preheat",
            &inputs,
        )?;
        self.send_checked(request).await.map(|_| ()).inspect(|()| {
            tracing::info!(rustc_version, "submitted preheat run");
        })
    }

    /// `workflow_dispatch` of a periodic workflow (stow#1100) on the
    /// release tag, with no inputs — the edge's
    /// Cron Trigger fires the periodic workflows this way, since
    /// GitHub's own `schedule` skips ticks. The dispatch
    /// needs only its HTTP status.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError`] for the call's refusal kinds —
    /// `RateLimited`/`Api` provably did not happen, `Network` may
    /// have landed.
    pub async fn submit_periodic(
        &self,
        workflow: &crate::periodic::WorkflowFile,
    ) -> Result<(), DispatchError> {
        let request = self.plain_dispatch_request(
            workflow.as_str(),
            workflow.stem(),
            &serde_json::json!({}),
        )?;
        self.send_checked(request).await.map(|_| ()).inspect(|()| {
            tracing::info!(workflow = workflow.as_str(), "submitted periodic run");
        })
    }

    /// Query one workflow run directly by its persisted run id
    /// (`GET /repos/{repo}/actions/runs/{run_id}`).
    ///
    /// Returns [`ProbedRun::Missing`] on `404`, [`ProbedRun::Found`] on a
    /// valid `2xx` run whose `id` matches `run_id`, and `Err(DispatchError)`
    /// on auth (`401`/`403`), rate limit (`429`), transport, or `5xx` errors.
    ///
    /// # Errors
    /// Transport, auth, rate-limit, API, or decode failures.
    pub async fn get_run(&self, run_id: u64) -> Result<ProbedRun, DispatchError> {
        #[derive(serde::Deserialize)]
        struct WireRun {
            id: u64,
            display_title: String,
            path: String,
            event: String,
            head_branch: String,
            status: String,
            conclusion: Option<String>,
            run_attempt: std::num::NonZeroU32,
            html_url: Option<String>,
        }
        let url = self.endpoint.resolve(&format!(
            "repos/{}/actions/runs/{run_id}",
            self.endpoint.repo(),
        ))?;
        let response = self
            .transport
            .send(self.endpoint.api_request("GET", &url, None))
            .await?;
        if response.status == 404 {
            return Ok(ProbedRun::Missing);
        }
        if !(200..300).contains(&response.status) {
            return Err(classify_failure(&response));
        }
        let wire: WireRun = serde_json::from_slice(&response.body)
            .map_err(|error| DispatchError::Response(error.to_string()))?;
        if wire.id != run_id {
            return Err(DispatchError::Response(format!(
                "requested workflow run {run_id}, API returned id {}",
                wire.id
            )));
        }
        Ok(ProbedRun::Found(WorkflowRunDetails {
            id: wire.id,
            display_title: wire.display_title,
            path: wire.path,
            event: wire.event,
            head_branch: wire.head_branch,
            status: wire.status,
            conclusion: wire.conclusion,
            run_attempt: wire.run_attempt.get(),
            html_url: wire.html_url,
        }))
    }

    /// The `state` GitHub documents on `GET /repos/{owner}/{repo}/actions/workflows/{workflow_id}`
    /// for `build-crate.yml`: `active`, `deleted`, `disabled_fork`,
    /// `disabled_inactivity` or `disabled_manually`.
    ///
    /// # Errors
    /// A transport failure, a refused read or an undecodable answer.
    pub async fn build_workflow_state(&self) -> Result<String, DispatchError> {
        #[derive(serde::Deserialize)]
        struct WorkflowRow {
            state: String,
        }
        let url = self.endpoint.resolve(&format!(
            "repos/{}/actions/workflows/{}",
            self.endpoint.repo(),
            crate::trusted_builder::WORKFLOW_FILE,
        ))?;
        let response = self
            .send_checked(self.endpoint.api_request("GET", &url, None))
            .await?;
        serde_json::from_slice::<WorkflowRow>(&response.body)
            .map(|row| row.state)
            .map_err(|error| DispatchError::Response(error.to_string()))
    }

    /// Read the isolated verifier's conclusion for exactly this attempt.
    /// A job from a previous attempt never exempts the current failure.
    ///
    /// # Errors
    /// Refused requests, malformed pages, duplicate verification jobs, and
    /// pagination outside this endpoint fail classification.
    pub async fn source_failure_verification(
        &self,
        run: crate::records::BuildRun,
    ) -> Result<Option<crate::api::SourceFailureVerification>, DispatchError> {
        #[derive(serde::Deserialize)]
        struct Job {
            id: u64,
            run_id: u64,
            run_attempt: u32,
            name: String,
            status: String,
            conclusion: Option<String>,
        }
        #[derive(serde::Deserialize)]
        struct Page {
            jobs: Vec<Job>,
        }
        let mut url = self.endpoint.resolve(&format!(
            "repos/{}/actions/runs/{}/attempts/{}/jobs?per_page=100",
            self.endpoint.repo(),
            run.run_id,
            run.run_attempt,
        ))?;
        let mut verification = None;
        let mut seen = false;
        loop {
            let response = self
                .send_checked(self.endpoint.api_request("GET", &url, None))
                .await?;
            let page: Page = serde_json::from_slice(&response.body)
                .map_err(|error| DispatchError::Response(error.to_string()))?;
            for job in page.jobs {
                if job.name != crate::build_failure::VERIFICATION_JOB_NAME {
                    continue;
                }
                if seen || job.run_id != run.run_id || job.run_attempt != run.run_attempt {
                    return Err(DispatchError::Response(
                        "ambiguous source verification job".to_owned(),
                    ));
                }
                seen = true;
                if job.status == "completed" && job.conclusion.as_deref() == Some("success") {
                    verification = Some(crate::api::SourceFailureVerification {
                        run_id: run.run_id,
                        run_attempt: run.run_attempt,
                        job_id: job.id,
                    });
                }
            }
            let Some(next) = crate::runs::link_next(response.header("link")) else {
                break;
            };
            url = self.endpoint.resolve(next)?;
        }
        Ok(verification)
    }

    /// Read queued and running builds concurrently, with at most two page
    /// requests in flight. Each status follows its own Link chain in order.
    ///
    /// # Errors
    /// A refused read, malformed page or next link outside the endpoint.
    pub async fn status_runs(&self) -> Result<Vec<CiRunListing>, DispatchError> {
        let mut queued = TransportRunPages(self);
        let mut running = TransportRunPages(self);
        Ok(self
            .endpoint
            .status_runs_with(&mut queued, &mut running)
            .await?
            .into_iter()
            .map(|(run, status)| {
                let family = family_of_run_title(&run.display_title);
                if family.is_none() {
                    tracing::warn!(title = %run.display_title,
                        "build-crate run's title attributes to no runner family");
                }
                CiRunListing {
                    workflow_run_id: run.id,
                    title: run.display_title,
                    family,
                    status,
                }
            })
            .collect())
    }

    /// List recently completed `build-crate.yml` runs matching `target_run_ids`
    /// via `?status=completed&per_page=100` (no `created=` search filter, so
    /// zero search-index lag), walking at most `max_pages` and stopping as
    /// soon as every target run id is found (stow#1819).
    ///
    /// Only runs whose `head_repository.full_name` matches this endpoint's
    /// repository are returned.
    ///
    /// # Errors
    /// Transport, auth, rate-limit, API, pagination, or decode failures.
    pub async fn completed_build_runs(
        &self,
        target_run_ids: &std::collections::HashSet<u64>,
        max_pages: usize,
    ) -> Result<Vec<WorkflowRunDetails>, DispatchError> {
        if target_run_ids.is_empty() || max_pages == 0 {
            return Ok(Vec::new());
        }
        let mut url = self.endpoint.resolve(&format!(
            "repos/{}/actions/workflows/{}/runs?status=completed&per_page=100",
            self.endpoint.repo(),
            crate::trusted_builder::WORKFLOW_FILE,
        ))?;
        let mut matched = Vec::with_capacity(target_run_ids.len());
        let mut seen = std::collections::HashSet::with_capacity(target_run_ids.len());
        let expected_repo = self.endpoint.repo();
        for _ in 0..max_pages {
            let response = self
                .send_checked(self.endpoint.api_request("GET", &url, None))
                .await?;
            let page: WireDetailsPage = serde_json::from_slice(&response.body)
                .map_err(|error| DispatchError::Response(error.to_string()))?;
            for run in page.workflow_runs {
                if run.head_repository.full_name != expected_repo {
                    continue;
                }
                if target_run_ids.contains(&run.id) && seen.insert(run.id) {
                    matched.push(run.into_details());
                    if seen.len() == target_run_ids.len() {
                        return Ok(matched);
                    }
                }
            }
            let Some(next) = crate::runs::link_next(response.header("link")) else {
                break;
            };
            url = self.endpoint.resolve(next)?;
        }
        Ok(matched)
    }

    /// List the most recent `resolve-request.yml` runs (`per_page=100`, single
    /// page) for reconciling active human requests inside the scheduler alarm
    /// (stow#1819). Only called when at least one request is `accepted` or
    /// `resolving`.
    ///
    /// Only runs whose `head_repository.full_name` matches this endpoint's
    /// repository are returned.
    ///
    /// # Errors
    /// Transport, auth, rate-limit, API, or decode failures.
    pub async fn resolve_request_runs(&self) -> Result<Vec<WorkflowRunDetails>, DispatchError> {
        let url = self.endpoint.resolve(&format!(
            "repos/{}/actions/workflows/{}/runs?per_page=100",
            self.endpoint.repo(),
            crate::trusted_builder::RESOLVE_WORKFLOW_FILE,
        ))?;
        let response = self
            .send_checked(self.endpoint.api_request("GET", &url, None))
            .await?;
        let page: WireDetailsPage = serde_json::from_slice(&response.body)
            .map_err(|error| DispatchError::Response(error.to_string()))?;
        let expected_repo = self.endpoint.repo();
        Ok(page
            .workflow_runs
            .into_iter()
            .filter(|run| run.head_repository.full_name == expected_repo)
            .map(WireDetailsRun::into_details)
            .collect())
    }

    /// `build-crate.yml` runs queued and in progress, per runner
    /// family — [`CiInterface::status_runs`] folded into counts.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError`] exactly as [`CiInterface::status_runs`].
    pub async fn status(&self) -> Result<Occupancy, DispatchError> {
        let mut occupancy = Occupancy::EMPTY;
        for run in self.status_runs().await? {
            match run.family {
                Some(family) => occupancy.add(family),
                None => occupancy.add_unknown(),
            }
        }
        Ok(occupancy)
    }

    /// The `workflow_dispatch` request for a workflow whose inputs are
    /// plain named values (GitHub's `inputs` object as given), or the
    /// local server's `event_type` event carrying them as its payload.
    fn plain_dispatch_request(
        &self,
        workflow_file: &str,
        event_type: &str,
        inputs: &serde_json::Value,
    ) -> Result<CiRequest, DispatchError> {
        match &self.endpoint {
            CiEndpoint::GitHub { repo, .. } => {
                let release_tag = self
                    .release_tag
                    .as_ref()
                    .expect("GitHub CiInterface always carries a release_tag");
                let mut payload = serde_json::json!({ "ref": release_tag.as_str() });
                if inputs.as_object().is_some_and(|inputs| !inputs.is_empty()) {
                    payload["inputs"] = inputs.clone();
                }
                let url = self
                    .endpoint
                    .resolve(&workflow_dispatch_path(repo, workflow_file))?;
                let body = serde_json::to_vec(&payload)
                    .map_err(|error| DispatchError::Network(error.to_string()))?;
                Ok(self.endpoint.api_request("POST", &url, Some(body)))
            }
            CiEndpoint::Local { base } => {
                let payload = serde_json::json!({
                    "event_type": event_type,
                    "client_payload": inputs,
                });
                let body = serde_json::to_vec(&payload)
                    .map_err(|error| DispatchError::Network(error.to_string()))?;
                Ok(self
                    .endpoint
                    .api_request("POST", &format!("{base}/dispatch"), Some(body)))
            }
        }
    }

    /// The `workflow_dispatch` request for `workflow_file`/`input`
    /// under this endpoint's verb: GitHub's `dispatches` POST (the
    /// named input as a JSON *string*, the run-details flag the
    /// scheduler binds from), or the local server's `/dispatch` event.
    fn dispatch_request(
        &self,
        workflow_file: &str,
        event_type: &str,
        input_name: &str,
        input: &serde_json::Value,
        return_run_details: bool,
    ) -> Result<CiRequest, DispatchError> {
        match &self.endpoint {
            CiEndpoint::GitHub { repo, .. } => {
                let release_tag = self
                    .release_tag
                    .as_ref()
                    .expect("GitHub CiInterface always carries a release_tag");
                let input_json = serde_json::to_string(input)
                    .map_err(|error| DispatchError::Network(error.to_string()))?;
                let mut payload = serde_json::json!({
                    "ref": release_tag.as_str(),
                    "inputs": { input_name: input_json },
                });
                if return_run_details {
                    payload["return_run_details"] = serde_json::Value::Bool(true);
                }
                let url = self
                    .endpoint
                    .resolve(&workflow_dispatch_path(repo, workflow_file))?;
                let body = serde_json::to_vec(&payload)
                    .map_err(|error| DispatchError::Network(error.to_string()))?;
                Ok(self.endpoint.api_request("POST", &url, Some(body)))
            }
            CiEndpoint::Local { base } => {
                let payload = serde_json::json!({
                    "event_type": event_type,
                    "client_payload": input,
                });
                let body = serde_json::to_vec(&payload)
                    .map_err(|error| DispatchError::Network(error.to_string()))?;
                Ok(self
                    .endpoint
                    .api_request("POST", &format!("{base}/dispatch"), Some(body)))
            }
        }
    }

    /// Send one request and enforce the answer's contract: a 2xx goes
    /// through, a rate limit names its wait, a 5xx or transport
    /// failure is the write/read that settled nothing, anything else
    /// is the API's refusal.
    async fn send_checked(&self, request: CiRequest) -> Result<CiResponse, DispatchError> {
        let response = self.transport.send(request).await?;
        if (200..300).contains(&response.status) {
            return Ok(response);
        }
        Err(classify_failure(&response))
    }
}

/// `repos/{repo}/actions/workflows/{file}/dispatches` — GitHub's
/// `workflow_dispatch` path shape, shared verbatim by the local
/// server's GitHub-shaped endpoints.
fn workflow_dispatch_path(repo: &str, workflow_file: &str) -> String {
    format!("repos/{repo}/actions/workflows/{workflow_file}/dispatches")
}

/// Resolve `path_or_url` under `base` — a relative path joins it, and
/// an absolute URL is followed only while it stays inside the base's
/// origin (scheme, host and port together; the `/` boundary refuses
/// prefix lookalikes like `api.github.com.evil`). Anything else is
/// refused: followed verbatim it would carry the request — and any
/// bearer it bears — to a host the API never named.
fn scoped_url(base: &str, path_or_url: &str) -> Result<String, DispatchError> {
    if path_or_url.starts_with("http://") || path_or_url.starts_with("https://") {
        if path_or_url == base || path_or_url.starts_with(&format!("{base}/")) {
            return Ok(path_or_url.to_owned());
        }
        return Err(DispatchError::OutOfScope(path_or_url.to_owned()));
    }
    Ok(format!("{base}/{path_or_url}"))
}

/// GitHub's workflow-run listing, retaining the caller's chosen row fields.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CiRunsPage<Row> {
    /// Declared result count, including pages not yet read.
    pub total_count: u64,
    /// Complete rows; consumers choose the fields they need.
    pub workflow_runs: Vec<Row>,
}

#[derive(Debug, serde::Deserialize)]
struct WireRepo {
    full_name: String,
}

#[derive(Debug, serde::Deserialize)]
struct WireDetailsRun {
    id: u64,
    display_title: String,
    path: String,
    event: String,
    head_branch: String,
    status: String,
    conclusion: Option<String>,
    run_attempt: std::num::NonZeroU32,
    html_url: Option<String>,
    head_repository: WireRepo,
}

impl WireDetailsRun {
    fn into_details(self) -> WorkflowRunDetails {
        WorkflowRunDetails {
            id: self.id,
            display_title: self.display_title,
            path: self.path,
            event: self.event,
            head_branch: self.head_branch,
            status: self.status,
            conclusion: self.conclusion,
            run_attempt: self.run_attempt.get(),
            html_url: self.html_url,
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct WireDetailsPage {
    workflow_runs: Vec<WireDetailsRun>,
}

/// A caller-owned reader, optionally retaining each page's `ETag` and body.
/// The interface supplies authenticated requests and validates next links.
pub trait CiRunPages {
    /// The caller's complete run metadata.
    type Row;

    /// Read one page and its next link without following that link.
    fn get(
        &mut self,
        request: CiRequest,
    ) -> impl Future<Output = Result<(CiRunsPage<Self::Row>, Option<String>), DispatchError>> + Send;
}

struct TransportRunPages<'a, T: CiTransport>(&'a CiInterface<T>);

impl<T: CiTransport> CiRunPages for TransportRunPages<'_, T> {
    type Row = RunRow;

    async fn get(
        &mut self,
        request: CiRequest,
    ) -> Result<(CiRunsPage<RunRow>, Option<String>), DispatchError> {
        let response = self.0.send_checked(request).await?;
        let page = serde_json::from_slice(&response.body)
            .map_err(|error| DispatchError::Response(format!("{error}")))?;
        let next = crate::runs::link_next(response.header("link")).map(str::to_owned);
        Ok((page, next))
    }
}

/// One run row — `display_title` is the `run-name`
/// `build-crate.yml` stamps.
#[derive(serde::Deserialize)]
struct RunRow {
    id: u64,
    display_title: String,
}

#[derive(serde::Deserialize)]
struct DispatchRunDetails {
    workflow_run_id: u64,
    run_url: String,
    html_url: String,
}

fn decode_run_details(body: &str) -> Result<DispatchedRun, DispatchError> {
    serde_json::from_str::<DispatchRunDetails>(body)
        .map(|details| DispatchedRun {
            workflow_run_id: details.workflow_run_id,
            run_url: details.run_url,
            html_url: details.html_url,
        })
        .map_err(|error| DispatchError::Response(format!("{error}: {body}")))
}

/// Classify a non-2xx answer for the caller's resolve-then-resend
/// decision: a rate limit is a refusal that names its wait (`429`, a
/// `Retry-After` or `Retry-After`-shaped 403, a 403/429 with
/// `x-ratelimit-remaining: 0`), a 5xx is the answer that settled
/// nothing, and every other status is the API's refusal — the write
/// provably did not happen.
fn classify_failure(response: &CiResponse) -> DispatchError {
    let status = response.status;
    let headers: http::HeaderMap = response
        .headers
        .iter()
        .map(|(name, value)| {
            (
                http::HeaderName::from_bytes(name.as_bytes()).expect("valid CI header name"),
                http::HeaderValue::from_str(value).expect("valid CI header value"),
            )
        })
        .collect();
    if crate::transient::rate_limit(status, &headers, 0).is_some() {
        return DispatchError::RateLimited { status, headers };
    }
    let body = String::from_utf8_lossy(&response.body);
    let body = body.chars().take(512).collect::<String>();
    DispatchError::Api {
        status,
        body: body.trim().to_owned(),
    }
}

/// How an interface call failed — the caller's retry fence: a
/// `RateLimited`/`Api` refusal provably did not happen, a `Network`/
/// `Response` failure may have landed.
#[derive(Debug, thiserror::Error)]
pub enum DispatchError {
    /// The send or the response-body read failed — whether the write
    /// happened is unknown.
    #[error("network error: {0}")]
    Network(String),
    /// The GitHub App installation token mint failed before any call.
    #[error("GitHub App installation token mint failed: {0}")]
    TokenMint(String),
    /// The API refused with a non-rate-limit answer — the write
    /// provably did not happen (`status`, first bytes of its body).
    #[error("GitHub API error {status}: {body}")]
    Api {
        /// HTTP status the API answered.
        status: u16,
        /// The answer's leading bytes.
        body: String,
    },
    /// GitHub's rate limit answered — the write did not happen, and
    /// Its headers retain the recovery hints for the caller's clock.
    #[error("GitHub rate limit (HTTP {status})")]
    RateLimited {
        /// HTTP status — `429`, or a `403` carrying the limit's marks.
        status: u16,
        /// The response headers, including primary and secondary limit hints.
        headers: http::HeaderMap,
    },
    /// The dispatch POST succeeded but its run-details body did not
    /// read or decode — the run may exist unbound, so the caller
    /// abandons the generation and lets a fresh one claim.
    #[error("dispatch response unreadable: {0}")]
    Response(String),
    /// A `Link` header's `next` pointed outside the endpoint's own
    /// origin — followed verbatim it would carry the request, and any
    /// bearer it bears, to a host the API never named.
    #[error("out-of-origin URL refused: {0}")]
    OutOfScope(String),
}

impl DispatchError {
    /// The server's recovery wait at the caller's epoch-second clock.
    /// A non-limit failure returns `None`; an unstated limit stays typed.
    #[must_use]
    pub fn rate_limit(&self, now: i64) -> Option<crate::transient::RateLimit> {
        match self {
            Self::RateLimited { status, headers } => {
                crate::transient::rate_limit(*status, headers, now)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CiInterface, CiRequest, CiResponse, DispatchError, RunnerFamily, family_of_run_title,
        scoped_url, workflow_dispatch_path,
    };
    use std::future::Future;
    use std::sync::Mutex;

    /// A scripted transport: each send answers the next queued
    /// response and records the request it was called with.
    struct Stub {
        requests: Mutex<Vec<(String, String)>>,
        answers: Mutex<Vec<CiResponse>>,
    }

    impl Stub {
        fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> CiResponse {
            CiResponse {
                status,
                headers: headers
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                body: body.as_bytes().to_vec(),
            }
        }
    }

    impl super::CiTransport for Stub {
        fn send(
            &self,
            request: CiRequest,
        ) -> impl Future<Output = Result<CiResponse, DispatchError>> + Send {
            self.requests
                .lock()
                .expect("requests")
                .push((request.method.to_owned(), request.url));
            std::future::ready(Ok(self.answers.lock().expect("answers").remove(0)))
        }
    }

    #[test]
    fn verification_is_bound_to_the_run_attempt_and_successful_job() {
        futures_lite::future::block_on(async {
            for (attempt, conclusion, expected) in [
                (2, "success", true),
                (2, "failure", false),
                (2, "skipped", false),
            ] {
                let body = serde_json::json!({"jobs": [{"id": 9, "run_id": 42,
                    "run_attempt": attempt, "name": crate::build_failure::VERIFICATION_JOB_NAME,
                    "status": "completed", "conclusion": conclusion}]})
                .to_string();
                let transport = Stub {
                    requests: Mutex::new(Vec::new()),
                    answers: Mutex::new(vec![Stub::answer(200, &[], &body)]),
                };
                let ci = super::CiInterface::github(
                    "water-rs/stow",
                    "test",
                    "v0.22.6".parse().expect("tag"),
                    transport,
                );
                let proof = ci
                    .source_failure_verification(crate::records::BuildRun {
                        run_id: 42,
                        run_attempt: 2,
                    })
                    .await
                    .expect("job query");
                assert_eq!(proof.is_some(), expected);
                assert!(
                    ci.transport.requests.lock().unwrap()[0]
                        .1
                        .ends_with("/runs/42/attempts/2/jobs?per_page=100")
                );
            }
            let body = serde_json::json!({"jobs": [{"id": 9, "run_id": 42,
                "run_attempt": 1, "name": crate::build_failure::VERIFICATION_JOB_NAME,
                "status": "completed", "conclusion": "success"}]})
            .to_string();
            let ci = super::CiInterface::github(
                "water-rs/stow",
                "test",
                "v0.22.6".parse().expect("tag"),
                Stub {
                    requests: Mutex::new(Vec::new()),
                    answers: Mutex::new(vec![Stub::answer(200, &[], &body)]),
                },
            );
            assert!(
                ci.source_failure_verification(crate::records::BuildRun {
                    run_id: 42,
                    run_attempt: 2
                })
                .await
                .is_err()
            );
        });
    }

    fn task_id() -> String {
        "serde-1.0.219-".to_owned()
            + &"a".repeat(64)
            + "-x86_64_unknown_linux_gnu-1_99_0-d"
            + &"b".repeat(64)
    }

    #[test]
    fn the_run_endpoint_paths_are_shared_verbatim() {
        assert_eq!(
            workflow_dispatch_path("water-rs/stow", "build-crate.yml"),
            "repos/water-rs/stow/actions/workflows/build-crate.yml/dispatches"
        );
    }

    #[test]
    fn a_link_url_stays_inside_the_endpoint_origin() {
        assert_eq!(
            scoped_url(
                "https://api.github.com",
                "https://api.github.com/repos/o/r/actions/runs?page=2",
            )
            .expect("in-scope next URL"),
            "https://api.github.com/repos/o/r/actions/runs?page=2"
        );
        assert_eq!(
            scoped_url("https://api.github.com", "repos/o/r").expect("relative path"),
            "https://api.github.com/repos/o/r"
        );
        for url in [
            "https://evil.example/repos/o/r",
            "http://api.github.com/repos/o/r",
            "https://api.github.com.evil/x",
            "https://api.github.com2/x",
        ] {
            let error = scoped_url("https://api.github.com", url).expect_err("refused");
            assert!(error.to_string().contains(url), "{error} names {url}");
        }
        assert!(scoped_url("http://127.0.0.1:8787", "http://127.0.0.1:8787/repos/o/r").is_ok());
        for url in [
            "http://127.0.0.1:87870/repos",
            "https://127.0.0.1:8787/repos",
        ] {
            assert!(scoped_url("http://127.0.0.1:8787", url).is_err(), "{url}");
        }
    }

    #[test]
    fn a_run_title_attributes_to_its_runner_family() {
        let title = format!("1.99.0-{}", task_id());
        assert_eq!(family_of_run_title(&title), Some(RunnerFamily::Linux));
        let linux_arm = title.replace("x86_64_unknown_linux_gnu", "aarch64_unknown_linux_gnu");
        assert_eq!(
            family_of_run_title(&linux_arm),
            Some(RunnerFamily::LinuxArm)
        );
        let macos = title.replace("x86_64_unknown_linux_gnu", "aarch64_apple_darwin");
        assert_eq!(family_of_run_title(&macos), Some(RunnerFamily::MacOs));
        let windows = title.replace("x86_64_unknown_linux_gnu", "aarch64_pc_windows_msvc");
        assert_eq!(family_of_run_title(&windows), Some(RunnerFamily::Windows));
        for title in [
            "",
            "not-a-title",
            "1.99.0-crate-with-no-segments",
            "resolve-a1-req",
        ] {
            assert_eq!(family_of_run_title(title), None, "{title}");
        }
    }

    #[test]
    fn status_reads_both_statuses_and_walks_pages() {
        let runs = |titles: &[String]| {
            serde_json::json!({
                "total_count": titles.len(),
                "workflow_runs": titles
                    .iter()
                    .enumerate()
                    .map(|(i, t)| serde_json::json!({"id": i + 1, "display_title": t}))
                    .collect::<Vec<_>>(),
            })
            .to_string()
        };
        let build = format!("1.99.0-{}", task_id());
        let answers = vec![
            Stub::answer(
                200,
                &[("link", "<https://api.github.com/next-page>; rel=\"next\"")],
                &runs(std::slice::from_ref(&build)),
            ),
            Stub::answer(200, &[], &runs(&[])),
            Stub::answer(200, &[], &runs(std::slice::from_ref(&build))),
        ];
        let stub = Stub {
            requests: Mutex::new(Vec::new()),
            answers: Mutex::new(answers),
        };
        let interface = CiInterface::github(
            "water-rs/stow",
            "token",
            "v0.22.6".parse().expect("tag"),
            stub,
        );
        let occupancy = futures_lite::future::block_on(interface.status()).expect("status");
        assert_eq!(occupancy.of(RunnerFamily::Linux), 2);
        assert_eq!(occupancy.total(), 2);
        let requests = interface.transport.requests.lock().expect("requests");
        assert_eq!(requests.len(), 3);
        assert!(requests[0].1.contains("status=queued"));
        assert_eq!(requests[1].1, "https://api.github.com/next-page");
        assert!(requests[2].1.contains("status=in_progress"));
        drop(requests);
    }

    #[test]
    fn status_starts_both_queries_before_either_finishes() {
        struct Overlap {
            started: Mutex<Vec<String>>,
            waiter: Mutex<Option<std::task::Waker>>,
        }
        impl super::CiTransport for Overlap {
            async fn send(&self, request: CiRequest) -> Result<CiResponse, DispatchError> {
                self.started.lock().unwrap().push(request.url);
                let waiter = self.waiter.lock().unwrap().take();
                if let Some(waiter) = waiter {
                    waiter.wake();
                }
                std::future::poll_fn(|cx| {
                    if self.started.lock().unwrap().len() == 2 {
                        std::task::Poll::Ready(())
                    } else {
                        *self.waiter.lock().unwrap() = Some(cx.waker().clone());
                        std::task::Poll::Pending
                    }
                })
                .await;
                Ok(Stub::answer(
                    200,
                    &[],
                    r#"{"total_count":0,"workflow_runs":[]}"#,
                ))
            }
        }
        let transport = Overlap {
            started: Mutex::new(Vec::new()),
            waiter: Mutex::new(None),
        };
        let interface = CiInterface::github(
            "water-rs/stow",
            "token",
            "v0.22.6".parse().expect("tag"),
            transport,
        );
        let mut work = std::pin::pin!(interface.status());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let _ = work.as_mut().poll(&mut context);
        assert_eq!(interface.transport.started.lock().unwrap().len(), 2);
        assert_eq!(futures_lite::future::block_on(work).unwrap().total(), 0);
        let requests = interface.transport.started.lock().unwrap();
        assert!(requests.iter().any(|url| url.contains("status=queued")));
        assert!(
            requests
                .iter()
                .any(|url| url.contains("status=in_progress"))
        );
        drop(requests);
    }

    #[test]
    fn a_refused_submit_classifies() {
        let answers = vec![Stub::answer(429, &[("retry-after", "30")], "{}")];
        let stub = Stub {
            requests: Mutex::new(Vec::new()),
            answers: Mutex::new(answers),
        };
        let interface = CiInterface::github(
            "water-rs/stow",
            "token",
            "v0.22.6".parse().expect("tag"),
            stub,
        );
        let error = futures_lite::future::block_on(interface.submit("{}")).expect_err("refused");
        assert!(matches!(
            &error,
            DispatchError::RateLimited { status: 429, .. }
        ));
        assert_eq!(
            error.rate_limit(1_000),
            Some(crate::transient::RateLimit::Wait {
                wait: std::time::Duration::from_secs(30),
                reset: None,
            })
        );
    }

    #[test]
    fn a_primary_limit_retains_its_reset_for_the_callers_clock() {
        let response = Stub::answer(
            403,
            &[
                ("x-ratelimit-remaining", "0"),
                ("x-ratelimit-reset", "1100"),
            ],
            "{}",
        );
        let error = super::classify_failure(&response);
        assert_eq!(
            error.rate_limit(1_000),
            Some(crate::transient::RateLimit::Wait {
                wait: std::time::Duration::from_secs(102),
                reset: Some(1_100),
            })
        );
        assert_eq!(
            super::classify_failure(&Stub::answer(429, &[], "{}")).rate_limit(1_000),
            Some(crate::transient::RateLimit::Unstated)
        );
    }

    /// A periodic dispatch is the workflow file on the release tag with
    /// no inputs on GitHub, and the file's stem as the local event.
    #[test]
    fn a_periodic_dispatch_names_the_workflow_and_the_release_tag() {
        let workflow: crate::periodic::WorkflowFile = "watchdog.yml".parse().expect("workflow");
        let stub = || Stub {
            requests: Mutex::new(Vec::new()),
            answers: Mutex::new(Vec::new()),
        };
        let release_tag: crate::trusted_builder::ReleaseTag = "v0.22.6".parse().expect("tag");
        let github = CiInterface::github("water-rs/stow", "token", release_tag.clone(), stub());
        let request = github
            .plain_dispatch_request(workflow.as_str(), workflow.stem(), &serde_json::json!({}))
            .expect("request");
        assert_eq!(
            request.url,
            "https://api.github.com/repos/water-rs/stow/actions/workflows/watchdog.yml/dispatches"
        );
        let body: serde_json::Value =
            serde_json::from_slice(&request.body.expect("body")).expect("json");
        assert_eq!(body, serde_json::json!({ "ref": release_tag.as_str() }));

        let local = CiInterface::local_ci("http://127.0.0.1:28124/", stub());
        let request = local
            .plain_dispatch_request(workflow.as_str(), workflow.stem(), &serde_json::json!({}))
            .expect("request");
        assert_eq!(request.url, "http://127.0.0.1:28124/dispatch");
        let body: serde_json::Value =
            serde_json::from_slice(&request.body.expect("body")).expect("json");
        assert_eq!(
            body,
            serde_json::json!({ "event_type": "watchdog", "client_payload": {} })
        );
    }

    #[test]
    fn get_run_distinguishes_found_missing_auth_and_api_errors() {
        let stub = Stub {
            requests: Mutex::new(Vec::new()),
            answers: Mutex::new(vec![
                Stub::answer(
                    200,
                    &[],
                    r#"{
                        "id": 77,
                        "display_title": "1.99.0-serde-1.0.0-abc-x86_64_unknown_linux_gnu-1_99_0-d0",
                        "path": ".github/workflows/build-crate.yml",
                        "event": "workflow_dispatch",
                        "head_branch": "v0.21.17",
                        "status": "completed",
                        "conclusion": "success",
                        "run_attempt": 2,
                        "html_url": "https://github.com/water-rs/stow/actions/runs/77"
                    }"#,
                ),
                Stub::answer(404, &[], r#"{"message":"Not Found"}"#),
                Stub::answer(401, &[], r#"{"message":"Bad credentials"}"#),
                Stub::answer(500, &[], r#"{"message":"boom"}"#),
                Stub::answer(
                    200,
                    &[],
                    r#"{
                        "id": 999,
                        "display_title": "1.99.0-serde",
                        "path": ".github/workflows/build-crate.yml",
                        "event": "workflow_dispatch",
                        "head_branch": "v0.21.17",
                        "status": "completed",
                        "conclusion": "success",
                        "run_attempt": 1,
                        "html_url": null
                    }"#,
                ),
            ]),
        };
        let ci = CiInterface::github(
            "water-rs/stow",
            "token",
            "v0.22.6".parse().expect("tag"),
            stub,
        );
        futures_lite::future::block_on(async {
            let found = ci.get_run(77).await.expect("found");
            match found {
                super::ProbedRun::Found(details) => {
                    assert_eq!(details.id, 77);
                    assert_eq!(details.status, "completed");
                    assert_eq!(details.conclusion.as_deref(), Some("success"));
                    assert_eq!(details.run_attempt, 2);
                }
                super::ProbedRun::Missing => panic!("expected Found"),
            }
            assert_eq!(
                ci.get_run(78).await.expect("missing"),
                super::ProbedRun::Missing
            );
            assert!(matches!(
                ci.get_run(79).await,
                Err(DispatchError::Api { status: 401, .. })
            ));
            assert!(matches!(
                ci.get_run(80).await,
                Err(DispatchError::Api { status: 500, .. })
            ));
            assert!(matches!(
                ci.get_run(81).await,
                Err(DispatchError::Response(_))
            ));
        });
    }
}
