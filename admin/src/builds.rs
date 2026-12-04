//! `stow-admin builds digest` — the daily failed-build digest (stow#778).
//!
//! Once a day `build-failure-digest.yml` runs this: it enumerates the
//! `build-crate.yml` runs that completed `failure` inside the window
//! (the 24 hours to `--until`, default now), reads each run's jobs
//! page and classifies each run's task with the shared classifier
//! (`runs::classify_page` over `stow_types::runs::classify_failure` — a
//! `VERDICT_STEPS` step is the crate's verdict, anything else is
//! infrastructure), pulls the failed job's first error line out of
//! its log, and renders one comment grouping the failures class →
//! crate@version → targets. A failure is a failed *task*, keyed by the
//! label in its `build` job's name (crate, version, target) and its
//! task id — one failed task is one failed run, so per-run
//! accounting would read near 100% (stow#833).
//!
//! Delivery is the `incident`-labelled issue `Daily failed builds` — the
//! one channel this digest keeps (AGENTS.md: unlike the watchdog's
//! alerts it sends no mail). A window with failures posts one comment,
//! opening the issue on the first failing day; a clean window sends
//! nothing and closes the issue when it is open. The command exits
//! non-zero when the issue channel failed — there is no second channel
//! to carry it.
//!
//! Costs: `runs_in_range` reads the whole window past the 1000-row
//! listing cap; per failed run one jobs read (plus a bounded repoll for
//! a page read mid-settle) and one job-log read, at
//! [`INSPECT_CONCURRENCY`] at once; delivery is one label read plus at
//! most two writes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Duration;

use askama::Template;
use clap::{Args, Subcommand};
use futures_util::{StreamExt as _, TryStreamExt as _};
use stow_types::runs::{RunFailure, RunJobRow};
use stow_types::stow_error;
use stow_types::transient::Backoff;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::github::{self, BUILD_WORKFLOW};
use crate::render::{self, Output};
use crate::runs;
use crate::watchdog;

/// The digest's issue — the single open record a failing day comments
/// on and a clean day closes.
const DIGEST_ISSUE_TITLE: &str = "Daily failed builds";
/// The digest's default look-back: the 24 hours before `--until`.
const DEFAULT_WINDOW: time::Duration = time::Duration::hours(24);
/// How long before it completes a `build-crate.yml` run can have been
/// created: GitHub keeps a queued job up to 24 hours, and the task
/// then runs inside it. The window selects
/// runs by completion, so its listing reaches this far further back.
const RUN_LIFETIME: time::Duration = time::Duration::hours(27);
/// Run inspections in flight at once — each is one jobs read plus one
/// log read, so the GitHub fan-out stays at this stated bound (the same
/// 8 `github::runs_in_range` uses for its subdivision reads).
const INSPECT_CONCURRENCY: usize = 8;
/// A jobs page can be read mid-settle — `classify_failure` answers
/// `Unsettled` for the task still writing. A completed run's rows land
/// within seconds, so this many repolls this far apart cover it; a
/// page still unsettled then is a GitHub defect worth failing on.
const SETTLE_ATTEMPTS: u32 = 3;
const SETTLE_POLL: Duration = Duration::from_secs(20);

#[derive(Args)]
pub struct BuildsArgs {
    #[command(subcommand)]
    pub command: BuildsCommand,
}

#[derive(Subcommand)]
pub enum BuildsCommand {
    /// Digest the window's failed build-crate runs into one comment on
    /// the `Daily failed builds` incident issue.
    Digest(DigestArgs),
}

#[derive(Args)]
pub struct DigestArgs {
    /// Window start, RFC 3339 — defaults to 24 h before `--until`.
    #[arg(long, value_parser = parse_time)]
    pub since: Option<OffsetDateTime>,
    /// Window end, RFC 3339 — defaults to now.
    #[arg(long, value_parser = parse_time)]
    pub until: Option<OffsetDateTime>,
    /// Print the digest and touch nothing — no issue read or write.
    #[arg(long)]
    pub dry_run: bool,
}

/// `--since`/`--until`'s RFC 3339 parse.
fn parse_time(raw: &str) -> Result<OffsetDateTime, String> {
    OffsetDateTime::parse(raw, &Rfc3339).map_err(|error| format!("{raw}: {error}"))
}

pub async fn run(token: &str, args: BuildsArgs, output: Output) -> stow_types::error::Result<()> {
    match args.command {
        BuildsCommand::Digest(args) => digest(token, args, output).await,
    }
}

// ===== Collecting the failures =====

/// A run listing row — the fields the digest reads: the id and
/// attempt for the jobs path and the URL for the comment.
#[derive(Debug, serde::Deserialize)]
struct DigestRun {
    id: u64,
    /// The run's `run-name` title — `<rustc>-<task_id>`; the task id
    /// is the digest's per-task key.
    display_title: String,
    html_url: String,
    /// The run's latest attempt — the jobs page is read scoped to it
    /// (stow#852).
    run_attempt: u64,
    /// When the run last changed — for a completed run, when it completed.
    #[serde(with = "time::serde::rfc3339")]
    updated_at: OffsetDateTime,
}

impl github::RunRow for DigestRun {
    fn run_id(&self) -> u64 {
        self.id
    }
}

/// Every `build-crate.yml` run that completed `failure` inside
/// `(since, until]`. GitHub filters runs by creation time, and a run can
/// complete up to [`RUN_LIFETIME`] after it was created, so the listing
/// starts that much earlier and the completion time selects — a run
/// created before one digest and failing after it lands in the next.
/// Range enumeration reads past the 1000-row cap, so a dense failure
/// wave cannot drop its tail (stow#555).
async fn fetch_failed_runs(
    token: &str,
    since: OffsetDateTime,
    until: OffsetDateTime,
) -> stow_types::error::Result<Vec<DigestRun>> {
    let listed = github::runs_in_range(
        BUILD_WORKFLOW,
        "status=failure",
        since - RUN_LIFETIME,
        until,
        |path| async move {
            github::get::<github::RunsPage<DigestRun>>(token, &path, Backoff::new()).await
        },
    )
    .await?;
    Ok(completed_in(listed, since, until))
}

/// The runs that completed inside `(since, until]`.
fn completed_in(
    runs: Vec<DigestRun>,
    since: OffsetDateTime,
    until: OffsetDateTime,
) -> Vec<DigestRun> {
    runs.into_iter()
        .filter(|run| run.updated_at > since && run.updated_at <= until)
        .collect()
}

/// One classified task failure — a row of the digest and one JSON
/// entry.
#[derive(Debug, Clone, serde::Serialize)]
struct FailureEntry {
    class: FailureKind,
    crate_name: String,
    version: String,
    target: String,
    /// The run's task id — `<rustc>-<task_id>`'s tail, from the
    /// display title.
    task_id: String,
    /// The failed job's name — `"build <crate> <version> (<target>)"`
    /// or `"publish"`, or `"-"` when the failure names no job.
    job: String,
    /// The failed step's name — `None` when the runner was lost before
    /// a step could fail; a `Concluded` task carries its job's
    /// conclusion (`timed_out`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<String>,
    /// The failed job log's first error line — `None` when the log was
    /// unreadable or carried none.
    #[serde(skip_serializing_if = "Option::is_none")]
    error_line: Option<String>,
    run_url: String,
}

/// The digest's grouping class — the `RunFailure` variants' report
/// names. `Verdict` sorts first: it is the class an operator reads for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum FailureKind {
    /// The crate's own outcome — a `VERDICT_STEPS` step failed.
    Verdict,
    /// Runner setup, toolchain install, artifact transfer, a lost or
    /// never-assigned runner.
    Infrastructure,
}

impl FailureKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Verdict => "verdict",
            Self::Infrastructure => "infrastructure",
        }
    }
}

/// Poll one run's jobs page until its task settles — a page read
/// mid-settle answers `Unsettled` and is repolled at
/// [`SETTLE_POLL`] rather than misread; a page still unsettled after
/// [`SETTLE_ATTEMPTS`] is a GitHub defect and fails.
async fn classify_run(
    token: &str,
    run_id: u64,
    attempt: u64,
) -> stow_types::error::Result<(Vec<RunJobRow>, runs::TaskOutcome)> {
    let mut attempts = SETTLE_ATTEMPTS;
    loop {
        let jobs = runs::fetch_run_jobs(token, run_id, attempt).await?;
        let outcome = runs::classify_page(&jobs, "failure", OffsetDateTime::now_utc())?;
        if outcome != runs::TaskOutcome::Unsettled {
            return Ok((jobs, outcome));
        }
        attempts -= 1;
        if attempts == 0 {
            return Err(stow_error!(
                "run {run_id}: jobs page still settling after {SETTLE_ATTEMPTS} reads"
            ));
        }
        tokio::time::sleep(SETTLE_POLL).await;
    }
}

/// The failed job's log's first error line — `None` when the log is
/// unreadable (expired retention, a runner that never wrote one) or
/// carries no error line.
async fn first_error_line(token: &str, job_id: u64) -> Option<String> {
    let url = format!(
        "{}/repos/{}/actions/jobs/{job_id}/logs",
        github::API_BASE,
        github::REPO
    );
    match github::get_text(token, &url, Backoff::new()).await {
        Ok(log) => runs::first_error_line(&log),
        Err(error) => {
            tracing::warn!(job_id, %error, "job log unavailable");
            None
        }
    }
}

/// The `(class, job, step)` a failed task reports — a `VERDICT_STEPS`
/// step is the crate's verdict and everything else is infrastructure;
/// a `Concluded` task's step slot carries its conclusion.
fn failure_fields(failure: &runs::TaskFailure) -> (FailureKind, String, Option<String>, String) {
    match failure {
        runs::TaskFailure::Run(RunFailure::Verdict {
            job,
            step,
            html_url,
        }) => (
            FailureKind::Verdict,
            job.clone(),
            Some(step.clone()),
            html_url.clone(),
        ),
        runs::TaskFailure::Run(RunFailure::Infrastructure {
            job,
            step,
            html_url,
        }) => (
            FailureKind::Infrastructure,
            job.clone(),
            step.clone(),
            html_url.clone(),
        ),
        runs::TaskFailure::Concluded { job, conclusion } => (
            FailureKind::Infrastructure,
            job.clone(),
            Some(conclusion.clone()),
            String::new(),
        ),
    }
}

/// Reduce one failed run to its digest entry: the attempt's jobs
/// page → one entry for the failed task, keyed by the label in its
/// `build` job's name and its task id.
async fn inspect_run(token: &str, run: &DigestRun) -> stow_types::error::Result<Vec<FailureEntry>> {
    let (jobs, outcome) = classify_run(token, run.id, run.run_attempt).await?;
    let runs::TaskOutcome::Failed(failure) = outcome else {
        return Ok(Vec::new());
    };
    if !runs::attempted(&failure) {
        return Ok(Vec::new());
    }
    // The task's build job is the label source; a run without one
    // (the runner never took a job) groups under `-`.
    let label = match runs::build_job(&jobs) {
        Some(job) => Some(runs::task_label(&job.name).ok_or_else(|| {
            stow_error!(
                "run {}: build job {:?} has no readable label",
                run.id,
                job.name
            )
        })?),
        None => None,
    };
    let (kind, job_name, step, job_url) = failure_fields(&failure);
    let error_line = match jobs.iter().find(|job| job.name == job_name) {
        Some(job) => first_error_line(token, job.id).await,
        None => None,
    };
    let task_id = stow_types::records::parse_run_title(&run.display_title)
        .map_or_else(|| "-".to_owned(), |(_, task_id)| task_id.to_owned());
    Ok(vec![FailureEntry {
        class: kind,
        crate_name: label
            .as_ref()
            .map_or_else(|| "-".to_owned(), |label| label.crate_name.clone()),
        version: label
            .as_ref()
            .map_or_else(|| "-".to_owned(), |label| label.version.clone()),
        target: label.map_or_else(|| "-".to_owned(), |label| label.target),
        task_id,
        job: job_name,
        step,
        error_line,
        run_url: if job_url.is_empty() {
            run.html_url.clone()
        } else {
            job_url
        },
    }])
}

// ===== Rendering =====

/// A `name | tasks` count row of the digest's two summary tables.
#[derive(Debug, serde::Serialize)]
struct CountRow {
    name: String,
    tasks: usize,
}

/// One crate's failures inside a class.
#[derive(Debug, Clone, serde::Serialize)]
struct CrateGroup {
    crate_name: String,
    version: String,
    failures: Vec<FailureEntry>,
}

/// One class section of the digest.
#[derive(Debug, Clone, serde::Serialize)]
struct ClassGroup {
    label: &'static str,
    tasks: usize,
    crates: Vec<CrateGroup>,
}

/// Count of omitted failures and distinct crates when the digest body is
/// trimmed to stay within [`github::GITHUB_BODY_MAX_CHARS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OmittedSummary {
    tasks: usize,
    crates: usize,
}

/// Count and group the window's failures: per class, per target, then
/// class → crate@version → per-target rows.
fn group_failures(entries: Vec<FailureEntry>) -> (Vec<CountRow>, Vec<CountRow>, Vec<ClassGroup>) {
    let mut class_counts: BTreeMap<FailureKind, usize> = BTreeMap::new();
    let mut target_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_class: BTreeMap<FailureKind, BTreeMap<(String, String), Vec<FailureEntry>>> =
        BTreeMap::new();
    for entry in entries {
        *class_counts.entry(entry.class).or_default() += 1;
        *target_counts.entry(entry.target.clone()).or_default() += 1;
        by_class
            .entry(entry.class)
            .or_default()
            .entry((entry.crate_name.clone(), entry.version.clone()))
            .or_default()
            .push(entry);
    }
    let groups = by_class
        .into_iter()
        .map(|(class, crates)| {
            let crates = crates
                .into_iter()
                .map(|((crate_name, version), mut failures)| {
                    failures.sort_by(|a, b| a.target.cmp(&b.target).then(a.job.cmp(&b.job)));
                    CrateGroup {
                        crate_name,
                        version,
                        failures,
                    }
                })
                .collect();
            ClassGroup {
                label: class.label(),
                tasks: class_counts[&class],
                crates,
            }
        })
        .collect();
    let class_counts = class_counts
        .into_iter()
        .map(|(class, tasks)| CountRow {
            name: class.label().to_owned(),
            tasks,
        })
        .collect();
    let target_counts = target_counts
        .into_iter()
        .map(|(name, tasks)| CountRow { name, tasks })
        .collect();
    (class_counts, target_counts, groups)
}

/// The digest comment — the issue comment's body and the dry-run print.
#[derive(Template)]
#[template(path = "builds/digest.md")]
struct DigestTemplate<'a> {
    since: &'a str,
    until: &'a str,
    failed_tasks: usize,
    failed_runs: usize,
    class_counts: &'a [CountRow],
    target_counts: &'a [CountRow],
    groups: &'a [ClassGroup],
    omitted: Option<OmittedSummary>,
}

/// Clone `groups` with every failure's `error_line` collapsed to a bounded
/// single-line UTF-8 snippet so no single entry can dominate the digest budget.
fn sanitize_groups(groups: &[ClassGroup]) -> Vec<ClassGroup> {
    groups
        .iter()
        .map(|group| ClassGroup {
            label: group.label,
            tasks: group.tasks,
            crates: group
                .crates
                .iter()
                .map(|krate| CrateGroup {
                    crate_name: krate.crate_name.clone(),
                    version: krate.version.clone(),
                    failures: krate
                        .failures
                        .iter()
                        .map(|failure| {
                            let mut sanitized = failure.clone();
                            sanitized.error_line = sanitized.error_line.as_deref().map(|line| {
                                github::sanitize_error_snippet(
                                    line,
                                    github::MAX_ERROR_SNIPPET_BYTES,
                                )
                            });
                            sanitized
                        })
                        .collect(),
                })
                .collect(),
        })
        .collect()
}

/// Keep the first `keep_tasks` failures across `groups` in order, returning
/// the trimmed groups and the exact count of omitted tasks and distinct crates.
fn slice_groups_prefix(
    groups: &[ClassGroup],
    keep_tasks: usize,
) -> (Vec<ClassGroup>, OmittedSummary) {
    let mut remaining = keep_tasks;
    let mut kept_groups = Vec::new();
    let mut omitted_tasks = 0usize;
    let mut omitted_crates: BTreeSet<(&str, &str)> = BTreeSet::new();

    for group in groups {
        let mut kept_crates = Vec::new();
        for krate in &group.crates {
            let take = remaining.min(krate.failures.len());
            remaining -= take;
            if take > 0 {
                kept_crates.push(CrateGroup {
                    crate_name: krate.crate_name.clone(),
                    version: krate.version.clone(),
                    failures: krate.failures[..take].to_vec(),
                });
            }
            let dropped = krate.failures.len() - take;
            if dropped > 0 {
                omitted_tasks += dropped;
                omitted_crates.insert((krate.crate_name.as_str(), krate.version.as_str()));
            }
        }
        if !kept_crates.is_empty() {
            kept_groups.push(ClassGroup {
                label: group.label,
                tasks: group.tasks,
                crates: kept_crates,
            });
        }
    }

    (
        kept_groups,
        OmittedSummary {
            tasks: omitted_tasks,
            crates: omitted_crates.len(),
        },
    )
}

/// Render the digest comment bounded to at most `max_bytes` UTF-8 bytes: the
/// header and summary tables always stay intact, and failure entries stop
/// cleanly on a failure/crate boundary with an omission footer when the full
/// list would exceed `max_bytes`.
#[allow(clippy::too_many_arguments)]
fn render_digest_comment(
    since: &str,
    until: &str,
    failed_tasks: usize,
    failed_runs: usize,
    class_counts: &[CountRow],
    target_counts: &[CountRow],
    groups: &[ClassGroup],
    max_bytes: usize,
) -> stow_types::error::Result<String> {
    let sanitized = sanitize_groups(groups);
    let render = |subset: &[ClassGroup], omitted: Option<OmittedSummary>| {
        DigestTemplate {
            since,
            until,
            failed_tasks,
            failed_runs,
            class_counts,
            target_counts,
            groups: subset,
            omitted,
        }
        .render()
        .map(|rendered| {
            rendered
                .replace("\r\n", "\n")
                .trim_end_matches('\r')
                .to_owned()
        })
        .map_err(|error| stow_error!("render digest: {error}"))
    };

    let full = render(&sanitized, None)?;
    if full.len() <= max_bytes {
        return Ok(full);
    }

    let total_tasks: usize = sanitized
        .iter()
        .flat_map(|group| &group.crates)
        .map(|krate| krate.failures.len())
        .sum();
    if total_tasks == 0 {
        return Ok(github::truncate_github_body(
            &full,
            max_bytes,
            github::GITHUB_BODY_TRUNCATED_SUFFIX,
        ));
    }

    let render_prefix = |keep: usize| -> stow_types::error::Result<String> {
        let (subset, omitted) = slice_groups_prefix(&sanitized, keep);
        render(&subset, Some(omitted))
    };

    let mut best = render_prefix(0)?;
    if best.len() > max_bytes {
        return Ok(github::truncate_github_body(
            &best,
            max_bytes,
            github::GITHUB_BODY_TRUNCATED_SUFFIX,
        ));
    }

    let mut lo = 0usize;
    let mut hi = total_tasks - 1;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let candidate = render_prefix(mid)?;
        if candidate.len() <= max_bytes {
            lo = mid;
            best = candidate;
        } else {
            hi = mid - 1;
        }
    }
    Ok(best)
}

/// The body `Daily failed builds` is opened with — fixed text, so it
/// is a file the way every other rendered document here is.
const ISSUE_BODY: &str = include_str!("../templates/builds/issue.md");

/// The close comment a clean window leaves.
#[derive(Template)]
#[template(path = "builds/closed.md")]
struct ClosedTemplate<'a> {
    since: &'a str,
    until: &'a str,
}

// ===== Delivery =====

/// What the issue channel owes the rendered digest — the pure
/// decision, so the zero-failure contract is testable without a
/// network.
#[derive(Debug, PartialEq, Eq)]
enum Delivery {
    /// Find-or-create the digest issue and post the comment.
    Comment,
    /// Close the open issue — a clean window ends the record.
    Close(u64),
    /// Clean window, no open issue — send nothing.
    Nothing,
}

const fn plan_delivery(failures: usize, open_issue: Option<u64>) -> Delivery {
    match (failures > 0, open_issue) {
        (true, _) => Delivery::Comment,
        (false, Some(issue)) => Delivery::Close(issue),
        (false, None) => Delivery::Nothing,
    }
}

/// The open `Daily failed builds` issue — `incident`-labelled,
/// title-matched, PRs excluded (the issues endpoint serves them too).
async fn find_digest_issue(gh_token: &str) -> Result<Option<watchdog::GhIssue>, String> {
    let issues: Vec<watchdog::GhIssue> = github::get(
        gh_token,
        &format!(
            "issues?labels={}&state=open&per_page=100",
            watchdog::INCIDENT_LABEL
        ),
        Backoff::new(),
    )
    .await
    .map_err(|error| error.to_string())?;
    Ok(issues
        .into_iter()
        .find(|issue| issue.pull_request.is_none() && issue.title == DIGEST_ISSUE_TITLE))
}

/// Find-or-create the digest issue and post `body` as its comment.
async fn post_digest(
    gh_token: &str,
    body: &str,
    open_issue: Option<watchdog::GhIssue>,
    actions: &mut Vec<String>,
) -> Result<(), String> {
    watchdog::ensure_label(github::API_BASE, gh_token, Duration::from_secs(30))
        .await
        .map_err(|error| format!("label: {error}"))?;
    let number = if let Some(issue) = open_issue {
        issue.number
    } else {
        let issue: watchdog::GhIssue = github::post(
            gh_token,
            "issues",
            &watchdog::IssueNew {
                title: DIGEST_ISSUE_TITLE,
                body: ISSUE_BODY,
                labels: [watchdog::INCIDENT_LABEL],
            },
        )
        .await
        .map_err(|error| format!("create issue: {error}"))?;
        actions.push(format!("issue opened: {}", issue.html_url));
        issue.number
    };
    watchdog::post_comment(gh_token, number, body).await?;
    actions.push(format!("digest comment posted on #{number}"));
    Ok(())
}

// ===== The command =====

/// The serialized run report — `--json` and the table view share it.
#[derive(Debug, serde::Serialize)]
struct DigestReport {
    dry_run: bool,
    since: String,
    until: String,
    failed_runs: usize,
    failed_tasks: usize,
    class_counts: Vec<CountRow>,
    target_counts: Vec<CountRow>,
    groups: Vec<ClassGroup>,
    /// The delivery channel's outcome — one line per applied step.
    actions: Vec<String>,
    /// Delivery failures — any entry fails the run.
    failures: Vec<String>,
}

/// Render the full untruncated digest for the workflow run log.
#[allow(clippy::too_many_arguments)]
fn render_full_digest(
    since: &str,
    until: &str,
    failed_tasks: usize,
    failed_runs: usize,
    class_counts: &[CountRow],
    target_counts: &[CountRow],
    groups: &[ClassGroup],
) -> stow_types::error::Result<String> {
    DigestTemplate {
        since,
        until,
        failed_tasks,
        failed_runs,
        class_counts,
        target_counts,
        groups,
        omitted: None,
    }
    .render()
    .map_err(|error| stow_error!("render full digest: {error}"))
}

async fn deliver_digest(
    token: &str,
    since_text: &str,
    until_text: &str,
    failed_tasks: usize,
    comment: &str,
    actions: &mut Vec<String>,
    failures: &mut Vec<String>,
) -> stow_types::error::Result<()> {
    let open_issue = match find_digest_issue(token).await {
        Ok(issue) => issue,
        Err(error) => {
            failures.push(format!("find digest issue: {error}"));
            None
        }
    };
    match plan_delivery(failed_tasks, open_issue.as_ref().map(|issue| issue.number)) {
        Delivery::Comment => {
            if let Err(error) = post_digest(token, comment, open_issue, actions).await {
                failures.push(error);
            }
        }
        Delivery::Close(number) => {
            let closed = ClosedTemplate {
                since: since_text,
                until: until_text,
            }
            .render()
            .map_err(|error| stow_error!("render close comment: {error}"))?;
            match watchdog::close_incident(token, number, &closed).await {
                Ok(()) => actions.push(format!("digest issue #{number} closed")),
                Err(error) => failures.push(error),
            }
        }
        Delivery::Nothing => {
            actions.push("no failures and no open digest issue — nothing sent".to_owned());
        }
    }
    Ok(())
}

async fn digest(token: &str, args: DigestArgs, output: Output) -> stow_types::error::Result<()> {
    let until = args.until.unwrap_or_else(OffsetDateTime::now_utc);
    let since = args.since.unwrap_or_else(|| until - DEFAULT_WINDOW);
    if since > until {
        return Err(stow_error!("--since {since} is after --until {until}"));
    }
    let rfc3339 = |at: OffsetDateTime| {
        at.format(&Rfc3339)
            .map_err(|error| stow_error!("format {at} as RFC 3339: {error}"))
    };
    let (since_text, until_text) = (rfc3339(since)?, rfc3339(until)?);

    let failed_runs = fetch_failed_runs(token, since, until).await?;
    // Independent runs inspect concurrently under the stated bound —
    // serial jobs+log reads would make a dense wave's digest take
    // minutes it does not need to.
    let entries: Vec<FailureEntry> =
        futures_util::stream::iter(failed_runs.iter().map(|run| inspect_run(token, run)))
            .buffered(INSPECT_CONCURRENCY)
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .flatten()
            .collect();
    let (class_counts, target_counts, groups) = group_failures(entries);
    let failed_tasks: usize = groups.iter().map(|group| group.tasks).sum();
    let comment = render_digest_comment(
        &since_text,
        &until_text,
        failed_tasks,
        failed_runs.len(),
        &class_counts,
        &target_counts,
        &groups,
        github::GITHUB_BODY_MAX_CHARS,
    )?;
    let full_digest = render_full_digest(
        &since_text,
        &until_text,
        failed_tasks,
        failed_runs.len(),
        &class_counts,
        &target_counts,
        &groups,
    )?;

    let mut actions = Vec::new();
    let mut failures = Vec::new();
    if args.dry_run {
        actions.push("dry run — nothing sent".to_owned());
    } else {
        deliver_digest(
            token,
            &since_text,
            &until_text,
            failed_tasks,
            &comment,
            &mut actions,
            &mut failures,
        )
        .await?;
    }

    let report = DigestReport {
        dry_run: args.dry_run,
        since: since_text,
        until: until_text,
        failed_runs: failed_runs.len(),
        failed_tasks,
        class_counts,
        target_counts,
        groups,
        actions,
        failures,
    };
    render::emit(output, &report, |report| {
        let mut out = String::new();
        if report.dry_run {
            let _ = writeln!(out, "dry run — nothing sent\n");
            let _ = write!(out, "{comment}");
        } else {
            // Print the full list to the workflow run log so operators can
            // inspect every failure when the GitHub comment omits the tail.
            let _ = write!(out, "{full_digest}");
        }
        for action in &report.actions {
            let _ = write!(out, "\n{action}");
        }
        for failure in &report.failures {
            let _ = write!(out, "\nFAILED {failure}");
        }
        out
    })?;
    if report.failures.is_empty() {
        Ok(())
    } else {
        Err(stow_error!("digest delivery failed — see report"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `failure_fields` mapping per `TaskFailure` shape: a verdict
    /// step is the crate's and a `timed_out` conclusion is
    /// infrastructure.
    #[test]
    fn failure_fields_map_every_task_failure_shape() {
        let (kind, _job, step, _url) =
            failure_fields(&runs::TaskFailure::Run(RunFailure::Verdict {
                job: "build serde 1.0.0 (x86_64-unknown-linux-gnu)".to_owned(),
                step: "Run the untrusted build stage".to_owned(),
                html_url: String::new(),
            }));
        assert_eq!(kind, FailureKind::Verdict);
        assert_eq!(step.as_deref(), Some("Run the untrusted build stage"));
        let (kind, _job, step, _url) = failure_fields(&runs::TaskFailure::Concluded {
            job: "publish".to_owned(),
            conclusion: "timed_out".to_owned(),
        });
        assert_eq!(kind, FailureKind::Infrastructure);
        assert_eq!(step.as_deref(), Some("timed_out"));
    }

    /// A `cancelled`/`skipped` task is collateral — never a digest
    /// entry; `timed_out` is a failure worth reporting.
    #[test]
    fn collateral_task_conclusions_are_not_failures() {
        let is_attempted = |conclusion: &str| {
            runs::attempted(&runs::TaskFailure::Concluded {
                job: "j".to_owned(),
                conclusion: conclusion.to_owned(),
            })
        };
        assert!(!is_attempted("cancelled"));
        assert!(!is_attempted("skipped"));
        assert!(is_attempted("timed_out"));
        assert!(runs::attempted(&runs::TaskFailure::Run(
            RunFailure::Infrastructure {
                job: "j".to_owned(),
                step: None,
                html_url: String::new(),
            }
        )));
    }

    fn entry(class: FailureKind, crate_name: &str, version: &str, target: &str) -> FailureEntry {
        FailureEntry {
            class,
            crate_name: crate_name.to_owned(),
            version: version.to_owned(),
            target: target.to_owned(),
            task_id: format!("{crate_name}-{version}-task"),
            job: format!("build {crate_name} {version} ({target})"),
            step: Some("Run the untrusted build stage".to_owned()),
            error_line: Some("error: linking with `ld.mold` failed".to_owned()),
            run_url: format!("https://github.com/water-rs/stow/actions/runs/{crate_name}"),
        }
    }

    /// Grouping is class → crate@version → targets: two classes and
    /// three targets land in two sections, the second crate's two
    /// targets as two rows under one heading.
    #[test]
    fn failures_group_class_then_crate_then_target() {
        let entries = vec![
            entry(
                FailureKind::Verdict,
                "serde",
                "1.0.0",
                "aarch64-apple-darwin",
            ),
            entry(
                FailureKind::Verdict,
                "serde",
                "1.0.0",
                "x86_64-pc-windows-msvc",
            ),
            entry(
                FailureKind::Infrastructure,
                "anyhow",
                "1.0.100",
                "wasm32-unknown-unknown",
            ),
        ];
        let (class_counts, target_counts, groups) = group_failures(entries);
        assert_eq!(class_counts.len(), 2);
        assert_eq!(class_counts[0].name, "verdict");
        assert_eq!(class_counts[0].tasks, 2);
        assert_eq!(class_counts[1].name, "infrastructure");
        assert_eq!(class_counts[1].tasks, 1);
        assert_eq!(target_counts.len(), 3);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].label, "verdict");
        assert_eq!(groups[0].crates.len(), 1);
        assert_eq!(groups[0].crates[0].failures.len(), 2);
        assert_eq!(groups[1].crates[0].crate_name, "anyhow");
    }

    /// The rendered comment leads with the count tables, then one
    /// section per class with its crates and targets.
    #[test]
    fn the_digest_renders_counts_then_groups() {
        let entries = vec![
            entry(
                FailureKind::Verdict,
                "serde",
                "1.0.0",
                "aarch64-apple-darwin",
            ),
            entry(
                FailureKind::Verdict,
                "serde",
                "1.0.0",
                "x86_64-pc-windows-msvc",
            ),
            entry(
                FailureKind::Infrastructure,
                "anyhow",
                "1.0.100",
                "wasm32-unknown-unknown",
            ),
        ];
        let (class_counts, target_counts, groups) = group_failures(entries);
        let comment = render_digest_comment(
            "2026-10-15T13:00:00Z",
            "2026-10-16T13:00:00Z",
            3,
            2,
            &class_counts,
            &target_counts,
            &groups,
            github::GITHUB_BODY_MAX_CHARS,
        )
        .expect("render");
        let verdict = comment.find("verdict").expect("class named");
        let infrastructure = comment.find("infrastructure").expect("class named");
        assert!(verdict < infrastructure, "verdict leads");
        assert!(comment.contains("**3 failed task(s) across 2 failed `build-crate.yml` run(s)**"));
        assert!(comment.contains("| verdict | 2 |"));
        assert!(comment.contains("| `aarch64-apple-darwin` | 1 |"));
        assert!(comment.contains("**serde 1.0.0**"));
        assert!(comment.contains("Run the untrusted build stage"));
        assert!(comment.contains("error: linking with `ld.mold` failed"));
        assert!(comment.contains("/actions/runs/serde"));
    }

    /// A clean window sends nothing — and closes the record when it is
    /// open; a failing window always posts.
    #[test]
    fn delivery_plan_covers_the_zero_failure_contract() {
        assert_eq!(plan_delivery(0, None), Delivery::Nothing);
        assert_eq!(plan_delivery(0, Some(42)), Delivery::Close(42));
        assert_eq!(plan_delivery(3, None), Delivery::Comment);
        assert_eq!(plan_delivery(3, Some(42)), Delivery::Comment);
    }

    /// A run belongs to the window it completed in, whenever it was
    /// created: one created before the window and failing inside it is
    /// counted, one created inside it and failing after it is not.
    #[test]
    fn runs_are_selected_by_completion() {
        let until = OffsetDateTime::parse("2026-10-17T13:00:00Z", &Rfc3339).expect("until");
        let since = until - DEFAULT_WINDOW;
        let run = |id, updated_at: &str| DigestRun {
            id,
            display_title: String::new(),
            html_url: String::new(),
            run_attempt: 1,
            updated_at: OffsetDateTime::parse(updated_at, &Rfc3339).expect("updated_at"),
        };
        let kept = completed_in(
            vec![
                run(1, "2026-10-16T12:59:59Z"),
                run(2, "2026-10-16T13:00:01Z"),
                run(3, "2026-10-17T13:00:00Z"),
                run(4, "2026-10-17T13:00:01Z"),
            ],
            since,
            until,
        );
        assert_eq!(
            kept.iter().map(|run| run.id).collect::<Vec<_>>(),
            vec![2, 3]
        );
    }

    /// Regression for stow#1781 / stow#1831: 3,000+ failures carrying multi-KB
    /// CJK (Chinese, Japanese, Korean) error lines stay within GitHub's
    /// 65,536-character comment limit with intact header/tables, valid UTF-8,
    /// and an exact omission footer on a clean failure/crate boundary.
    #[test]
    fn oversized_digest_with_3000_multibyte_cjk_failures_fits_github_limit() {
        let cjk_error = format!(
            "error: {}",
            "编译失败 ビルド失敗 빌드실패 linking failed ".repeat(80)
        );
        assert!(cjk_error.len() > 2_048);
        let targets = [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
        ];
        let mut entries = Vec::with_capacity(3_050);
        for i in 0..3_050usize {
            let class = if i < 2_500 {
                FailureKind::Verdict
            } else {
                FailureKind::Infrastructure
            };
            let crate_idx = i / 2;
            let mut item = entry(
                class,
                &format!("crate-{crate_idx:04}"),
                "1.2.3",
                targets[i % targets.len()],
            );
            item.error_line = Some(cjk_error.clone());
            entries.push(item);
        }
        let (class_counts, target_counts, groups) = group_failures(entries);
        let rendered = render_digest_comment(
            "2026-12-01T13:00:00Z",
            "2026-12-02T13:00:00Z",
            3_050,
            3_050,
            &class_counts,
            &target_counts,
            &groups,
            github::GITHUB_BODY_MAX_CHARS,
        )
        .expect("bounded digest renders");

        assert!(
            rendered.len() <= github::GITHUB_BODY_MAX_CHARS,
            "digest length {} exceeded {}",
            rendered.len(),
            github::GITHUB_BODY_MAX_CHARS
        );
        assert!(rendered.chars().count() <= github::GITHUB_BODY_MAX_CHARS);
        assert!(rendered.starts_with("<!-- stow-builds-digest -->"));
        assert!(
            rendered
                .contains("**3050 failed task(s) across 3050 failed `build-crate.yml` run(s)**")
        );
        assert!(rendered.contains("| verdict | 2500 |"));
        assert!(rendered.contains("| infrastructure | 550 |"));
        assert!(rendered.contains("| `x86_64-unknown-linux-gnu` |"));
        assert!(rendered.contains("| `aarch64-apple-darwin` |"));
        assert!(rendered.contains("| `x86_64-pc-windows-msvc` |"));
        assert!(rendered.contains("## verdict — 2500 task(s)"));
        assert!(rendered.contains("编译失败 ビルド失敗 빌드실패"));
        assert!(rendered.contains("_… omitted "));
        assert!(
            rendered.ends_with(
                "to stay within GitHub's 65,536-character comment limit; see the workflow run log for the full list._"
            ),
            "unexpected tail: {:?}",
            &rendered[rendered.len().saturating_sub(200)..]
        );
    }
}
