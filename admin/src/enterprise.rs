//! `stow-admin enterprise occupancy` — poll active non-`stow` GitHub-hosted
//! runner occupancy across all GitHub App installations and report a single
//! [`EnterpriseOccupancySnapshot`] to the scheduler (stow#1819).
//!
//! Replaces the enterprise `workflow_job` push webhook, which generated ~79%
//! of Worker requests and ~67% of Worker CPU from `water-rs/stow`'s own jobs
//! being delivered and discarded. Instead, `enterprise-occupancy.yml` runs
//! every 30 minutes (`STOW_PERIODIC_WORKFLOWS`), polls active runs/jobs across
//! all non-`stow` installations via GitHub REST, and posts one snapshot to
//! `POST /api/v1/admin/enterprise/occupancy` (1 Worker request + 1 DO request,
//! 0 SQLite rows).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use futures_util::stream::{self, StreamExt as _, TryStreamExt as _};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use keyring_core::api::CredentialStoreApi;
use serde::{Deserialize, Serialize};
use stow_types::api::{EnterpriseOccupancySnapshot, RunnerFamily};
use stow_types::runs::link_next;
use stow_types::stow_error;
use stow_types::transient::Backoff;
use zenwave::{Client as _, ResponseExt as _};

use crate::github;
use crate::render::{Output, Table};

const APP_ID_ENV: &str = "STOW_APP_ID";
const APP_PRIVATE_KEY_ENV: &str = "STOW_APP_PRIVATE_KEY";
const ENTERPRISE_OCCUPANCY_PATH: &str = "/api/v1/admin/enterprise/occupancy";

/// Bounded concurrency across installations, repos and runs during one poll.
const POLL_CONCURRENCY: usize = 8;

/// Maximum pages walked per paginated GitHub endpoint during one poll.
const MAX_PAGES: usize = 20;

/// GitHub App JWT validity window (9 minutes; GitHub caps App JWTs at 10m).
const APP_JWT_TTL_SECS: i64 = 9 * 60;

/// Clock-skew backdate for JWT `iat` (GitHub recommends 60 seconds).
const APP_JWT_IAT_SKEW_SECS: i64 = 60;

/// Timeout for posting installation token exchange requests.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Args)]
pub struct EnterpriseArgs {
    #[command(subcommand)]
    pub command: EnterpriseCommand,
}

#[derive(Subcommand)]
pub enum EnterpriseCommand {
    /// Poll active non-`stow` GitHub-hosted jobs across all App installations
    /// and report one occupancy snapshot to the scheduler.
    Occupancy(OccupancyArgs),
}

#[derive(Args)]
pub struct OccupancyArgs {
    /// Post the measured snapshot to `POST /api/v1/admin/enterprise/occupancy`.
    /// Without `--yes`, prints the snapshot and exits 0 without posting.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Serialize)]
struct OccupancyReport {
    snapshot: EnterpriseOccupancySnapshot,
    installations: usize,
    repositories: usize,
    active_runs: usize,
    posted: bool,
}

pub async fn run(
    args: EnterpriseArgs,
    output: Output,
    store: &(impl CredentialStoreApi + Sync),
) -> stow_types::error::Result<()> {
    match args.command {
        EnterpriseCommand::Occupancy(args) => run_occupancy(args, output, store).await,
    }
}

async fn run_occupancy(
    args: OccupancyArgs,
    output: Output,
    store: &(impl CredentialStoreApi + Sync),
) -> stow_types::error::Result<()> {
    let app_id = std::env::var(APP_ID_ENV)
        .map_err(|_| stow_error!("{APP_ID_ENV} must be set to poll enterprise occupancy"))?;
    let private_key_pem = std::env::var(APP_PRIVATE_KEY_ENV).map_err(|_| {
        stow_error!("{APP_PRIVATE_KEY_ENV} must be set to poll enterprise occupancy")
    })?;
    let api_base = github::api_base()?;
    let mut report = poll_enterprise_occupancy(&api_base, &app_id, &private_key_pem).await?;
    if args.yes {
        let edge = crate::Edge::connect(store)?;
        edge.post_unit(ENTERPRISE_OCCUPANCY_PATH, &report.snapshot)
            .await?;
        report.posted = true;
    }
    crate::render::emit(output, &report, render_report)?;
    Ok(())
}

fn render_report(report: &OccupancyReport) -> String {
    let mut table = Table::new(&["metric", "value"]);
    table.push(["installations".to_owned(), report.installations.to_string()]);
    table.push(["repositories".to_owned(), report.repositories.to_string()]);
    table.push(["active runs".to_owned(), report.active_runs.to_string()]);
    table.push([
        "hosted jobs (total)".to_owned(),
        report.snapshot.total.to_string(),
    ]);
    table.push([
        "hosted jobs (macos)".to_owned(),
        report.snapshot.macos.to_string(),
    ]);
    table.push([
        "queued jobs present".to_owned(),
        report.snapshot.has_queued.to_string(),
    ]);
    table.push(["posted".to_owned(), report.posted.to_string()]);
    table.render()
}

#[derive(Serialize)]
struct AppJwtClaims<'a> {
    iat: i64,
    exp: i64,
    iss: &'a str,
}

fn rsa_der_from_pem(private_key_pem: &str) -> stow_types::error::Result<Vec<u8>> {
    let parsed = pem::parse(private_key_pem)
        .map_err(|error| stow_error!("parse {APP_PRIVATE_KEY_ENV} PEM: {error}"))?;
    match parsed.tag() {
        "RSA PRIVATE KEY" => Ok(parsed.contents().to_vec()),
        "PRIVATE KEY" => {
            let info = pkcs8::PrivateKeyInfo::try_from(parsed.contents())
                .map_err(|error| stow_error!("parse {APP_PRIVATE_KEY_ENV} PKCS#8: {error}"))?;
            Ok(info.private_key.to_vec())
        }
        tag => Err(stow_error!(
            "unsupported {APP_PRIVATE_KEY_ENV} PEM tag '{tag}' — expected 'RSA PRIVATE KEY' or 'PRIVATE KEY'"
        )),
    }
}

fn sign_app_jwt(
    app_id: &str,
    private_key_pem: &str,
    now_unix: i64,
) -> stow_types::error::Result<String> {
    let der = rsa_der_from_pem(private_key_pem)?;
    let key = EncodingKey::from_rsa_der(&der);
    let claims = AppJwtClaims {
        iat: now_unix.saturating_sub(APP_JWT_IAT_SKEW_SECS),
        exp: now_unix.saturating_add(APP_JWT_TTL_SECS),
        iss: app_id,
    };
    jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &key)
        .map_err(|error| stow_error!("sign GitHub App JWT: {error}"))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[derive(Debug, Deserialize)]
struct Installation {
    id: u64,
}

#[derive(Debug, Deserialize)]
struct InstallationTokenResponse {
    token: String,
}

#[derive(Debug, Deserialize)]
struct InstallationReposPage {
    repositories: Vec<RepoSummary>,
}

#[derive(Debug, Deserialize)]
struct RepoSummary {
    full_name: String,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    disabled: bool,
}

#[derive(Debug, Deserialize)]
struct WorkflowRunsPage {
    workflow_runs: Vec<WorkflowRunSummary>,
}

#[derive(Debug, Deserialize)]
struct WorkflowRunSummary {
    id: u64,
}

#[derive(Debug, Deserialize)]
struct RunJobsPage {
    jobs: Vec<JobSummary>,
}

#[derive(Debug, Deserialize)]
struct JobSummary {
    status: String,
    #[serde(default)]
    labels: Vec<String>,
}

/// Infer the GitHub-hosted runner family from a job's `labels`, returning
/// `None` for self-hosted jobs (which do not consume the shared GitHub-hosted
/// runner pool).
fn hosted_runner_family(labels: &[String]) -> Option<RunnerFamily> {
    if labels
        .iter()
        .any(|label| label.eq_ignore_ascii_case("self-hosted"))
    {
        return None;
    }
    if labels
        .iter()
        .any(|label| label.to_ascii_lowercase().starts_with("macos"))
    {
        return Some(RunnerFamily::MacOs);
    }
    if labels
        .iter()
        .any(|label| label.to_ascii_lowercase().starts_with("windows"))
    {
        return Some(RunnerFamily::Windows);
    }
    if labels.iter().any(|label| {
        let lower = label.to_ascii_lowercase();
        (lower.starts_with("ubuntu") || lower.starts_with("linux")) && lower.contains("arm")
    }) {
        return Some(RunnerFamily::LinuxArm);
    }
    Some(RunnerFamily::Linux)
}

async fn get_paginated<P, T>(
    token: &str,
    first_url: String,
    mut extract: impl FnMut(P) -> Vec<T>,
) -> stow_types::error::Result<Vec<T>>
where
    P: serde::de::DeserializeOwned,
{
    let mut items = Vec::new();
    let mut next_url = Some(first_url);
    let mut pages = 0usize;
    while let Some(url) = next_url {
        if pages >= MAX_PAGES {
            return Err(stow_error!(
                "incomplete enterprise occupancy after {pages} pages at {url}"
            ));
        }
        pages += 1;
        let response = github::send_get(
            Some(token),
            &url,
            Some("application/vnd.github+json"),
            None,
            Backoff::new(),
        )
        .await
        .map_err(|error| stow_error!("GET {url}: {error}"))?;
        let response = response
            .error_for_status()
            .await
            .map_err(|error| stow_error!("GET {url}: {error}"))?;
        next_url = link_next(
            response
                .headers()
                .get("link")
                .and_then(|value| value.to_str().ok()),
        )
        .map(str::to_owned);
        let page: P = response
            .into_json()
            .await
            .map_err(|error| stow_error!("decode {url}: {error}"))?;
        items.extend(extract(page));
    }
    Ok(items)
}

async fn mint_installation_token(
    api_base: &str,
    jwt: &str,
    installation_id: u64,
) -> stow_types::error::Result<String> {
    let url = format!("{api_base}/app/installations/{installation_id}/access_tokens");
    let mut client = zenwave::client().timeout(EXCHANGE_TIMEOUT);
    let response = client
        .post(&url)
        .and_then(|request| request.header("User-Agent", github::USER_AGENT))
        .and_then(|request| request.header("Accept", "application/vnd.github+json"))
        .and_then(|request| request.header("Authorization", format!("Bearer {jwt}")))
        .and_then(|request| request.json_body(&serde_json::json!({})))
        .map_err(|error| stow_error!("POST {url}: {error}"))?
        .await
        .map_err(|error| stow_error!("POST {url}: {error}"))?
        .error_for_status()
        .await
        .map_err(|error| stow_error!("POST {url}: {error}"))?;
    let parsed: InstallationTokenResponse = response
        .into_json()
        .await
        .map_err(|error| stow_error!("decode {url}: {error}"))?;
    Ok(parsed.token)
}

#[derive(Default)]
struct InstallationScan {
    repositories: usize,
    active_runs: usize,
    total: u32,
    macos: u32,
    has_queued: bool,
}

async fn scan_installation(
    api_base: &str,
    jwt: &str,
    installation_id: u64,
) -> stow_types::error::Result<InstallationScan> {
    let token = mint_installation_token(api_base, jwt, installation_id).await?;
    let repos: Vec<RepoSummary> = get_paginated(
        &token,
        format!("{api_base}/installation/repositories?per_page=100"),
        |page: InstallationReposPage| page.repositories,
    )
    .await?
    .into_iter()
    .filter(|repo| {
        !repo.archived
            && !repo.disabled
            && !repo
                .full_name
                .eq_ignore_ascii_case(stow_types::trusted_builder::REPOSITORY)
    })
    .collect();

    let repo_count = repos.len();
    let mut run_targets: Vec<(String, u64)> = Vec::new();
    let repo_runs: Vec<(String, Vec<u64>)> = stream::iter(repos)
        .map(|repo| {
            let api_base = api_base.to_owned();
            let token = token.clone();
            async move {
                let ids = list_active_run_ids(&api_base, &token, &repo.full_name).await?;
                Ok::<_, stow_types::error::Error>((repo.full_name, ids))
            }
        })
        .buffer_unordered(POLL_CONCURRENCY)
        .try_collect()
        .await?;
    for (full_name, ids) in repo_runs {
        for id in ids {
            run_targets.push((full_name.clone(), id));
        }
    }

    let active_runs = run_targets.len();
    let job_tallies: Vec<(u32, u32, bool)> = stream::iter(run_targets)
        .map(|(full_name, run_id)| {
            let api_base = api_base.to_owned();
            let token = token.clone();
            async move { tally_run_jobs(&api_base, &token, &full_name, run_id).await }
        })
        .buffer_unordered(POLL_CONCURRENCY)
        .try_collect()
        .await?;

    let mut scan = InstallationScan {
        repositories: repo_count,
        active_runs,
        ..InstallationScan::default()
    };
    for (total, macos, has_queued) in job_tallies {
        scan.total = scan.total.saturating_add(total);
        scan.macos = scan.macos.saturating_add(macos);
        scan.has_queued |= has_queued;
    }
    Ok(scan)
}

async fn list_active_run_ids(
    api_base: &str,
    token: &str,
    full_name: &str,
) -> stow_types::error::Result<Vec<u64>> {
    let mut ids = Vec::new();
    let (in_progress, queued) = tokio::join!(
        get_paginated(
            token,
            format!("{api_base}/repos/{full_name}/actions/runs?status=in_progress&per_page=100"),
            |page: WorkflowRunsPage| page.workflow_runs,
        ),
        get_paginated(
            token,
            format!("{api_base}/repos/{full_name}/actions/runs?status=queued&per_page=100"),
            |page: WorkflowRunsPage| page.workflow_runs,
        ),
    );
    for runs in [in_progress?, queued?] {
        ids.extend(runs.into_iter().map(|run| run.id));
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

async fn tally_run_jobs(
    api_base: &str,
    token: &str,
    full_name: &str,
    run_id: u64,
) -> stow_types::error::Result<(u32, u32, bool)> {
    let jobs: Vec<JobSummary> = get_paginated(
        token,
        format!("{api_base}/repos/{full_name}/actions/runs/{run_id}/jobs?per_page=100"),
        |page: RunJobsPage| page.jobs,
    )
    .await?;
    let mut total = 0u32;
    let mut macos = 0u32;
    let mut has_queued = false;
    for job in jobs {
        let is_queued = job.status == "queued";
        let is_active = is_queued || job.status == "in_progress";
        if !is_active {
            continue;
        }
        let Some(family) = hosted_runner_family(&job.labels) else {
            continue;
        };
        total = total.saturating_add(1);
        if family == RunnerFamily::MacOs {
            macos = macos.saturating_add(1);
        }
        if is_queued {
            has_queued = true;
        }
    }
    Ok((total, macos, has_queued))
}

async fn poll_enterprise_occupancy(
    api_base: &str,
    app_id: &str,
    private_key_pem: &str,
) -> stow_types::error::Result<OccupancyReport> {
    let jwt = sign_app_jwt(app_id, private_key_pem, unix_now())?;
    let installations: Vec<Installation> = get_paginated(
        &jwt,
        format!("{api_base}/app/installations?per_page=100"),
        |page: Vec<Installation>| page,
    )
    .await?;
    let installation_count = installations.len();
    let results: Vec<stow_types::error::Result<InstallationScan>> = stream::iter(installations)
        .map(|installation| {
            let api_base = api_base.to_owned();
            let jwt = jwt.clone();
            async move { scan_installation(&api_base, &jwt, installation.id).await }
        })
        .buffer_unordered(POLL_CONCURRENCY)
        .collect()
        .await;

    let mut repositories = 0usize;
    let mut active_runs = 0usize;
    let mut total = 0u32;
    let mut macos = 0u32;
    let mut has_queued = false;
    for result in results {
        let scan = result?;
        repositories += scan.repositories;
        active_runs += scan.active_runs;
        total = total.saturating_add(scan.total);
        macos = macos.saturating_add(scan.macos);
        has_queued |= scan.has_queued;
    }

    Ok(OccupancyReport {
        snapshot: EnterpriseOccupancySnapshot {
            total,
            macos,
            has_queued,
        },
        installations: installation_count,
        repositories,
        active_runs,
        posted: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::Router;
    use axum::routing::{get, post};

    #[test]
    fn hosted_runner_family_classifies_hosted_and_skips_self_hosted() {
        assert_eq!(
            hosted_runner_family(&["self-hosted".to_owned(), "macos-15".to_owned()]),
            None
        );
        assert_eq!(
            hosted_runner_family(&["macos-15".to_owned()]),
            Some(RunnerFamily::MacOs)
        );
        assert_eq!(
            hosted_runner_family(&["windows-latest".to_owned()]),
            Some(RunnerFamily::Windows)
        );
        assert_eq!(
            hosted_runner_family(&["ubuntu-24.04-arm".to_owned()]),
            Some(RunnerFamily::LinuxArm)
        );
        assert_eq!(
            hosted_runner_family(&["ubuntu-latest".to_owned()]),
            Some(RunnerFamily::Linux)
        );
    }

    #[tokio::test]
    async fn a_partial_poll_cannot_clear_the_queue() {
        use axum::{Router, routing::get};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/repos/org/lib/actions/runs",
                get(|| async { axum::http::StatusCode::FORBIDDEN }),
            )
            .route(
                "/repos/org/lib/actions/runs/101/jobs",
                get(|| async { axum::http::StatusCode::FORBIDDEN }),
            );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let (runs, jobs) = tokio::join!(
            super::list_active_run_ids(&base, "test", "org/lib"),
            super::tally_run_jobs(&base, "test", "org/lib", 101),
        );
        server.abort();
        assert!(runs.is_err());
        assert!(jobs.is_err());
    }

    #[tokio::test]
    async fn polls_installations_skips_stow_archived_and_self_hosted_jobs() {
        const PKCS1_PEM: &str = include_str!("../../edge/tests/fixtures/github_app_pkcs1.pem");
        const PKCS8_PEM: &str = include_str!("../../edge/tests/fixtures/github_app_pkcs8.pem");

        // Both PKCS#1 and PKCS#8 PEMs sign valid App JWTs.
        assert!(sign_app_jwt("4985635", PKCS1_PEM, 1_700_000_000).is_ok());
        assert!(sign_app_jwt("4985635", PKCS8_PEM, 1_700_000_000).is_ok());
        let pem = PKCS1_PEM;

        let app = Router::new()
            .route(
                "/app/installations",
                get(|| async { axum::Json(serde_json::json!([{ "id": 42 }])) }),
            )
            .route(
                "/app/installations/42/access_tokens",
                post(|| async { axum::Json(serde_json::json!({ "token": "inst-token-42" })) }),
            )
            .route(
                "/installation/repositories",
                get(|| async {
                    axum::Json(serde_json::json!({
                        "repositories": [
                            { "full_name": "water-rs/stow", "archived": false, "disabled": false },
                            { "full_name": "water-rs/archived-repo", "archived": true, "disabled": false },
                            { "full_name": "May-Agent/may", "archived": false, "disabled": false }
                        ]
                    }))
                }),
            )
            .route(
                "/repos/May-Agent/may/actions/runs",
                get(
                    |axum::extract::Query(params): axum::extract::Query<
                        std::collections::HashMap<String, String>,
                    >| async move {
                        let runs = match params.get("status").map(String::as_str) {
                            Some("in_progress") => serde_json::json!([{ "id": 100 }]),
                            Some("queued") => serde_json::json!([{ "id": 101 }]),
                            _ => serde_json::json!([]),
                        };
                        axum::Json(serde_json::json!({ "workflow_runs": runs }))
                    },
                ),
            )
            .route(
                "/repos/May-Agent/may/actions/runs/100/jobs",
                get(|| async {
                    axum::Json(serde_json::json!({
                        "jobs": [
                            { "status": "in_progress", "labels": ["macos-15"] },
                            { "status": "in_progress", "labels": ["self-hosted", "linux"] },
                            { "status": "completed", "labels": ["ubuntu-latest"] }
                        ]
                    }))
                }),
            )
            .route(
                "/repos/May-Agent/may/actions/runs/101/jobs",
                get(|| async {
                    axum::Json(serde_json::json!({
                        "jobs": [
                            { "status": "queued", "labels": ["ubuntu-latest"] }
                        ]
                    }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let report = poll_enterprise_occupancy(&format!("http://{addr}"), "4985635", pem)
            .await
            .expect("poll enterprise occupancy");
        server.abort();

        assert_eq!(report.installations, 1);
        assert_eq!(report.repositories, 1);
        assert_eq!(report.active_runs, 2);
        assert_eq!(
            report.snapshot,
            EnterpriseOccupancySnapshot {
                total: 2,
                macos: 1,
                has_queued: true,
            }
        );
    }
}
