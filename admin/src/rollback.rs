//! `stow-admin deploy rollback` — on-demand production rollback (stow#1532).
//!
//! Returns production to a previous release tag in one invocation, with no
//! certification run, no canary split, and no observation wait timer:
//!
//! - `--edge`: creates a 100% Cloudflare Workers deployment pointing straight
//!   back to the Worker version of `--target-tag` (resolved from Cloudflare's
//!   version/deployment annotations or an explicit `--edge-version-id`).
//! - `--cli`: marks the bad GitHub Release (either `--bad-tag` or the current
//!   `latest` release) as a prerelease (`prerelease: true`, `make_latest: "false"`)
//!   and promotes `--target-tag`'s GitHub Release back to `latest`
//!   (`prerelease: false`, `make_latest: "true"`).
//!
//! Each half can run alone or together. Without `--yes`, every lookup and
//! validation runs and the exact plan is printed without mutating Cloudflare
//! or GitHub Releases.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use clap::Args;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use stow_types::stow_error;
use stow_types::transient::Backoff;
use stow_types::trusted_builder::{CliReleaseTag, ReleaseTag};
use zenwave::{Client as _, ResponseExt as _};

use crate::render::{self, Output, Table};
use crate::{cloudflare, github};

/// Request timeout for Cloudflare Workers deployment REST calls.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(45);

/// Default Cloudflare Worker script name (`edge/Skyzen.toml`).
const DEFAULT_SCRIPT: &str = "stow-edge";

/// Arguments for `stow-admin deploy rollback`.
#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// Previous edge release tag to roll back to (`vMAJOR.MINOR.PATCH`).
    /// Required when `--edge` is set.
    #[arg(long)]
    pub target_tag: Option<ReleaseTag>,
    /// Previous CLI release tag to roll back to (`stow-cli/vMAJOR.MINOR.PATCH`).
    /// Required when `--cli` is set.
    #[arg(long)]
    pub cli_target_tag: Option<CliReleaseTag>,
    /// Bad CLI release tag to mark as a prerelease (`stow-cli/vMAJOR.MINOR.PATCH`)
    /// when `--cli` is set. Omitted resolves the repository's current `latest`
    /// GitHub Release.
    #[arg(long)]
    pub bad_tag: Option<CliReleaseTag>,
    /// Roll back the Cloudflare Worker deployment to `target_tag`'s version.
    #[arg(long)]
    pub edge: bool,
    /// Point GitHub Release `latest` back to `target_tag` and mark the bad
    /// release as a prerelease.
    #[arg(long)]
    pub cli: bool,
    /// Cloudflare account ID (defaults to `CLOUDFLARE_ACCOUNT_ID`, then
    /// `CF_ACCOUNT_ID`). Required when `--edge` is set.
    #[arg(long)]
    pub account_id: Option<String>,
    /// Cloudflare Worker script name.
    #[arg(long, default_value = DEFAULT_SCRIPT)]
    pub script: String,
    /// Explicit Cloudflare Worker version ID override when rolling back to a
    /// version whose Cloudflare metadata does not name `target_tag`.
    #[arg(long)]
    pub edge_version_id: Option<String>,
    /// GitHub repository (`owner/name`) whose Releases are updated when
    /// `--cli` is set.
    #[arg(long, default_value = github::REPO)]
    pub repo: String,
    /// Optional incident reason appended to the Cloudflare deployment message.
    #[arg(long)]
    pub reason: Option<String>,
    /// Apply the rollback. Without `--yes`, resolves targets, validates all
    /// invariants, prints the plan, and exits 0 without mutating anything.
    #[arg(long)]
    pub yes: bool,
}

/// Outcome of the edge Worker half of a rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EdgeRollbackOutcome {
    /// Worker script name.
    pub script: String,
    /// Release tag rolled back to.
    pub target_tag: String,
    /// Cloudflare Worker version ID serving traffic before the rollback.
    pub previous_versions: Vec<String>,
    /// Resolved Cloudflare Worker version ID for `target_tag`.
    pub target_version_id: String,
    /// How `target_version_id` was resolved (`explicit`, `version_tag`, or
    /// `deployment_message`).
    pub resolved_via: &'static str,
    /// Deployment annotation message sent to Cloudflare.
    pub message: String,
    /// True when the active deployment already served `target_version_id` at
    /// 100%, so no new deployment was created.
    pub already_active: bool,
    /// Whether Cloudflare was mutated (`false` on dry run or `already_active`).
    pub applied: bool,
    /// Created Cloudflare deployment ID when `applied` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
}

/// Outcome of the CLI GitHub Release half of a rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CliRollbackOutcome {
    /// Repository (`owner/name`).
    pub repo: String,
    /// Release tag demoted to prerelease.
    pub bad_tag: String,
    /// GitHub Release ID of `bad_tag`.
    pub bad_release_id: u64,
    /// Release tag promoted back to `latest`.
    pub target_tag: String,
    /// GitHub Release ID of `target_tag`.
    pub target_release_id: u64,
    /// Whether GitHub Releases were mutated (`false` on dry run).
    pub applied: bool,
}

/// Combined rollback report printed as a table or JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackReport {
    /// Whether `--yes` was set (as opposed to a dry run).
    pub execute: bool,
    /// Edge Worker rollback result when `--edge` was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge: Option<EdgeRollbackOutcome>,
    /// CLI GitHub Release rollback result when `--cli` was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli: Option<CliRollbackOutcome>,
}

/// Entry point for `stow-admin deploy rollback`.
///
/// # Errors
/// Validation failure, missing credentials/account ID, version or release
/// lookup failure, or Cloudflare/GitHub API errors.
pub async fn run(args: RollbackArgs, output: Output) -> stow_types::error::Result<()> {
    validate_args(&args)?;

    let edge_ctx = if args.edge {
        let cf_base = cloudflare::rest_base()?;
        let cf_token = cloudflare::api_token()?;
        let account_id = resolve_account_id(args.account_id.as_deref())?;
        Some((cf_base, cf_token, account_id))
    } else {
        None
    };

    let cli_ctx = if args.cli {
        let gh_base = github::api_base()?;
        let gh_token = crate::github_token().await?;
        Some((gh_base, gh_token))
    } else {
        None
    };

    let report = execute_rollback(&args, edge_ctx.as_ref(), cli_ctx.as_ref()).await?;
    render::emit(output, &report, render_report)?;
    Ok(())
}

/// Fail-fast validation before any credential read or network request.
fn validate_args(args: &RollbackArgs) -> stow_types::error::Result<()> {
    if !args.edge && !args.cli {
        return Err(stow_error!(
            "nothing to roll back: pass --edge, --cli, or both"
        ));
    }
    if args.edge && args.target_tag.is_none() {
        return Err(stow_error!(
            "--edge requires --target-tag vMAJOR.MINOR.PATCH"
        ));
    }
    if args.cli && args.cli_target_tag.is_none() {
        return Err(stow_error!(
            "--cli requires --cli-target-tag stow-cli/vMAJOR.MINOR.PATCH"
        ));
    }
    if args.edge_version_id.is_some() && !args.edge {
        return Err(stow_error!("--edge-version-id requires --edge"));
    }
    if let Some(version_id) = &args.edge_version_id
        && version_id.trim().is_empty()
    {
        return Err(stow_error!("--edge-version-id must not be empty"));
    }
    if args.bad_tag.is_some() && !args.cli {
        return Err(stow_error!("--bad-tag requires --cli"));
    }
    if let (Some(bad_tag), Some(cli_target_tag)) = (&args.bad_tag, &args.cli_target_tag)
        && bad_tag == cli_target_tag
    {
        return Err(stow_error!(
            "--bad-tag and --cli-target-tag must differ (both are {})",
            cli_target_tag.as_str()
        ));
    }
    if args.edge && args.script.trim().is_empty() {
        return Err(stow_error!("--script must not be empty"));
    }
    if args.cli && !valid_repo(&args.repo) {
        return Err(stow_error!(
            "--repo must be `<owner>/<name>`, got {:?}",
            args.repo
        ));
    }
    Ok(())
}

fn valid_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn resolve_account_id(explicit: Option<&str>) -> stow_types::error::Result<String> {
    if let Some(id) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(id.to_owned());
    }
    for name in ["CLOUDFLARE_ACCOUNT_ID", "CF_ACCOUNT_ID"] {
        if let Ok(value) = std::env::var(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_owned());
            }
        }
    }
    Err(stow_error!(
        "missing Cloudflare account ID: pass --account-id or set CLOUDFLARE_ACCOUNT_ID / CF_ACCOUNT_ID"
    ))
}

async fn execute_rollback(
    args: &RollbackArgs,
    edge_ctx: Option<&(String, String, String)>,
    cli_ctx: Option<&(String, String)>,
) -> stow_types::error::Result<RollbackReport> {
    let edge_fut = async {
        let outcome: Option<EdgeRollbackOutcome> = match edge_ctx {
            Some((cf_base, cf_token, account_id)) => {
                let target_tag = args
                    .target_tag
                    .as_ref()
                    .ok_or_else(|| stow_error!("--edge requires --target-tag"))?;
                Some(
                    rollback_edge_at(
                        cf_base,
                        cf_token,
                        account_id,
                        &args.script,
                        target_tag,
                        args.edge_version_id.as_deref().map(str::trim),
                        args.reason.as_deref(),
                        args.yes,
                    )
                    .await?,
                )
            }
            None => None,
        };
        Ok::<_, stow_types::error::Error>(outcome)
    };
    let cli_fut = async {
        let outcome: Option<CliRollbackOutcome> = match cli_ctx {
            Some((gh_base, gh_token)) => {
                let cli_target_tag = args
                    .cli_target_tag
                    .as_ref()
                    .ok_or_else(|| stow_error!("--cli requires --cli-target-tag"))?;
                Some(
                    rollback_cli_at(
                        gh_base,
                        gh_token,
                        &args.repo,
                        cli_target_tag,
                        args.bad_tag.as_ref(),
                        args.yes,
                    )
                    .await?,
                )
            }
            None => None,
        };
        Ok::<_, stow_types::error::Error>(outcome)
    };
    let (edge, cli) = tokio::try_join!(edge_fut, cli_fut)?;
    Ok(RollbackReport {
        execute: args.yes,
        edge,
        cli,
    })
}

// ---------------------------------------------------------------------------
// Cloudflare Workers rollback
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfApiError>,
    result: Option<T>,
}

#[derive(Debug, Deserialize)]
struct CfApiError {
    #[serde(default)]
    code: Option<u64>,
    message: String,
}

#[derive(Debug, Deserialize)]
struct CfDeploymentsResult {
    deployments: Vec<CfDeployment>,
}

#[derive(Debug, Clone, Deserialize)]
struct CfDeployment {
    id: String,
    #[serde(default)]
    versions: Vec<CfDeploymentVersion>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct CfDeploymentVersion {
    version_id: String,
    percentage: f64,
}

#[derive(Debug, Deserialize)]
struct CfVersionsResult {
    items: Vec<CfVersion>,
}

#[derive(Debug, Clone, Deserialize)]
struct CfVersion {
    id: String,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
struct CreateDeploymentBody<'a> {
    strategy: &'static str,
    versions: Vec<CfDeploymentVersion>,
    annotations: BTreeMap<&'static str, &'a str>,
}

fn unwrap_cf<T>(url: &str, envelope: CfEnvelope<T>) -> stow_types::error::Result<T> {
    if !envelope.success || !envelope.errors.is_empty() {
        let messages = envelope
            .errors
            .iter()
            .map(|error| {
                error.code.map_or_else(
                    || error.message.clone(),
                    |code| format!("[{code}] {}", error.message),
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(stow_error!(
            "Cloudflare API {url} failed: {}",
            if messages.is_empty() {
                "success=false"
            } else {
                &messages
            }
        ));
    }
    envelope
        .result
        .ok_or_else(|| stow_error!("Cloudflare API {url} returned no result"))
}

async fn cf_get<T: DeserializeOwned>(token: &str, url: &str) -> stow_types::error::Result<T> {
    let mut client = zenwave::client().timeout(REQUEST_TIMEOUT);
    let envelope: CfEnvelope<T> = client
        .get(url)
        .and_then(|request| request.header("Authorization", format!("Bearer {token}")))
        .map_err(|error| stow_error!("GET {url}: {error}"))?
        .await
        .map_err(|error| stow_error!("GET {url}: {error}"))?
        .error_for_status()
        .await
        .map_err(|error| stow_error!("GET {url}: {error}"))?
        .into_json()
        .await
        .map_err(|error| stow_error!("decode {url}: {error}"))?;
    unwrap_cf(url, envelope)
}

async fn cf_post<B: Serialize + Sync, T: DeserializeOwned>(
    token: &str,
    url: &str,
    body: &B,
) -> stow_types::error::Result<T> {
    let mut client = zenwave::client().timeout(REQUEST_TIMEOUT);
    let envelope: CfEnvelope<T> = client
        .post(url)
        .and_then(|request| request.header("Authorization", format!("Bearer {token}")))
        .and_then(|request| request.json_body(body))
        .map_err(|error| stow_error!("POST {url}: {error}"))?
        .await
        .map_err(|error| stow_error!("POST {url}: {error}"))?
        .error_for_status()
        .await
        .map_err(|error| stow_error!("POST {url}: {error}"))?
        .into_json()
        .await
        .map_err(|error| stow_error!("decode {url}: {error}"))?;
    unwrap_cf(url, envelope)
}

/// True when `message` carries `tag` as a bounded token so `v0.21.1` never
/// matches `v0.21.10`, `v0.21.1-rc1`, or `v0.21.1.2`.
fn message_mentions_tag(message: &str, tag: &str) -> bool {
    let bytes = message.as_bytes();
    let is_token_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
    for (start, _) in message.match_indices(tag) {
        let end = start + tag.len();
        let left_ok = start == 0 || !is_token_char(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_token_char(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

/// Single 100%-traffic version of a deployment, when it is not a split.
fn sole_full_version(deployment: &CfDeployment) -> Option<&str> {
    if deployment.versions.len() != 1 {
        return None;
    }
    let only = &deployment.versions[0];
    ((only.percentage - 100.0).abs() < 1e-6).then_some(only.version_id.as_str())
}

fn resolve_target_version(
    versions: &[CfVersion],
    deployments: &[CfDeployment],
    target_tag: &ReleaseTag,
    explicit_version_id: Option<&str>,
) -> stow_types::error::Result<(String, &'static str)> {
    let is_deployable = |id: &str| versions.iter().any(|version| version.id == id);

    if let Some(explicit) = explicit_version_id {
        if !is_deployable(explicit) {
            return Err(stow_error!(
                "explicit --edge-version-id {explicit:?} is not among Cloudflare's deployable versions"
            ));
        }
        return Ok((explicit.to_owned(), "explicit"));
    }

    let tag = target_tag.as_str();
    if let Some(version) = versions
        .iter()
        .find(|version| version.annotations.get("workers/tag").map(String::as_str) == Some(tag))
    {
        return Ok((version.id.clone(), "version_tag"));
    }

    for deployment in deployments {
        let Some(message) = deployment.annotations.get("workers/message") else {
            continue;
        };
        if !message_mentions_tag(message, tag) {
            continue;
        }
        let Some(version_id) = sole_full_version(deployment) else {
            continue;
        };
        if is_deployable(version_id) {
            return Ok((version_id.to_owned(), "deployment_message"));
        }
    }

    let recent = deployments
        .iter()
        .take(5)
        .map(|deployment| {
            let split = deployment
                .versions
                .iter()
                .map(|v| format!("{}@{}%", v.version_id, v.percentage))
                .collect::<Vec<_>>()
                .join(",");
            let msg = deployment
                .annotations
                .get("workers/message")
                .map_or("<no message>", String::as_str);
            format!("{split} ({msg})")
        })
        .collect::<Vec<_>>()
        .join("; ");
    Err(stow_error!(
        "no deployable Cloudflare version found for {tag} (recent deployments: {recent}); pass --edge-version-id to select a version explicitly"
    ))
}

fn format_rollback_message(target_tag: &ReleaseTag, reason: Option<&str>) -> String {
    reason.map(str::trim).filter(|r| !r.is_empty()).map_or_else(
        || format!("rollback: {}", target_tag.as_str()),
        |reason| format!("rollback: {} — {reason}", target_tag.as_str()),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "loopback-testable boundary taking explicit Cloudflare API coordinates"
)]
pub async fn rollback_edge_at(
    cf_base: &str,
    cf_token: &str,
    account_id: &str,
    script: &str,
    target_tag: &ReleaseTag,
    explicit_version_id: Option<&str>,
    reason: Option<&str>,
    execute: bool,
) -> stow_types::error::Result<EdgeRollbackOutcome> {
    let versions_url = format!(
        "{cf_base}/accounts/{account_id}/workers/scripts/{script}/versions?deployable=true"
    );
    let deployments_url =
        format!("{cf_base}/accounts/{account_id}/workers/scripts/{script}/deployments");

    let (versions_res, deployments_res): (CfVersionsResult, CfDeploymentsResult) = tokio::try_join!(
        cf_get(cf_token, &versions_url),
        cf_get(cf_token, &deployments_url),
    )?;

    let (target_version_id, resolved_via) = resolve_target_version(
        &versions_res.items,
        &deployments_res.deployments,
        target_tag,
        explicit_version_id,
    )?;

    let active = deployments_res.deployments.first();
    let previous_versions = active.map_or_default(|deployment| {
        deployment
            .versions
            .iter()
            .map(|v| format!("{}@{}%", v.version_id, v.percentage))
            .collect()
    });
    let already_active = active.and_then(sole_full_version) == Some(target_version_id.as_str());
    let message = format_rollback_message(target_tag, reason);

    let (applied, deployment_id) = if execute && !already_active {
        let create_url = format!("{deployments_url}?force=true");
        let body = CreateDeploymentBody {
            strategy: "percentage",
            versions: vec![CfDeploymentVersion {
                version_id: target_version_id.clone(),
                percentage: 100.0,
            }],
            annotations: BTreeMap::from([("workers/message", message.as_str())]),
        };
        let created: CfDeployment = cf_post(cf_token, &create_url, &body).await?;
        (true, Some(created.id))
    } else {
        (false, None)
    };

    Ok(EdgeRollbackOutcome {
        script: script.to_owned(),
        target_tag: target_tag.as_str().to_owned(),
        previous_versions,
        target_version_id,
        resolved_via,
        message,
        already_active,
        applied,
        deployment_id,
    })
}

// ---------------------------------------------------------------------------
// GitHub Release rollback
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct GhRelease {
    id: u64,
    tag_name: String,
    draft: bool,
    #[allow(dead_code)]
    prerelease: bool,
}

#[derive(Debug, Serialize)]
struct PatchReleaseBody {
    prerelease: bool,
    make_latest: &'static str,
}

pub async fn rollback_cli_at(
    gh_base: &str,
    gh_token: &str,
    repo: &str,
    target_tag: &CliReleaseTag,
    bad_tag: Option<&CliReleaseTag>,
    execute: bool,
) -> stow_types::error::Result<CliRollbackOutcome> {
    let target_path = format!("/repos/{repo}/releases/tags/{}", target_tag.as_str());
    let bad_path = bad_tag.map_or_else(
        || format!("/repos/{repo}/releases/latest"),
        |tag| format!("/repos/{repo}/releases/tags/{}", tag.as_str()),
    );

    let (target_release, bad_release): (GhRelease, GhRelease) = tokio::try_join!(
        github::get_at(gh_base, gh_token, &target_path, Backoff::new()),
        github::get_at(gh_base, gh_token, &bad_path, Backoff::new()),
    )?;

    if target_release.draft {
        return Err(stow_error!(
            "target GitHub Release {} (id {}) is a draft and cannot become latest",
            target_release.tag_name,
            target_release.id
        ));
    }
    if bad_release.draft {
        return Err(stow_error!(
            "bad GitHub Release {} (id {}) is a draft",
            bad_release.tag_name,
            bad_release.id
        ));
    }
    if bad_release.id == target_release.id || bad_release.tag_name == target_tag.as_str() {
        return Err(stow_error!(
            "GitHub Release latest is already {}; pass --bad-tag to demote a specific release",
            target_tag.as_str()
        ));
    }

    if execute {
        // Demote the bad release to prerelease first, then promote the target
        // release back to `latest` so GitHub's `latest` pointer moves cleanly.
        let _: GhRelease = github::patch_at(
            gh_base,
            gh_token,
            &format!("/repos/{repo}/releases/{}", bad_release.id),
            &PatchReleaseBody {
                prerelease: true,
                make_latest: "false",
            },
        )
        .await?;
        let _: GhRelease = github::patch_at(
            gh_base,
            gh_token,
            &format!("/repos/{repo}/releases/{}", target_release.id),
            &PatchReleaseBody {
                prerelease: false,
                make_latest: "true",
            },
        )
        .await?;
    }

    Ok(CliRollbackOutcome {
        repo: repo.to_owned(),
        bad_tag: bad_release.tag_name,
        bad_release_id: bad_release.id,
        target_tag: target_release.tag_name,
        target_release_id: target_release.id,
        applied: execute,
    })
}

// ---------------------------------------------------------------------------
// Human rendering
// ---------------------------------------------------------------------------

fn render_report(report: &RollbackReport) -> String {
    let mut out = String::new();
    let mode = if report.execute { "applied" } else { "dry run" };
    let _ = writeln!(out, "rollback ({mode}):");
    let mut table = Table::new(&["component", "action", "status"]);
    if let Some(edge) = &report.edge {
        let from = if edge.previous_versions.is_empty() {
            "<none>".to_owned()
        } else {
            edge.previous_versions.join(", ")
        };
        let status = if edge.already_active {
            "already active (no-op)".to_owned()
        } else if edge.applied {
            format!(
                "deployed (deployment {})",
                edge.deployment_id.as_deref().unwrap_or("?")
            )
        } else {
            "planned (pass --yes to apply)".to_owned()
        };
        table.push([
            format!("edge ({})", edge.script),
            format!(
                "{from} -> {}@100% ({}, via {})",
                edge.target_version_id, edge.target_tag, edge.resolved_via
            ),
            status,
        ]);
    }
    if let Some(cli) = &report.cli {
        let status = if cli.applied {
            "updated".to_owned()
        } else {
            "planned (pass --yes to apply)".to_owned()
        };
        table.push([
            format!("cli ({})", cli.repo),
            format!(
                "demote {} (id {}) -> prerelease; promote {} (id {}) -> latest",
                cli.bad_tag, cli.bad_release_id, cli.target_tag, cli.target_release_id
            ),
            status,
        ]);
    }
    out.push_str(&table.render());
    out
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, patch};
    use axum::{Json, Router};
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn message_mentions_tag_enforces_token_boundaries() {
        assert!(message_mentions_tag("deploy-edge: v0.21.6", "v0.21.6"));
        assert!(message_mentions_tag(
            "rollback: v0.21.6 — bad CLI",
            "v0.21.6"
        ));
        assert!(message_mentions_tag("v0.21.6", "v0.21.6"));
        assert!(!message_mentions_tag("deploy-edge: v0.21.60", "v0.21.6"));
        assert!(!message_mentions_tag("deploy-edge: v0.21.6-rc1", "v0.21.6"));
        assert!(!message_mentions_tag("deploy-edge: v0.21.6.1", "v0.21.6"));
        assert!(!message_mentions_tag(
            "deploy-edge: prev-v0.21.6",
            "v0.21.6"
        ));
    }

    #[test]
    fn validate_args_rejects_invalid_combinations() {
        let base = || RollbackArgs {
            target_tag: Some("v0.21.6".parse().unwrap()),
            cli_target_tag: Some("stow-cli/v0.21.6".parse().unwrap()),
            bad_tag: None,
            edge: false,
            cli: false,
            account_id: None,
            script: DEFAULT_SCRIPT.to_owned(),
            edge_version_id: None,
            repo: github::REPO.to_owned(),
            reason: None,
            yes: false,
        };

        assert!(validate_args(&base()).is_err());

        let mut missing_edge_tag = base();
        missing_edge_tag.edge = true;
        missing_edge_tag.target_tag = None;
        assert!(validate_args(&missing_edge_tag).is_err());

        let mut missing_cli_tag = base();
        missing_cli_tag.cli = true;
        missing_cli_tag.cli_target_tag = None;
        assert!(validate_args(&missing_cli_tag).is_err());

        let mut same = base();
        same.cli = true;
        same.bad_tag = Some("stow-cli/v0.21.6".parse().unwrap());
        assert!(validate_args(&same).is_err());

        let mut bad_without_cli = base();
        bad_without_cli.edge = true;
        bad_without_cli.bad_tag = Some("stow-cli/v0.21.7".parse().unwrap());
        assert!(validate_args(&bad_without_cli).is_err());

        let mut ver_without_edge = base();
        ver_without_edge.cli = true;
        ver_without_edge.edge_version_id = Some("ver-1".to_owned());
        assert!(validate_args(&ver_without_edge).is_err());

        let mut ok = base();
        ok.edge = true;
        ok.cli = true;
        ok.bad_tag = Some("stow-cli/v0.21.7".parse().unwrap());
        validate_args(&ok).unwrap();
    }

    #[derive(Debug)]
    struct RecordedReq {
        method: String,
        path: String,
        query: BTreeMap<String, String>,
        auth: Option<String>,
        body: Option<Value>,
    }

    #[derive(Debug)]
    struct MockState {
        versions: Value,
        deployments: Value,
        releases_by_tag: BTreeMap<String, Value>,
        latest_tag: String,
        requests: Mutex<Vec<RecordedReq>>,
    }

    impl MockState {
        fn record(
            &self,
            method: &str,
            path: String,
            query: BTreeMap<String, String>,
            headers: &HeaderMap,
            body: Option<Value>,
        ) {
            self.requests.lock().unwrap().push(RecordedReq {
                method: method.to_owned(),
                path,
                query,
                auth: headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                body,
            });
        }
    }

    async fn handle_versions(
        State(st): State<Arc<MockState>>,
        Path((acct, script)): Path<(String, String)>,
        Query(q): Query<BTreeMap<String, String>>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        st.record(
            "GET",
            format!("/accounts/{acct}/workers/scripts/{script}/versions"),
            q,
            &headers,
            None,
        );
        Json(json!({ "success": true, "errors": [], "result": { "items": st.versions } }))
    }

    async fn handle_deployments_get(
        State(st): State<Arc<MockState>>,
        Path((acct, script)): Path<(String, String)>,
        Query(q): Query<BTreeMap<String, String>>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        st.record(
            "GET",
            format!("/accounts/{acct}/workers/scripts/{script}/deployments"),
            q,
            &headers,
            None,
        );
        Json(json!({
            "success": true,
            "errors": [],
            "result": { "deployments": st.deployments }
        }))
    }

    async fn handle_deployments_post(
        State(st): State<Arc<MockState>>,
        Path((acct, script)): Path<(String, String)>,
        Query(q): Query<BTreeMap<String, String>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> impl IntoResponse {
        st.record(
            "POST",
            format!("/accounts/{acct}/workers/scripts/{script}/deployments"),
            q,
            &headers,
            Some(body.clone()),
        );
        Json(json!({
            "success": true,
            "errors": [],
            "result": {
                "id": "dep-rollback-1",
                "versions": body["versions"],
                "annotations": body["annotations"],
            }
        }))
    }

    async fn handle_release_latest(
        State(st): State<Arc<MockState>>,
        Path((owner, repo)): Path<(String, String)>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        st.record(
            "GET",
            format!("/repos/{owner}/{repo}/releases/latest"),
            BTreeMap::new(),
            &headers,
            None,
        );
        st.releases_by_tag.get(&st.latest_tag).map_or_else(
            || StatusCode::NOT_FOUND.into_response(),
            |release| (StatusCode::OK, Json(release.clone())).into_response(),
        )
    }

    async fn handle_release_by_tag(
        State(st): State<Arc<MockState>>,
        Path((owner, repo, tag)): Path<(String, String, String)>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        st.record(
            "GET",
            format!("/repos/{owner}/{repo}/releases/tags/{tag}"),
            BTreeMap::new(),
            &headers,
            None,
        );
        st.releases_by_tag.get(&tag).map_or_else(
            || StatusCode::NOT_FOUND.into_response(),
            |release| (StatusCode::OK, Json(release.clone())).into_response(),
        )
    }

    async fn handle_release_patch(
        State(st): State<Arc<MockState>>,
        Path((owner, repo, id)): Path<(String, String, u64)>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> impl IntoResponse {
        st.record(
            "PATCH",
            format!("/repos/{owner}/{repo}/releases/{id}"),
            BTreeMap::new(),
            &headers,
            Some(body),
        );
        let release = st
            .releases_by_tag
            .values()
            .find(|r| r["id"].as_u64() == Some(id))
            .cloned()
            .unwrap_or_else(
                || json!({"id": id, "tag_name": "v0.0.0", "draft": false, "prerelease": false}),
            );
        Json(release)
    }

    struct LoopbackServer {
        url: String,
        handle: tokio::task::JoinHandle<()>,
    }

    impl LoopbackServer {
        fn url(&self) -> &str {
            &self.url
        }
    }

    impl Drop for LoopbackServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn spawn_mock(state: Arc<MockState>) -> LoopbackServer {
        let router = Router::new()
            .route(
                "/accounts/{acct}/workers/scripts/{script}/versions",
                get(handle_versions),
            )
            .route(
                "/accounts/{acct}/workers/scripts/{script}/deployments",
                get(handle_deployments_get).post(handle_deployments_post),
            )
            .route(
                "/repos/{owner}/{repo}/releases/latest",
                get(handle_release_latest),
            )
            .route(
                "/repos/{owner}/{repo}/releases/tags/{*tag}",
                get(handle_release_by_tag),
            )
            .route(
                "/repos/{owner}/{repo}/releases/{id}",
                patch(handle_release_patch),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        LoopbackServer {
            url: format!("http://{addr}"),
            handle,
        }
    }

    fn standard_state() -> Arc<MockState> {
        Arc::new(MockState {
            versions: json!([
                { "id": "ver-217", "annotations": {} },
                { "id": "ver-216", "annotations": {} },
                { "id": "ver-215", "annotations": { "workers/tag": "v0.21.5" } },
            ]),
            deployments: json!([
                {
                    "id": "dep-217",
                    "versions": [{ "version_id": "ver-217", "percentage": 100.0 }],
                    "annotations": { "workers/message": "deploy-edge: v0.21.7" }
                },
                {
                    "id": "dep-217-canary",
                    "versions": [
                        { "version_id": "ver-216", "percentage": 95.0 },
                        { "version_id": "ver-217", "percentage": 5.0 }
                    ],
                    "annotations": { "workers/message": "deploy-edge: v0.21.7 canary" }
                },
                {
                    "id": "dep-216",
                    "versions": [{ "version_id": "ver-216", "percentage": 100.0 }],
                    "annotations": { "workers/message": "deploy-edge: v0.21.6" }
                }
            ]),
            releases_by_tag: BTreeMap::from([
                (
                    "stow-cli/v0.21.7".to_owned(),
                    json!({ "id": 700, "tag_name": "stow-cli/v0.21.7", "draft": false, "prerelease": false }),
                ),
                (
                    "stow-cli/v0.21.6".to_owned(),
                    json!({ "id": 600, "tag_name": "stow-cli/v0.21.6", "draft": false, "prerelease": false }),
                ),
                (
                    "stow-cli/v0.21.5".to_owned(),
                    json!({ "id": 500, "tag_name": "stow-cli/v0.21.5", "draft": true, "prerelease": false }),
                ),
            ]),
            latest_tag: "stow-cli/v0.21.7".to_owned(),
            requests: Mutex::new(Vec::new()),
        })
    }

    #[tokio::test]
    async fn edge_rollback_resolves_deployment_message_and_posts_100_percent() {
        let state = standard_state();
        let server = spawn_mock(state.clone()).await;
        let tag: ReleaseTag = "v0.21.6".parse().unwrap();

        let outcome = rollback_edge_at(
            server.url(),
            "cf-secret",
            "acct-1",
            "stow-edge",
            &tag,
            None,
            Some("broken index reader"),
            true,
        )
        .await
        .unwrap();

        assert_eq!(outcome.target_version_id, "ver-216");
        assert_eq!(outcome.resolved_via, "deployment_message");
        assert_eq!(outcome.previous_versions, vec!["ver-217@100%"]);
        assert!(!outcome.already_active);
        assert!(outcome.applied);
        assert_eq!(outcome.deployment_id.as_deref(), Some("dep-rollback-1"));

        let reqs: Vec<RecordedReq> = state.requests.lock().unwrap().drain(..).collect();
        let post_req = reqs.iter().find(|r| r.method == "POST").expect("POST");
        assert_eq!(
            post_req.path,
            "/accounts/acct-1/workers/scripts/stow-edge/deployments"
        );
        assert_eq!(
            post_req.query.get("force").map(String::as_str),
            Some("true")
        );
        assert_eq!(post_req.auth.as_deref(), Some("Bearer cf-secret"));
        let body = post_req.body.as_ref().unwrap();
        assert_eq!(body["strategy"], "percentage");
        assert_eq!(body["versions"][0]["version_id"], "ver-216");
        assert_eq!(body["versions"][0]["percentage"], 100.0);
        assert_eq!(
            body["annotations"]["workers/message"],
            "rollback: v0.21.6 — broken index reader"
        );
    }

    #[tokio::test]
    async fn edge_rollback_prefers_version_tag_annotation() {
        let state = standard_state();
        let server = spawn_mock(state.clone()).await;
        let tag: ReleaseTag = "v0.21.5".parse().unwrap();

        let outcome = rollback_edge_at(
            server.url(),
            "cf-secret",
            "acct-1",
            "stow-edge",
            &tag,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        assert_eq!(outcome.target_version_id, "ver-215");
        assert_eq!(outcome.resolved_via, "version_tag");
        assert!(!outcome.applied);
        assert!(
            state
                .requests
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.method == "GET")
        );
    }

    #[tokio::test]
    async fn edge_rollback_is_noop_when_already_active() {
        let state = standard_state();
        let server = spawn_mock(state.clone()).await;
        let tag: ReleaseTag = "v0.21.7".parse().unwrap();

        let outcome = rollback_edge_at(
            server.url(),
            "cf-secret",
            "acct-1",
            "stow-edge",
            &tag,
            None,
            None,
            true,
        )
        .await
        .unwrap();

        assert!(outcome.already_active);
        assert!(!outcome.applied);
        assert!(outcome.deployment_id.is_none());
        assert!(
            state
                .requests
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.method == "GET")
        );
    }

    #[tokio::test]
    async fn edge_rollback_fails_fast_when_tag_unknown() {
        let state = standard_state();
        let server = spawn_mock(state.clone()).await;
        let tag: ReleaseTag = "v0.20.0".parse().unwrap();

        let err = rollback_edge_at(
            server.url(),
            "cf-secret",
            "acct-1",
            "stow-edge",
            &tag,
            None,
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no deployable Cloudflare version"));
        assert!(
            state
                .requests
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.method == "GET")
        );
    }

    #[tokio::test]
    async fn cli_rollback_demotes_latest_then_promotes_target() {
        let state = standard_state();
        let server = spawn_mock(state.clone()).await;
        let tag: CliReleaseTag = "stow-cli/v0.21.6".parse().unwrap();

        let outcome = rollback_cli_at(server.url(), "gh-secret", "water-rs/stow", &tag, None, true)
            .await
            .unwrap();

        assert_eq!(outcome.bad_tag, "stow-cli/v0.21.7");
        assert_eq!(outcome.bad_release_id, 700);
        assert_eq!(outcome.target_tag, "stow-cli/v0.21.6");
        assert_eq!(outcome.target_release_id, 600);
        assert!(outcome.applied);

        let reqs: Vec<RecordedReq> = state.requests.lock().unwrap().drain(..).collect();
        let patches: Vec<_> = reqs.iter().filter(|r| r.method == "PATCH").collect();
        assert_eq!(patches.len(), 2);
        assert_eq!(patches[0].path, "/repos/water-rs/stow/releases/700");
        assert_eq!(patches[0].auth.as_deref(), Some("Bearer gh-secret"));
        assert_eq!(
            patches[0].body.as_ref().unwrap(),
            &json!({ "prerelease": true, "make_latest": "false" })
        );
        assert_eq!(patches[1].path, "/repos/water-rs/stow/releases/600");
        assert_eq!(
            patches[1].body.as_ref().unwrap(),
            &json!({ "prerelease": false, "make_latest": "true" })
        );
    }

    #[tokio::test]
    async fn cli_rollback_dry_run_makes_no_patches() {
        let state = standard_state();
        let server = spawn_mock(state.clone()).await;
        let tag: CliReleaseTag = "stow-cli/v0.21.6".parse().unwrap();

        let outcome = rollback_cli_at(
            server.url(),
            "gh-secret",
            "water-rs/stow",
            &tag,
            None,
            false,
        )
        .await
        .unwrap();

        assert!(!outcome.applied);
        assert!(
            state
                .requests
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.method == "GET")
        );
    }

    #[tokio::test]
    async fn cli_rollback_refuses_draft_target_and_same_latest() {
        let state = standard_state();
        let server = spawn_mock(state.clone()).await;

        let draft_tag: CliReleaseTag = "stow-cli/v0.21.5".parse().unwrap();
        let err = rollback_cli_at(
            server.url(),
            "gh-secret",
            "water-rs/stow",
            &draft_tag,
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("draft"));

        let current_tag: CliReleaseTag = "stow-cli/v0.21.7".parse().unwrap();
        let err = rollback_cli_at(
            server.url(),
            "gh-secret",
            "water-rs/stow",
            &current_tag,
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("already stow-cli/v0.21.7"));
    }
}
