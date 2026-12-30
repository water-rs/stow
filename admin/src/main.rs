//! `stow-admin`: the operations CLI for the stow edge — queue inspection
//! and mutation, coverage and artifact catalog reads, cache-warming
//! submissions, run failure triage, and GitHub Actions cache management.
//!
//! One binary, nouns then verbs. Every command answers `--json` with
//! machine-readable stdout and otherwise prints a human table; every
//! mutating command prints its plan and exits 0 without acting unless
//! `--yes` is given. Diagnostics go through `tracing` on stderr; the only
//! stdout writers are the final renderers in `render.rs`.

mod artifacts;
mod builds;
mod cache;
mod cloudflare;
mod coverage;
mod crates_io;
mod demand_feed;
mod deploy;
mod dump;
mod enterprise;
mod github;
mod index_cmd;
mod index_migrate_records;
mod launch_model;
mod login;
mod lookup_r2;
mod maintenance;
mod manual;
mod operations;
mod preheat;
mod preheat_cost;
mod projects;
mod queue;
mod reconcile;
mod render;
mod request;
mod resolve;
mod rollback;
mod runs;
mod rust_channel;
mod scheduler;
mod script_context;
mod source_trees;
#[cfg(test)]
mod test_server;
mod traffic_cost;
mod watch;
mod watchdog;

use std::fmt::Write as _;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use keyring_core::api::CredentialStoreApi;
use stow_types::api::{
    AdminStatus, ChannelOutcome, CostBudget, CostBudgetSet, DispatchCapSet, DispatchCaps,
    DispatchFreeze, DispatchFreezeTrigger, DispatchRate, DispatchRateSet, FreezeTransitionEvent,
    MemoryLineSet, MemoryLines, MinCliVersion, MinCliVersionSet, ReleasePriority,
    ReleasePrioritySet, SchedulerSubmitResponse,
};
use stow_types::identity::{
    CrateName, CrateVersion as TypedCrateVersion, FeaturesJson, TargetTriple, WireRustcVersion,
};
use stow_types::stow_error;
use stow_types::transient::{Backoff, is_transient_status, retry_after_hint};
use tracing_subscriber::EnvFilter;
use zenwave::{Client, ResponseExt};

use render::{Output, Table};

const STOW_EDGE_URL_ENV: &str = "STOW_EDGE_URL";
/// `aud` the Actions OIDC mint requests — must equal the edge's own
/// `STOW_OIDC_AUDIENCE` binding.
const STOW_OIDC_AUDIENCE_ENV: &str = "STOW_OIDC_AUDIENCE";
/// The OIDC endpoint and request credential the Actions runtime injects
/// per job when `id-token: write` is granted.
const ACTIONS_ID_TOKEN_REQUEST_URL_ENV: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
const ACTIONS_ID_TOKEN_REQUEST_TOKEN_ENV: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";
/// Pinned verbatim onto every edge call as the
/// `Cloudflare-Workers-Version-Overrides` header when set — the deploy
/// workflow uses it to aim trusted calls at the uploaded candidate
/// version before traffic shifts.
const STOW_EDGE_VERSION_OVERRIDE_ENV: &str = "STOW_EDGE_VERSION_OVERRIDE";
/// The header `STOW_EDGE_VERSION_OVERRIDE` fills.
const VERSION_OVERRIDES_HEADER: &str = "Cloudflare-Workers-Version-Overrides";
/// Every edge call the admin client makes is bounded — an unanswered
/// request (a wedged dev-runtime stub, a vanished connection) must fail
/// the command, not hang it. Same 45 s the `cloudflare.rs` client uses.
/// The scheduler budget probe carries its own, larger bound.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Parser)]
#[command(name = "stow-admin", about = "Operations CLI for the stow build fleet")]
struct Cli {
    /// Machine-readable JSON on stdout instead of the human table.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scheduler overview: lane depths, oldest pending age, in-flight
    /// runs with their GitHub URLs, and per-target outcomes over the
    /// trailing 24 hours.
    Status(StatusArgs),
    /// Inspect and mutate scheduler queue rows.
    Queue(queue::QueueArgs),
    /// Scheduler operations — the store reset and anything else that
    /// runs on operator cadence, not per request.
    Scheduler(scheduler::SchedulerArgs),
    /// Per-target servable identities for one crate.
    Coverage(coverage::CoverageArgs),
    /// Enqueue cache-warming task batches.
    Preheat(preheat::PreheatArgs),
    /// Inspect GitHub Actions build runs.
    Runs(runs::RunsArgs),
    /// The daily failed-build digest (stow#778).
    Builds(builds::BuildsArgs),
    /// Inspect and prune the artifact catalog.
    Artifacts(artifacts::ArtifactsArgs),
    /// GitHub Actions cache usage and eviction.
    Cache(cache::CacheArgs),
    /// Ensure or toggle the zone's WAF maintenance rules — the breaker
    /// that stops traffic before it reaches the Worker.
    Maintenance(maintenance::MaintenanceArgs),
    /// External watchdog: evaluate the incident signals, trip the
    /// breaker on a breach, keep the incident issue and the alert mail
    /// current. `watchdog clear` is the manual recovery.
    Watchdog(watchdog::WatchdogArgs),
    /// Read or clear the scheduler's dispatch freeze — the manual
    /// recovery path after a systematic-failure or cost trip.
    DispatchFreeze(DispatchFreezeArgs),
    /// Read or adjust the scheduler's dispatch caps — the in-flight
    /// bounds the deploy bindings `STOW_MAX_CONCURRENT_JOBS` /
    /// `STOW_MAX_CONCURRENT_MACOS_JOBS` set until the first `set`.
    DispatchCap(DispatchCapArgs),
    /// Read or adjust the most runs the scheduler starts per rolling
    /// minute, fleet wide (stow#1568) — unbounded until the first
    /// `set`.
    DispatchRate(DispatchRateArgs),
    /// Read or adjust the multiplier release-profile nodes rank under
    /// in the scheduler's aging rank (stow#1012).
    ReleasePriority(ReleasePriorityArgs),
    /// Read or adjust the oldest CLI version whose miss and inexact-hit
    /// reports the scheduler queues (stow#1605).
    MinCliVersion(MinCliVersionArgs),
    /// Read or adjust the scheduler Durable Object's self-metered SQL
    /// cost budget (`STOW_COST_BUDGET_MULTIPLIER` and monthly row
    /// allowances) without a deploy.
    CostBudget(CostBudgetArgs),
    /// Read or adjust the scheduler graph's memory lines — the bounds
    /// the deploy bindings `STOW_SCHEDULER_MEMORY_LINE`,
    /// `STOW_SCHEDULER_SMALL_MEMORY_LINE` and
    /// `STOW_SCHEDULER_SMALL_INCREMENT_BYTES` set until the first `set`
    /// (stow#1501).
    MemoryLine(MemoryLineArgs),
    /// Publish the signed artifact index.
    Index(index_cmd::IndexArgs),
    /// Regenerate the checked-in launch traffic model from production
    /// analytics (stow#452).
    LaunchModel(launch_model::LaunchModelArgs),
    /// The Traffic cost test's pieces: Worker CPU per lane, the
    /// peak-concurrency drive, and the projection against the
    /// allowance (`scripts/traffic-cost.sh`).
    TrafficCost(Box<traffic_cost::TrafficCostArgs>),
    /// The human request lane's Actions leg: `request resolve` turns an
    /// admitted request's dispatch input into its outcome report.
    Request(request::RequestArgs),
    /// Submit one build task batch to the scheduler.
    Submit(SubmitArgs),
    /// Canary deployment verdicts for the edge Worker.
    Deploy(deploy::DeployArgs),
    /// Shared enterprise GitHub-hosted runner occupancy polling (stow#1819).
    Enterprise(enterprise::EnterpriseArgs),
    /// Authorize this machine as your GitHub account: the edge
    /// credential every operator command sends outside Actions.
    Login(login::LoginArgs),
}

#[derive(Args)]
struct StatusArgs {
    /// The live build-queue view (stow#853): the scheduler's queue
    /// merged with `build-crate.yml`'s in-flight runs, re-rendered
    /// every 30 s until Ctrl-C. Under `--json` each frame is one
    /// NDJSON line.
    #[arg(long)]
    watch: bool,
}

#[derive(Args)]
struct DispatchFreezeArgs {
    /// `status` reads the freeze; `engage` stops dispatch by hand, as a
    /// systematic-failure or cost trip does on its own; `clear` lifts
    /// it, resuming dispatch of everything that queued during it.
    #[arg(value_enum)]
    action: DispatchFreezeAction,
    /// Apply the change. `status` never mutates; `engage` and `clear`
    /// without `--yes` print the plan and exit 0.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DispatchFreezeAction {
    Status,
    Engage,
    Clear,
}

#[derive(Args)]
struct DispatchCapArgs {
    /// `status` prints the caps in force and where each comes from;
    /// `set` replaces the deploy bindings' values until the next set —
    /// there is no clear.
    #[command(subcommand)]
    command: DispatchCapCommand,
}

#[derive(Subcommand)]
enum DispatchCapCommand {
    /// Print the caps in force and whether each comes from the deploy
    /// binding or the operator setting.
    Status,
    /// Set the caps; without `--yes` prints the plan and exits 0.
    Set(DispatchCapSetArgs),
}

#[derive(Args)]
struct DispatchCapSetArgs {
    /// The in-flight bound across all runner families — 0 pauses
    /// dispatch. No ceiling is checked.
    #[arg(long)]
    jobs: u32,
    /// The in-flight bound for the macOS runner family; omitted, the
    /// cap keeps reading its deploy binding.
    #[arg(long)]
    macos: Option<u32>,
    /// Apply the change.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct DispatchRateArgs {
    /// `status` prints the bound in force and the runs started in the
    /// last minute; `set` replaces the bound until the next set.
    #[command(subcommand)]
    command: DispatchRateCommand,
}

#[derive(Subcommand)]
enum DispatchRateCommand {
    /// Print the bound in force and the runs started in the last
    /// minute.
    Status,
    /// Set the bound; without `--yes` prints the plan and exits 0.
    Set(DispatchRateSetArgs),
}

#[derive(Args)]
struct DispatchRateSetArgs {
    /// The most runs started per rolling minute — 0 starts none. No
    /// ceiling is checked.
    #[arg(
        long,
        conflicts_with = "unbounded",
        required_unless_present = "unbounded"
    )]
    per_minute: Option<u32>,
    /// Lift the bound.
    #[arg(long)]
    unbounded: bool,
    /// Apply the change.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct ReleasePriorityArgs {
    /// `status` prints the multiplier in force; `set` replaces it
    /// until the next set — there is no clear.
    #[command(subcommand)]
    command: ReleasePriorityCommand,
}

#[derive(Subcommand)]
enum ReleasePriorityCommand {
    /// Print the multiplier in force and whether it is the default or
    /// the operator setting.
    Status,
    /// Set the multiplier; without `--yes` prints the plan and exits 0.
    Set(ReleasePrioritySetArgs),
}

#[derive(Args)]
struct ReleasePrioritySetArgs {
    /// A release node's rank priority as a percent of its entry
    /// point's: `25` ranks it at a quarter. No ceiling is checked.
    #[arg(long)]
    percent: u32,
    /// Apply the change.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct MinCliVersionArgs {
    /// `status` prints the minimum in force; `set` replaces it until
    /// the next set — there is no clear.
    #[command(subcommand)]
    command: MinCliVersionCommand,
}

#[derive(Subcommand)]
enum MinCliVersionCommand {
    /// Print the minimum CLI version in force and whether it is the
    /// default or the operator setting.
    Status,
    /// Set the minimum; without `--yes` prints the plan and exits 0.
    Set(MinCliVersionSetArgs),
}

#[derive(Args)]
struct MinCliVersionSetArgs {
    /// The oldest CLI version whose reports are queued, such as
    /// `0.21.7`. No ceiling is checked.
    #[arg(long)]
    version: semver::Version,
    /// Apply the change.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct CostBudgetArgs {
    /// `status` prints the DO SQL cost budget in force and today's
    /// metered row totals; `set` replaces the deploy bindings until
    /// the next set — there is no clear.
    #[command(subcommand)]
    command: CostBudgetCommand,
}

#[derive(Subcommand)]
enum CostBudgetCommand {
    /// Print the DO SQL cost budget in force, its source, and today's
    /// metered row totals.
    Status,
    /// Set the budget multiplier (and optionally monthly DO row
    /// allowances); without `--yes` prints the plan and exits 0.
    Set(CostBudgetSetArgs),
}

#[derive(Args)]
struct CostBudgetSetArgs {
    /// Multiplier over the daily budget share (finite and `> 0`). No
    /// ceiling is checked.
    #[arg(long)]
    multiplier: f64,
    /// Optional override for monthly DO `rowsRead` allowance (`> 0`).
    #[arg(long)]
    rows_read_monthly: Option<u64>,
    /// Optional override for monthly DO `rowsWritten` allowance (`> 0`).
    #[arg(long)]
    rows_written_monthly: Option<u64>,
    /// Apply the change.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct MemoryLineArgs {
    /// `status` prints the lines in force and where they come from;
    /// `set` replaces the deploy bindings' values until the next set —
    /// there is no clear.
    #[command(subcommand)]
    command: MemoryLineCommand,
}

#[derive(Subcommand)]
enum MemoryLineCommand {
    /// Print the lines in force and whether they come from the deploy
    /// bindings or the operator setting.
    Status,
    /// Set the lines; without `--yes` prints the plan and exits 0.
    Set(MemoryLineSetArgs),
}

#[derive(Args)]
struct MemoryLineSetArgs {
    /// Resident graph bytes up to which any submission's increment goes
    /// straight in. No bound is checked.
    #[arg(long)]
    normal: u64,
    /// Resident graph bytes up to which a small increment goes straight
    /// in, and past which the graph fails to wake. No bound is checked.
    #[arg(long)]
    small: u64,
    /// The largest increment, in resident bytes, that counts as small.
    #[arg(long)]
    small_increment: u64,
    /// Apply the change.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct SubmitArgs {
    #[arg(long)]
    crate_name: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    features_json: String,
    #[arg(long)]
    target: String,
    #[arg(long)]
    rustc_version: String,
    #[arg(long, default_value_t = 0)]
    downloads: u64,
    /// When true, the trusted CI runner keeps the bundled `Cargo.lock`
    /// from the crates.io tarball — an operator escape hatch on
    /// hand-submitted tasks; every resolver-emitted task carries false.
    #[arg(long, default_value_t = false)]
    preserve_lockfile: bool,
    /// The priority the tasks enter the rank with, as a multiple of the
    /// CLI miss's (stow#879): `--priority 30` is the website class.
    /// Defaults to the website class — an operator submission is a named
    /// request.
    #[arg(long, default_value_t = 30)]
    priority: i64,
    /// Submit the batch. Without it the command prints the plan and exits
    /// 0 without enqueuing.
    #[arg(long)]
    yes: bool,
}

fn main() -> stow_types::error::Result<()> {
    stow_types::host_probe::dispatch();
    install_tracing();
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| stow_error!("install ring CryptoProvider"))?;
    let cli = Cli::parse();
    let output = if cli.json {
        Output::Json
    } else {
        Output::Table
    };
    run(dispatch(cli.command, output))?
}

/// Drive `future` on the binary's single executor — one multi-thread
/// Tokio runtime every command dispatches onto. `stow-oci`'s reqwest
/// session, the sigstore trust root (`tough` reads through
/// `tokio::fs`), and every `tokio::{fs,process,time}` call need that
/// reactor; issue #530 was the watchdog panicking "there is no reactor
/// running" when dispatch ran under `smol::block_on`. Tests share this
/// entry so a mixed-executor regression fails `cargo test`, not
/// production.
fn run<F: std::future::Future>(future: F) -> stow_types::error::Result<F::Output> {
    let runtime = tokio::runtime::Runtime::new()
        .map_err(|error| stow_error!("build tokio runtime: {error}"))?;
    Ok(runtime.block_on(future))
}

async fn dispatch(command: Command, output: Output) -> stow_types::error::Result<()> {
    // stow#955: an operator's machine holds no credential the edge's
    // mutating routes accept — every mutating command dispatches
    // `operations.yml` instead and follows the run to its conclusion.
    // Inside Actions, or on the mock where the bearer is already a
    // minted JWT, the command runs directly.
    //
    // The platform credential store is constructed here and passed down
    // (stow#1021): tests hand the same signatures an in-memory store, so
    // no test reaches the operator's real keychain.
    let store = login::platform_store()?;
    if let Some(dispatch) = operations::traced(&command, std::env::args().skip(1)) {
        return operations::dispatch_and_follow(&dispatch?, &*store).await;
    }
    match command {
        Command::Status(args) => status(&Edge::connect(&*store)?, args, output).await,
        Command::Queue(args) => queue::run(&Edge::connect(&*store)?, args, output).await,
        Command::Scheduler(args) => scheduler::run(&Edge::connect(&*store)?, args, output).await,
        Command::Coverage(args) => coverage::run(args, output).await,
        Command::Preheat(args) => preheat::run(args, output, &*store).await,
        Command::Runs(args) => runs::run(&github_token().await?, args, output).await,
        Command::Builds(args) => builds::run(&github_token().await?, args, output).await,
        Command::Artifacts(args) => artifacts::run(args, output).await,
        Command::Cache(args) => cache::run(&github_token().await?, args, output).await,
        Command::Maintenance(args) => maintenance::run(args, output).await,
        Command::Watchdog(args) => watchdog::run(&Edge::connect(&*store)?, args, output).await,
        Command::DispatchFreeze(args) => dispatch_freeze_switch(&*store, args, output).await,
        Command::DispatchCap(args) => dispatch_cap_command(&*store, args, output).await,
        Command::DispatchRate(args) => dispatch_rate_command(&*store, args, output).await,
        Command::ReleasePriority(args) => release_priority_command(&*store, args, output).await,
        Command::MinCliVersion(args) => min_cli_version_command(&*store, args, output).await,
        Command::CostBudget(args) => cost_budget_command(&*store, args, output).await,
        Command::MemoryLine(args) => memory_line_command(&*store, args, output).await,
        Command::Index(args) => index_cmd::run(args, &*store).await,
        Command::LaunchModel(args) => launch_model::run(args, output).await,
        Command::TrafficCost(args) => traffic_cost::run(*args, output, &*store).await,
        Command::Request(args) => request::run(args, output, &*store).await,
        Command::Submit(args) => {
            let edge = Edge::connect_to_submit(&*store, args.yes)?;
            submit_command(edge.as_ref(), args, output).await
        }
        Command::Deploy(args) => deploy::run(args, output).await,
        Command::Enterprise(args) => enterprise::run(args, output, &*store).await,
        Command::Login(args) => login::run(args, &*store).await,
    }
}

/// Authenticated access to the edge's `/api/v1/admin/*` and
/// `/api/v1/scheduler/*` endpoints — the base URL plus a bearer every
/// call mints or reuses.
pub(crate) struct Edge {
    base: String,
    /// Outside GitHub Actions: the operator credential captured once at
    /// connect. Inside Actions: `None` — every request mints a fresh
    /// OIDC JWT, because the Actions runtime expires a minted token
    /// (~10 min) well inside a lane that resolves a few hundred
    /// repositories; the JWT shape is how the edge tells the OIDC
    /// caller apart, so a per-request mint is also what keeps the run
    /// under its own identity rather than a staged `GH_TOKEN`.
    token: Option<String>,
    /// `STOW_EDGE_VERSION_OVERRIDE` verbatim — a Dictionary Structured
    /// Header entry such as `stow-edge="<version-id>"`, pinned onto every
    /// request so the call runs against that deployed version.
    version_override: Option<String>,
}

/// Preserve the HTTP response carried by endpoint errors when a request
/// runs under the timeout middleware.
fn transport_error(
    error: zenwave::middleware::MiddlewareError<zenwave::Error, zenwave::timeout::TimeoutError>,
) -> zenwave::Error {
    match error {
        zenwave::middleware::MiddlewareError::Endpoint(error) => error,
        zenwave::middleware::MiddlewareError::Middleware(error) => error.into(),
    }
}

impl Edge {
    /// Resolve `STOW_EDGE_URL` and the credential source: Actions OIDC
    /// when the runtime advertises it, else the operator token held in
    /// `store` (see [`operator_token`]).
    pub(crate) fn connect(
        store: &(impl CredentialStoreApi + Sync),
    ) -> stow_types::error::Result<Self> {
        let base = std::env::var(STOW_EDGE_URL_ENV)
            .map_err(|_| stow_error!("missing {STOW_EDGE_URL_ENV}"))?;
        let token = if actions_oidc_available() {
            None
        } else {
            Some(operator_token(store)?)
        };
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            token,
            version_override: std::env::var(STOW_EDGE_VERSION_OVERRIDE_ENV)
                .ok()
                .filter(|value| !value.is_empty()),
        })
    }

    /// The edge for a lane whose plan needs none: connected only when
    /// the lane will submit (`yes`), so a plan-only run needs neither
    /// `STOW_EDGE_URL` nor a credential.
    pub(crate) fn connect_to_submit(
        store: &(impl CredentialStoreApi + Sync),
        yes: bool,
    ) -> stow_types::error::Result<Option<Self>> {
        if yes {
            Self::connect(store).map(Some)
        } else {
            Ok(None)
        }
    }

    /// A connection pinned at a loopback base — the demand-feed tests
    /// drive the real post/get paths against a scripted listener.
    #[cfg(test)]
    pub(crate) fn for_test(base: String) -> Self {
        Self {
            base,
            token: Some("test-bearer".to_owned()),
            version_override: None,
        }
    }

    /// The trimmed base URL — `index export` builds paged URLs off it.
    pub(crate) fn base(&self) -> &str {
        &self.base
    }

    /// The bearer for the next request: the stored operator token, or a
    /// freshly minted Actions OIDC JWT. Callers that build their own
    /// requests (`index export`'s paged reads) await this per request,
    /// which is what keeps a long pagination inside the JWT's lifetime.
    pub(crate) async fn bearer(&self) -> stow_types::error::Result<String> {
        match &self.token {
            Some(token) => Ok(token.clone()),
            None => mint_actions_oidc().await,
        }
    }

    /// Probe settings once while preserving an uninitialized or unwakeable scheduler.
    async fn get_json_once<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> stow_types::error::Result<T> {
        self.read_json(path, None).await
    }

    /// Retry an interrupted GET, including a cut after the response headers.
    /// Mint a fresh bearer per attempt. A complete but invalid document is
    /// a schema error and must surface immediately.
    pub(crate) async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> stow_types::error::Result<T> {
        self.read_json(path, Some(Backoff::new())).await
    }

    async fn read_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        mut backoff: Option<Backoff>,
    ) -> stow_types::error::Result<T> {
        let url = format!("{}{path}", self.base);
        loop {
            let bearer = self.bearer().await?;
            let mut client = zenwave::endpoint::WithMiddleware::new(
                zenwave::client(),
                zenwave::Timeout::new(REQUEST_TIMEOUT),
            );
            let request = client
                .get(&url)
                .and_then(|request| request.header("Authorization", format!("Bearer {bearer}")))
                .and_then(|request| match &self.version_override {
                    Some(value) => request.header(VERSION_OVERRIDES_HEADER, value.clone()),
                    None => Ok(request),
                })
                .map_err(|error| stow_error!("GET {url}: {error}"))?;
            let (error, retry_after) = match request.await.map_err(transport_error) {
                Ok(response) if response.status().is_success() => {
                    match response.into_bytes().await {
                        Ok(bytes) => {
                            return serde_json::from_slice(&bytes)
                                .map_err(|error| stow_error!("decode {url}: {error}"));
                        }
                        Err(error) => (error.to_string(), None),
                    }
                }
                Ok(response) => {
                    let status = response.status().as_u16();
                    let retry_after = retry_after_hint(response.headers());
                    let error = response
                        .error_for_status()
                        .await
                        .err()
                        .map_or_else(|| format!("HTTP {status}"), |error| error.to_string());
                    if !is_transient_status(status) {
                        return Err(stow_error!("GET {url}: {error}"));
                    }
                    (error, retry_after)
                }
                Err(error) => {
                    if let zenwave::Error::Http { status, .. } = &error
                        && !is_transient_status(status.as_u16())
                    {
                        return Err(stow_error!("GET {url}: {error}"));
                    }
                    let retry_after = error
                        .response()
                        .and_then(|response| retry_after_hint(response.headers()));
                    (error.to_string(), retry_after)
                }
            };
            let Some(wait) = backoff
                .as_mut()
                .and_then(|budget| budget.next_wait(retry_after))
            else {
                return Err(stow_error!("GET {url}: {error}"));
            };
            tracing::warn!(%url, %error, ?wait, "edge GET transient; retrying");
            tokio::time::sleep(wait).await;
        }
    }

    /// `POST` a JSON body to an edge path and decode its JSON answer.
    pub(crate) async fn post_json<B: serde::Serialize + Sync, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> stow_types::error::Result<T> {
        self.post_json_with_timeout(path, body, REQUEST_TIMEOUT)
            .await
    }

    /// `post_json` for idempotent POST routes under `backoff`: re-mints the
    /// OIDC bearer on every attempt, retries transient statuses
    /// (408/429/500/502/503/504) honoring `Retry-After` as well as transport
    /// and stream failures (such as `H3_MESSAGE_ERROR`), and fails fast on
    /// non-transient 4xxs and on 503 dispatch-freeze refusals
    /// (`"code":"dispatch_frozen"` / `"dispatch is frozen"`).
    pub(crate) async fn post_json_retried<
        B: serde::Serialize + Sync,
        T: serde::de::DeserializeOwned,
    >(
        &self,
        path: &str,
        body: &B,
        mut backoff: Backoff,
    ) -> stow_types::error::Result<T> {
        let url = format!("{}{path}", self.base);
        loop {
            let (error_summary, retry_after) =
                match self.post_send(path, body, REQUEST_TIMEOUT).await? {
                    Ok(response) => {
                        let status = response.status().as_u16();
                        if response.status().is_success() {
                            match response.into_bytes().await {
                                Ok(bytes) => {
                                    return serde_json::from_slice(&bytes)
                                        .map_err(|error| stow_error!("decode {url}: {error}"));
                                }
                                Err(error) => (error.to_string(), None),
                            }
                        } else {
                            let retry_after = retry_after_hint(response.headers());
                            let body_text = response.into_string().await.unwrap_or_default();
                            if !is_transient_status(status)
                                || is_dispatch_frozen_503(status, &body_text)
                            {
                                return Err(stow_error!("POST {url}: HTTP {status}: {body_text}"));
                            }
                            (format!("HTTP {status}: {body_text}"), retry_after)
                        }
                    }
                    Err(error) => match &error {
                        zenwave::Error::Http {
                            status, response, ..
                        } => {
                            let status_u16 = status.as_u16();
                            let body_text = response.body_text.as_deref().unwrap_or_default();
                            if !is_transient_status(status_u16)
                                || is_dispatch_frozen_503(status_u16, body_text)
                            {
                                return Err(stow_error!("POST {url}: {error}"));
                            }
                            let retry_after = error
                                .response()
                                .and_then(|resp| retry_after_hint(resp.headers()));
                            (error.to_string(), retry_after)
                        }
                        _ => (error.to_string(), None),
                    },
                };
            let Some(wait) = backoff.next_wait(retry_after) else {
                return Err(stow_error!("POST {url}: {error_summary}"));
            };
            tracing::warn!(%url, error = %error_summary, wait = ?wait, "edge POST transient; retrying");
            tokio::time::sleep(wait).await;
        }
    }

    /// `POST` a JSON body to an edge path — the one transport every
    /// JSON/unit/stream caller shares: bearer + version header +
    /// timeout. The nested result keeps the send's typed outcome
    /// intact — the backend lifts a non-2xx into
    /// `Err(zenwave::Error::Http)` — so a caller can match a refusal's
    /// status itself; the outer `Err` covers build/auth failures.
    async fn post_send<B: serde::Serialize + Sync>(
        &self,
        path: &str,
        body: &B,
        timeout: Duration,
    ) -> stow_types::error::Result<std::result::Result<zenwave::Response, zenwave::Error>> {
        let url = format!("{}{path}", self.base);
        // The edge answers a larger body 413 while the client is still
        // writing it, and over HTTP/3 the answer is lost as a stream
        // reset - so the one place every JSON POST shares refuses it
        // first, naming the route and the size.
        let bytes = stow_types::api::json_len(body)?;
        if bytes > stow_types::api::REQUEST_BODY_LIMIT_BYTES {
            return Err(stow_error!(
                "POST {url}: the {bytes}-byte body is over the edge's {}-byte request limit; \
                 split it before sending",
                stow_types::api::REQUEST_BODY_LIMIT_BYTES
            ));
        }
        let bearer = self.bearer().await?;
        // The timeout middleware is stacked by hand — `Client::timeout`
        // hides it behind `impl Client`'s associated `Error`, and the
        // send's `MiddlewareError` must stay matchable for the typed
        // outcome this function returns.
        let mut client = zenwave::endpoint::WithMiddleware::new(
            zenwave::client(),
            zenwave::Timeout::new(timeout),
        );
        let request = client
            .post(&url)
            .and_then(|request| request.header("Authorization", format!("Bearer {bearer}")))
            .and_then(|request| match &self.version_override {
                Some(value) => request.header(VERSION_OVERRIDES_HEADER, value.clone()),
                None => Ok(request),
            })
            .and_then(|request| request.json_body(body))
            .map_err(|error| stow_error!("POST {url}: {error}"))?;
        Ok(request.await.map_err(transport_error))
    }

    /// [`post_send`](Self::post_send) plus the 2xx status guard most
    /// callers want. The caller owns the 2xx response's decode, drain,
    /// or unbuffered stream.
    async fn post_response<B: serde::Serialize + Sync>(
        &self,
        path: &str,
        body: &B,
        timeout: Duration,
    ) -> stow_types::error::Result<zenwave::Response> {
        let url = format!("{}{path}", self.base);
        self.post_send(path, body, timeout)
            .await?
            .map_err(|error| stow_error!("POST {url}: {error}"))?
            .error_for_status()
            .await
            .map_err(|error| stow_error!("POST {url}: {error}"))
    }

    /// `POST` a JSON body and answer the send's own result — no status
    /// guard, so `index report`'s 409 → full-report resync matches the
    /// refusal's typed code instead of a flattened error. The outer
    /// `Err` covers build/auth failures; an `Err` inside is the
    /// backend's `zenwave::Error::Http` carrying the response's status
    /// and body.
    pub(crate) async fn post_unchecked<B: serde::Serialize + Sync>(
        &self,
        path: &str,
        body: &B,
    ) -> stow_types::error::Result<std::result::Result<zenwave::Response, zenwave::Error>> {
        self.post_send(path, body, REQUEST_TIMEOUT).await
    }

    /// [`post_json`](Self::post_json) at an explicit bound — for the
    /// routes that legitimately outlive the default, like the scheduler
    /// budget probe replaying every drive on a seeded fixture.
    pub(crate) async fn post_json_with_timeout<
        B: serde::Serialize + Sync,
        T: serde::de::DeserializeOwned,
    >(
        &self,
        path: &str,
        body: &B,
        timeout: Duration,
    ) -> stow_types::error::Result<T> {
        let url = format!("{}{path}", self.base);
        self.post_response(path, body, timeout)
            .await?
            .into_json()
            .await
            .map_err(|error| stow_error!("decode {url}: {error}"))
    }

    /// `POST` a JSON body whose answer carries nothing the caller
    /// reads — the response body is still drained so the connection
    /// returns to the pool rather than stalling in it.
    pub(crate) async fn post_unit<B: serde::Serialize + Sync>(
        &self,
        path: &str,
        body: &B,
    ) -> stow_types::error::Result<()> {
        let url = format!("{}{path}", self.base);
        self.post_response(path, body, REQUEST_TIMEOUT)
            .await?
            .into_bytes()
            .await
            .map(|_| ())
            .map_err(|error| stow_error!("drain {url}: {error}"))
    }

    /// `POST` a JSON body and hand the 2xx response back with its body
    /// unbuffered — the demand feed's hour document is larger than
    /// anything this process should hold (stow#523), so the caller
    /// streams it to disk itself.
    pub(crate) async fn post_stream<B: serde::Serialize + Sync>(
        &self,
        path: &str,
        body: &B,
    ) -> stow_types::error::Result<zenwave::Response> {
        self.post_response(path, body, REQUEST_TIMEOUT).await
    }
}

/// Whether a 503 response is a deliberate dispatch freeze (permanent until an
/// operator clears it) rather than transient scheduler overload or gateway loss.
fn is_dispatch_frozen_503(status: u16, body: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct CodedError<'a> {
        #[serde(default)]
        code: Option<&'a str>,
        #[serde(default)]
        error: Option<&'a str>,
    }
    if status != 503 {
        return false;
    }
    if let Ok(parsed) = serde_json::from_str::<CodedError<'_>>(body) {
        if parsed.code == Some("dispatch_frozen") {
            return true;
        }
        if parsed
            .error
            .is_some_and(|msg| msg.to_ascii_lowercase().contains("dispatch is frozen"))
        {
            return true;
        }
    }
    body.to_ascii_lowercase().contains("dispatch is frozen")
        || body.contains(r#""code":"dispatch_frozen""#)
}

/// Whether the Actions OIDC mint endpoint is advertised — both env vars
/// present means the job runs under `id-token: write`.
fn actions_oidc_available() -> bool {
    std::env::var_os(ACTIONS_ID_TOKEN_REQUEST_URL_ENV).is_some()
        && std::env::var_os(ACTIONS_ID_TOKEN_REQUEST_TOKEN_ENV).is_some()
}

#[derive(serde::Deserialize)]
struct OidcResponse {
    value: String,
}

/// Mint a fresh Actions OIDC JWT for the edge audience.
///
/// `GET {ACTIONS_ID_TOKEN_REQUEST_URL}&audience={STOW_OIDC_AUDIENCE}`
/// with the request token as bearer answers `{"value": "<jwt>"}` — the
/// same endpoint the workflow used to call once per run; calling it per
/// request is what the lane needs to outlive the ~10-minute JWT
/// lifetime.
async fn mint_actions_oidc() -> stow_types::error::Result<String> {
    let request_url = std::env::var(ACTIONS_ID_TOKEN_REQUEST_URL_ENV)
        .map_err(|_| stow_error!("missing {ACTIONS_ID_TOKEN_REQUEST_URL_ENV}"))?;
    let request_token = std::env::var(ACTIONS_ID_TOKEN_REQUEST_TOKEN_ENV)
        .map_err(|_| stow_error!("missing {ACTIONS_ID_TOKEN_REQUEST_TOKEN_ENV}"))?;
    let audience = std::env::var(STOW_OIDC_AUDIENCE_ENV)
        .map_err(|_| stow_error!("missing {STOW_OIDC_AUDIENCE_ENV}"))?;
    let separator = if request_url.contains('?') { "&" } else { "?" };
    let url = format!(
        "{request_url}{separator}audience={}",
        encode_uri_component(&audience)
    );
    let mut client = zenwave::client();
    let response = client
        .get(&url)
        .and_then(|request| request.header("Authorization", format!("bearer {request_token}")))
        .and_then(|request| request.header("Accept", "application/json"))
        .map_err(|error| stow_error!("mint Actions OIDC token: {error}"))?
        .await
        .map_err(|error| stow_error!("mint Actions OIDC token: {error}"))?;
    let body: OidcResponse = response
        .error_for_status()
        .await
        .map_err(|error| stow_error!("mint Actions OIDC token: {error}"))?
        .into_json()
        .await
        .map_err(|error| stow_error!("decode Actions OIDC response: {error}"))?;
    Ok(body.value)
}

/// The RFC 3986 unreserved set — what `jq -rn --arg a \"$A\" '$a|@uri'`
/// emits, which is the encoding the Actions OIDC endpoint's `audience`
/// parameter expects.
fn encode_uri_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// `GET /api/v1/admin/status` rendered for the operator — or, under
/// `--watch`, the live build-queue view until Ctrl-C (stow#853).
async fn status(edge: &Edge, args: StatusArgs, output: Output) -> stow_types::error::Result<()> {
    if args.watch {
        let token = github_token().await?;
        let tz = jiff::tz::TimeZone::try_system()
            .map_err(|error| stow_error!("system time zone cannot be determined: {error}"))?;
        let mut watch = watch::Watch::new(time::OffsetDateTime::now_utc());
        let mut screen = render::Screen::new(output, tz);
        return watch.run(edge, &token, github::API_BASE, &mut screen).await;
    }
    let status: AdminStatus = edge.get_json("/api/v1/admin/status").await?;
    render::emit(output, &status, |status| {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "freeze       {}",
            if status.dispatch_frozen { "on" } else { "off" }
        );
        let _ = writeln!(
            out,
            "pending      {} miss, {} human",
            status.pending_miss, status.pending_human
        );
        let _ = writeln!(out, "blocked      {}", status.blocked);
        let _ = writeln!(
            out,
            "oldest       {}",
            status
                .oldest_pending_seconds
                .map_or_else(|| "—".to_owned(), render::age)
        );
        if status.in_flight.is_empty() {
            let _ = writeln!(out, "in flight    none");
        } else {
            let _ = writeln!(out, "in flight");
            let mut table = Table::new(&["task", "crate", "version", "target", "status", "run"]);
            for task in &status.in_flight {
                table.push([
                    task.task_id.chars().take(12).collect(),
                    task.crate_name.as_str().to_owned(),
                    task.version.to_string(),
                    task.target.as_str().to_owned(),
                    task.status.as_str().to_owned(),
                    task.github_run_id.as_ref().map_or_else(
                        || "—".to_owned(),
                        |run_id| {
                            format!("https://github.com/{}/actions/runs/{run_id}", github::REPO)
                        },
                    ),
                ]);
            }
            let _ = writeln!(out, "{}", table.render());
        }
        let _ = writeln!(out, "target queues and 24h outcomes");
        if status.targets.is_empty() {
            let _ = write!(out, "  none");
        } else {
            let mut table = Table::new(&[
                "target",
                "pending",
                "dispatched",
                "running",
                "blocked",
                "failed",
                "completed 24h",
                "failed 24h",
                "success 24h",
            ]);
            for target in &status.targets {
                let total = target.completed_24h + target.failed_24h;
                #[allow(clippy::cast_precision_loss)]
                let rate = if total == 0 {
                    "—".to_owned()
                } else {
                    format!(
                        "{:.0}%",
                        f64::from(target.completed_24h) / f64::from(total) * 100.0
                    )
                };
                table.push([
                    target.target.as_str().to_owned(),
                    target.pending.to_string(),
                    target.dispatched.to_string(),
                    target.running.to_string(),
                    target.blocked.to_string(),
                    target.failed.to_string(),
                    target.completed_24h.to_string(),
                    target.failed_24h.to_string(),
                    rate,
                ]);
            }
            let _ = write!(out, "{}", table.render());
        }
        out.trim_end().to_owned()
    })
}

/// `stow-admin dispatch-freeze status|clear` — read the dispatch
/// freeze or drive the manual transition that is its only recovery
/// path. `status` shows the whole record — the trigger, and the alert
/// outcome so a freeze nobody was emailed about is visible. `clear` is
/// a mutation: it prints the plan and only applies under `--yes`.
async fn dispatch_freeze_switch(
    store: &(impl CredentialStoreApi + Sync),
    args: DispatchFreezeArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    if args.action == DispatchFreezeAction::Status {
        let switch = read_dispatch_freeze(&Edge::connect(store)?).await?;
        return render::emit(output, &switch, render_freeze);
    }
    let enabled = args.action == DispatchFreezeAction::Engage;
    let plan = DispatchFreeze {
        enabled,
        record: None,
        transitions: Vec::new(),
    };
    render::mutation(
        output,
        plan,
        |envelope: &render::Planned<DispatchFreeze, DispatchFreeze>| {
            let mut out = if enabled {
                "engage dispatch freeze\n"
            } else {
                "clear dispatch freeze\n"
            }
            .to_owned();
            if let Some(result) = &envelope.result {
                let _ = writeln!(out, "{}", render_freeze(result));
            }
            let _ = write!(out, "{}", render::plan_footer(envelope.dry_run));
            out
        },
        args.yes.then_some(async move |plan: &DispatchFreeze| {
            write_dispatch_freeze(&Edge::connect(store)?, plan).await
        }),
    )
    .await
}

/// `GET` the dispatch freeze — shared by `dispatch-freeze status` and
/// `watchdog clear`.
pub(crate) async fn read_dispatch_freeze(edge: &Edge) -> stow_types::error::Result<DispatchFreeze> {
    edge.get_json("/api/v1/admin/dispatch-freeze").await
}

/// `POST` a freeze transition — shared by `dispatch-freeze engage|clear`
/// and `watchdog clear`. A clear runs a dispatch pass at once on the
/// edge, so it only follows the re-enabling of `build-crate.yml`.
pub(crate) async fn write_dispatch_freeze(
    edge: &Edge,
    plan: &DispatchFreeze,
) -> stow_types::error::Result<DispatchFreeze> {
    edge.post_json("/api/v1/admin/dispatch-freeze", plan).await
}

async fn render_setting<P, R>(
    store: &(impl CredentialStoreApi + Sync),
    path: &str,
    yes: bool,
    output: Output,
    plan: P,
    human: impl FnOnce(&render::Planned<P, R>) -> String + Send,
) -> stow_types::error::Result<()>
where
    P: serde::Serialize + Send + Sync,
    R: serde::Serialize + serde::de::DeserializeOwned + Send,
{
    render::mutation(
        output,
        plan,
        human,
        yes.then_some(async move |plan: &P| Edge::connect(store)?.post_json(path, plan).await),
    )
    .await
}

/// `stow-admin dispatch-cap status|set` — read the caps in force or
/// write the operator setting that replaces the deploy bindings'
/// `STOW_MAX_CONCURRENT_JOBS` / `STOW_MAX_CONCURRENT_MACOS_JOBS` at
/// claim time (stow#1039). `set` is a mutation: it prints the plan and
/// only applies under `--yes`.
async fn dispatch_cap_command(
    store: &(impl CredentialStoreApi + Sync),
    args: DispatchCapArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    let path = "/api/v1/admin/dispatch-cap";
    match args.command {
        DispatchCapCommand::Status => {
            let caps: DispatchCaps = Edge::connect(store)?.get_json(path).await?;
            render::emit(output, &caps, render_caps)
        }
        DispatchCapCommand::Set(args) => {
            let plan = DispatchCapSet {
                max_concurrent_jobs: args.jobs,
                max_concurrent_macos_jobs: args.macos,
            };
            render_setting(
                store,
                path,
                args.yes,
                output,
                plan,
                |envelope: &render::Planned<DispatchCapSet, DispatchCaps>| {
                    let mut out = "set dispatch caps\n".to_owned();
                    if let Some(result) = &envelope.result {
                        let _ = writeln!(out, "{}", render_caps(result));
                    }
                    let _ = write!(out, "{}", render::plan_footer(envelope.dry_run));
                    out
                },
            )
            .await
        }
    }
}

/// `stow-admin dispatch-rate status|set` — read the bound on the runs
/// the claim pass starts per rolling minute or write the operator
/// setting that replaces it (stow#1568). `set` is a mutation: it prints
/// the plan and only applies under `--yes`.
async fn dispatch_rate_command(
    store: &(impl CredentialStoreApi + Sync),
    args: DispatchRateArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    let path = "/api/v1/admin/dispatch-rate";
    match args.command {
        DispatchRateCommand::Status => {
            let view: DispatchRate = Edge::connect(store)?.get_json(path).await?;
            render::emit(output, &view, render_dispatch_rate)
        }
        DispatchRateCommand::Set(args) => {
            let plan = DispatchRateSet {
                max_runs_per_minute: args.per_minute,
            };
            render_setting(
                store,
                path,
                args.yes,
                output,
                plan,
                |envelope: &render::Planned<DispatchRateSet, DispatchRate>| {
                    let mut out = "set dispatch rate\n".to_owned();
                    if let Some(result) = &envelope.result {
                        let _ = writeln!(out, "{}", render_dispatch_rate(result));
                    }
                    let _ = write!(out, "{}", render::plan_footer(envelope.dry_run));
                    out
                },
            )
            .await
        }
    }
}

/// `stow-admin release-priority status|set` — read the multiplier
/// release-profile nodes rank under or write the operator setting that
/// replaces its default (stow#1012). `set` is a mutation: it prints the
/// plan and only applies under `--yes`.
async fn release_priority_command(
    store: &(impl CredentialStoreApi + Sync),
    args: ReleasePriorityArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    let path = "/api/v1/admin/release-priority";
    match args.command {
        ReleasePriorityCommand::Status => {
            let view: ReleasePriority = Edge::connect(store)?.get_json(path).await?;
            render::emit(output, &view, render_release_priority)
        }
        ReleasePriorityCommand::Set(args) => {
            let plan = ReleasePrioritySet {
                percent: args.percent,
            };
            render_setting(
                store,
                path,
                args.yes,
                output,
                plan,
                |envelope: &render::Planned<ReleasePrioritySet, ReleasePriority>| {
                    let mut out = "set release priority\n".to_owned();
                    if let Some(result) = &envelope.result {
                        let _ = writeln!(out, "{}", render_release_priority(result));
                    }
                    let _ = write!(out, "{}", render::plan_footer(envelope.dry_run));
                    out
                },
            )
            .await
        }
    }
}

/// `stow-admin min-cli-version status|set` — read the oldest CLI
/// version whose reports the scheduler queues or write the operator
/// setting that replaces its default (stow#1605). `set` is a mutation:
/// it prints the plan and only applies under `--yes`.
async fn min_cli_version_command(
    store: &(impl CredentialStoreApi + Sync),
    args: MinCliVersionArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    let path = "/api/v1/admin/min-cli-version";
    match args.command {
        MinCliVersionCommand::Status => {
            let view: MinCliVersion = Edge::connect(store)?.get_json(path).await?;
            render::emit(output, &view, render_min_cli_version)
        }
        MinCliVersionCommand::Set(args) => {
            let plan = MinCliVersionSet {
                version: args.version,
            };
            render_setting(
                store,
                path,
                args.yes,
                output,
                plan,
                |envelope: &render::Planned<MinCliVersionSet, MinCliVersion>| {
                    let mut out = "set minimum CLI version\n".to_owned();
                    if let Some(result) = &envelope.result {
                        let _ = writeln!(out, "{}", render_min_cli_version(result));
                    }
                    let _ = write!(out, "{}", render::plan_footer(envelope.dry_run));
                    out
                },
            )
            .await
        }
    }
}

/// `stow-admin cost-budget status|set` — read the scheduler Durable
/// Object's self-metered SQL cost budget in force (and today's metered
/// row totals) or write the operator setting that replaces the deploy
/// bindings. `set` is a mutation: it prints the plan and only applies
/// under `--yes`.
async fn cost_budget_command(
    store: &(impl CredentialStoreApi + Sync),
    args: CostBudgetArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    let path = "/api/v1/admin/cost-budget";
    match args.command {
        CostBudgetCommand::Status => {
            let view: CostBudget = Edge::connect(store)?.get_json(path).await?;
            render::emit(output, &view, render_cost_budget)
        }
        CostBudgetCommand::Set(args) => {
            if !args.multiplier.is_finite() || args.multiplier <= 0.0 {
                return Err(stow_error!(
                    "--multiplier must be finite and positive, got {}",
                    args.multiplier
                ));
            }
            if args.rows_read_monthly == Some(0) {
                return Err(stow_error!("--rows-read-monthly must be greater than zero"));
            }
            if args.rows_written_monthly == Some(0) {
                return Err(stow_error!(
                    "--rows-written-monthly must be greater than zero"
                ));
            }
            let plan = CostBudgetSet {
                multiplier: args.multiplier,
                do_rows_read_monthly: args.rows_read_monthly,
                do_rows_written_monthly: args.rows_written_monthly,
            };
            render_setting(
                store,
                path,
                args.yes,
                output,
                plan,
                |envelope: &render::Planned<CostBudgetSet, CostBudget>| {
                    let mut out =
                        format!("set cost budget multiplier {}\n", envelope.plan.multiplier);
                    if let Some(read) = envelope.plan.do_rows_read_monthly {
                        let _ = writeln!(out, "  rows_read_monthly    {read}");
                    }
                    if let Some(written) = envelope.plan.do_rows_written_monthly {
                        let _ = writeln!(out, "  rows_written_monthly {written}");
                    }
                    if let Some(result) = &envelope.result {
                        let _ = writeln!(out, "{}", render_cost_budget(result));
                    }
                    let _ = write!(out, "{}", render::plan_footer(envelope.dry_run));
                    out
                },
            )
            .await
        }
    }
}

/// Human rendering of the DO SQL cost budget in force and today's meter.
fn render_cost_budget(view: &CostBudget) -> String {
    let mut out = format!(
        "cost budget multiplier {} ({})\nrowsRead    {} / {:.0} daily ({} monthly)\nrowsWritten {} / {:.0} daily ({} monthly)\nmeter day   {}",
        view.multiplier,
        if view.setting.is_some() {
            "operator"
        } else {
            "deploy bindings"
        },
        view.today_rows_read,
        view.daily_rows_read_budget,
        view.do_rows_read_monthly,
        view.today_rows_written,
        view.daily_rows_written_budget,
        view.do_rows_written_monthly,
        view.meter_day,
    );
    if let Some(setting) = &view.setting {
        let _ = write!(out, "\nset at {}", setting.set_at);
        let _ = write!(out, "\nset by {}", setting.actor);
    }
    out
}

/// `stow-admin memory-line status|set` — read the scheduler graph's
/// memory lines in force or write the operator setting that replaces
/// the deploy bindings' (stow#1501). `set` is a mutation: it prints the
/// plan and only applies under `--yes`. Both answer while the graph
/// cannot wake, so a `set` raising the small line is how a graph the
/// old line refused wakes again.
async fn memory_line_command(
    store: &(impl CredentialStoreApi + Sync),
    args: MemoryLineArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    let path = "/api/v1/admin/memory-line";
    match args.command {
        MemoryLineCommand::Status => {
            let view: MemoryLines = Edge::connect(store)?.get_json(path).await?;
            render::emit(output, &view, render_memory_lines)
        }
        MemoryLineCommand::Set(args) => {
            let plan = MemoryLineSet {
                normal_line_bytes: args.normal,
                small_line_bytes: args.small,
                small_increment_bytes: args.small_increment,
            };
            render_setting(
                store,
                path,
                args.yes,
                output,
                plan,
                |envelope: &render::Planned<MemoryLineSet, MemoryLines>| {
                    let mut out = "set memory lines\n".to_owned();
                    if let Some(result) = &envelope.result {
                        let _ = writeln!(out, "{}", render_memory_lines(result));
                    }
                    let _ = write!(out, "{}", render::plan_footer(envelope.dry_run));
                    out
                },
            )
            .await
        }
    }
}

/// Human rendering of the memory lines in force and their source.
fn render_memory_lines(view: &MemoryLines) -> String {
    let mut out = format!(
        "normal line {} B\nsmall line {} B\nsmall increment {} B\n({})",
        view.normal_line_bytes,
        view.small_line_bytes,
        view.small_increment_bytes,
        if view.setting.is_some() {
            "operator"
        } else {
            "deploy bindings"
        }
    );
    if let Some(setting) = &view.setting {
        let _ = write!(out, "\nset at {}", setting.set_at);
        let _ = write!(out, "\nset by {}", setting.actor);
    }
    out
}

/// Human rendering of the dispatch rate bound in force and the runs
/// started in the last minute.
fn render_dispatch_rate(view: &DispatchRate) -> String {
    let mut out = view.max_runs_per_minute.map_or_else(
        || "dispatch rate unbounded".to_owned(),
        |max| format!("dispatch rate {max} runs per minute (operator)"),
    );
    let _ = write!(
        out,
        "\nstarted in the last minute {}",
        view.started_last_minute
    );
    if let Some(setting) = &view.setting {
        let _ = write!(out, "\nset at {}", setting.set_at);
        let _ = write!(out, "\nset by {}", setting.actor);
    }
    out
}

/// Human rendering of the minimum CLI version in force and its source.
fn render_min_cli_version(view: &MinCliVersion) -> String {
    let mut out = format!(
        "minimum CLI version {} ({})",
        view.version,
        if view.setting.is_some() {
            "operator"
        } else {
            "default"
        }
    );
    if let Some(setting) = &view.setting {
        let _ = write!(out, "\nset at {}", setting.set_at);
        let _ = write!(out, "\nset by {}", setting.actor);
    }
    out
}

/// Human rendering of the release multiplier in force and its source.
fn render_release_priority(view: &ReleasePriority) -> String {
    let mut out = format!(
        "release priority {}% ({})",
        view.percent,
        if view.setting.is_some() {
            "operator"
        } else {
            "default"
        }
    );
    if let Some(setting) = &view.setting {
        let _ = write!(out, "\nset at {}", setting.set_at);
        let _ = write!(out, "\nset by {}", setting.actor);
    }
    out
}

/// Human rendering of the caps in force — each cap's value and whether
/// it comes from the deploy binding or the operator setting, plus the
/// setting's own record.
fn render_caps(caps: &DispatchCaps) -> String {
    let source = |operator: bool| {
        if operator {
            "operator"
        } else {
            "deploy binding"
        }
    };
    let mut out = format!(
        "jobs       {} ({})\nmacos jobs {} ({})",
        caps.max_concurrent_jobs,
        source(caps.setting.is_some()),
        caps.max_concurrent_macos_jobs,
        source(
            caps.setting
                .as_ref()
                .is_some_and(|set| set.max_concurrent_macos_jobs.is_some())
        ),
    );
    if let Some(setting) = &caps.setting {
        let _ = write!(out, "\nset at     {}", setting.set_at);
        let _ = write!(out, "\nset by     {}", setting.actor);
    }
    out
}

/// Human rendering of the freeze state — the flag line, the stored
/// record's trigger and alert outcome, and the transition log the
/// incident record is written from.
fn render_freeze(switch: &DispatchFreeze) -> String {
    let mut out = format!("freeze {}", if switch.enabled { "on" } else { "off" });
    if let Some(record) = &switch.record {
        let _ = write!(out, "\n  frozen at  {}", record.frozen_at);
        let _ = write!(out, "\n  trigger    {}", summarize_trigger(&record.trigger));
        let _ = write!(out, "\n  alert      {}", summarize_notify(&record.notify));
    }
    if !switch.transitions.is_empty() {
        out.push_str("\n  transitions (newest first):");
        for transition in &switch.transitions {
            let event = match transition.event {
                FreezeTransitionEvent::Engaged => "engaged",
                FreezeTransitionEvent::Cleared => "cleared",
            };
            let _ = write!(out, "\n    {} {}", transition.at, event);
            if let Some(trigger) = &transition.trigger {
                let _ = write!(out, " — {}", summarize_trigger(trigger));
            }
        }
    }
    out
}

/// One-line summary of a stored trigger — the same wording the
/// cleared-transition email carries.
fn summarize_trigger(trigger: &DispatchFreezeTrigger) -> String {
    match trigger {
        DispatchFreezeTrigger::Manual { actor } => {
            format!("manual by {actor} (dispatch-freeze POST)")
        }
        DispatchFreezeTrigger::Tripped(trip) => trip.to_string(),
        DispatchFreezeTrigger::Cost(cost) => {
            format!(
                "cost trip: {:?} used {:.0} of a {:.0} daily budget",
                cost.metric, cost.used, cost.budget
            )
        }
        DispatchFreezeTrigger::WorkflowDisabled(workflow) => {
            format!(
                "dispatch refused: {} is {}",
                workflow.workflow, workflow.state
            )
        }
    }
}

/// One-line summary of the stored alert outcome — a failure is
/// shouted, not summarized away.
fn summarize_notify(notify: &ChannelOutcome) -> String {
    match notify {
        ChannelOutcome::Sent { message_id } => message_id
            .as_ref()
            .map_or_else(|| "sent".to_owned(), |id| format!("sent (messageId {id})")),
        ChannelOutcome::Opened { url } => format!("opened {url}"),
        ChannelOutcome::Commented { url } => format!("commented {url}"),
        ChannelOutcome::Resolved { url } => format!("resolved {url}"),
        ChannelOutcome::Failed { message, hint } => hint.as_ref().map_or_else(
            || format!("FAILED: {message}"),
            |hint| format!("FAILED: {message} — {hint}"),
        ),
        ChannelOutcome::Disabled { reason } => format!("disabled: {reason}"),
    }
}

/// `stow-admin submit` — one `EnqueueRequest` batch, posted through the
/// shared split path: bodies under the edge's request bound, with no
/// per-request loop and no local retry — the response reports what the
/// batch became.
async fn submit_command(
    edge: Option<&Edge>,
    args: SubmitArgs,
    output: Output,
) -> stow_types::error::Result<()> {
    let crate_name = CrateName::parse(args.crate_name)
        .map_err(|error| stow_error!("submit crate_name: {error}"))?;
    let version = TypedCrateVersion::new(semver::Version::parse(&args.version)?);
    let features: Vec<String> = serde_json::from_str(&args.features_json)
        .map_err(|error| stow_error!("submit features_json: {error}"))?;
    let features_json = FeaturesJson::canonicalize(features)
        .map_err(|error| stow_error!("submit features_json: {error}"))?;
    let target =
        TargetTriple::parse(args.target).map_err(|error| stow_error!("submit target: {error}"))?;
    let rustc_version = WireRustcVersion::parse(args.rustc_version)
        .map_err(|error| stow_error!("submit rustc_version: {error}"))?;
    let requests = tokio::task::spawn_blocking(move || {
        let pool = crate::resolve::ResolvePool::new(&rustc_version)?;
        let seed = features_json.features().to_vec();
        let outputs = pool
            .runtime()
            .block_on(pool.resolver().resolve_crate_units(
                crate_name.as_str(),
                version.as_semver(),
                &stow_resolver::ResolveOptions {
                    no_default_features: !seed.iter().any(|feature| feature == "default"),
                    features: seed,
                    preserve_lockfile: args.preserve_lockfile,
                    ..stow_resolver::ResolveOptions::default()
                },
                &[target.to_string()],
            ))
            .map_err(|error| stow_error!("submit resolve: {error:#}"))?;
        let mut requests = Vec::new();
        for (_, resolved) in outputs {
            let (mut tasks, _) = stow_resolver::enqueue_requests_from_output(
                &resolved.units,
                &rustc_version,
                stow_types::api::EnqueueSource::CacheMiss,
                args.downloads,
                &stow_types::node_profile::NodeProfile::Dev,
            )
            .map_err(|error| stow_error!("submit task graph: {error:#}"))?;
            for task in &mut tasks {
                task.preserve_lockfile = args.preserve_lockfile
                    && task.crate_name == crate_name
                    && task.version == version;
            }
            requests.extend(tasks);
        }
        Ok::<_, stow_types::error::Error>(requests)
    })
    .await
    .map_err(|error| stow_error!("submit resolver task: {error}"))??;
    let trees = vec![stow_types::api::SubmissionTree::from_enqueue_requests(
        stow_types::api::SubmissionSource::Operations {
            priority: args.priority.saturating_mul(100),
        },
        &requests,
    )?];
    render::mutation(
        output,
        trees,
        |envelope: &render::Planned<
            Vec<stow_types::api::SubmissionTree>,
            projects::SubmitOutcome,
        >| {
            let nodes: usize = envelope.plan.iter().map(|tree| tree.nodes.len()).sum();
            let mut out = format!("{nodes} task(s)\n");
            for node in envelope.plan.iter().flat_map(|tree| &tree.nodes) {
                let _ = writeln!(
                    out,
                    "  {} {} {} {} rustc={}",
                    node.crate_name,
                    node.version,
                    node.target,
                    node.features_json.raw(),
                    node.rustc_version,
                );
            }
            if let Some(result) = &envelope.result {
                let _ = writeln!(
                    out,
                    "submitted {}, inserted {}, dropped {}",
                    result.submitted, result.inserted, result.dropped
                );
            }
            let _ = write!(out, "{}", render::plan_footer(envelope.dry_run));
            out
        },
        edge.map(|edge| {
            async move |trees: &Vec<stow_types::api::SubmissionTree>| {
                manual::submit_resolved(edge, trees).await
            }
        }),
    )
    .await
}

/// POST one `Vec<EnqueueRequest>` batch to the scheduler submit endpoint —
/// the single shared submit path every preheat lane and `submit` itself
/// uses.
pub(crate) async fn submit(
    edge: &Edge,
    trees: &[stow_types::api::SubmissionTree],
) -> stow_types::error::Result<SchedulerSubmitResponse> {
    let response: SchedulerSubmitResponse = edge
        .post_json_retried("/api/v1/scheduler/tasks/submit", &trees, Backoff::new())
        .await?;
    tracing::info!(
        submitted = response.submitted,
        inserted = response.inserted,
        dropped = response.dropped,
        "submitted scheduler task batch"
    );
    Ok(response)
}

/// The operator's credential outside Actions: `GH_TOKEN`/`GITHUB_TOKEN`
/// when a job stages a token for a local mock edge, else the
/// `stow-admin login` token read from `store` — the platform store in
/// the binary, an in-memory one in tests (stow#1021). It authenticates
/// the edge's read routes and dispatches `operations.yml` for the
/// mutating ones (stow#955). Never `gh auth token` — the edge is
/// untrusted, and that token carries every scope gh holds (stow#953).
pub(crate) fn operator_token(
    store: &(impl CredentialStoreApi + Sync),
) -> stow_types::error::Result<String> {
    for name in ["GH_TOKEN", "GITHUB_TOKEN"] {
        if let Ok(token) = std::env::var(name)
            && !token.is_empty()
        {
            return Ok(token);
        }
    }
    login::stored_token(store)
}

/// The operator's GitHub credential for the GitHub REST calls (`runs`,
/// `cache`), which go to GitHub alone: `GH_TOKEN`/`GITHUB_TOKEN` when
/// set — the precedence `gh` itself follows — else `gh auth token`.
pub(crate) async fn github_token() -> stow_types::error::Result<String> {
    for name in ["GH_TOKEN", "GITHUB_TOKEN"] {
        if let Ok(token) = std::env::var(name)
            && !token.is_empty()
        {
            return Ok(token);
        }
    }
    let output = tokio::process::Command::new("gh")
        .args(["auth", "token"])
        .output()
        .await
        .map_err(|error| {
            stow_error!(
                "run `gh auth token` — install gh and `gh auth login`, or set GH_TOKEN: {error}"
            )
        })?;
    if !output.status.success() {
        return Err(stow_error!(
            "`gh auth token` failed ({}): {} — run `gh auth login` or set GH_TOKEN",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let token = String::from_utf8(output.stdout)
        .map_err(|error| stow_error!("`gh auth token` output is not UTF-8: {error}"))?;
    let token = token.trim();
    if token.is_empty() {
        return Err(stow_error!(
            "`gh auth token` printed nothing — run `gh auth login` or set GH_TOKEN"
        ));
    }
    Ok(token.to_owned())
}

fn install_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(stow_oci::OPERATOR_LOG_FILTER));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        // stderr, never stdout: keep diagnostics off the data stream.
        .with_writer(std::io::stderr)
        .try_init();
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    fn dispatch_rate_set(args: &[&str]) -> Result<super::DispatchRateSetArgs, clap::Error> {
        let tokens = ["stow-admin", "dispatch-rate", "set"]
            .into_iter()
            .chain(args.iter().copied());
        match super::Cli::try_parse_from(tokens)?.command {
            super::Command::DispatchRate(super::DispatchRateArgs {
                command: super::DispatchRateCommand::Set(set),
            }) => Ok(set),
            _ => unreachable!("the argv names `dispatch-rate set`"),
        }
    }

    /// stow#1568: `dispatch-rate set` names a bound or lifts it — one
    /// of the two, never both and never neither.
    #[test]
    fn dispatch_rate_set_takes_a_bound_or_lifts_it() {
        let bound = dispatch_rate_set(&["--per-minute", "1200", "--yes"]).expect("bound");
        assert_eq!(
            (bound.per_minute, bound.unbounded, bound.yes),
            (Some(1200), false, true)
        );
        let lifted = dispatch_rate_set(&["--unbounded"]).expect("lifted");
        assert_eq!(
            (lifted.per_minute, lifted.unbounded, lifted.yes),
            (None, true, false)
        );
        assert!(dispatch_rate_set(&[]).is_err());
        assert!(dispatch_rate_set(&["--per-minute", "5", "--unbounded"]).is_err());
    }

    /// #510 made `run` the one executor entry; #530 was the watchdog
    /// panicking "there is no reactor running" the moment a dispatched
    /// future touched Tokio machinery (`tokio::fs`, `tokio::spawn` —
    /// what reqwest and the sigstore trust root call). Drive the same
    /// entry the binary does so a non-Tokio executor fails here.
    #[test]
    fn run_provides_the_tokio_reactor() {
        let path = std::env::temp_dir().join(format!("stow-admin-run-{}", std::process::id()));
        std::fs::write(&path, b"x").expect("write probe file");
        super::run(async {
            let bytes = tokio::fs::read(&path).await.expect("tokio::fs::read");
            assert_eq!(bytes, b"x");
            tokio::spawn(async {}).await.expect("tokio::spawn join");
        })
        .expect("run drives the future");
        std::fs::remove_file(&path).expect("remove probe file");
    }

    fn interrupted_status() -> crate::test_server::Step {
        crate::test_server::Step::Stall {
            status: 200,
            body: r#"{"ready":1"#,
            content_length: 64,
        }
    }

    #[tokio::test]
    async fn interrupted_freeze_reads_retry_but_writes_do_not() {
        use crate::test_server::{Loopback, Step};
        let reply = || Step::Respond {
            status: 200,
            retry_after: None,
            body: r#"{"enabled":false}"#,
        };
        let server = Loopback::start(vec![
            interrupted_status(),
            reply(),
            interrupted_status(),
            reply(),
        ])
        .await;
        let edge = super::Edge::for_test(server.url.clone());
        let freeze = super::read_dispatch_freeze(&edge)
            .await
            .expect("second read");
        assert!(!freeze.enabled);
        super::write_dispatch_freeze(&edge, &freeze)
            .await
            .expect_err("ambiguous write");
        assert_eq!(server.join().await.len(), 3);
    }

    #[tokio::test]
    async fn edge_get_retries_interrupted_body() {
        use crate::test_server::{Loopback, Step};
        let server = Loopback::start(vec![
            interrupted_status(),
            Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"ready":2}"#,
            },
        ])
        .await;
        let status: serde_json::Value = super::Edge::for_test(server.url.clone())
            .get_json("/api/v1/admin/status")
            .await
            .expect("complete second body");
        assert_eq!(status["ready"], 2);
        assert_eq!(server.join().await.len(), 2);
    }

    #[tokio::test]
    async fn edge_get_shares_one_budget_across_status_and_body_failures() {
        use crate::test_server::{Loopback, Step};
        let server = Loopback::start(vec![
            Step::Respond {
                status: 503,
                retry_after: None,
                body: "busy",
            },
            Step::Drop,
            interrupted_status(),
            interrupted_status(),
            Step::Respond {
                status: 200,
                retry_after: None,
                body: "{}",
            },
        ])
        .await;
        let error = super::Edge::for_test(server.url.clone())
            .get_json::<serde_json::Value>("/api/v1/admin/status")
            .await
            .expect_err("budget exhausted");
        assert!(error.to_string().contains("/api/v1/admin/status"));
        assert_eq!(server.join().await.len(), 4);
    }

    #[tokio::test]
    async fn edge_get_rejects_complete_invalid_json_and_permanent_refusals() {
        use crate::test_server::{Loopback, Step};
        for (status, expected) in [(200, "decode"), (403, "403")] {
            let server = Loopback::start(vec![
                Step::Respond {
                    status,
                    retry_after: None,
                    body: r#"{"ready":1"#,
                },
                Step::Respond {
                    status: 200,
                    retry_after: None,
                    body: "{}",
                },
            ])
            .await;
            let error = super::Edge::for_test(server.url.clone())
                .get_json::<serde_json::Value>("/api/v1/admin/dispatch-cap")
                .await
                .expect_err("permanent failure");
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(server.join().await.len(), 1);
        }
    }

    #[tokio::test]
    async fn post_json_retried_retries_transient_503_and_drop_and_honors_retry_after() {
        use crate::test_server::{Loopback, Step};
        use stow_types::transient::Backoff;

        let server = Loopback::start(vec![
            Step::Respond {
                status: 503,
                retry_after: Some(1),
                body: r#"{"error":"scheduler overloaded; retry later","code":"scheduler_overloaded"}"#,
            },
            Step::Drop,
            Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"submitted":1,"inserted":1,"dropped":0}"#,
            },
        ])
        .await;
        let edge = super::Edge::for_test(server.url.clone());
        let response: stow_types::api::SchedulerSubmitResponse = edge
            .post_json_retried(
                "/api/v1/scheduler/tasks/submit",
                &serde_json::json!([]),
                Backoff::new(),
            )
            .await
            .expect("transient 503 and drop should recover");
        assert_eq!(response.inserted, 1);
        let seen = server.join().await;
        assert_eq!(seen.len(), 3);
    }

    #[tokio::test]
    async fn post_json_retried_fails_fast_on_dispatch_frozen_503() {
        use crate::test_server::{Loopback, Step};
        use stow_types::transient::Backoff;

        let server = Loopback::start(vec![
            Step::Respond {
                status: 503,
                retry_after: None,
                body: r#"{"error":"dispatch is frozen: manual freeze by ops","code":"dispatch_frozen"}"#,
            },
            Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"submitted":1,"inserted":1,"dropped":0}"#,
            },
        ])
        .await;
        let edge = super::Edge::for_test(server.url.clone());
        let error = edge
            .post_json_retried::<_, stow_types::api::SchedulerSubmitResponse>(
                "/api/v1/scheduler/tasks/submit",
                &serde_json::json!([]),
                Backoff::new(),
            )
            .await
            .expect_err("dispatch_frozen 503 must fail fast without retrying");
        assert!(
            error.to_string().contains("503") || error.to_string().contains("dispatch is frozen"),
            "unexpected error: {error}"
        );
        let seen = server.join().await;
        assert_eq!(seen.len(), 1, "dispatch_frozen 503 must not be retried");
    }

    #[tokio::test]
    async fn post_json_retried_fails_fast_on_client_4xx() {
        use crate::test_server::{Loopback, Step};
        use stow_types::transient::Backoff;

        let server = Loopback::start(vec![
            Step::Respond {
                status: 400,
                retry_after: None,
                body: r#"{"error":"bad payload"}"#,
            },
            Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"submitted":1,"inserted":1,"dropped":0}"#,
            },
        ])
        .await;
        let edge = super::Edge::for_test(server.url.clone());
        edge.post_json_retried::<_, stow_types::api::SchedulerSubmitResponse>(
            "/api/v1/scheduler/tasks/submit",
            &serde_json::json!([]),
            Backoff::new(),
        )
        .await
        .expect_err("400 must fail fast");
        let seen = server.join().await;
        assert_eq!(seen.len(), 1, "400 must not be retried");
    }
}
