use skyzen::header::{CONTENT_TYPE, HeaderValue, USER_AGENT};
use skyzen::utils::Bytes;
use skyzen::{Body, Method, Request, Response, Uri};
use skyzen_cloudflare::CfDurableNamespace;

use crate::errors::SchedulerClientError;

const SCHEDULER_SINGLETON_NAME: &str = "scheduler";
const SCHEDULER_SUBMIT_URL: &str = "https://scheduler.internal/tasks/submit";
const SCHEDULER_SUBMIT_TRUSTED_URL: &str = "https://scheduler.internal/tasks/submit/trusted";
const SCHEDULER_SUBMIT_IDS_URL: &str = "https://scheduler.internal/tasks/submit/ids";
const SCHEDULER_COMPLETE_RUN_URL: &str = "https://scheduler.internal/tasks/complete-run";
const SCHEDULER_ENTERPRISE_OCCUPANCY_URL: &str = "https://scheduler.internal/enterprise/occupancy";
const SCHEDULER_REQUESTS_URL: &str = "https://scheduler.internal/requests";
const SCHEDULER_STATUS_URL: &str = "https://scheduler.internal/status";
const SCHEDULER_HEALTH_URL: &str = "https://scheduler.internal/health";
const SCHEDULER_PUBLISHED_INDEX_URL: &str = "https://scheduler.internal/index/published";
const SCHEDULER_FREEZE_URL: &str = "https://scheduler.internal/dispatch-freeze";
const SCHEDULER_DISPATCH_CAP_URL: &str = "https://scheduler.internal/dispatch-cap";
const SCHEDULER_DISPATCH_RATE_URL: &str = "https://scheduler.internal/dispatch-rate";
const SCHEDULER_RELEASE_PRIORITY_URL: &str = "https://scheduler.internal/release-priority";
const SCHEDULER_MIN_CLI_VERSION_URL: &str = "https://scheduler.internal/min-cli-version";
const SCHEDULER_COST_BUDGET_URL: &str = "https://scheduler.internal/cost-budget";
const SCHEDULER_MEMORY_LINE_URL: &str = "https://scheduler.internal/memory-line";
const SCHEDULER_ADMIN_STATUS_URL: &str = "https://scheduler.internal/admin/status";
const SCHEDULER_TASKS_URL: &str = "https://scheduler.internal/tasks";
const SCHEDULER_RESET_URL: &str = "https://scheduler.internal/reset";
const SCHEDULER_BUDGET_SEED_URL: &str = "https://scheduler.internal/budget/seed";
const SCHEDULER_BUDGET_URL: &str = "https://scheduler.internal/budget";
const SCHEDULER_BUDGET_LEDGER_URL: &str = "https://scheduler.internal/budget/ledger";
const SCHEDULER_BUDGET_REARM_URL: &str = "https://scheduler.internal/budget/rearm";
const SCHEDULER_DEMAND_URL: &str = "https://scheduler.internal/demand";
/// The header the edge forwards a mutating request's verified `actor`
/// claim on; the object attributes the request's first log row to it
/// (stow#955). Only the edge builds requests to the object.
pub const ACTOR_HEADER: &str = "x-stow-actor";
const SCHEDULER_PREHEAT_RELEASE_URL: &str = "https://scheduler.internal/preheat/release";
const SCHEDULER_PERIODIC_DISPATCH_URL: &str = "https://scheduler.internal/periodic/dispatch";

/// The request's `User-Agent` — `None` when the caller sent none or a
/// non-ASCII one. The anonymous submit lane carries it from the edge's
/// handler to the object's producer check (stow#1605); it names a
/// producer's release and authenticates nothing.
#[derive(Debug)]
pub struct UserAgent(pub Option<String>);

impl skyzen::extract::Extractor for UserAgent {
    type Error = std::convert::Infallible;

    fn extract(
        request: &mut Request,
    ) -> impl std::future::Future<Output = Result<Self, Self::Error>> + Send {
        let agent = request
            .headers()
            .get(USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        std::future::ready(Ok(Self(agent)))
    }
}

/// The anonymous submit lane. `user_agent` is the caller's own header,
/// forwarded for the object's producer check: a CLI below the
/// operator's minimum version, or a caller naming none, is refused
/// with 426 (stow#1605).
pub async fn send_enqueue(
    namespace: &CfDurableNamespace,
    trees: &[stow_types::api::SubmissionTree],
    user_agent: Option<&str>,
) -> Result<Vec<String>, SchedulerClientError> {
    #[derive(serde::Deserialize)]
    struct SubmitResponse {
        unpublished_ids: Vec<String>,
    }
    if trees.is_empty() {
        return Ok(Vec::new());
    }
    let mut response = fetch_forwarding(
        namespace,
        Method::POST,
        SCHEDULER_SUBMIT_URL,
        Some(trees),
        None,
        user_agent,
    )
    .await?;
    let response: SubmitResponse = response
        .body_mut()
        .into_json()
        .await
        .map_err(|error| SchedulerClientError::Decode(error.to_string()))?;
    Ok(response.unpublished_ids)
}

/// The trusted submit channel: `/tasks/submit/trusted` skips the
/// pending-depth cap because every caller arrives through the edge's
/// repo-writer credential check. Anonymous callers keep `send_enqueue`.
/// Forwards the caller's validated raw JSON bytes directly so the Worker
/// skips deserializing and re-serializing large submission batches.
pub async fn send_enqueue_trusted(
    namespace: &CfDurableNamespace,
    body: Bytes,
    actor: &str,
) -> Result<u32, SchedulerClientError> {
    #[derive(serde::Deserialize)]
    struct InsertedResponse {
        inserted: u32,
    }
    let response: InsertedResponse =
        post_raw_json_as(namespace, SCHEDULER_SUBMIT_TRUSTED_URL, body, actor).await?;
    Ok(response.inserted)
}

/// The trusted submit-by-id channel: `/tasks/submit/ids` promotes
/// misses by exact task id — the DO rebuilds each subgraph from its
/// node store and reports the ids it does not hold (stow#588).
pub async fn send_task_ids(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::SubmitTaskIdsRequest,
    actor: &str,
) -> Result<stow_types::api::SubmitTaskIdsResponse, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_SUBMIT_IDS_URL, request, actor).await
}

/// Operator / watchdog completion reconciliation channel:
/// `POST /tasks/complete-run` applies a verified build outcome.
pub async fn send_run_complete(
    namespace: &CfDurableNamespace,
    report: &stow_types::api::WorkflowRunComplete,
) -> Result<(), SchedulerClientError> {
    send_json(namespace, SCHEDULER_COMPLETE_RUN_URL, report).await
}

/// The enterprise runner occupancy polling channel (stow#1819):
/// `POST /enterprise/occupancy` records the 30-minute snapshot of active
/// non-`stow` GitHub-hosted jobs in memory so `stow` yields runner slots
/// while developer CI is running or queued.
pub async fn send_enterprise_occupancy(
    namespace: &CfDurableNamespace,
    snapshot: &stow_types::api::EnterpriseOccupancySnapshot,
) -> Result<(), SchedulerClientError> {
    send_json(namespace, SCHEDULER_ENTERPRISE_OCCUPANCY_URL, snapshot).await
}

pub async fn get_status(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::SchedulerStatus, SchedulerClientError> {
    get_json(namespace, SCHEDULER_STATUS_URL).await
}

/// The `GET /api/v1/scheduler/health` body's read (stow#860) — one
/// request on state the object already holds.
pub async fn get_health(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::SchedulerHealth, SchedulerClientError> {
    get_json(namespace, SCHEDULER_HEALTH_URL).await
}

/// Admit a human request: the object dedupes on the deterministic
/// request id, probes the human daily budget, dispatches
/// `resolve-request.yml` through the GitHub App, and answers the
/// record's live status.
pub async fn submit_request(
    namespace: &CfDurableNamespace,
    admission: &stow_types::api::RequestAdmission,
) -> Result<stow_types::api::CrateRequestStatus, SchedulerClientError> {
    post_json(namespace, SCHEDULER_REQUESTS_URL, admission).await
}

/// One request record's live status — `None` when the id names no
/// record, so an expired link is an unknown id, not a scheduler
/// failure.
pub async fn get_request(
    namespace: &CfDurableNamespace,
    request_id: &str,
) -> Result<Option<stow_types::api::CrateRequestStatus>, SchedulerClientError> {
    match get_json::<stow_types::api::CrateRequestStatus>(
        namespace,
        &format!("{SCHEDULER_REQUESTS_URL}/{request_id}"),
    )
    .await
    {
        Ok(status) => Ok(Some(status)),
        Err(SchedulerClientError::Http { status: 404, .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The resolve job's outcome report — the caller is trusted (the
/// job's OIDC identity rides the `/api/v1/scheduler` gate), so the
/// report's raw JSON bytes forward verbatim.
pub async fn send_request_outcome(
    namespace: &CfDurableNamespace,
    request_id: &str,
    body: Bytes,
    actor: &str,
) -> Result<stow_types::api::CrateRequestStatus, SchedulerClientError> {
    post_raw_json_as(
        namespace,
        &format!("{SCHEDULER_REQUESTS_URL}/{request_id}/outcome"),
        body,
        actor,
    )
    .await
}

/// The index-publish path's report that a run's slices went live —
/// the semantic identities they serve, which become the membership
/// the scheduler's dependency gate checks (stow#940: one report per
/// publish run). Forwards the caller's validated raw JSON bytes directly
/// to avoid deserializing and re-serializing multi-hundred-KiB reports in
/// the Worker.
pub async fn record_published_index(
    namespace: &CfDurableNamespace,
    body: Bytes,
    actor: &str,
) -> Result<(), SchedulerClientError> {
    send_raw_json_as(namespace, SCHEDULER_PUBLISHED_INDEX_URL, body, actor).await
}

/// Reset the scheduler store — the operator endpoint behind
/// `POST /api/v1/admin/scheduler/reset`. The only code path that
/// issues DDL on the queue database: it drops every object and
/// re-executes `schema.sql`, destroying the queue.
pub async fn reset_scheduler(
    namespace: &CfDurableNamespace,
    actor: &str,
) -> Result<stow_types::api::SchedulerResetReport, SchedulerClientError> {
    post_json_as(
        namespace,
        SCHEDULER_RESET_URL,
        &serde_json::json!({}),
        actor,
    )
    .await
}

/// The dispatch freeze's current state — flag plus the stored record
/// (trigger, notify outcome) when engaged.
pub async fn get_dispatch_freeze(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::DispatchFreeze, SchedulerClientError> {
    get_json(namespace, SCHEDULER_FREEZE_URL).await
}

/// The manual transition that engages or lifts the dispatch freeze; the
/// object answers the state it stored.
pub async fn set_dispatch_freeze(
    namespace: &CfDurableNamespace,
    enabled: bool,
    actor: &str,
) -> Result<stow_types::api::DispatchFreeze, SchedulerClientError> {
    post_json_as(
        namespace,
        SCHEDULER_FREEZE_URL,
        &stow_types::api::DispatchFreeze {
            enabled,
            record: None,
            transitions: Vec::new(),
        },
        actor,
    )
    .await
}

/// The dispatch caps in force — the operator setting behind them when
/// one was set, the deploy bindings' values otherwise (stow#1039).
pub async fn get_dispatch_caps(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::DispatchCaps, SchedulerClientError> {
    get_json(namespace, SCHEDULER_DISPATCH_CAP_URL).await
}

/// The operator's `dispatch-cap set` — in force until the next `set`;
/// the object answers the caps it now enforces.
pub async fn set_dispatch_caps(
    namespace: &CfDurableNamespace,
    set: &stow_types::api::DispatchCapSet,
    actor: &str,
) -> Result<stow_types::api::DispatchCaps, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_DISPATCH_CAP_URL, set, actor).await
}

/// The dispatch rate bound in force and the runs started in the last
/// minute (stow#1568).
pub async fn get_dispatch_rate(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::DispatchRate, SchedulerClientError> {
    get_json(namespace, SCHEDULER_DISPATCH_RATE_URL).await
}

/// The operator's `dispatch-rate set` — in force until the next `set`;
/// the object answers the bound it now enforces.
pub async fn set_dispatch_rate(
    namespace: &CfDurableNamespace,
    set: &stow_types::api::DispatchRateSet,
    actor: &str,
) -> Result<stow_types::api::DispatchRate, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_DISPATCH_RATE_URL, set, actor).await
}

/// The release multiplier in force — the operator setting behind it
/// when one was set, the default otherwise (stow#1012).
pub async fn get_release_priority(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::ReleasePriority, SchedulerClientError> {
    get_json(namespace, SCHEDULER_RELEASE_PRIORITY_URL).await
}

/// The operator's `release-priority set` — in force until the next
/// `set`; the object answers the multiplier it now enforces.
pub async fn set_release_priority(
    namespace: &CfDurableNamespace,
    set: &stow_types::api::ReleasePrioritySet,
    actor: &str,
) -> Result<stow_types::api::ReleasePriority, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_RELEASE_PRIORITY_URL, set, actor).await
}

/// The oldest CLI whose reports are queued — the operator setting
/// behind it when one was set, the default otherwise (stow#1605).
pub async fn get_min_cli_version(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::MinCliVersion, SchedulerClientError> {
    get_json(namespace, SCHEDULER_MIN_CLI_VERSION_URL).await
}

/// The operator's `min-cli-version set` — in force until the next
/// `set`; the object answers the version it now enforces.
pub async fn set_min_cli_version(
    namespace: &CfDurableNamespace,
    set: &stow_types::api::MinCliVersionSet,
    actor: &str,
) -> Result<stow_types::api::MinCliVersion, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_MIN_CLI_VERSION_URL, set, actor).await
}

/// The DO SQL cost budget in force, the operator setting behind it when
/// one was set, and today's metered row totals.
pub async fn get_cost_budget(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::CostBudget, SchedulerClientError> {
    get_json(namespace, SCHEDULER_COST_BUDGET_URL).await
}

/// The operator's `cost-budget set` — in force until the next `set`;
/// the object answers the effective budget it now enforces.
pub async fn set_cost_budget(
    namespace: &CfDurableNamespace,
    set: &stow_types::api::CostBudgetSet,
    actor: &str,
) -> Result<stow_types::api::CostBudget, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_COST_BUDGET_URL, set, actor).await
}

/// The scheduler graph's memory lines in force and the operator setting
/// behind them (stow#1501).
pub async fn get_memory_lines(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::MemoryLines, SchedulerClientError> {
    get_json(namespace, SCHEDULER_MEMORY_LINE_URL).await
}

/// The operator's `memory-line set` — in force until the next `set`;
/// the object answers the lines it now applies.
pub async fn set_memory_lines(
    namespace: &CfDurableNamespace,
    set: &stow_types::api::MemoryLineSet,
    actor: &str,
) -> Result<stow_types::api::MemoryLines, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_MEMORY_LINE_URL, set, actor).await
}

/// The operator view behind `stow-admin status`.
pub async fn admin_status(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::AdminStatus, SchedulerClientError> {
    get_json(namespace, SCHEDULER_ADMIN_STATUS_URL).await
}

/// Seed the production-shaped fixture through the Durable Object's probe
/// route — the workerd cost harness's load step. The DO answers only on
/// deploys carrying `STOW_SCHEDULER_BUDGET=1` (the mock stack).
pub async fn seed_budget_fixture(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::SchedulerSeedRequest,
) -> Result<stow_types::api::SchedulerSeedReport, SchedulerClientError> {
    post_json(namespace, SCHEDULER_BUDGET_SEED_URL, request).await
}

/// Run the workerd budget pass: every scheduler route and the alarm
/// measured with the real `rowsRead`/`rowsWritten` cursor counters —
/// the units Cloudflare bills on. `request.dispatch_limit` overrides
/// the deploy's dispatch cap for the pass — the mock's tiny cap would
/// otherwise leave the claim unmeasured.
pub async fn scheduler_budget(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::SchedulerBudgetRequest,
) -> Result<stow_types::api::SchedulerBudgetReport, SchedulerClientError> {
    post_json(namespace, SCHEDULER_BUDGET_URL, request).await
}

/// `POST /budget/rearm` — re-arm the seeded fixture's resolved
/// in-flight batches for the traffic-cost callback lane and answer every
/// armed one (stow#833). The
/// DO answers only on deploys carrying `STOW_SCHEDULER_BUDGET=1`.
pub async fn rearm_budget_fixture(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::SchedulerRearmRequest,
) -> Result<stow_types::api::SchedulerRearmReport, SchedulerClientError> {
    post_json(namespace, SCHEDULER_BUDGET_REARM_URL, request).await
}

/// `GET /budget/ledger` — the probe deploy's per-operation billed rows
/// (stow#773).
pub async fn scheduler_ledger(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::SchedulerLedger, SchedulerClientError> {
    get_json(namespace, SCHEDULER_BUDGET_LEDGER_URL).await
}

/// `POST /demand` — apply one durable demand batch (stow#522 I7):
/// each entry's delta lands on every unbuilt queue row its identity
/// names — either compile side — and that row's unbuilt dependency
/// closure, deduplicated per task and keyed on `batch_id` so a replay
/// is a no-op.
pub async fn scheduler_demand(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::SchedulerDemandRequest,
    actor: &str,
) -> Result<stow_types::api::SchedulerDemandReport, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_DEMAND_URL, request, actor).await
}

const SCHEDULER_DEMAND_FEED_BEGIN_URL: &str = "https://scheduler.internal/demand-feed/begin";
const SCHEDULER_DEMAND_FEED_PAGE_URL: &str = "https://scheduler.internal/demand-feed/page";
const SCHEDULER_DEMAND_FEED_COMPLETE_URL: &str = "https://scheduler.internal/demand-feed/complete";
const SCHEDULER_DEMAND_FEED_CLEANUP_URL: &str = "https://scheduler.internal/demand-feed/cleanup";
const SCHEDULER_DEMAND_FEED_DELIVER_URL: &str = "https://scheduler.internal/demand-feed/deliver";
const SCHEDULER_DEMAND_FEED_STATUS_URL: &str = "https://scheduler.internal/demand-feed/status";

/// `POST /preheat/release` — the verified newreleases.io delivery's
/// claimed stable rustc (stow#880). The object dispatches
/// `preheat-admin.yml` through the CI interface; a dispatch failure is
/// the caller's 502, which newreleases.io's retry redelivers.
pub async fn send_preheat_release(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::PreheatReleaseRequest,
) -> Result<(), SchedulerClientError> {
    send_json(namespace, SCHEDULER_PREHEAT_RELEASE_URL, request).await
}

/// `POST /periodic/dispatch` — one periodic workflow the Worker's
/// Cron Trigger found due (stow#1100). The object dispatches it on
/// the edge's release tag through the CI interface; a dispatch failure is the
/// caller's error.
pub async fn send_periodic_dispatch(
    namespace: &CfDurableNamespace,
    request: &stow_types::periodic::WorkflowFile,
) -> Result<(), SchedulerClientError> {
    send_json(namespace, SCHEDULER_PERIODIC_DISPATCH_URL, request).await
}

/// `POST /demand-feed/begin` — open or rotate the hour's staging
/// attempt (stow#523); a resume answers a fresh generation.
pub async fn demand_feed_begin(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::DemandFeedBeginRequest,
    actor: &str,
) -> Result<stow_types::api::DemandFeedBeginReport, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_DEMAND_FEED_BEGIN_URL, request, actor).await
}

/// `POST /demand-feed/page` — stage one bounded immutable page under
/// the attempt generation.
pub async fn demand_feed_page(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::DemandFeedPageRequest,
    actor: &str,
) -> Result<(), SchedulerClientError> {
    send_json_as(namespace, SCHEDULER_DEMAND_FEED_PAGE_URL, request, actor).await
}

/// `POST /demand-feed/complete` — the completion barrier freezing the
/// hour once every page of its generation is staged.
pub async fn demand_feed_complete(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::DemandFeedCompleteRequest,
    actor: &str,
) -> Result<(), SchedulerClientError> {
    send_json_as(
        namespace,
        SCHEDULER_DEMAND_FEED_COMPLETE_URL,
        request,
        actor,
    )
    .await
}

/// `POST /demand-feed/cleanup` — retire one bounded chunk of the
/// hour's dead page rows (obsolete generations, delivered payloads).
pub async fn demand_feed_cleanup(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::DemandFeedCleanupRequest,
    actor: &str,
) -> Result<stow_types::api::DemandFeedCleanupReport, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_DEMAND_FEED_CLEANUP_URL, request, actor).await
}

/// `POST /demand-feed/deliver` — replay the next undelivered original
/// page into the demand ledger, or mark a fully-acked hour delivered.
pub async fn demand_feed_deliver(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::DemandFeedDeliverRequest,
    actor: &str,
) -> Result<stow_types::api::DemandFeedDeliverReport, SchedulerClientError> {
    post_json_as(namespace, SCHEDULER_DEMAND_FEED_DELIVER_URL, request, actor).await
}

/// `GET /demand-feed/status` — the durable resume cursor.
pub async fn demand_feed_status(
    namespace: &CfDurableNamespace,
) -> Result<stow_types::api::DemandFeedStatus, SchedulerClientError> {
    get_json(namespace, SCHEDULER_DEMAND_FEED_STATUS_URL).await
}

/// Admin queue listing behind `stow-admin queue list` and the mutation
/// previews; the selector rides the query string flattened
/// (`?task_ids=…&status=&target=&crate=&older_than=&limit=`).
pub async fn list_tasks(
    namespace: &CfDurableNamespace,
    selector: &stow_types::api::QueueSelector,
) -> Result<Vec<stow_types::api::QueueTask>, SchedulerClientError> {
    let query = serde_html_form::to_string(selector)
        .map_err(|error| SchedulerClientError::BuildRequest(error.to_string()))?;
    let url = if query.is_empty() {
        SCHEDULER_TASKS_URL.to_owned()
    } else {
        format!("{SCHEDULER_TASKS_URL}?{query}")
    };
    get_json(namespace, &url).await
}

/// Scan queued roots or rewrite an unchanged waiting submission.
pub async fn script_scan(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::script_scan::Scan,
    actor: &str,
) -> Result<stow_types::api::script_scan::Page, SchedulerClientError> {
    post_json_as(
        namespace,
        &format!("{SCHEDULER_TASKS_URL}/script-scan"),
        request,
        actor,
    )
    .await
}

/// Read a stored projection or apply the operator's exact replacement.
pub async fn script_migration(
    namespace: &CfDurableNamespace,
    request: &stow_types::api::ScriptMigration,
    actor: &str,
) -> Result<stow_types::api::ScriptMigrationReport, SchedulerClientError> {
    post_json_as(
        namespace,
        &format!("{SCHEDULER_TASKS_URL}/script-migration"),
        request,
        actor,
    )
    .await
}

/// One admin mutation (`retry`, `cancel`, `promote`, `purge`) over a
/// [`QueueSelector`]; returns the affected row count.
pub async fn queue_mutation(
    namespace: &CfDurableNamespace,
    verb: &str,
    selector: &stow_types::api::QueueSelector,
    actor: &str,
) -> Result<stow_types::api::QueueMutationResult, SchedulerClientError> {
    post_json_as(
        namespace,
        &format!("{SCHEDULER_TASKS_URL}/{verb}"),
        selector,
        actor,
    )
    .await
}

/// `GET` the object and decode its JSON body.
async fn get_json<T: serde::de::DeserializeOwned>(
    namespace: &CfDurableNamespace,
    url: &str,
) -> Result<T, SchedulerClientError> {
    let mut response = fetch(namespace, Method::GET, url, None::<&String>, None).await?;
    response
        .body_mut()
        .into_json::<T>()
        .await
        .map_err(|error| SchedulerClientError::Decode(error.to_string()))
}

/// `POST` a JSON body to the object and decode its JSON answer.
async fn post_json<T: serde::de::DeserializeOwned>(
    namespace: &CfDurableNamespace,
    url: &str,
    payload: &(impl serde::Serialize + Sync + ?Sized),
) -> Result<T, SchedulerClientError> {
    let mut response = fetch(namespace, Method::POST, url, Some(payload), None).await?;
    response
        .body_mut()
        .into_json::<T>()
        .await
        .map_err(|error| SchedulerClientError::Decode(error.to_string()))
}

/// [`send_json`] carrying the verified actor on [`ACTOR_HEADER`].
async fn send_json_as(
    namespace: &CfDurableNamespace,
    url: &str,
    payload: &(impl serde::Serialize + Sync + ?Sized),
    actor: &str,
) -> Result<(), SchedulerClientError> {
    let response = fetch(namespace, Method::POST, url, Some(payload), Some(actor)).await?;
    response
        .into_body()
        .into_bytes()
        .await
        .map(|_| ())
        .map_err(|error| SchedulerClientError::Decode(error.to_string()))
}

/// [`post_json`] carrying the verified actor on [`ACTOR_HEADER`].
async fn post_json_as<T: serde::de::DeserializeOwned>(
    namespace: &CfDurableNamespace,
    url: &str,
    payload: &(impl serde::Serialize + Sync + ?Sized),
    actor: &str,
) -> Result<T, SchedulerClientError> {
    let mut response = fetch(namespace, Method::POST, url, Some(payload), Some(actor)).await?;
    response
        .body_mut()
        .into_json::<T>()
        .await
        .map_err(|error| SchedulerClientError::Decode(error.to_string()))
}

/// `POST` a JSON body whose response body carries nothing the caller reads —
/// still drained to completion so the socket returns to the in-flight pool
/// rather than stalling in it.
async fn send_json(
    namespace: &CfDurableNamespace,
    url: &str,
    payload: &(impl serde::Serialize + Sync + ?Sized),
) -> Result<(), SchedulerClientError> {
    let response = fetch(namespace, Method::POST, url, Some(payload), None).await?;
    response
        .into_body()
        .into_bytes()
        .await
        .map(|_| ())
        .map_err(|error| SchedulerClientError::Decode(error.to_string()))
}

/// [`send_json_as`] forwarding pre-serialized raw JSON bytes directly.
async fn send_raw_json_as(
    namespace: &CfDurableNamespace,
    url: &str,
    body: Bytes,
    actor: &str,
) -> Result<(), SchedulerClientError> {
    let response = fetch_body(
        namespace,
        Method::POST,
        url,
        Body::from_bytes(body),
        true,
        Some(actor),
        None,
    )
    .await?;
    response
        .into_body()
        .into_bytes()
        .await
        .map(|_| ())
        .map_err(|error| SchedulerClientError::Decode(error.to_string()))
}

/// [`post_json_as`] forwarding pre-serialized raw JSON bytes directly and
/// decoding the Durable Object's JSON answer.
async fn post_raw_json_as<T: serde::de::DeserializeOwned>(
    namespace: &CfDurableNamespace,
    url: &str,
    body: Bytes,
    actor: &str,
) -> Result<T, SchedulerClientError> {
    let mut response = fetch_body(
        namespace,
        Method::POST,
        url,
        Body::from_bytes(body),
        true,
        Some(actor),
        None,
    )
    .await?;
    response
        .body_mut()
        .into_json::<T>()
        .await
        .map_err(|error| SchedulerClientError::Decode(error.to_string()))
}

/// Resolve the stub, dispatch the request, and gate on a 2xx status — a
/// non-2xx body is read for diagnostics before the [`SchedulerClientError::Http`]
/// goes out.
async fn fetch(
    namespace: &CfDurableNamespace,
    method: Method,
    url: &str,
    payload: Option<&(impl serde::Serialize + Sync + ?Sized)>,
    actor: Option<&str>,
) -> Result<Response, SchedulerClientError> {
    fetch_forwarding(namespace, method, url, payload, actor, None).await
}

/// [`fetch`] that also forwards the caller's `User-Agent` — the one
/// header the object reads for the producer check on the anonymous
/// submit lane (stow#1605).
async fn fetch_forwarding(
    namespace: &CfDurableNamespace,
    method: Method,
    url: &str,
    payload: Option<&(impl serde::Serialize + Sync + ?Sized)>,
    actor: Option<&str>,
    user_agent: Option<&str>,
) -> Result<Response, SchedulerClientError> {
    let (body, content_type_json) = match payload {
        Some(payload) => (
            Body::from_json(payload)
                .map_err(|error| SchedulerClientError::BuildRequest(error.to_string()))?,
            true,
        ),
        None => (Body::empty(), false),
    };
    fetch_body(
        namespace,
        method,
        url,
        body,
        content_type_json,
        actor,
        user_agent,
    )
    .await
}

async fn fetch_body(
    namespace: &CfDurableNamespace,
    method: Method,
    url: &str,
    body: Body,
    content_type_json: bool,
    actor: Option<&str>,
    user_agent: Option<&str>,
) -> Result<Response, SchedulerClientError> {
    let stub = namespace
        .get_by_name(SCHEDULER_SINGLETON_NAME)
        .map_err(|error| SchedulerClientError::Stub(error.to_string()))?;
    let mut request = Request::new(body);
    *request.method_mut() = method;
    *request.uri_mut() = url
        .parse::<Uri>()
        .map_err(|error| SchedulerClientError::BuildRequest(error.to_string()))?;
    if content_type_json {
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    if let Some(actor) = actor {
        request.headers_mut().insert(
            ACTOR_HEADER,
            HeaderValue::from_str(actor)
                .map_err(|error| SchedulerClientError::BuildRequest(error.to_string()))?,
        );
    }
    if let Some(user_agent) = user_agent {
        request.headers_mut().insert(
            USER_AGENT,
            HeaderValue::from_str(user_agent)
                .map_err(|error| SchedulerClientError::BuildRequest(error.to_string()))?,
        );
    }
    let response = stub.fetch(request).await.map_err(|error| {
        let message = error.to_string();
        // A "Durable Object is overloaded" rejection is the platform's
        // own shed signal — classified apart so the error response can
        // carry the fault marker the watchdog counts (stow#888).
        if message.contains("overloaded") {
            SchedulerClientError::Overloaded {
                url: url.to_owned(),
                status: None,
                message,
            }
        } else {
            SchedulerClientError::Fetch {
                url: url.to_owned(),
                message,
            }
        }
    })?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let body = response.into_body().into_string().await.map_or_else(
            |error| format!("read scheduler error body: {error}"),
            |body| body.to_string(),
        );
        if body.contains("overloaded") {
            return Err(SchedulerClientError::Overloaded {
                url: url.to_owned(),
                status: Some(status),
                message: body,
            });
        }
        return Err(SchedulerClientError::Http {
            url: url.to_owned(),
            status,
            body,
        });
    }
    Ok(response)
}

/// Forward a bounded storage pass under the verified operator identity.
pub async fn repack_backlog(
    namespace: &CfDurableNamespace,
    page: &stow_types::api::BacklogRepack,
    actor: &str,
) -> Result<stow_types::api::BacklogSpace, SchedulerClientError> {
    post_json_as(
        namespace,
        "https://scheduler.internal/repack-backlog",
        page,
        actor,
    )
    .await
}

/// Forward a rebuild membership page under the verified operator identity.
pub async fn rebuild_membership(
    namespace: &CfDurableNamespace,
    page: &stow_types::rebuild::Membership,
    actor: &str,
) -> Result<usize, SchedulerClientError> {
    post_json_as(
        namespace,
        "https://scheduler.internal/rebuild-membership",
        page,
        actor,
    )
    .await
}
