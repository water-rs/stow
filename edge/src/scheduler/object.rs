//! Durable Object glue: routes scheduler HTTP/alarm events into the queue
//! state machine and GitHub dispatch.

use js_sys::Reflect;
use serde::{Deserialize, Serialize};
use skyzen::durable::{DurableObject, Residency};
use skyzen::routing::{CreateRouteNode, Params, Route, Router};
use skyzen::runtime::wasm::WasmEnv;
use skyzen::utils::{Json, State};
use skyzen::{Error, Result, StatusCode};
use skyzen_services::durable::{Alarm, DurableDb};
use wasm_bindgen::JsValue;

use stow_types::api::{SchedulerEvent, SchedulerResetReport};

use crate::errors::QueueError;
use crate::freeze::{self, FreezeSettings};
use crate::github_app;
use crate::scheduler::meter::{self, Meter, MeterGuard};
use crate::scheduler::queue::SchedulerSettings;
use crate::scheduler::{budget, fixture, graph_alert, producer};
use crate::scheduler::{dispatch, feed, graph, queue, routes, store};

const STOW_LOCAL_CI_URL_BINDING: &str = "STOW_LOCAL_CI_URL";
const STOW_DISPATCH_MIN_AGE_MINUTES_BINDING: &str = "STOW_DISPATCH_MIN_AGE_MINUTES";
const STOW_MAX_CONCURRENT_JOBS_BINDING: &str = "STOW_MAX_CONCURRENT_JOBS";
const STOW_MAX_CONCURRENT_MACOS_JOBS_BINDING: &str = "STOW_MAX_CONCURRENT_MACOS_JOBS";
const STOW_STALE_DISPATCH_MINUTES_BINDING: &str = "STOW_STALE_DISPATCH_MINUTES";
const STOW_MAX_QUEUE_PENDING_BINDING: &str = "STOW_MAX_QUEUE_PENDING";
const STOW_MIN_CLI_VERSION_BINDING: &str = "STOW_MIN_CLI_VERSION";
const STOW_HUMAN_DAILY_TASK_BUDGET_BINDING: &str = "STOW_HUMAN_DAILY_TASK_BUDGET";
const STOW_MIN_DISPATCH_VALUE_BINDING: &str = "STOW_MIN_DISPATCH_VALUE";
const STOW_SCHEDULER_MEMORY_LINE_BINDING: &str = "STOW_SCHEDULER_MEMORY_LINE";
const STOW_SCHEDULER_SMALL_MEMORY_LINE_BINDING: &str = "STOW_SCHEDULER_SMALL_MEMORY_LINE";
const STOW_SCHEDULER_SMALL_INCREMENT_BYTES_BINDING: &str = "STOW_SCHEDULER_SMALL_INCREMENT_BYTES";
const GITHUB_APP_ID_BINDING: &str = "GITHUB_APP_ID";
const GITHUB_APP_INSTALLATION_ID_BINDING: &str = "GITHUB_APP_INSTALLATION_ID";
const GITHUB_APP_PRIVATE_KEY_BINDING: &str = "GITHUB_APP_PRIVATE_KEY";
const GITHUB_REPO_BINDING: &str = "GITHUB_REPO";
const STOW_FREEZE_WINDOW_MINUTES_BINDING: &str = "STOW_FREEZE_WINDOW_MINUTES";
const STOW_FREEZE_MIN_OUTCOMES_BINDING: &str = "STOW_FREEZE_MIN_OUTCOMES";
const STOW_FREEZE_FAIL_PERCENT_BINDING: &str = "STOW_FREEZE_FAIL_PERCENT";

/// The status a core's [`QueueError`] answers with: a contract
/// violation or empty selector is the caller's 400, an unknown record
/// 404, a superseded report 409, a full queue or spent budget
/// 429, anything else the object's 500.
fn route_error(error: QueueError) -> Error {
    let status = match &error {
        QueueError::Invariant(_)
        | QueueError::Overflow { .. }
        | QueueError::EmptySelector
        | QueueError::PurgeRequiresAge => StatusCode::BAD_REQUEST,
        QueueError::UnknownRequest(_) => StatusCode::NOT_FOUND,
        QueueError::RequestAttemptSuperseded { .. } | QueueError::SliceReportConflict(_) => {
            StatusCode::CONFLICT
        }
        QueueError::QueueFull { .. } | QueueError::HumanDailyBudgetExhausted { .. } => {
            StatusCode::TOO_MANY_REQUESTS
        }
        QueueError::Sql(_) | QueueError::GraphExceedsBudget { .. } => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        QueueError::CiRateLimited => StatusCode::SERVICE_UNAVAILABLE,
    };
    to_error(error).set_status(status)
}

/// Ensure the isolate's graph is loaded — the wake: snapshot + log
/// tail replay, installed before anything else awaits so a concurrent
/// request never replays a log the winner has since appended to. The
/// one request that installed it then runs the post-wake `status`
/// reconcile, which re-binds own runs by title (review Q6) and rebuilds
/// external occupancy.
async fn ensure_graph<'a>(
    env: &WasmEnv,
    db: &DurableDb,
    cell: &'a graph::GraphCell,
) -> Result<graph::LoadedGraph<'a>> {
    // The wake loads under the small line in force: the operator's
    // `memory-line set` when one is stored, the binding before it.
    let setting = super::memory_line::current(db, cell)
        .await
        .map_err(to_error)?;
    let settings = binding_settings(env)?.with_memory_line(setting.as_ref());
    let loaded =
        match routes::wake_graph(db, cell, settings.small_memory_line_bytes, now_ms()).await {
            Ok(loaded) => loaded,
            Err(error @ QueueError::GraphExceedsBudget { .. }) => {
                return Err(graph_exceeds_budget(env, cell, error).await);
            }
            Err(error) => return Err(to_error(error)),
        };
    // The admission floor is a deploy binding, never persisted: every
    // wake plan and claim reads the one stamped here.
    loaded.with(|graph| graph.set_floor(settings.min_dispatch_value));
    if loaded.with(|graph| graph.freeze().is_some() && graph.inflight().0 == 0) {
        // Frozen with nothing in flight: nothing to bind or renew; leave
        // `reconcile_attempted_at = 0` so the first pass after unfreeze
        // reconciles live occupancy without spending a CI call on wake.
        let _ = cell.take_reconcile();
    } else if !loaded.with(|graph| graph.ci_waiting(now_ms())) && cell.take_reconcile() {
        // The CI `status` listing is the truth for runs a snapshot's
        // eviction could have orphaned (claims whose bindings never
        // landed). A failure leaves the replayed state: the delivery
        // stream and the stale lease repair the same drift.
        match ci_interface(env, loaded).await {
            Ok(interface) => match interface.status_runs().await {
                Ok(runs) => {
                    loaded.with(|graph| graph.reconcile_runs(&runs, now_ms()));
                    let ghcr = ghcr_config(env, loaded);
                    match routes::reconcile_missing_runs(
                        loaded,
                        db,
                        &interface,
                        &ghcr,
                        &runs,
                        now_ms(),
                    )
                    .await
                    {
                        Ok(outcome) if outcome.probed > 0 => {
                            tracing::info!(
                                probed = outcome.probed,
                                settled = outcome.settled,
                                renewed = outcome.renewed,
                                unapplied = outcome.unapplied,
                                "post-wake lost-delivery reconcile probed missing bound claims"
                            );
                        }
                        Ok(_) => {}
                        Err(error) => return Err(route_error(error)),
                    }
                }
                Err(error) => {
                    dispatch::retain_ci_limit(loaded, db, &error, now_ms())
                        .await
                        .map_err(route_error)?;
                    loaded.with(|graph| graph.reconcile_failed(now_ms()));
                    tracing::warn!(%error, "post-wake CI status reconcile failed — keeping replayed state");
                }
            },
            Err(error) => {
                loaded.with(|graph| graph.reconcile_failed(now_ms()));
                tracing::warn!(%error, "post-wake CI status reconcile failed — keeping replayed state");
            }
        }
        // Living runs just renewed their leases above; reclaim any
        // already-expired leases in memory so a cold wake while frozen or
        // paused neither displays dead runs nor re-arms spurious alarms.
        let live_settings = scheduler_settings(env, loaded)?;
        let recovered = loaded.with(|graph| graph.recover_stale_leases(&live_settings, now_ms()));
        if recovered > 0 {
            tracing::info!(
                recovered,
                "post-wake stale recovery reclaimed expired in-flight leases"
            );
        }
    }
    Ok(loaded)
}

/// One backlog admission pass (stow#1501). A failure loses nothing —
/// the entries stay stored — so it is logged and the next completion
/// or alarm retries it.
async fn admit_backlog(
    graph: graph::LoadedGraph<'_>,
    db: &DurableDb,
    settings: &SchedulerSettings,
) {
    match routes::admit_backlog(graph, db, settings).await {
        Ok(0) => {}
        Ok(admitted) => tracing::info!(admitted, "backlog entries admitted"),
        Err(error) => tracing::error!(%error, "backlog admission failed"),
    }
}

/// A wake found the graph larger than the memory line: raise the
/// alert (once per isolate) and answer with the named error, which
/// every route and the alarm return until the graph fits.
async fn graph_exceeds_budget(env: &WasmEnv, cell: &graph::GraphCell, error: QueueError) -> Error {
    tracing::error!(%error, "scheduler graph exceeds its memory line");
    if let QueueError::GraphExceedsBudget { needed, budget } = error
        && cell.take_exceeded_alert()
    {
        let outcome = match graph_alert::render(needed, budget) {
            Ok(draft) => freeze::AlertSink::opened(&EdgeAlerter::new(env.as_js()), &draft).await,
            Err(error) => freeze::notify_failed(None, format!("render the memory alert: {error}")),
        };
        tracing::error!(notify = %freeze::summarize_notify(&outcome), "memory line alert");
    }
    route_error(error)
}

/// The settings a request or the alarm runs under: the deploy
/// bindings, with the operator's stored `dispatch-cap set` replacing
/// their caps (stow#1039) and the stored `memory-line set` their memory
/// lines (stow#1501). The one place the stored settings enter — every
/// claim, free-slot count, reconcile gate, admission and status view
/// downstream reads only the settings it is handed, so a caller that
/// passes its own (a budget drive) stays authoritative. Taking the
/// loaded graph makes the order a type fact: the dispatch cap is read
/// after the wake has replayed it, and the memory lines after
/// `ensure_graph` read their row into the cell.
fn scheduler_settings(env: &WasmEnv, graph: graph::LoadedGraph<'_>) -> Result<SchedulerSettings> {
    let bindings = binding_settings(env)?;
    let super::memory_line::Cached::Read(memory_line) = graph.cell().memory_line() else {
        return Err(to_error(QueueError::Invariant(
            "settings read before the wake read the memory-line row".to_owned(),
        )));
    };
    Ok(graph.with(|graph| {
        bindings
            .with_dispatch_cap(graph.dispatch_cap())
            .with_memory_line(memory_line.as_ref())
    }))
}

/// The deploy bindings alone, with no operator setting applied — for
/// the wake's admission floor (no operator setting touches it) and the
/// budget probe, whose fixture seed wipes any stored setting before a
/// drive runs.
fn binding_settings(env: &WasmEnv) -> Result<SchedulerSettings> {
    // The local-CI dispatcher only exists beside the budget probe: a
    // deploy carrying `STOW_LOCAL_CI_URL` without the probe marker is
    // misconfigured — every scheduler route fails on it here rather
    // than let one pass reach the unauthenticated credential arm.
    if read_optional_string_binding(env, STOW_LOCAL_CI_URL_BINDING).is_some()
        && !budget_probe_enabled(env)
    {
        return Err(Error::msg(
            "STOW_LOCAL_CI_URL is set without STOW_SCHEDULER_BUDGET — \
             local-CI dispatch exists only on the mock budget-probe deploy",
        ));
    }
    let defaults = SchedulerSettings::default();
    Ok(SchedulerSettings {
        dispatch: read_optional_u32_binding(env, STOW_MAX_CONCURRENT_JOBS_BINDING)?
            .map_or(defaults.dispatch, queue::Dispatch::from_max_concurrent_jobs),
        max_concurrent_macos_jobs: read_optional_u32_binding(
            env,
            STOW_MAX_CONCURRENT_MACOS_JOBS_BINDING,
        )?
        .unwrap_or(defaults.max_concurrent_macos_jobs),
        dispatch_min_age_minutes: read_optional_u32_binding(
            env,
            STOW_DISPATCH_MIN_AGE_MINUTES_BINDING,
        )?
        .unwrap_or(defaults.dispatch_min_age_minutes),
        stale_dispatch_minutes: read_optional_u32_binding(
            env,
            STOW_STALE_DISPATCH_MINUTES_BINDING,
        )?
        .unwrap_or(defaults.stale_dispatch_minutes),
        max_queue_pending: read_optional_u32_binding(env, STOW_MAX_QUEUE_PENDING_BINDING)?
            .unwrap_or(defaults.max_queue_pending),
        human_daily_task_budget: read_optional_u32_binding(
            env,
            STOW_HUMAN_DAILY_TASK_BUDGET_BINDING,
        )?
        .unwrap_or(defaults.human_daily_task_budget),
        min_dispatch_value: read_optional_i64_binding(env, STOW_MIN_DISPATCH_VALUE_BINDING)?
            .unwrap_or(defaults.min_dispatch_value),
        memory_line_bytes: read_optional_bytes_binding(env, STOW_SCHEDULER_MEMORY_LINE_BINDING)?
            .unwrap_or(defaults.memory_line_bytes),
        small_memory_line_bytes: read_optional_bytes_binding(
            env,
            STOW_SCHEDULER_SMALL_MEMORY_LINE_BINDING,
        )?
        .unwrap_or(defaults.small_memory_line_bytes),
        small_increment_bytes: read_optional_bytes_binding(
            env,
            STOW_SCHEDULER_SMALL_INCREMENT_BYTES_BINDING,
        )?
        .unwrap_or(defaults.small_increment_bytes),
    })
}

/// An optional byte-count binding: a nonnegative decimal integer, read
/// as the `i64` helper reads it.
fn read_optional_bytes_binding(env: &WasmEnv, binding_name: &str) -> Result<Option<u64>> {
    Ok(read_optional_i64_binding(env, binding_name)?
        .map(|bytes| u64::try_from(bytes).expect("the i64 reader refuses a negative value")))
}

/// The trip thresholds the failure-rate window and the cost budgets are
/// evaluated with — same binding-with-default shape as the scheduler
/// tunables.
fn freeze_settings(env: &WasmEnv) -> Result<FreezeSettings> {
    let defaults = FreezeSettings::default();
    Ok(FreezeSettings {
        window_minutes: read_optional_u32_binding(env, STOW_FREEZE_WINDOW_MINUTES_BINDING)?
            .unwrap_or(defaults.window_minutes),
        min_outcomes: read_optional_u32_binding(env, STOW_FREEZE_MIN_OUTCOMES_BINDING)?
            .unwrap_or(defaults.min_outcomes),
        fail_percent: read_optional_u32_binding(env, STOW_FREEZE_FAIL_PERCENT_BINDING)?
            .unwrap_or(defaults.fail_percent),
    })
}

/// `freeze::AlertSink` over the edge's one alert channel — the
/// `send_email` notify (`crate::email::EdgeAlerter`). A missing
/// binding degrades to a `Disabled` outcome instead of erroring, so a
/// transition always lands its record. The `incident` issue record is
/// the #450 watchdog's: it reads this object's freeze state and its
/// transition log over the admin route, because the edge's App token
/// has no `issues` grant and will not get one.
type EdgeAlerter = crate::email::EdgeAlerter;

#[derive(Debug, Default, Serialize, Deserialize)]
#[skyzen::durable_object]
pub struct Scheduler {
    /// The in-memory graph — `None` until the first touch wakes it
    /// (stow#878). Serde never sees it: a rehydrated object replays
    /// the store like a fresh isolate.
    #[serde(skip)]
    graph: graph::GraphCell,
    /// Immutable routes belong to this object instance, not one invocation.
    /// The framework injects request-scoped bindings into each request.
    #[serde(skip)]
    router: std::cell::OnceCell<Router>,
}

impl DurableObject for Scheduler {
    /// Every byte of the scheduler's state lives in its SQLite store;
    /// the struct holds only the in-memory graph. Without this skyzen
    /// would persist the struct as a blob and read it back before any
    /// route runs, so a change to its fields would keep the object —
    /// and the store reset — from waking (stow#958).
    const PERSIST: bool = false;

    fn fetch(&self) -> Router {
        // The Durable Object runs in its own isolate; the exported fetch
        // goes through this method before the router responds, so this is
        // where its logging gets installed.
        #[cfg(target_arch = "wasm32")]
        crate::console_log::init();
        self.router.get_or_init(|| self.build_router()).clone()
    }
}

impl Scheduler {
    fn build_router(&self) -> Router {
        Route::new((
            // Grouped to stay under the router's route-tuple arity —
            // the URLs are unchanged.
            "/tasks".route((
                "".at(list_tasks),
                "/submit".post(submit_tasks),
                "/submit/trusted".post(submit_tasks_trusted),
                "/submit/ids".post(submit_tasks_by_id),
                "/retry".post(queue_retry),
                "/cancel".post(queue_cancel),
                "/promote".post(queue_promote),
                "/purge".post(queue_purge),
            )),
            // The build run's lifecycle channel (stow#876): the
            // webhook forwards a `build-crate.yml` run's verified
            // `completed` delivery to `complete-run`, and to
            // `run-update` the `in_progress` delivery of a run the
            // scheduler did not dispatch — external occupancy is
            // delivery-tracked (stow#940); both fence on the queue
            // row's bound generation.
            "/tasks/complete-run".post(complete_run),
            "/tasks/run-update".post(apply_task_run_update),
            // The human request lane (stow#428): admit deduplicates on
            // the request id and dispatches `resolve-request.yml`;
            // `outcome` is the resolve job's report channel and
            // `run-update` the webhook's `workflow_run` lifecycle events
            // for that run — the record's status is what
            // `GET /api/v1/requests/{id}` serves.
            "/requests".route((
                "".post(admit_request),
                "/{request_id}".at(read_request),
                "/{request_id}/outcome".post(apply_request_outcome),
                "/{request_id}/run-update".post(apply_request_run_update),
            )),
            "/status".at(status),
            "/admin/status".at(admin_status),
            "/index/published".post(record_published_index),
            "/reset".post(reset_scheduler),
            // The workerd budget probe — gated on the
            // `STOW_SCHEDULER_BUDGET` deploy var, which only mock stacks
            // carry; production requests hit the guard and 404.
            "/budget".post(scheduler_budget),
            "/budget/seed".post(scheduler_budget_seed),
            "/budget/rearm".post(scheduler_budget_rearm),
            "/budget/ledger".at(scheduler_budget_ledger),
            // Trusted demand batches — #522's demand input; reached
            // from `POST /api/v1/admin/scheduler/demand`.
            "/demand".post(scheduler_demand),
            // The hourly demand feed's durable staging/delivery
            // surface (stow#523): `begin`/`page`/`complete` freeze one
            // closed-hour Analytics Engine response into bounded
            // immutable pages; `deliver` replays the next original
            // page into the demand ledger and `status` is the resume
            // cursor. All reached from
            // `POST /api/v1/admin/scheduler/demand-feed/*`.
            "/demand-feed".route((
                "/begin".post(demand_feed_begin),
                "/page".post(demand_feed_page),
                "/complete".post(demand_feed_complete),
                "/cleanup".post(demand_feed_cleanup),
                "/deliver".post(demand_feed_deliver),
                "/status".at(demand_feed_status),
            )),
            // A nested Route under the root — the outer tuple caps at
            // 15 nodes.
            Route::new((
                "/dispatch-freeze"
                    .at(read_dispatch_freeze)
                    .post(write_dispatch_freeze),
                // The operator's runtime dispatch caps (stow#1039):
                // reached from `GET`/`POST /api/v1/admin/dispatch-cap`.
                "/dispatch-cap"
                    .at(read_dispatch_cap)
                    .post(write_dispatch_cap),
                // The operator's dispatch rate bound (stow#1568):
                // reached from `GET`/`POST /api/v1/admin/dispatch-rate`.
                "/dispatch-rate"
                    .at(read_dispatch_rate)
                    .post(write_dispatch_rate),
                // The operator's release multiplier (stow#1012):
                // reached from `GET`/`POST /api/v1/admin/release-priority`.
                "/release-priority"
                    .at(read_release_priority)
                    .post(write_release_priority),
                // The operator's minimum CLI version (stow#1605):
                // reached from `GET`/`POST /api/v1/admin/min-cli-version`.
                "/min-cli-version"
                    .at(read_min_cli_version)
                    .post(write_min_cli_version),
                // The operator's DO SQL cost budget: reached from
                // `GET`/`POST /api/v1/admin/cost-budget`.
                "/cost-budget".at(read_cost_budget).post(write_cost_budget),
                // The operator's memory lines (stow#1501): reached from
                // `GET`/`POST /api/v1/admin/memory-line`, and served
                // without a wake.
                "/memory-line".at(read_memory_line).post(write_memory_line),
                // The edge's health probe (stow#860): one read of held
                // state, reached from `GET /api/v1/scheduler/health`.
                "/health".at(health),
                // The newreleases.io wake (stow#880): the edge
                // forwards a verified `rust-lang/rust` release, and
                // the object dispatches `preheat-admin.yml` for its
                // claimed rustc.
                "/preheat/release".post(preheat_release),
                // The edge's Cron Trigger (stow#1100): the Worker's
                // scheduled handler names one due periodic workflow,
                // and the object dispatches it on `main`.
                "/periodic/dispatch".post(periodic_dispatch),
                // External enterprise GitHub-hosted runner occupancy snapshot
                // (stow#1819) for dynamic runner-slot yielding.
                "/enterprise/occupancy".post(apply_enterprise_occupancy),
            )),
        ))
        // The alarm endpoint runs without the router's middleware, so it
        // carries its own handle to the graph.
        .on_alarm({
            let graph = self.graph.clone();
            move |env: WasmEnv, db: DurableDb, alarm: Alarm, residency: Residency| {
                run_alarm(graph.clone(), env, db, alarm, residency)
            }
        })
        // Route middleware, not a router layer: skyzen checks at build
        // time that every extractor's provider sits on its route.
        .with(State(self.graph.clone()))
        .build()
        .layer(MeterGuard::new(self.graph.clone()))
    }
}

/// `POST /reset` — the only endpoint that may issue DDL on the queue
/// database. Reached from `POST /api/v1/admin/scheduler/reset`, which
/// `stow-admin scheduler reset --yes` invokes. Drops every store object
/// and re-executes `schema.sql`, then appends one `StoreReset` row
/// attributed to the requesting run; the in-memory graph is dropped
/// with the store, so the next request wakes an empty one. The alarm
/// is cleared — nothing is left to wake for.
async fn reset_scheduler(
    State(graph): State<graph::GraphCell>,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
) -> Result<Json<SchedulerResetReport>> {
    let report = store::reset(&db).await.map_err(to_error)?;
    // The reset dropped every row that could have named the run behind
    // it, so the fresh log's first row does (stow#955).
    store::append_events(
        &db,
        Some(&actor.0),
        &[stow_types::api::SchedulerEvent::StoreReset],
        now_ms(),
    )
    .await
    .map_err(to_error)?;
    graph.clear();
    arm_alarm_cached(&alarm, &graph, queue::AlarmPlan::Delete)
        .await
        .map_err(to_error)?;
    tracing::warn!(dropped = report.dropped, "scheduler store reset");
    Ok(Json(report))
}

/// `POST /budget/seed` — load the production-shaped fixture through the
/// operator path. Reached from `POST /api/v1/admin/scheduler/budget/seed`.
/// Answers only on deploys carrying `STOW_SCHEDULER_BUDGET=1` — the mock
/// stack's `Skyzen.mock.toml` sets it; production never does.
async fn scheduler_budget_seed(
    env: WasmEnv,
    State(graph): State<graph::GraphCell>,
    db: DurableDb,
    Json(request): Json<stow_types::api::SchedulerSeedRequest>,
) -> Result<Json<stow_types::api::SchedulerSeedReport>> {
    if !budget_probe_enabled(&env) {
        return Err(
            Error::msg("scheduler budget probe is not enabled on this deploy")
                .set_status(StatusCode::NOT_FOUND),
        );
    }
    let shape = fixture::FixtureShape {
        queue_rows: request
            .queue_rows
            .unwrap_or(stow_types::fixture::FixtureShape::PRODUCTION.queue_rows),
    };
    Ok(Json(
        fixture::seed(&db, &graph, shape, &binding_settings(&env)?, now_ms())
            .await
            .map_err(to_error)?,
    ))
}

/// `POST /budget/rearm` — re-arm the seeded fixture's in-flight tasks
/// the callback lane's deliveries resolved and answer every armed one
/// (stow#833). Same guard as the seed endpoint; a request naming another fixture size than the seeded
/// one is a 409, since its run ids would not be the store's.
/// Reached from `POST /api/v1/admin/scheduler/budget/rearm`.
async fn scheduler_budget_rearm(
    env: WasmEnv,
    State(graph): State<graph::GraphCell>,
    db: DurableDb,
    Json(request): Json<stow_types::api::SchedulerRearmRequest>,
) -> Result<Json<stow_types::api::SchedulerRearmReport>> {
    if !budget_probe_enabled(&env) {
        return Err(
            Error::msg("scheduler budget probe is not enabled on this deploy")
                .set_status(StatusCode::NOT_FOUND),
        );
    }
    // The seeded shape rides the snapshot head — the graph answers it
    // without a store statement, keeping the probe inside the
    // appends-only-between-checkpoints rule (stow#931).
    let graph = ensure_graph(&env, &db, &graph).await?;
    let seeded = graph.with(|graph| graph.seeded_rows).ok_or_else(|| {
        Error::msg("no fixture was seeded — nothing to re-arm").set_status(StatusCode::CONFLICT)
    })?;
    if seeded != request.queue_rows {
        return Err(Error::msg(format!(
            "re-arm names a {}-row fixture, but the store was seeded at {seeded} rows",
            request.queue_rows
        ))
        .set_status(StatusCode::CONFLICT));
    }
    // Re-arming reopens the resolved runs and rebinds them: the
    // graph binds all thirty in-flight runs again with no
    // completion recorded.
    fixture::rearm(
        &db,
        graph,
        fixture::FixtureShape { queue_rows: seeded },
        now_ms(),
    )
    .await
    .map_err(to_error)?;
    let armed: Vec<u32> = (0..stow_types::fixture::FixtureShape::IN_FLIGHT_ROWS).collect();
    Ok(Json(stow_types::api::SchedulerRearmReport { armed }))
}

/// `POST /budget` — replay every drive under the metering backend and
/// return the real `rowsRead`/`rowsWritten` per route. Same guard as the
/// seed endpoint. Reached from `POST /api/v1/admin/scheduler/budget`.
async fn scheduler_budget(
    env: WasmEnv,
    State(graph): State<graph::GraphCell>,
    db: DurableDb,
    alarm: Alarm,
    Json(request): Json<stow_types::api::SchedulerBudgetRequest>,
) -> Result<Json<stow_types::api::SchedulerBudgetReport>> {
    if !budget_probe_enabled(&env) {
        return Err(
            Error::msg("scheduler budget probe is not enabled on this deploy")
                .set_status(StatusCode::NOT_FOUND),
        );
    }
    let settings = binding_settings(&env)?;
    Ok(Json(
        budget::run(&db, &graph, &settings, &env, &alarm, &request)
            .await
            .map_err(to_error)?,
    ))
}

/// `GET /budget/ledger` — the per-operation billed rows the meter booked
/// since the last reset (stow#773). Same guard as the seed endpoint.
/// Reached from `GET /api/v1/admin/scheduler/budget/ledger`.
async fn scheduler_budget_ledger(
    env: WasmEnv,
    State(graph): State<graph::GraphCell>,
    db: DurableDb,
) -> Result<Json<stow_types::api::SchedulerLedger>> {
    if !budget_probe_enabled(&env) {
        return Err(
            Error::msg("scheduler budget probe is not enabled on this deploy")
                .set_status(StatusCode::NOT_FOUND),
        );
    }
    // The ledger lives on the graph: a freshly woken isolate loads it
    // first, like every other route that reads the graph.
    let graph = ensure_graph(&env, &db, &graph).await?;
    Ok(Json(meter::ledger(graph)))
}

/// Whether this deploy carries the budget probe — `STOW_SCHEDULER_BUDGET=1`,
/// the mock stack only. The probe routes answer and the meter books its
/// per-operation ledger only then.
pub(super) fn budget_probe_enabled(env: &WasmEnv) -> bool {
    read_optional_string_binding(env, budget::BUDGET_PROBE_BINDING)
        .is_some_and(|value| value == "1")
}

/// `POST /demand` — trusted demand batches (stow#522 I7). Reached only
/// through `POST /api/v1/admin/scheduler/demand`; never a request path.
async fn scheduler_demand(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(request): Json<stow_types::api::SchedulerDemandRequest>,
) -> Result<Json<stow_types::api::SchedulerDemandReport>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let (now_ms, settings) = alarm_inputs(&env, graph)?;
    let (report, plan) = routes::demand(graph, &db, &request, &settings, Some(&actor.0), now_ms)
        .await
        .map_err(route_error)?;
    // A folded batch can raise a queue row over the admission floor
    // (or clear its age gate) — arm the plan the shared pass decided,
    // an exact replay included: a replay repairs a schedule a
    // previously lost response never armed, and an under-floor queue
    // arms nothing (stow#525).
    arm_alarm_cached(&alarm, graph.cell(), plan)
        .await
        .map_err(|error| {
            let error = to_error(error);
            tracing::error!(%error, "scheduler demand schedule_alarm failed");
            error
        })?;
    Ok(Json(report))
}

/// The feed's clock — `js_sys::Date::now()` seconds, same source as
/// `alarm_inputs`.
fn feed_now_secs() -> i64 {
    #[allow(clippy::cast_possible_truncation)]
    let now_ms = js_sys::Date::now() as i64;
    now_ms / 1_000
}

/// `POST /demand-feed/begin` — open or rotate the hour's staging
/// attempt (stow#523).
async fn demand_feed_begin(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    actor: Actor,
    Json(request): Json<stow_types::api::DemandFeedBeginRequest>,
) -> Result<Json<stow_types::api::DemandFeedBeginReport>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    routes::feed_begin(graph, &db, &request.hour, &actor.0, feed_now_secs())
        .await
        .map(Json)
        .map_err(demand_feed_error)
}

/// `POST /demand-feed/page` — stage one bounded immutable page.
async fn demand_feed_page(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    actor: Actor,
    Json(request): Json<stow_types::api::DemandFeedPageRequest>,
) -> Result<Json<serde_json::Value>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    routes::feed_page(graph, &db, &request, &actor.0, feed_now_secs())
        .await
        .map_err(demand_feed_error)?;
    Ok(Json(serde_json::json!({"staged": true})))
}

/// `POST /demand-feed/complete` — the completion barrier: freeze the
/// hour once every page of its generation is staged and the manifest
/// matches.
async fn demand_feed_complete(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    actor: Actor,
    Json(request): Json<stow_types::api::DemandFeedCompleteRequest>,
) -> Result<Json<serde_json::Value>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    routes::feed_complete(graph, &db, &request, &actor.0, feed_now_secs())
        .await
        .map_err(demand_feed_error)?;
    Ok(Json(serde_json::json!({"complete": true})))
}

/// `POST /demand-feed/cleanup` — retire one bounded chunk of the
/// hour's dead page rows (obsolete generations or a delivered hour's
/// acknowledged payloads). Explicit event work, never a timer.
async fn demand_feed_cleanup(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    actor: Actor,
    Json(request): Json<stow_types::api::DemandFeedCleanupRequest>,
) -> Result<Json<stow_types::api::DemandFeedCleanupReport>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    routes::feed_cleanup(graph, &db, &request.hour, &actor.0, feed_now_secs())
        .await
        .map(Json)
        .map_err(demand_feed_error)
}

/// `POST /demand-feed/deliver` — replay the next undelivered original
/// page into the demand ledger, then arm the plan the shared pass
/// decided — the same probe/rearm `/demand` performs.
async fn demand_feed_deliver(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(request): Json<stow_types::api::DemandFeedDeliverRequest>,
) -> Result<Json<stow_types::api::DemandFeedDeliverReport>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let (now_ms, settings) = alarm_inputs(&env, graph)?;
    let (report, plan) =
        routes::feed_deliver(graph, &db, &request.hour, &settings, &actor.0, now_ms)
            .await
            .map_err(demand_feed_error)?;
    arm_alarm_cached(&alarm, graph.cell(), plan)
        .await
        .map_err(|error| {
            let error = to_error(error);
            tracing::error!(%error, "demand feed deliver schedule_alarm failed");
            error
        })?;
    Ok(Json(report))
}

/// `GET /demand-feed/status` — the durable resume cursor.
async fn demand_feed_status(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::DemandFeedStatus>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    Ok(Json(graph.with(|graph| feed::feed_status(graph))))
}

/// Map a feed [`QueueError`] — contract violations are 400s like
/// `/demand`'s, storage failures 500s.
fn demand_feed_error(error: QueueError) -> Error {
    let status = match &error {
        QueueError::Invariant(_) | QueueError::Overflow { .. } => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    to_error(error).set_status(status)
}

/// `POST /tasks/submit` — the anonymous-lane submit. The pending-depth
/// cap refuses miss-lane batches once the queue is full, and human-lane
/// tasks spend against the daily budget; either refusal answers 429.
async fn submit_tasks(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    user_agent: crate::scheduler_client::UserAgent,
    Json(trees): Json<Vec<stow_types::api::SubmissionTree>>,
) -> Result<Json<InsertedResponse>> {
    // Only the stow CLI submits here (stow#1605): a CLI below the
    // operator's minimum version mints trees no build can reproduce,
    // so it is refused before its tree reaches the graph — on the
    // graph the submit loads anyway.
    let loaded = ensure_graph(&env, &db, &graph).await?;
    let deployed = deployed_min_cli_version(&env)?;
    let minimum = loaded.with(|graph| graph.min_cli_version(&deployed));
    if let Err(refusal) = producer::check(user_agent.0.as_deref(), &minimum) {
        tracing::info!(%refusal, "refused a submission from an outdated or unidentified producer");
        return Err(Error::msg(refusal.to_string()).set_status(StatusCode::UPGRADE_REQUIRED));
    }
    submit(&graph, &env, &db, &alarm, &trees, true, None).await
}

/// `POST /tasks/submit/trusted` — the same submit minus the
/// pending-depth cap: callers reached it through the edge's repo-writer
/// trust check, so a full queue must not turn their work away.
async fn submit_tasks_trusted(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(trees): Json<Vec<stow_types::api::SubmissionTree>>,
) -> Result<Json<InsertedResponse>> {
    submit(&graph, &env, &db, &alarm, &trees, false, Some(&actor.0)).await
}

/// `POST /tasks/submit/ids` — the trusted submit-by-id lane (stow#588):
/// the missed lane promotes an admitted miss by its exact task id; the
/// scheduler rebuilds each subgraph from its node store (never a
/// re-mint) and reports the ids it does not hold as `unknown`. The
/// pending-depth cap does not apply — the edge's repo-writer trust
/// check is the bound — but a frozen queue still refuses.
async fn submit_tasks_by_id(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(body): Json<stow_types::api::SubmitTaskIdsRequest>,
) -> Result<Json<stow_types::api::SubmitTaskIdsResponse>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    if graph.with(|graph| graph.freeze().is_some()) {
        return Err(Error::msg("dispatch is frozen").set_status(StatusCode::SERVICE_UNAVAILABLE));
    }
    let (inserted, unknown) = routes::submit_ids(graph, &db, &body.tasks, Some(&actor.0), now_ms())
        .await
        .map_err(route_error)?;
    let outcome = queue::SubmitTaskIdsOutcome { inserted, unknown };
    if !outcome.unknown.is_empty() {
        tracing::info!(
            unknown = outcome.unknown.len(),
            "submit-by-id: node store misses"
        );
    }
    // Same hand-off as submit: the promoted rows sit behind the
    // dispatch age gate, so the first pass after a submit stays the
    // alarm's (stow#940).
    schedule_alarm(&env, &db, &alarm, graph.cell()).await?;
    Ok(Json(stow_types::api::SubmitTaskIdsResponse {
        submitted: u32::try_from(body.tasks.len()).map_err(|_| {
            to_error("submit-ids task count exceeds u32").set_status(StatusCode::PAYLOAD_TOO_LARGE)
        })?,
        inserted: outcome.inserted,
        unknown: outcome.unknown,
    }))
}

async fn submit(
    graph: &graph::GraphCell,
    env: &WasmEnv,
    db: &DurableDb,
    alarm: &Alarm,
    trees: &[stow_types::api::SubmissionTree],
    enforce_pending_cap: bool,
    actor: Option<&str>,
) -> Result<Json<InsertedResponse>> {
    let graph = ensure_graph(env, db, graph).await?;
    let settings = scheduler_settings(env, graph)?;
    if !enforce_pending_cap && graph.with(|graph| graph.freeze().is_some()) {
        return Err(Error::msg("dispatch is frozen").set_status(StatusCode::SERVICE_UNAVAILABLE));
    }
    // The pending-depth cap gates miss-lane trees only — trusted and
    // human lanes arrive through their own bound — and every tree's
    // Submit parts land in one turn before the merge: the single
    // transaction the ack follows.
    let routes::Submitted {
        inserted,
        unpublished: unpublished_ids,
        backlogged,
    } = routes::submit(
        graph,
        db,
        &settings,
        trees,
        enforce_pending_cap,
        actor,
        now_ms(),
    )
    .await
    .map_err(route_error)?;
    if !backlogged.is_empty() {
        tracing::warn!(
            trees = backlogged.len(),
            "submission stored in the backlog: the memory lines are full"
        );
    }
    // The first pass after a submit stays the alarm's (stow#940):
    // submitted rows sit behind the dispatch min-age gate, so an
    // inline pass would claim nothing now — the submit answers once
    // the queue write lands instead of holding the client through a
    // pass that cannot make progress. `next_alarm` decides whether a
    // wake can make progress at all: a submit whose rows all sit
    // behind unmet gates arms nothing, while a stale in-flight lease
    // still arms at its expiry (stow#444).
    schedule_alarm(env, db, alarm, graph.cell()).await?;
    Ok(Json(InsertedResponse {
        inserted,
        unpublished_ids,
    }))
}

/// The trusted submit lane refuses while the freeze is engaged — a
/// cost trip means the account is over budget, so even enqueues that
/// would merely wait are declined with the freeze reason. Anonymous
/// submits stay open: a miss costs nothing until it dispatches, and
/// dropping it would just blind the queue.
fn refuse_if_frozen(graph: graph::LoadedGraph<'_>) -> Result<()> {
    if let Some(record) = graph.with(|graph| graph.freeze().cloned()) {
        let reason = format!(
            "dispatch is frozen ({})",
            freeze::summarize_trigger(&record.trigger)
        );
        return Err(Error::msg(reason).set_status(StatusCode::SERVICE_UNAVAILABLE));
    }
    Ok(())
}

/// `POST /tasks/complete-run` — the edge's webhook route forwards a
/// `build-crate.yml` run's verified `completed` delivery here; the
/// report carries the task id and outcome but no attempt, which
/// `complete_run` resolves against the live row.
///
/// A completion for a task the queue never held answers 404, not 500 —
/// the report references nothing real. A row whose live attempt or
/// status no longer matches what the event describes answers 409 — the
/// row moved on, and the webhook logs both rather than propagating
/// them: a retried delivery changes nothing about a row that already
/// moved.
async fn complete_run(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    Json(report): Json<stow_types::api::WorkflowRunComplete>,
) -> Result<Json<OkResponse>> {
    complete_run_pass(&graph, &env, &db, &alarm, &report).await?;
    Ok(Json(OkResponse { ok: true }))
}

/// The claims one completion's inline pass may take: one concurrent
/// `workflow_dispatch` round — `MAX_OUTBOUND_INFLIGHT` — so the
/// webhook's answer lands inside GitHub's 10 s delivery timeout.
/// Anything still claimable past it arms the alarm at `now`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "MAX_OUTBOUND_INFLIGHT is the small constant 4"
)]
const COMPLETION_CLAIM_BOUND: u32 = crate::fetch_guard::MAX_OUTBOUND_INFLIGHT as u32;

/// The completion's work, shared with the budget probe's
/// `complete-run` drives so they price the route's whole pass.
/// Returns the task ids the inline pass claimed.
///
/// The completion frees a slot, so this request — not the alarm —
/// runs the dispatch pass (stow#940): the `RunFinished` row and the
/// pass's `Claims` row land in ONE append before the fan-out, the
/// POSTs run as one bounded round under the outbound pool, the
/// bindings settle, and only then does the response go out — nothing
/// outlives it (stow#444). The freeze, the breaker and every claim
/// rule apply exactly as in the alarm's pass — it is the same code.
pub(super) async fn complete_run_pass(
    graph: &graph::GraphCell,
    env: &WasmEnv,
    db: &DurableDb,
    alarm: &Alarm,
    report: &stow_types::api::WorkflowRunComplete,
) -> Result<Vec<String>> {
    let graph = ensure_graph(env, db, graph).await?;
    let settings = scheduler_settings(env, graph)?;
    let now = now_ms();
    let mut verified_report = report.clone();
    // Evidence is read from GitHub, never accepted from the serving edge.
    verified_report.source_failure = None;
    if !report.success && !report.cancelled && !graph.with(|graph| graph.ci_waiting(now_ms())) {
        let verification = async {
            let run_id = report
                .github_run_id
                .parse::<u64>()
                .map_err(|error| dispatch::DispatchError::Response(error.to_string()))?;
            ci_interface(env, graph)
                .await
                .map_err(|error| dispatch::DispatchError::TokenMint(error.to_string()))?
                .source_failure_verification(stow_types::records::BuildRun {
                    run_id,
                    run_attempt: report.github_run_attempt,
                })
                .await
        }
        .await;
        match verification {
            Ok(proof) => verified_report.source_failure = proof,
            Err(error) => {
                dispatch::retain_ci_limit(graph, db, &error, now_ms())
                    .await
                    .map_err(to_error)?;
                tracing::warn!(%error, "source failure unverified; counting infrastructure failure");
            }
        }
    }
    let report = &verified_report;
    let outcome = routes::complete_run(graph, db, report, now)
        .await
        .map_err(route_error)?;
    match outcome {
        // An external run's finish frees its runner-family occupancy
        // just as an own run's frees its slot, so both claim inline.
        graph::FinishOutcome::Applied
        | graph::FinishOutcome::Parked
        | graph::FinishOutcome::External => {}
        graph::FinishOutcome::Stale => {
            tracing::info!(
                task_id = %report.task_id,
                run_id = %report.github_run_id,
                "workflow_run completion names a run no row or external record holds"
            );
            schedule_alarm(env, db, alarm, graph.cell()).await?;
            return Ok(Vec::new());
        }
    }
    // A completion may have freed room under the memory lines: admit
    // what waits in the backlog before claiming.
    admit_backlog(graph, db, &settings).await;
    if graph.with(|graph| graph.freeze().is_some()) {
        let recovered = graph.with(|graph| graph.recover_stale_leases(&settings, now_ms()));
        if recovered > 0 {
            tracing::info!(
                recovered,
                "dispatch frozen — reclaimed expired in-flight leases on completion"
            );
        }
        schedule_alarm(env, db, alarm, graph.cell()).await?;
        return Ok(Vec::new());
    }
    // The completion freed a slot, so this request claims one
    // concurrent round inline — never the status reconcile: its
    // listing calls plus a POST round could carry the webhook past
    // GitHub's 10 s delivery window, and a due reconcile arms the
    // alarm via `wake_plan` instead. A pass failure here loses
    // nothing durable — log it, arm the alarm to retry, and still
    // answer 200 (stow#940).
    match dispatch_pass(
        graph.cell(),
        env,
        db,
        &settings,
        COMPLETION_CLAIM_BOUND,
        PassReconcile::Never,
    )
    .await
    {
        Ok(claimed) => {
            schedule_alarm(env, db, alarm, graph.cell()).await?;
            Ok(claimed)
        }
        Err(error) => {
            tracing::error!(%error, "complete-run inline dispatch pass failed — the alarm retries it");
            schedule_alarm(env, db, alarm, graph.cell()).await?;
            Ok(Vec::new())
        }
    }
}

/// `POST /tasks/run-update` — the webhook's `in_progress` delivery,
/// which since stow#940 only a run the scheduler did not dispatch
/// sends: its occupancy records here. An own run's `dispatched` →
/// `running` transition arrives through the post-wake CI-listing
/// reconcile instead.
///
/// A task the queue never held answers 404; a report naming a run the
/// row is not bound to — or a row that already moved past it —
/// answers 409, which the webhook logs rather than propagating.
async fn apply_task_run_update(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    Json(update): Json<stow_types::api::TaskRunUpdate>,
) -> Result<Json<OkResponse>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let outcome = routes::task_run_update(graph, &db, &update, now_ms())
        .await
        .map_err(route_error)?;
    match outcome {
        // Own runs change nothing persistent — the post-wake reconcile
        // restores running state (review); an external run's occupancy
        // was appended by the core.
        graph::StartOutcome::Applied
        | graph::StartOutcome::Stale
        | graph::StartOutcome::External => {}
    }
    Ok(Json(OkResponse { ok: true }))
}

/// `POST /enterprise/occupancy` — in-memory dynamic yielding from the
/// 30-minute polled snapshot of external enterprise GitHub-hosted jobs
/// (stow#1819). Re-arms the alarm when occupancy drops or queued yield clears
/// so `stow` immediately reclaims shared runner capacity.
async fn apply_enterprise_occupancy(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    Json(snapshot): Json<stow_types::api::EnterpriseOccupancySnapshot>,
) -> Result<Json<OkResponse>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let now = now_ms();
    let freed = routes::enterprise_occupancy(graph, &snapshot, now);
    if !freed || graph.with(|graph| graph.freeze().is_some()) {
        return Ok(Json(OkResponse { ok: true }));
    }
    let settings = scheduler_settings(&env, graph)?;
    let plan = routes::wake_plan(graph, &settings, now);
    arm_alarm_cached(&alarm, graph.cell(), plan)
        .await
        .map_err(|error| {
            skyzen::Error::msg(format!(
                "arm scheduler alarm after enterprise occupancy update: {error}"
            ))
        })?;
    Ok(Json(OkResponse { ok: true }))
}

/// `GET /health` — the edge's `GET /api/v1/scheduler/health` body
/// (stow#860): one request reading state the graph already holds, no
/// store access past the wake. The edge turns a `scheduler: unhealthy`
/// body into the public route's 503.
async fn health(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::SchedulerHealth>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    Ok(Json(graph.with(|graph| graph.health(now_ms()))))
}

async fn status(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::SchedulerStatus>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    Ok(Json(stow_types::api::SchedulerStatus {
        scheduler_release_tag: Some(stow_types::trusted_builder::ReleaseTag::current()),
        ..graph.with(|graph| graph.status())
    }))
}

/// `GET /admin/status` — the operator view behind `stow-admin status`.
async fn admin_status(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::AdminStatus>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let settings = scheduler_settings(&env, graph)?;
    let status = routes::admin_status(graph, &db, &settings, now_ms())
        .await
        .map_err(to_error)?;
    Ok(Json(status))
}

/// `GET /tasks` — admin queue listing; the selector arrives as the
/// request's flattened query string
/// (`?task_ids=…&status=&target=&crate=&older_than=&limit=`).
async fn list_tasks(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    skyzen::extract::Query(selector): skyzen::extract::Query<stow_types::api::QueueSelector>,
) -> Result<Json<Vec<stow_types::api::QueueTask>>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let tasks = routes::list_tasks(graph, &db, &selector, now_ms())
        .await
        .map_err(to_error)?;
    Ok(Json(tasks))
}

/// `POST /tasks/{verb}` — one admin mutation over a [`QueueSelector`].
/// The selector resolves to ids against the graph, the resolved ids
/// are the logged event, and the apply is the same event replay runs.
/// Retried and promoted rows can dispatch immediately, and a
/// cancellation frees a slot, so every non-purge verb arms the alarm
/// at `now`; its pass sends the runs, so the request's cost does not
/// scale with the free slots.
async fn apply_queue_mutation(
    graph: &graph::GraphCell,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: &str,
    op: stow_types::api::MutationKind,
    selector: stow_types::api::QueueSelector,
) -> Result<Json<stow_types::api::QueueMutationResult>> {
    let graph = ensure_graph(&env, &db, graph).await?;
    let affected = routes::mutate(graph, &db, op, &selector, Some(actor), now_ms())
        .await
        .map_err(route_error)?;
    if affected > 0 && op != stow_types::api::MutationKind::Purge {
        schedule_alarm(&env, &db, &alarm, graph.cell())
            .await
            .map_err(|error| {
                tracing::error!(%error, "scheduler mutation schedule_alarm failed");
                error
            })?;
    }
    Ok(Json(stow_types::api::QueueMutationResult { affected }))
}

async fn queue_retry(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(selector): Json<stow_types::api::QueueSelector>,
) -> Result<Json<stow_types::api::QueueMutationResult>> {
    apply_queue_mutation(
        &graph,
        env,
        db,
        alarm,
        &actor.0,
        stow_types::api::MutationKind::Retry,
        selector,
    )
    .await
}

async fn queue_cancel(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(selector): Json<stow_types::api::QueueSelector>,
) -> Result<Json<stow_types::api::QueueMutationResult>> {
    apply_queue_mutation(
        &graph,
        env,
        db,
        alarm,
        &actor.0,
        stow_types::api::MutationKind::Cancel,
        selector,
    )
    .await
}

async fn queue_promote(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(selector): Json<stow_types::api::QueueSelector>,
) -> Result<Json<stow_types::api::QueueMutationResult>> {
    apply_queue_mutation(
        &graph,
        env,
        db,
        alarm,
        &actor.0,
        stow_types::api::MutationKind::Promote,
        selector,
    )
    .await
}

async fn queue_purge(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(selector): Json<stow_types::api::QueueSelector>,
) -> Result<Json<stow_types::api::QueueMutationResult>> {
    apply_queue_mutation(
        &graph,
        env,
        db,
        alarm,
        &actor.0,
        stow_types::api::MutationKind::Purge,
        selector,
    )
    .await
}

/// `POST /requests` — the human request lane's admission, reached from
/// the edge's `POST /api/v1/requests` after Turnstile. The work itself
/// is [`admit_request_pass`], shared with the budget probe's drive.
async fn admit_request(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    Json(admission): Json<stow_types::api::RequestAdmission>,
) -> Result<Json<stow_types::api::CrateRequestStatus>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let settings = scheduler_settings(&env, graph)?;
    // `Date::now()` returns whole milliseconds well below 2^53; the
    // payload's `dispatched_at` wants unix seconds.
    #[allow(clippy::cast_possible_truncation)]
    let dispatched_at = (js_sys::Date::now() / 1_000.0) as i64;
    admit_request_pass(graph, &env, &db, &settings, &admission, dispatched_at)
        .await
        .map(Json)
}

/// The admission's work: insert the record (or answer the live one for
/// a dedup hit), probe the human-lane daily budget, and dispatch
/// `resolve-request.yml` through the same credential arm the alarm's
/// dispatch pass uses.
///
/// The dispatch runs inline — unlike a queued task it is not a row the
/// alarm can pick up later; the request id only exists in `requests`,
/// so nothing else would ever trigger the run. A dispatch failure marks
/// the record `failed` naming the error, so the caller's 5xx and a
/// later re-request's re-attempt stay consistent. The dispatch freeze
/// refuses admission outright: a cost trip means no new dispatches, and
/// a resolve run is one.
pub(super) async fn admit_request_pass(
    graph: graph::LoadedGraph<'_>,
    env: &WasmEnv,
    db: &DurableDb,
    settings: &SchedulerSettings,
    admission: &stow_types::api::RequestAdmission,
    dispatched_at: i64,
) -> Result<stow_types::api::CrateRequestStatus> {
    refuse_if_frozen(graph)?;
    let step = routes::admit_request(graph, db, settings, admission, dispatched_at, now_ms())
        .await
        .map_err(route_error)?;
    let queue::RequestAdmissionStep::Dispatch { attempt } = step else {
        // A live record already serves this request — answer it.
        return routes::request_status(graph, db, &admission.request_id, now_ms())
            .await
            .map_err(to_error)?
            .ok_or_else(|| {
                Error::msg(format!(
                    "request {} admitted no record",
                    admission.request_id
                ))
            });
    };
    let credential_source = credential_source(env)?;
    let github_repo = read_string_binding(env, GITHUB_REPO_BINDING)?;
    let dispatch_payload = stow_types::api::RequestDispatch {
        request_id: admission.request_id.clone(),
        attempt,
        run_title: stow_types::records::resolve_run_title(attempt, &admission.request_id),
        crate_name: admission.crate_name.clone(),
        version: admission.version.clone(),
        features_json: admission.features_json.clone(),
        rustc_version: admission.rustc_version.clone(),
        max_closure: admission.max_closure,
        dispatched_at,
    };
    // The same backend arm as `dispatch_pass`: the cached installation
    // token — minted inline on expiry — or the mock stack's local-CI URL.
    let pool = crate::fetch_guard::OutboundPool::new();
    let outcome = match credential_source {
        CredentialSource::LocalCi(url) => {
            dispatch::CiInterface::local_ci(&url, dispatch::CfTransport::new(pool.clone()))
                .submit_resolve(&dispatch_payload)
                .await
        }
        CredentialSource::GitHub(config) => {
            match github_app::installation_token(graph.tokens(), &config).await {
                Ok(token) => {
                    dispatch::CiInterface::github(
                        &github_repo,
                        &token.token,
                        dispatch::CfTransport::new(pool.clone()),
                    )
                    .submit_resolve(&dispatch_payload)
                    .await
                }
                Err(error) => {
                    let error = dispatch::DispatchError::TokenMint(error.to_string());
                    routes::fail_request_dispatch(
                        graph,
                        db,
                        &admission.request_id,
                        attempt,
                        &error.to_string(),
                        now_ms(),
                    )
                    .await
                    .map_err(route_error)?;
                    return Err(Error::msg(error.to_string()).set_status(StatusCode::BAD_GATEWAY));
                }
            }
        }
    };
    if let Err(error) = outcome {
        dispatch::retain_ci_limit(graph, db, &error, now_ms())
            .await
            .map_err(to_error)?;
        routes::fail_request_dispatch(
            graph,
            db,
            &admission.request_id,
            attempt,
            &error.to_string(),
            now_ms(),
        )
        .await
        .map_err(route_error)?;
        return Err(Error::msg(error.to_string()).set_status(StatusCode::BAD_GATEWAY));
    }
    routes::request_status(graph, db, &admission.request_id, now_ms())
        .await
        .map_err(to_error)?
        .ok_or_else(|| {
            Error::msg(format!(
                "request {} admitted no record",
                admission.request_id
            ))
        })
}

/// `GET /requests/{request_id}` — the request record's live status.
async fn read_request(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    params: Params,
) -> Result<Json<stow_types::api::CrateRequestStatus>> {
    let request_id = request_id_param(&params)?;
    let graph = ensure_graph(&env, &db, &graph).await?;
    routes::request_status(graph, &db, request_id, now_ms())
        .await
        .map_err(to_error)?
        .map(Json)
        .ok_or_else(|| {
            Error::msg(format!("unknown request `{request_id}`")).set_status(StatusCode::NOT_FOUND)
        })
}

/// `POST /requests/{request_id}/outcome` — the resolve job's report
/// channel (stow#428): the trusted enqueue, the per-target roots and
/// the `enqueued`/`failed` transition apply in one call, then this
/// request runs the dispatch pass the new tasks wait on (stow#940).
/// A report for an unknown record answers 404; one naming a superseded
/// attempt, 409 — the webhook logs both rather than propagating them.
async fn apply_request_outcome(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    params: Params,
    actor: Actor,
    Json(report): Json<stow_types::api::RequestOutcomeReport>,
) -> Result<Json<stow_types::api::CrateRequestStatus>> {
    let request_id = request_id_param(&params)?;
    let (status, _claimed) =
        request_outcome_pass(&graph, &env, &db, &alarm, request_id, &report, &actor.0).await?;
    Ok(Json(status))
}

/// The outcome's work, shared with the budget probe's
/// `outcome (dispatching)` drive: the report lands, then the inline
/// pass claims one concurrent round — the resolve job released a layer,
/// which is when slots sit idle (stow#940); the rest is the alarm's. Returns the record's
/// status and the claimed task ids.
pub(super) async fn request_outcome_pass(
    graph: &graph::GraphCell,
    env: &WasmEnv,
    db: &DurableDb,
    alarm: &Alarm,
    request_id: &str,
    report: &stow_types::api::RequestOutcomeReport,
    actor: &str,
) -> Result<(stow_types::api::CrateRequestStatus, Vec<String>)> {
    let graph = ensure_graph(env, db, graph).await?;
    let settings = scheduler_settings(env, graph)?;
    let status = routes::request_outcome(
        graph,
        db,
        &settings,
        request_id,
        report,
        Some(actor),
        now_ms(),
    )
    .await
    .map_err(route_error)?;
    // The enqueue's human-lane rows are eligible at once, so this
    // request fans them out itself; the pass ends before the response
    // (stow#444).
    let claimed = dispatch_pending(env, db, graph.cell(), COMPLETION_CLAIM_BOUND)
        .await
        .map_err(|error| {
            tracing::error!(%error, "scheduler request-outcome dispatch_pending failed");
            error
        })?;
    schedule_alarm(env, db, alarm, graph.cell()).await?;
    Ok((status, claimed))
}

/// `POST /requests/{request_id}/run-update` — the `workflow_run`
/// webhook's lifecycle events for a `resolve-request.yml` run.
/// `in_progress` flips `accepted` → `resolving`; `completed` is the
/// backstop that fails a still-live attempt without overwriting a
/// record its outcome route already settled. Unknown record → 404,
/// superseded attempt → 409, and an event on an already-settled record
/// is an applied no-op.
async fn apply_request_run_update(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    params: Params,
    Json(update): Json<stow_types::api::RequestRunUpdate>,
) -> Result<Json<OkResponse>> {
    let request_id = request_id_param(&params)?;
    let graph = ensure_graph(&env, &db, &graph).await?;
    routes::request_run_update(graph, &db, request_id, &update, now_ms())
        .await
        .map_err(route_error)?;
    Ok(Json(OkResponse { ok: true }))
}

/// The `{request_id}` path parameter — verbatim, the id is opaque to the
/// DO (`req-` prefix and hash legs are the edge's concern).
fn request_id_param(params: &Params) -> Result<&str> {
    params
        .get("request_id")
        .map_err(|_| Error::msg("request id is required").set_status(StatusCode::BAD_REQUEST))
}

/// The verified `actor` claim the edge forwards on
/// [`crate::scheduler_client::ACTOR_HEADER`] for every route a GitHub
/// Actions identity authenticated (stow#955). Only the edge reaches the
/// object and it builds each request itself, so the header never
/// carries a client's value. A route taking this refuses a request
/// without it — an attributed route must never write unattributed rows.
struct Actor(String);

/// An attributed route reached without [`Actor`]'s header.
#[derive(Debug, thiserror::Error)]
#[error(
    "{} is required on an attributed route",
    crate::scheduler_client::ACTOR_HEADER
)]
struct MissingActor;

impl skyzen::HttpError for MissingActor {
    fn status(&self) -> StatusCode {
        StatusCode::BAD_REQUEST
    }
}

impl skyzen::extract::Extractor for Actor {
    type Error = MissingActor;

    fn extract(
        request: &mut skyzen::Request,
    ) -> impl std::future::Future<Output = core::result::Result<Self, Self::Error>> + Send {
        let actor = request
            .headers()
            .get(crate::scheduler_client::ACTOR_HEADER)
            .and_then(|value| value.to_str().ok())
            .filter(|actor| !actor.is_empty())
            .map(|actor| Self(actor.to_owned()))
            .ok_or(MissingActor);
        std::future::ready(actor)
    }
}

/// `GET /dispatch-freeze` — the dispatch freeze's current state: the
/// flag plus the stored record (trigger and notify outcome) when
/// engaged, and the recent transitions.
async fn read_dispatch_freeze(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::DispatchFreeze>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    Ok(Json(freeze_view(graph)))
}

/// The freeze flag, record and transition history the graph holds.
fn freeze_view(graph: graph::LoadedGraph<'_>) -> stow_types::api::DispatchFreeze {
    graph.with(|graph| {
        let record = graph.freeze().cloned();
        stow_types::api::DispatchFreeze {
            enabled: record.is_some(),
            record,
            transitions: graph.freeze_transitions(),
        }
    })
}

/// `POST /dispatch-freeze` — the manual transition that is also the
/// only recovery path. Each direction sends exactly one alert, and
/// writing the state already held is a no-op so alerts never repeat.
async fn write_dispatch_freeze(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(switch): Json<stow_types::api::DispatchFreeze>,
) -> Result<Json<stow_types::api::DispatchFreeze>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let sink = EdgeAlerter::new(env.as_js());
    let action = if switch.enabled {
        freeze::FreezeAction::Freeze
    } else {
        freeze::FreezeAction::Clear
    };
    // The freeze gates `claim` on the graph — the transition applies
    // its `Freeze` event there and the route appends it (stow#878).
    let now = now_ms();
    let store = graph::GraphFreezeStore::new(graph, iso_now(), now);
    let transition = freeze::apply_transition(
        &store,
        &sink,
        action,
        stow_types::api::DispatchFreezeTrigger::Manual {
            actor: actor.0.clone(),
        },
        &iso_now(),
    )
    .await
    .map_err(to_error)?;
    routes::persist_freeze(&db, &store, Some(&actor.0), now)
        .await
        .map_err(to_error)?;
    match transition {
        freeze::FreezeTransition::Engaged(record) => {
            // While frozen the wake plan deletes the alarm once nothing
            // is in flight, or tracks the earliest in-flight lease expiry
            // so expired leases still reap and release residency.
            schedule_alarm(&env, &db, &alarm, graph.cell())
                .await
                .map_err(|error| {
                    tracing::error!(%error, "scheduler freeze schedule_alarm failed");
                    error
                })?;
            tracing::warn!(?record.notify, "dispatch freeze engaged manually");
        }
        freeze::FreezeTransition::Cleared(_) => {
            // Misses that queued during the freeze dispatch first now:
            // the plan arms the alarm at `now` and its pass sends the
            // runs, so the request's cost does not scale with the cap.
            schedule_alarm(&env, &db, &alarm, graph.cell())
                .await
                .map_err(|error| {
                    tracing::error!(%error, "scheduler unfreeze schedule_alarm failed");
                    error
                })?;
            tracing::warn!("dispatch freeze cleared manually");
        }
        freeze::FreezeTransition::Unchanged => {}
    }
    Ok(Json(freeze_view(graph)))
}

/// `GET /dispatch-cap` — the caps in force and the operator setting
/// behind them (stow#1039): until the first `set` the deploy bindings
/// alone apply.
async fn read_dispatch_cap(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::DispatchCaps>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let settings = scheduler_settings(&env, graph)?;
    Ok(Json(graph.with(|graph| graph.dispatch_cap_view(&settings))))
}

/// `POST /dispatch-cap` — the operator's `set`.
async fn write_dispatch_cap(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(set): Json<stow_types::api::DispatchCapSet>,
) -> Result<Json<stow_types::api::DispatchCaps>> {
    dispatch_cap_pass(&graph, &env, &db, &alarm, &set, &actor.0)
        .await
        .map(Json)
}

/// The `set`'s work: one `DispatchCap` event appended — in force until
/// the next `set`, there is no clear — then the wake re-plan: a raised
/// cap frees slots the queue may already wait on, so the plan arms the
/// alarm at `now` and its pass sends the runs; the request's cost does
/// not scale with the cap.
pub(super) async fn dispatch_cap_pass(
    graph: &graph::GraphCell,
    env: &WasmEnv,
    db: &DurableDb,
    alarm: &Alarm,
    set: &stow_types::api::DispatchCapSet,
    actor: &str,
) -> Result<stow_types::api::DispatchCaps> {
    let graph = ensure_graph(env, db, graph).await?;
    let now = now_ms();
    routes::commit_as(
        graph,
        db,
        Some(actor),
        &[SchedulerEvent::DispatchCap {
            setting: Box::new(stow_types::api::DispatchCapSetting {
                max_concurrent_jobs: set.max_concurrent_jobs,
                max_concurrent_macos_jobs: set.max_concurrent_macos_jobs,
                set_at: iso_now(),
                actor: actor.to_owned(),
            }),
        }],
        now,
    )
    .await
    .map_err(to_error)?;
    schedule_alarm(env, db, alarm, graph.cell()).await?;
    tracing::warn!(
        jobs = set.max_concurrent_jobs,
        macos = ?set.max_concurrent_macos_jobs,
        %actor,
        "dispatch caps set by operator"
    );
    // Built after the append, so the answer carries the caps the new
    // setting puts in force.
    let settings = scheduler_settings(env, graph)?;
    Ok(graph.with(|graph| graph.dispatch_cap_view(&settings)))
}

/// `GET /dispatch-rate` — the rate bound in force and the runs started
/// in the last minute (stow#1568).
async fn read_dispatch_rate(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::DispatchRate>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    Ok(Json(graph.with(|graph| graph.dispatch_rate_view(now_ms()))))
}

/// `POST /dispatch-rate` — the operator's `set`: one `DispatchRate`
/// event appended, in force until the next `set`, then the wake
/// re-plan: a raised or lifted bound frees claims the queue may already
/// wait on, so the plan arms the alarm and its pass sends the runs; the
/// request's cost does not scale with the rate.
async fn write_dispatch_rate(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(set): Json<stow_types::api::DispatchRateSet>,
) -> Result<Json<stow_types::api::DispatchRate>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let now = now_ms();
    routes::commit_as(
        graph,
        &db,
        Some(&actor.0),
        &[SchedulerEvent::DispatchRate {
            setting: Box::new(stow_types::api::DispatchRateSetting {
                max_runs_per_minute: set.max_runs_per_minute,
                set_at: iso_now(),
                actor: actor.0.clone(),
            }),
        }],
        now,
    )
    .await
    .map_err(to_error)?;
    schedule_alarm(&env, &db, &alarm, graph.cell()).await?;
    tracing::warn!(
        max = ?set.max_runs_per_minute,
        actor = %actor.0,
        "dispatch rate set by operator"
    );
    Ok(Json(graph.with(|graph| graph.dispatch_rate_view(now))))
}

/// `GET /release-priority` — the multiplier in force and the operator
/// setting behind it (stow#1012).
async fn read_release_priority(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::ReleasePriority>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    Ok(Json(graph.with(|graph| graph.release_priority_view())))
}

/// `POST /release-priority` — the operator's `set`: one
/// `ReleasePriority` event appended, in force until the next `set`.
/// Ranks are read at claim time, so no queue is re-keyed and the
/// route runs no dispatch pass: the alarm's next claim ranks under the
/// new multiplier.
async fn write_release_priority(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    actor: Actor,
    Json(set): Json<stow_types::api::ReleasePrioritySet>,
) -> Result<Json<stow_types::api::ReleasePriority>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    routes::commit_as(
        graph,
        &db,
        Some(&actor.0),
        &[SchedulerEvent::ReleasePriority {
            setting: Box::new(stow_types::api::ReleasePrioritySetting {
                percent: set.percent,
                set_at: iso_now(),
                actor: actor.0.clone(),
            }),
        }],
        now_ms(),
    )
    .await
    .map_err(to_error)?;
    tracing::warn!(percent = set.percent, actor = %actor.0, "release priority set by operator");
    Ok(Json(graph.with(|graph| graph.release_priority_view())))
}

/// `GET /min-cli-version` — the oldest CLI whose reports are queued and
/// the operator setting behind it (stow#1605).
async fn read_min_cli_version(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::MinCliVersion>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let deployed = deployed_min_cli_version(&env)?;
    Ok(Json(
        graph.with(|graph| graph.min_cli_version_view(&deployed)),
    ))
}

/// The minimum CLI version the deploy names — `STOW_MIN_CLI_VERSION`,
/// else [`queue::DEFAULT_MIN_CLI_VERSION`] — in force until the
/// operator's `min-cli-version set`.
fn deployed_min_cli_version(env: &WasmEnv) -> Result<semver::Version> {
    read_optional_string_binding(env, STOW_MIN_CLI_VERSION_BINDING).map_or_else(
        || Ok(queue::DEFAULT_MIN_CLI_VERSION),
        |raw| {
            semver::Version::parse(&raw).map_err(|error| {
                Error::msg(format!(
                    "parse binding '{STOW_MIN_CLI_VERSION_BINDING}' as a version: {error}"
                ))
            })
        },
    )
}

/// `POST /min-cli-version` — the operator's `set`: one `MinCliVersion`
/// event appended, in force until the next `set`. The submit lane reads
/// it per request, so the route runs no dispatch pass.
async fn write_min_cli_version(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    actor: Actor,
    Json(set): Json<stow_types::api::MinCliVersionSet>,
) -> Result<Json<stow_types::api::MinCliVersion>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    routes::commit_as(
        graph,
        &db,
        Some(&actor.0),
        &[SchedulerEvent::MinCliVersion {
            setting: Box::new(stow_types::api::MinCliVersionSetting {
                version: set.version.clone(),
                set_at: iso_now(),
                actor: actor.0.clone(),
            }),
        }],
        now_ms(),
    )
    .await
    .map_err(to_error)?;
    tracing::warn!(version = %set.version, actor = %actor.0, "minimum CLI version set by operator");
    let deployed = deployed_min_cli_version(&env)?;
    Ok(Json(
        graph.with(|graph| graph.min_cli_version_view(&deployed)),
    ))
}

/// `GET /cost-budget` — the DO SQL cost budget in force, the operator
/// setting behind it, and today's metered row totals.
async fn read_cost_budget(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::CostBudget>> {
    let graph = ensure_graph(&env, &db, &graph).await?;
    let defaults = cost_budget_config(&env)?;
    Ok(Json(
        graph.with(|graph| graph.cost_budget_view(defaults, now_ms())),
    ))
}

/// `POST /cost-budget` — the operator's `set`: one `CostBudget` event
/// appended, in force until the next `set`. `Meter::budget_verdict`
/// reads the live graph's effective budget during the same request's
/// settle pass, so raising the budget takes effect immediately.
async fn write_cost_budget(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    actor: Actor,
    Json(set): Json<stow_types::api::CostBudgetSet>,
) -> Result<Json<stow_types::api::CostBudget>> {
    if !set.multiplier.is_finite() || set.multiplier <= 0.0 {
        return Err(skyzen::Error::msg(format!(
            "cost budget multiplier must be finite and positive, got {}",
            set.multiplier
        )));
    }
    if set.do_rows_read_monthly == Some(0) {
        return Err(skyzen::Error::msg(
            "do_rows_read_monthly must be greater than zero",
        ));
    }
    if set.do_rows_written_monthly == Some(0) {
        return Err(skyzen::Error::msg(
            "do_rows_written_monthly must be greater than zero",
        ));
    }
    let graph = ensure_graph(&env, &db, &graph).await?;
    let now = now_ms();
    routes::commit_as(
        graph,
        &db,
        Some(&actor.0),
        &[SchedulerEvent::CostBudget {
            setting: Box::new(stow_types::api::CostBudgetSetting {
                multiplier: set.multiplier,
                do_rows_read_monthly: set.do_rows_read_monthly,
                do_rows_written_monthly: set.do_rows_written_monthly,
                set_at: iso_now(),
                actor: actor.0.clone(),
            }),
        }],
        now,
    )
    .await
    .map_err(to_error)?;
    tracing::warn!(
        multiplier = set.multiplier,
        rows_read_monthly = ?set.do_rows_read_monthly,
        rows_written_monthly = ?set.do_rows_written_monthly,
        actor = %actor.0,
        "cost budget set by operator"
    );
    let defaults = cost_budget_config(&env)?;
    Ok(Json(
        graph.with(|graph| graph.cost_budget_view(defaults, now)),
    ))
}

/// `GET /memory-line` — the memory lines in force and the operator
/// setting behind them (stow#1501). No wake: it answers while the
/// graph cannot load.
async fn read_memory_line(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
) -> Result<Json<stow_types::api::MemoryLines>> {
    let view = routes::memory_lines(&db, &graph, &binding_settings(&env)?)
        .await
        .map_err(to_error)?;
    Ok(Json(view))
}

/// `POST /memory-line` — the operator's `set`: the `memory_line` row
/// written, in force from the next decision on. No wake and no graph
/// read, so a set that raises the small line is what lets a graph the
/// old line refused wake.
async fn write_memory_line(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    actor: Actor,
    Json(set): Json<stow_types::api::MemoryLineSet>,
) -> Result<Json<stow_types::api::MemoryLines>> {
    let view = routes::set_memory_lines(
        &db,
        &graph,
        &binding_settings(&env)?,
        set,
        &actor.0,
        iso_now(),
    )
    .await
    .map_err(to_error)?;
    tracing::warn!(
        normal = set.normal_line_bytes,
        small = set.small_line_bytes,
        small_increment = set.small_increment_bytes,
        actor = %actor.0,
        "memory lines set by operator"
    );
    Ok(Json(view))
}

/// `Date#toISOString` — the timestamp format the record and alert
/// bodies carry.
fn iso_now() -> String {
    js_sys::Date::new_0()
        .to_iso_string()
        .as_string()
        .expect("Date#toISOString returns a string")
}

/// After a failed completion, decide whether the trailing window trips
/// the freeze. `freeze_trip_draft` owns the graph half — the
/// already-frozen gate plus the window fold over the outcome ring —
/// which the host cost drive calls too. `apply_transition` owns the
/// one-alert-per-transition rule: a live freeze answers `Unchanged`
/// without rewriting the record or resending the alert. The alert's
/// outcome only ever lands on the record.
async fn evaluate_dispatch_freeze(
    graph: graph::LoadedGraph<'_>,
    env: &WasmEnv,
    db: &DurableDb,
    settings: &FreezeSettings,
) -> Result<()> {
    let now = now_ms();
    let Some(draft) = graph
        .with(|graph| queue::freeze_trip_draft(graph, settings, now))
        .map_err(to_error)?
    else {
        return Ok(());
    };
    let trigger = trip_trigger(env, draft, settings)?;
    let sink = EdgeAlerter::new(env.as_js());
    let store = graph::GraphFreezeStore::new(graph, iso_now(), now);
    let transition = freeze::apply_transition(
        &store,
        &sink,
        freeze::FreezeAction::Freeze,
        trigger,
        &iso_now(),
    )
    .await
    .map_err(to_error)?;
    routes::persist_freeze(db, &store, None, now)
        .await
        .map_err(to_error)?;
    if let freeze::FreezeTransition::Engaged(record) = transition {
        if freeze::notify_reached(&record.notify) {
            tracing::warn!(trigger = ?record.trigger, notify = %freeze::summarize_notify(&record.notify), "dispatch freeze tripped");
        } else {
            tracing::error!(
                trigger = ?record.trigger,
                notify = %freeze::summarize_notify(&record.notify),
                "dispatch freeze tripped — alert reached nobody"
            );
        }
    }
    Ok(())
}

/// `MeterGuard`'s and `run_alarm`'s shared tail: settle the
/// operation's row counts into the graph's day meter and — when it
/// just crossed the budget — engage the freeze on this operation, not
/// a later poll (`meter::trip_and_persist` owns the
/// settle→verdict→freeze-append→settle sequence, on the metered
/// handle). A settle failure is logged, never raised: a metering bug
/// must not take dispatch down with it.
///
/// It ends every event the object runs, and nothing the scheduler
/// starts outlives one, so the graph's work set as the object goes
/// idle is the one seen here: this is where residency is held or
/// released (stow#1574), after a cost trip that may freeze dispatch.
pub(super) async fn settle_meter(
    cell: &graph::GraphCell,
    db: &DurableDb,
    meter: &Meter,
    env: &WasmEnv,
    residency: &Residency,
    budgets: meter::CostBudgetConfig,
) {
    // A reset leaves the graph empty; settling wakes it first — on a
    // metered handle: the wake's reads and the freeze append below are
    // booked into the same settle (stow#931).
    let (metered_db, aux_meter) = Meter::wrap(db.clone(), cell);
    let graph = match ensure_graph(env, &metered_db, cell).await {
        Ok(graph) => graph,
        Err(error) => {
            tracing::error!(%error, "do meter settle: graph wake failed");
            // Nothing is in memory to keep.
            cell.settle_residency(false, residency);
            return;
        }
    };
    let sink = EdgeAlerter::new(env.as_js());
    let result = meter::trip_and_persist(
        &aux_meter,
        &metered_db,
        meter,
        graph,
        &sink,
        budgets,
        now_ms(),
        &iso_now(),
    )
    .await;
    match result {
        Ok(Some(freeze::FreezeTransition::Engaged(record))) => {
            if freeze::notify_reached(&record.notify) {
                tracing::warn!(trigger = ?record.trigger, notify = %freeze::summarize_notify(&record.notify), "dispatch freeze tripped on cost");
            } else {
                tracing::error!(
                    trigger = ?record.trigger,
                    notify = %freeze::summarize_notify(&record.notify),
                    "dispatch freeze tripped on cost — alert reached nobody"
                );
            }
        }
        Ok(_) => {}
        Err(error) => tracing::error!(%error, "do meter settle failed"),
    }
    let needed = match scheduler_settings(env, graph) {
        Ok(settings) => graph.with(|graph| graph.needs_residency(&settings, now_ms())),
        Err(error) => {
            // Every route fails on the same settings, so nothing will
            // claim work until they are fixed: hold nothing.
            tracing::error!(%error, "do residency: scheduler settings unreadable");
            false
        }
    };
    cell.settle_residency(needed, residency);
}

/// Turn a trip verdict into the wire `Tripped` trigger — the example
/// run URLs only materialize for failing run ids plus the repo binding.
fn trip_trigger(
    env: &WasmEnv,
    draft: queue::FreezeTripDraft,
    settings: &FreezeSettings,
) -> Result<stow_types::api::DispatchFreezeTrigger> {
    let github_repo = read_string_binding(env, GITHUB_REPO_BINDING)?;
    let example_run_urls = draft
        .example_run_ids
        .iter()
        .map(|run_id| format!("https://github.com/{github_repo}/actions/runs/{run_id}"))
        .collect();
    draft
        .eval
        .into_wire(settings, draft.classes, example_run_urls)
        .map(stow_types::api::DispatchFreezeTrigger::Tripped)
        .map_err(|invariant| Error::msg(format!("freeze trip evidence invariant: {invariant}")))
}

/// `POST /preheat/release` — the edge's verified newreleases.io
/// delivery for a `rust-lang/rust` release (stow#880). The object
/// dispatches `preheat-admin.yml` through the same credential arm the
/// dispatch pass uses; the workflow's own manifest check is the
/// authority on the version, so the payload is only a hint.
///
/// Check the shared recovery fence before dispatch. A rate-limit
/// response appends its recovery deadline before answering 502 so
/// newreleases.io's retry cannot bypass the shared fence. Graph recovery
/// precedes dispatch rather than occurring in the metering tail.
async fn preheat_release(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    Json(request): Json<stow_types::api::PreheatReleaseRequest>,
) -> Result<Json<OkResponse>> {
    preheat_release_pass(&graph, &env, &db, &request).await?;
    Ok(Json(OkResponse { ok: true }))
}

/// The dispatch, shared with the budget probe's
/// `POST /preheat/release` drive so the probe prices the route's whole
/// pass — the credential resolution and the `workflow_dispatch` POST.
pub(super) async fn preheat_release_pass(
    graph: &graph::GraphCell,
    env: &WasmEnv,
    db: &DurableDb,
    request: &stow_types::api::PreheatReleaseRequest,
) -> Result<()> {
    if !request.rustc_version.is_stable() {
        return Err(Error::msg(format!(
            "preheat rustc version `{}` is not a stable release",
            request.rustc_version
        ))
        .set_status(StatusCode::BAD_REQUEST));
    }
    let graph = ensure_graph(env, db, graph).await?;
    routes::require_ci_ready(graph, now_ms()).map_err(route_error)?;
    let interface = ci_interface(env, graph).await?;
    routes::require_ci_ready(graph, now_ms()).map_err(route_error)?;
    if let Err(error) = interface
        .submit_preheat(request.rustc_version.as_str())
        .await
    {
        dispatch::retain_ci_limit(graph, db, &error, now_ms())
            .await
            .map_err(route_error)?;
        tracing::error!(%error, "preheat release dispatch failed");
        return Err(to_error(error).set_status(StatusCode::BAD_GATEWAY));
    }
    Ok(())
}

/// `POST /periodic/dispatch` — the edge's Cron Trigger names one due
/// periodic workflow (stow#1100). Like `/preheat/release`, it checks
/// and persists the shared API recovery fence. A dispatch failure
/// answers 502 so the Worker's handler reports it.
async fn periodic_dispatch(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    Json(request): Json<stow_types::periodic::WorkflowFile>,
) -> Result<Json<OkResponse>> {
    periodic_dispatch_pass(&graph, &env, &db, &request).await?;
    Ok(Json(OkResponse { ok: true }))
}

/// The dispatch, shared with the budget probe's `POST
/// /periodic/dispatch` drive so the probe prices the route's whole
/// pass.
pub(super) async fn periodic_dispatch_pass(
    graph: &graph::GraphCell,
    env: &WasmEnv,
    db: &DurableDb,
    request: &stow_types::periodic::WorkflowFile,
) -> Result<()> {
    let graph = ensure_graph(env, db, graph).await?;
    routes::require_ci_ready(graph, now_ms()).map_err(route_error)?;
    let interface = ci_interface(env, graph).await?;
    routes::require_ci_ready(graph, now_ms()).map_err(route_error)?;
    if let Err(error) = interface.submit_periodic(request).await {
        dispatch::retain_ci_limit(graph, db, &error, now_ms())
            .await
            .map_err(route_error)?;
        tracing::error!(%error, workflow = request.as_str(), "periodic dispatch failed");
        return Err(to_error(error).set_status(StatusCode::BAD_GATEWAY));
    }
    Ok(())
}

/// `POST /index/published` — the index-publish path's report that a
/// run's slices went live, carrying the semantic identities they
/// serve. Recording them before the dispatch pass lets a dependent the
/// report just released claim in the same turn (stow#940: one report
/// per publish run).
async fn record_published_index(
    State(graph): State<graph::GraphCell>,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    actor: Actor,
    Json(report): Json<stow_types::api::PublishedRunReport>,
) -> Result<Json<OkResponse>> {
    published_index_pass(&graph, &env, &db, &alarm, report.slices, &actor.0).await?;
    Ok(Json(OkResponse { ok: true }))
}

/// The slice report's work, shared with the budget probe's
/// `index/published (dispatching)` drive: the report's append, then
/// the inline pass claiming one concurrent round — a publish releases a
/// dependency layer, which is when slots sit idle (stow#940); the rest
/// is the alarm's. Returns the claimed task ids.
pub(super) async fn published_index_pass(
    graph: &graph::GraphCell,
    env: &WasmEnv,
    db: &DurableDb,
    alarm: &Alarm,
    slices: Vec<stow_types::api::PublishedSlice>,
    actor: &str,
) -> Result<Vec<String>> {
    binding_settings(env)?;
    let graph = ensure_graph(env, db, graph).await?;
    // The run's slices append in one commit; their flips land on the
    // same turn. A report that does not extend a slice's live
    // generation is refused before anything appends.
    routes::slice_reports(graph, db, slices, Some(actor), now_ms())
        .await
        .map_err(route_error)?;
    let claimed = dispatch_pending(env, db, graph.cell(), COMPLETION_CLAIM_BOUND)
        .await
        .map_err(|error| {
            tracing::error!(%error, "scheduler published-index dispatch_pending failed");
            error
        })?;
    schedule_alarm(env, db, alarm, graph.cell())
        .await
        .map_err(|error| {
            tracing::error!(%error, "scheduler published-index schedule_alarm failed");
            error
        })?;
    Ok(claimed)
}

/// The dispatch freeze stops claiming new work as well as the trusted
/// work-submitting routes: a frozen graph claims nothing, reclaims any
/// expired in-flight leases without touching CI, and deletes the alarm
/// once nothing remains in flight — idle cost stays zero until
/// `dispatch-freeze clear` lifts it.
///
/// The alarm handler's `DurableDb` is extracted fresh (alarms bypass
/// the router middleware), so it wraps the handle in the metering
/// backend itself and settles regardless of outcome.
async fn run_alarm(
    graph: graph::GraphCell,
    env: WasmEnv,
    db: DurableDb,
    alarm: Alarm,
    residency: Residency,
) -> Result<&'static str> {
    let _invocation = budget_probe_enabled(&env).then(|| graph.probe_invocation());
    // The platform just consumed the scheduled alarm to enter this
    // handler, so the isolate no longer has an armed alarm.
    graph.clear_alarm_cache();
    let budgets = cost_budget_config(&env)?;
    let (metered, meter) = Meter::wrap(db.clone(), &graph);
    let meter = if budget_probe_enabled(&env) {
        meter.with_ledger_op(stow_types::do_budgets::LEDGER_OP_ALARM.to_owned())
    } else {
        meter
    };
    let result = async {
        dispatch_pending(&env, &metered, &graph, u32::MAX)
            .await
            .map_err(|error| {
                tracing::error!(%error, "scheduler alarm dispatch_pending failed");
                error
            })?;
        schedule_alarm(&env, &metered, &alarm, &graph)
            .await
            .map_err(|error| {
                tracing::error!(%error, "scheduler alarm schedule_alarm failed");
                error
            })?;
        Ok("ok")
    }
    .await;
    settle_meter(&graph, &db, &meter, &env, &residency, budgets).await;
    result
}

/// Where a dispatch pass sends claimed tasks, resolved from the Worker's
/// bindings before anything is claimed.
enum CredentialSource {
    /// `STOW_LOCAL_CI_URL` — posts to the local dispatcher, which needs
    /// none of the GitHub App bindings.
    LocalCi(String),
    /// The GitHub App bindings that mint the installation token.
    GitHub(github_app::AppConfig),
}

/// Validate an endpoint override the mock harness sets: `STOW_LOCAL_CI_URL`
/// (the dispatcher the credential arm posts builds to) and
/// `STOW_STATS_SQL_URL` (the Analytics Engine stub the stats route posts
/// its API token to) only ever live on the same host, so both are pinned
/// to loopback and can never redirect traffic — or the token — to a
/// remote endpoint. Rejected URLs fail before any request uses them.
pub fn loopback_url(binding: &str, url: &str) -> Result<String> {
    let authority = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .and_then(|rest| rest.split('/').next())
        .and_then(|authority| authority.rsplit('@').next())
        .unwrap_or_default();
    let host = authority.strip_prefix('[').map_or_else(
        || authority.split(':').next().unwrap_or_default(),
        |v6| v6.split(']').next().unwrap_or_default(),
    );
    match host {
        "127.0.0.1" | "localhost" | "0.0.0.0" | "::1" => Ok(url.to_owned()),
        _ => Err(Error::msg(format!(
            "{binding} must name a loopback host, got {url:?}"
        ))),
    }
}

/// One dispatch pass claiming at most `bound` tasks: the alarm claims
/// every free slot (`u32::MAX`); request code claims at most one
/// concurrent POST round and leaves the rest to the alarm its plan arms
/// at `now`.
async fn dispatch_pending(
    env: &WasmEnv,
    db: &DurableDb,
    graph: &graph::GraphCell,
    bound: u32,
) -> Result<Vec<String>> {
    let graph = ensure_graph(env, db, graph).await?;
    let settings = scheduler_settings(env, graph)?;
    // Admission is a graph merge, not a dispatch: it runs frozen too.
    admit_backlog(graph, db, &settings).await;
    // The dispatch freeze gates here and inside `claim`
    // — the enqueue side never consults it, so misses keep arriving and
    // stay pending for the first pass after a human lifts the freeze. It
    // precedes binding resolution on purpose: while frozen there is no
    // dispatch pass at all, not even its failures.
    if graph.with(|graph| graph.freeze().is_some()) {
        let recovered = graph.with(|graph| graph.recover_stale_leases(&settings, now_ms()));
        if recovered > 0 {
            tracing::info!(
                recovered,
                "dispatch frozen — reclaimed expired in-flight leases"
            );
        } else {
            tracing::info!("dispatch frozen — skipping dispatch pass");
        }
        return Ok(Vec::new());
    }
    dispatch_pass(graph.cell(), env, db, &settings, bound, PassReconcile::Due).await
}

/// The CI interface one pass resolves — same credential arm as
/// `dispatch_pass`.
async fn ci_interface(
    env: &WasmEnv,
    graph: graph::LoadedGraph<'_>,
) -> Result<dispatch::CiInterface<dispatch::CfTransport>> {
    let pool = crate::fetch_guard::OutboundPool::new();
    match credential_source(env)? {
        CredentialSource::LocalCi(url) => Ok(dispatch::CiInterface::local_ci(
            &url,
            dispatch::CfTransport::new(pool),
        )),
        CredentialSource::GitHub(config) => {
            let token = github_app::installation_token(graph.tokens(), &config)
                .await
                .map_err(to_error)?;
            let github_repo = read_string_binding(env, GITHUB_REPO_BINDING)?;
            Ok(dispatch::CiInterface::github(
                &github_repo,
                &token.token,
                dispatch::CfTransport::new(pool),
            ))
        }
    }
}

/// GHCR verification configuration for lost-delivery reconciliation
/// (stow#1071, stow#526), sharing the isolate's cached registry tokens.
fn ghcr_config(env: &WasmEnv, graph: graph::LoadedGraph<'_>) -> crate::api::GhcrConfig {
    let local_ci = read_optional_string_binding(env, STOW_LOCAL_CI_URL_BINDING).is_some();
    crate::api::GhcrConfig {
        base_url: read_optional_string_binding(env, crate::entry::GHCR_BASE_URL_BINDING)
            .unwrap_or_else(|| crate::ghcr::default_base_url().to_owned()),
        tokens: graph.registry_tokens().clone(),
        trust_mode: if local_ci {
            crate::records_verify::TrustMode::MockEnvelope
        } else {
            crate::records_verify::TrustMode::FulcioBuildWorkflow
        },
    }
}

/// The credential arm a dispatch resolves — `STOW_LOCAL_CI_URL` for the
/// mock stack, the GitHub App bindings otherwise. Shared by the alarm's
/// dispatch pass and the request lane's inline admit dispatch.
fn credential_source(env: &WasmEnv) -> Result<CredentialSource> {
    Ok(
        match read_optional_string_binding(env, STOW_LOCAL_CI_URL_BINDING) {
            Some(url) => CredentialSource::LocalCi(loopback_url("STOW_LOCAL_CI_URL", &url)?),
            None => CredentialSource::GitHub(github_app::AppConfig {
                app_id: read_string_binding(env, GITHUB_APP_ID_BINDING)?,
                installation_id: read_string_binding(env, GITHUB_APP_INSTALLATION_ID_BINDING)?,
                private_key_pem: read_string_binding(env, GITHUB_APP_PRIVATE_KEY_BINDING)?,
            }),
        },
    )
}

/// Whether a dispatch pass may run the CI status reconcile.
pub(super) enum PassReconcile {
    /// The reconcile rides the pass when due — the alarm's pass and
    /// the passes of requests that release work (mutations, unfreeze,
    /// the slice report, the request outcome): CI-job callers, not
    /// webhooks.
    Due,
    /// A completion's bounded pass never reconciles: the listing
    /// calls plus a POST round could carry the webhook past GitHub's
    /// 10 s delivery window, so a due reconcile is left to the alarm,
    /// which `wake_plan` arms (stow#940).
    Never,
}

/// The claim-plus-fan-out half of a dispatch pass, shared by the
/// alarm's pass, the inline passes the slot-freeing and work-releasing
/// requests run (stow#940), and the budget probe's `"alarm pass"`
/// drive (`drives.rs`) so the probe's `wall_ms` covers the concurrent
/// `dispatch` fan-out a real wake pays. `bound` caps the claim set —
/// a completion claims at most one concurrent POST round, every other
/// pass `u32::MAX`. `completion` folds a finish into the pass.
/// Returns the claimed task ids — the probe's claim record and the
/// launch gate's claim count both derive from the pass's own set.
pub(super) async fn dispatch_pass(
    graph: &graph::GraphCell,
    env: &WasmEnv,
    db: &DurableDb,
    settings: &SchedulerSettings,
    bound: u32,
    reconcile: PassReconcile,
) -> Result<Vec<String>> {
    let graph = ensure_graph(env, db, graph).await?;
    if graph.with(|graph| graph.ci_waiting(now_ms())) {
        return Ok(Vec::new());
    }
    // Binding resolution precedes claiming: a misconfigured binding fails
    // the pass with every row still `pending` instead of burned as a
    // dispatch attempt.
    let bindings = PassBindings::read(env)?;
    // The backend resolves once per pass, before the claim: the local-CI
    // branch carries no Authorization; the GitHub branch reuses the
    // isolate's cached installation token while more than five minutes
    // of validity remain and otherwise mints a fresh one. A failed mint
    // fails the pass with every row still `pending` — a transient mint
    // outage is not worth a burned build attempt.
    let pool = crate::fetch_guard::OutboundPool::new();
    let interface = match &bindings.credential_source {
        CredentialSource::LocalCi(url) => {
            tracing::debug!(url = %url, "dispatching via local-CI endpoint");
            dispatch::CiInterface::local_ci(url, dispatch::CfTransport::new(pool.clone()))
        }
        CredentialSource::GitHub(config) => {
            match github_app::installation_token(graph.tokens(), config).await {
                Ok(token) => dispatch::CiInterface::github(
                    &bindings.github_repo,
                    &token.token,
                    dispatch::CfTransport::new(pool.clone()),
                ),
                Err(error) => {
                    let error = dispatch::DispatchError::TokenMint(error.to_string());
                    return Err(to_error(error.to_string()));
                }
            }
        }
    };
    // External occupancy (stow#877): runs this scheduler did not
    // dispatch are tracked from `workflow_run` deliveries —
    // `in_progress` for an unbound run adds, `completed` removes —
    // and `status` only reconciles the set: at most once per
    // STATUS_RECONCILE minutes and only while the graph holds work,
    // so an idle scheduler costs zero calls. A reconcile failure is
    // not worth burning the pass over — the delivery-tracked set is
    // the primary source; `status` only corrects its drift.
    if matches!(reconcile, PassReconcile::Due)
        && graph.with(|graph| graph.reconcile_due(now_ms(), settings))
    {
        match interface.status_runs().await {
            Ok(listed) => {
                graph.with(|graph| graph.reconcile_runs(&listed, now_ms()));
                let ghcr = ghcr_config(env, graph);
                match routes::reconcile_missing_runs(
                    graph,
                    db,
                    &interface,
                    &ghcr,
                    &listed,
                    now_ms(),
                )
                .await
                {
                    Ok(outcome) if outcome.probed > 0 => {
                        tracing::info!(
                            probed = outcome.probed,
                            settled = outcome.settled,
                            renewed = outcome.renewed,
                            unapplied = outcome.unapplied,
                            "dispatch-pass lost-delivery reconcile probed missing bound claims"
                        );
                        if outcome.settled > 0 {
                            admit_backlog(graph, db, settings).await;
                        }
                    }
                    Ok(_) => {}
                    Err(error) => return Err(route_error(error)),
                }
            }
            Err(error) => {
                dispatch::retain_ci_limit(graph, db, &error, now_ms())
                    .await
                    .map_err(route_error)?;
                graph.with(|graph| graph.reconcile_failed(now_ms()));
                tracing::warn!(%error, "CI status reconcile failed — keeping delivery-tracked external occupancy");
            }
        }
    }
    let now = now_ms();
    // The breaker is evaluated every pass: the outcome ring it reads
    // is window-filtered in memory, so the check costs no row.
    let freeze = freeze_settings(env)?;
    evaluate_dispatch_freeze(graph, env, db, &freeze).await?;
    let claims = routes::claim_pass(graph, db, settings, now, bound)
        .await
        .map_err(route_error)?;
    let task_ids: Vec<String> = claims.iter().map(|claim| claim.task_id.clone()).collect();
    tracing::debug!(
        claimed = task_ids.len(),
        "scheduler dispatch_pending selected tasks"
    );
    if claims.is_empty() {
        return Ok(Vec::new());
    }
    let sink = EdgeAlerter::new(env.as_js());
    dispatch::dispatch_claims(graph, db, &interface, &sink, claims, now_ms, iso_now)
        .await
        .map_err(route_error)?;
    Ok(task_ids)
}

/// The bindings an alarm pass reads, resolved once per pass.
struct PassBindings {
    github_repo: String,
    credential_source: CredentialSource,
}

impl PassBindings {
    fn read(env: &WasmEnv) -> Result<Self> {
        Ok(Self {
            github_repo: read_string_binding(env, GITHUB_REPO_BINDING)?,
            credential_source: credential_source(env)?,
        })
    }
}
/// The wall clock a pass reads — `Date::now()` returns whole
/// milliseconds well below 2^53, so the value is exactly
/// representable and always fits i64.
pub(super) fn now_ms() -> i64 {
    #[allow(clippy::cast_possible_truncation)]
    {
        js_sys::Date::now() as i64
    }
}

/// Perform `plan` on the Durable Object alarm, skipping the platform
/// call when this isolate already committed the exact same plan.
async fn arm_alarm_cached(
    alarm: &Alarm,
    cell: &graph::GraphCell,
    plan: queue::AlarmPlan,
) -> std::result::Result<(), QueueError> {
    if cell.cached_alarm() == Some(plan) {
        return Ok(());
    }
    // Clear before awaiting so a failed or interrupted platform write
    // never leaves a stale match cached.
    cell.clear_alarm_cache();
    queue::arm_alarm(alarm, plan).await?;
    cell.set_cached_alarm(plan);
    Ok(())
}

async fn schedule_alarm(
    env: &WasmEnv,
    db: &DurableDb,
    alarm: &Alarm,
    graph: &graph::GraphCell,
) -> Result<()> {
    let graph = ensure_graph(env, db, graph).await?;
    let (now_ms, settings) = alarm_inputs(env, graph)?;
    let plan = routes::wake_plan(graph, &settings, now_ms);
    arm_alarm_cached(alarm, graph.cell(), plan)
        .await
        .map_err(|error| {
            let error = to_error(error);
            tracing::error!(%error, "failed to perform scheduler alarm plan");
            error
        })?;
    // The flat log is bounded by snapshots: once the appended tail
    // crosses the threshold, this turn writes the chunked snapshot —
    // covered prefix dropped — before the next wake plans against the
    // same graph.
    routes::snapshot_if_due(graph, db, now_ms)
        .await
        .map_err(route_error)?;
    Ok(())
}

/// The instant and settings every alarm plan is decided under — read
/// once per pass so a route's plan and its arm see one clock.
fn alarm_inputs(env: &WasmEnv, graph: graph::LoadedGraph<'_>) -> Result<(i64, SchedulerSettings)> {
    Ok((now_ms(), scheduler_settings(env, graph)?))
}

fn read_string_binding(env: &WasmEnv, binding_name: &str) -> Result<String> {
    let value = Reflect::get(env.as_js(), &JsValue::from_str(binding_name))
        .map_err(|error| Error::msg(format!("{error:?}")))?;
    value.as_string().ok_or_else(|| {
        Error::msg(format!(
            "Cloudflare Workers binding '{binding_name}' must be a string secret"
        ))
    })
}

fn read_optional_string_binding(env: &WasmEnv, binding_name: &str) -> Option<String> {
    let value = Reflect::get(env.as_js(), &JsValue::from_str(binding_name)).ok()?;
    if value.is_undefined() || value.is_null() {
        return None;
    }
    value.as_string()
}

fn read_optional_u32_binding(env: &WasmEnv, binding_name: &str) -> Result<Option<u32>> {
    let value = Reflect::get(env.as_js(), &JsValue::from_str(binding_name))
        .map_err(|error| Error::msg(format!("{error:?}")))?;
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    let raw = value.as_string().ok_or_else(|| {
        Error::msg(format!(
            "Cloudflare Workers binding '{binding_name}' must be a string when set"
        ))
    })?;
    let parsed = raw
        .parse::<u32>()
        .map_err(|error| Error::msg(format!("parse binding '{binding_name}' as u32: {error}")))?;
    Ok(Some(parsed))
}

/// An optional decimal-integer binding parsed as `i64`. The text form
/// is what crosses the env-binding boundary — a JavaScript number
/// property could not carry the wide values this is meant to hold, and
/// `i64::from_str` is what rejects overflow/rounding rather than
/// admitting a `f64`-decoded tail.
fn read_optional_i64_binding(env: &WasmEnv, binding_name: &str) -> Result<Option<i64>> {
    let value = Reflect::get(env.as_js(), &JsValue::from_str(binding_name))
        .map_err(|error| Error::msg(format!("{error:?}")))?;
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    let raw = value.as_string().ok_or_else(|| {
        Error::msg(format!(
            "Cloudflare Workers binding '{binding_name}' must be a string when set"
        ))
    })?;
    let parsed = raw
        .parse::<i64>()
        .map_err(|error| Error::msg(format!("parse binding '{binding_name}' as i64: {error}")))?;
    if parsed < 0 {
        return Err(Error::msg(format!(
            "Cloudflare Workers binding '{binding_name}' must be nonnegative"
        )));
    }
    Ok(Some(parsed))
}

/// Runtime cost-breaker bindings (`STOW_COST_BUDGET_MULTIPLIER`,
/// `STOW_CF_DO_ROWS_READ_MONTHLY`, `STOW_CF_DO_ROWS_WRITTEN_MONTHLY`):
/// read on every request and alarm so an allowance change takes effect on
/// the next scheduler operation without a code change (stow#1045).
pub(super) fn cost_budget_config(env: &WasmEnv) -> Result<meter::CostBudgetConfig> {
    meter::CostBudgetConfig::from_lookup(|name| read_optional_string_binding(env, name))
        .map_err(to_error)
}

fn to_error(error: impl std::fmt::Display) -> Error {
    Error::msg(error.to_string())
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
struct InsertedResponse {
    inserted: u32,
    /// Task ids the merge found unpublished — the redemption path's
    /// miss set (stow#886).
    unpublished_ids: Vec<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
struct OkResponse {
    ok: bool,
}
